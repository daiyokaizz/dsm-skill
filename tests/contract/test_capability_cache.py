"""Tests for persistent capability matrix caching, TTLs, invalidation, and Tier B discovery."""

import os
from datetime import UTC, datetime, timedelta

from pydantic import SecretStr

from synology_dsm.core.registry import capabilities
from synology_dsm.discovery import cache
from tests.contract.test_live_monitor import peer  # noqa: F401
from tests.contract.test_readonly import SECRET, nas  # noqa: F401


def _keyring(monkeypatch):
    def read(cred, kind):
        if kind != "password":
            return None
        return SecretStr(SECRET + ("FilesPw" if cred.ref == "test-files" else "ObservePw"))

    monkeypatch.setattr("synology_dsm.auth.credentials.read", read)


def test_capability_cache_hit_refresh_and_tier_b_matrix(peer, monkeypatch):  # noqa: F811
    _keyring(monkeypatch)
    cfg = peer.write()
    first = capabilities({}, config=cfg)
    assert first.ok and first.cache is None
    assert first.data.target.model == "DemoNAS"
    assert first.data.target.dsm_version == "7.2.0" and first.data.target.dsm_build == 12345
    assert first.data.target.hostname is None  # Never persist private hostnames in cache.
    by_name = {c.name: c for c in first.data.capabilities}
    assert set(by_name) == {
        "file.list",
        "vm.list",
        "system.overview",
        "system.resources",
        "storage.overview",
        "storage.disks",
        "network.overview",
    }
    assert all(c.state == "available" for c in by_name.values())
    logins_after_first = peer.count["login"]
    assert logins_after_first > 0

    # Cache file is private (0600 on POSIX) and contains no secrets.
    cache_files = list((peer.state / "capabilities").glob("*.json"))
    assert len(cache_files) == 1
    if os.name != "nt":
        assert cache_files[0].stat().st_mode & 0o777 == 0o600
    assert SECRET not in cache_files[0].read_text()

    # Second call hits cache with zero NAS logins or queries.
    queries_after_first = peer.count["query"]
    second = capabilities({}, config=cfg)
    assert second.ok and second.cache is not None and second.cache.hit is True
    assert peer.count["login"] == logins_after_first
    assert peer.count["query"] == queries_after_first
    assert second.data.model_dump() == first.data.model_dump()

    # Diagnostics=True misses a non-diagnostic cache entry; subsequent non-diag hits and strips APIs.
    diag = capabilities({}, config=cfg, diagnostics=True)
    assert diag.ok and diag.cache is None
    assert any(p.api is not None for p in diag.provenance)
    logins_after_diag = peer.count["login"]
    assert logins_after_diag > logins_after_first

    stripped = capabilities({}, config=cfg, diagnostics=False)
    assert stripped.ok and stripped.cache is not None and stripped.cache.hit is True
    assert all(p.api is None for p in stripped.provenance)
    assert all(not c.apis for c in stripped.data.capabilities)
    assert peer.count["login"] == logins_after_diag

    # Explicit refresh=True bypasses the cache.
    refreshed = capabilities({"refresh": True}, config=cfg)
    assert refreshed.ok and refreshed.cache is None
    assert peer.count["login"] > logins_after_diag

    # Changing config (read_roots) invalidates cache immediately.
    logins_before_cfg = peer.count["login"]
    peer.target["file_policy"] = {"read_roots": ["/demo-share"]}
    changed = capabilities({}, config=peer.write())
    assert changed.ok and changed.cache is None
    assert changed.data.policy.read_roots == ["/demo-share"]
    assert peer.count["login"] > logins_before_cfg


def test_capability_cache_ttls_positive_vs_negative(peer, monkeypatch):  # noqa: F811
    _keyring(monkeypatch)
    cfg = peer.write()
    positive = capabilities({}, config=cfg)
    assert positive.ok and all(c.state == "available" for c in positive.data.capabilities)
    from synology_dsm.config import Settings

    settings = Settings.load(cfg)
    cfg_hash = cache.config_fingerprint(settings, "local")
    brk_hash = cache.breaker_fingerprint(peer.state, "local", settings.targets["local"])
    base_time = positive.data.discovered_at

    # Positive cache stays valid at 5h59m and expires at 6h01m.
    assert (
        cache.load_cached(
            peer.state,
            "local",
            cfg_hash,
            brk_hash,
            False,
            now=base_time + timedelta(hours=5, minutes=59),
        )
        is not None
    )
    assert (
        cache.load_cached(
            peer.state,
            "local",
            cfg_hash,
            brk_hash,
            False,
            now=base_time + timedelta(hours=6, minutes=1),
        )
        is None
    )

    # Negative capability (e.g. VMM permission denied) expires after 15 minutes.
    peer.errors["list"] = [105]
    negative = capabilities({"refresh": True}, config=cfg)
    assert negative.ok and any(c.state == "unavailable" for c in negative.data.capabilities)
    neg_time = negative.data.discovered_at
    assert (
        cache.load_cached(
            peer.state,
            "local",
            cfg_hash,
            brk_hash,
            False,
            now=neg_time + timedelta(minutes=14),
        )
        is not None
    )
    assert (
        cache.load_cached(
            peer.state,
            "local",
            cfg_hash,
            brk_hash,
            False,
            now=neg_time + timedelta(minutes=16),
        )
        is None
    )
    # Clock skew backwards never serves stale cache.
    assert (
        cache.load_cached(
            peer.state,
            "local",
            cfg_hash,
            brk_hash,
            False,
            now=datetime(2020, 1, 1, tzinfo=UTC),
        )
        is None
    )


def test_observation_cache_five_second_ttl_and_health_max_age(peer, monkeypatch):  # noqa: F811
    from synology_dsm.core.live_reads import ObservationCache, live_catalog

    _keyring(monkeypatch)
    cfg = peer.write()
    clock = [100.0]
    obs_cache = ObservationCache(ttl_s=5.0, clock=lambda: clock[0])
    catalog = live_catalog(cfg, observe_cache=obs_cache)

    # First call hits NAS; second call at +2s hits in-memory cache with original observed_at.
    first = catalog["dsm.system.overview"].run({})
    assert first.ok and first.cache is None
    logins = peer.count["login"]
    clock[0] = 102.0
    second = catalog["dsm.system.overview"].run({})
    assert second.ok and second.cache is not None and second.cache.hit is True
    assert second.cache.age_ms == 2000
    assert second.observed_at == first.observed_at
    assert second.request_id != first.request_id
    assert peer.count["login"] == logins

    # After 5s TTL expires, next call re-fetches from NAS.
    clock[0] = 106.0
    third = catalog["dsm.system.overview"].run({})
    assert third.ok and third.cache is None
    assert peer.count["login"] == logins + 1

    # dsm.health.report honors max_age_s (including max_age_s=0 always bypassing cache).
    h1 = catalog["dsm.health.report"].run({"domains": ["storage", "system"], "max_age_s": 30})
    assert h1.ok and h1.cache is None
    logins = peer.count["login"]
    clock[0] = 107.5
    h2 = catalog["dsm.health.report"].run({"domains": ["system", "storage"], "max_age_s": 2})
    assert h2.ok and h2.cache is not None and h2.cache.hit is True
    assert peer.count["login"] == logins

    # max_age_s=1 at +1.5s misses; max_age_s=0 always misses.
    h3 = catalog["dsm.health.report"].run({"domains": ["system", "storage"], "max_age_s": 1})
    assert h3.ok and h3.cache is None and peer.count["login"] == logins + 1
    clock[0] = 107.6
    h4 = catalog["dsm.health.report"].run({"domains": ["system", "storage"], "max_age_s": 0})
    assert h4.ok and h4.cache is None and peer.count["login"] == logins + 2

    # Errors are never cached.
    peer.errors["info"] = [105]
    err = catalog["dsm.storage.overview"].run({})
    assert not err.ok
    recovered = catalog["dsm.storage.overview"].run({})
    assert recovered.ok and recovered.cache is None
