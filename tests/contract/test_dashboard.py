"""Loopback-only dashboard bound to an observation profile on the TLS fixture."""

import ast
import json
import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from synology_dsm.actions import live_approvals
from synology_dsm.audit import Audit
from synology_dsm.config import Settings
from synology_dsm.core import live_writes
from synology_dsm.sources.webapi.monitor import SYSTEM
from synology_dsm.transports import cli as cli_mod
from synology_dsm.transports import console
from synology_dsm.transports.cli import app
from synology_dsm.transports.dashboard import Dashboard
from tests.contract.test_live_monitor import peer  # noqa: F401
from tests.contract.test_live_writes import write_nas  # noqa: F401
from tests.contract.test_readonly import SECRET, nas  # noqa: F401

HOST = "127.0.0.1:9852"
ORIGIN = "http://" + HOST
TICKET = "local-fixture"


def open_ui(view):
    return TestClient(
        console.create_console(None, HOST, TICKET, dashboard=view),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN, "Authorization": "Bearer " + TICKET},
    )


def sign_in(client):
    login = client.post("/api/session", json={}).json()
    assert login["remaining"] == 1800
    client.headers["authorization"] = "Bearer " + login["session"]


def test_dashboard_routes_cannot_write_or_change_target(peer):  # noqa: F811
    view = Dashboard(peer.write())
    with open_ui(view) as client:
        for path in ("/", "/console.js", "/console.css"):
            r = client.get(path)
            assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
            assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
            assert TICKET not in r.text and SECRET not in r.text
        assert client.post("/api/snapshot", json={}).status_code == 401
        assert (
            client.post(
                "/api/session", json={}, headers={"Origin": "https://other.invalid"}
            ).status_code
            == 403
        )
        sign_in(client)
        for name in (set(console.COMMANDS) - set(console.LIVE_COMMANDS)) | {
            "read",
            "execute",
            "tools",
            "login",
            "dsm.file.download",
        }:
            assert client.post("/api/" + name, json={}).status_code == 404
        assert client.post("/api/snapshot", json={"target": "remote"}).status_code == 400
        assert client.post("/api/snapshot?config=test", json={}).status_code == 403
        assert client.post("/api/audit", json={"path": "/"}).status_code == 400
        assert client.post("/api/logout", json={}).status_code == 200
        assert client.post("/api/snapshot", json={}).status_code == 401
        assert not peer.calls


def test_snapshot_one_session_cache_and_redaction(peer):  # noqa: F811
    view = Dashboard(peer.write())
    disk = peer.monitor[SYSTEM, "storage_v2"]["hdd_info"][0]
    disk.update(temp=62, id=SECRET, name=SECRET, model=SECRET)
    with open_ui(view) as client:
        sign_in(client)
        data = client.post("/api/snapshot", json={}).json()
        assert data["health"]["status"] == "critical"
        assert data["health"]["items"][0]["resource"] == "硬盘 01"
        assert data["cpu"]["total"] == 16 and data["memory"]["used"] == 30
        assert data["volumes"][0]["used"] == 420000000000 and data["disks"][0]["temperature"] == 62
        assert data["interfaces"][0]["rx"] == 42 and data["interfaces"][0]["tx"] == 0
        assert not data["cached"]
        assert client.post("/api/snapshot", json={}).json()["cached"]
        audit = client.post("/api/audit", json={}).json()
        assert audit["events"][0]["event"] == "console.snapshot"
        assert set(audit["events"][0]) == {"event", "at", "seq", "outcome", "profile"}
        assert peer.count["login"] == peer.count["logout"] == 1
        assert peer.count["info"] == 3 and peer.count["get"] == peer.count["getinfo"] == 1
        body = json.dumps([data, audit])
        for field in (
            SECRET,
            "test.invalid",
            "volume_1",
            "ovs_eth0",
            "192.0.2.",
            "SYNO.",
            "request_id",
            "uid",
            "sid",
            "endpoint",
            "token",
        ):
            assert field not in body
        client.post("/api/logout", json={})
        assert view.last is None


def test_partial_snapshot_keeps_available_domains(peer):  # noqa: F811
    peer.errors["info"] = [None, 105, None]
    view = Dashboard(peer.write())
    with open_ui(view) as client:
        sign_in(client)
        result = client.post("/api/snapshot", json={}).json()
        assert result["sources"]["storage"] == "permission_denied"
        assert result["health"]["domains"]["storage"]["coverage"] == "none"
        assert result["disks"] == [] and result["interfaces"]
        assert peer.count["info"] == 3 and peer.count["login"] == 1


def test_audit_verified_and_target_scoped(peer):  # noqa: F811
    view = Dashboard(peer.write())
    view.audit().event("tierb.pool", "PERMISSION_DENIED", "observe")
    view.audit().event("tierb.ethernet", "PERMISSION_DENIED", "observe")
    view.audit().event("tierb.ethernet", "OK", "observe")
    Audit(peer.state, "elsewhere", "opaque").event("tierb.smart", "PERMISSION_DENIED", "observe")
    with open_ui(view) as client:
        sign_in(client)
        data = client.post("/api/audit", json={}).json()
        assert data["count"] == 4 and [g["label"] for g in data["gaps"]] == ["存储池与 RAID"]
        assert "tierb.smart" not in json.dumps(data)
        assert not peer.calls
        path = next((peer.state / "audit").glob("*.jsonl"))
        path.write_bytes(path.read_bytes().replace(b"tierb.smart", b"tierb.fake"))
        for verb in ("audit", "snapshot"):
            r = client.post("/api/" + verb, json={})
            assert r.status_code == 503 and r.json() == {"error": "AUDIT_UNAVAILABLE"}
        assert not peer.calls


def test_login_error_is_cooled_down(peer):  # noqa: F811
    peer.errors["login"] = [402]
    with open_ui(Dashboard(peer.write())) as client:
        sign_in(client)
        first = client.post("/api/snapshot", json={})
        assert first.status_code == 503 and SECRET not in first.text
        assert client.post("/api/snapshot", json={}).json() == {"error": "BUSY"}
        assert peer.count["login"] == 1 and peer.count["info"] == 0
        assert client.post("/api/audit", json={}).status_code == 200


def test_cli_modes_never_mix(peer, tmp_path):  # noqa: F811
    cfg = str(peer.write())
    runner = CliRunner()
    for cmd in (
        ["console", "--config", cfg, "--demo"],
        ["console", "--config", cfg],
        ["--sandbox", str(tmp_path / "sandbox"), "console", "--config", cfg],
        ["console", "--demo", "--target", "home"],
    ):
        assert runner.invoke(app, cmd).exit_code != 0
    assert not peer.calls
    with pytest.raises(ValueError):
        console.create_console(None, HOST, TICKET, demo=True, dashboard=Dashboard(peer.write()))


def test_tampering_blocks_session_and_cached_snapshot(peer):  # noqa: F811
    view = Dashboard(peer.write())
    with open_ui(view) as client:
        sign_in(client)
        assert client.post("/api/snapshot", json={}).status_code == 200
        path = next((peer.state / "audit").glob("*.jsonl"))
        path.write_bytes(path.read_bytes().replace(b"console.snapshot", b"console.modified"))
        r = client.post("/api/snapshot", json={})
        assert r.status_code == 503 and r.json() == {"error": "AUDIT_UNAVAILABLE"}
        assert view.last is None
    with open_ui(Dashboard(peer.write())) as client:
        r = client.post("/api/session", json={})
        assert r.status_code == 503 and r.json() == {"error": "AUDIT_UNAVAILABLE"}
    assert peer.count["login"] == peer.count["logout"] == 1


def test_p4a_persisted_history_null_preservation_and_redaction(peer):  # noqa: F811
    view = Dashboard(peer.write())
    with open_ui(view) as client:
        login = client.post("/api/session", json={}).json()
        assert login["approvals_enabled"] is False
        assert "csrf" not in login
        client.headers["authorization"] = "Bearer " + login["session"]

        # 1) Full snapshot -> valid metrics recorded.
        first = client.post("/api/snapshot", json={}).json()
        assert len(first["history"]) == 1
        assert first["history"][0]["cpu"] == 16
        assert first["history"][0]["memory"] == 30
        assert first["history"][0]["storage"] == 42.0
        assert first["history"][0]["temperature"] == 40
        assert first["history"][0]["rx"] == 42
        assert first["history"][0]["tx"] == 0

        # 2) Partial snapshot (storage denied) -> storage stays null, NEVER 0.
        view.next_read = 0.0
        peer.errors["info"] = [None, 105, None]
        second = client.post("/api/snapshot", json={}).json()
        assert len(second["history"]) == 2
        assert second["history"][1]["cpu"] == 16
        assert second["history"][1]["storage"] is None

        # 3) Partial snapshot (resources denied) -> cpu/memory/load/rx/tx stay null, NEVER 0.
        view.next_read = 0.0
        peer.errors["get"] = [105]
        third = client.post("/api/snapshot", json={}).json()
        assert len(third["history"]) == 3
        s3 = third["history"][2]
        assert s3["cpu"] is None and s3["memory"] is None and s3["load"] is None
        assert s3["rx"] is None and s3["tx"] is None and s3["storage"] == 42.0

    # Verify persisted history file permissions (0700 dir / 0600 file) & zero secrets.
    hist_dir = peer.state / "monitor-history"
    assert hist_dir.is_dir()
    if os.name != "nt":
        assert hist_dir.stat().st_mode & 0o777 == 0o700
    hist_file = hist_dir / f"{sha256(b'local').hexdigest()}.json"
    assert hist_file.is_file()
    if os.name != "nt":
        assert hist_file.stat().st_mode & 0o777 == 0o600
    raw_text = hist_file.read_text(encoding="utf-8")
    for forbidden in (SECRET, "test.invalid", "volume_1", "ovs_eth0", "192.0.2.", "local"):
        assert forbidden not in raw_text

    # 4) A new Dashboard & session immediately hydrates persisted history without a new NAS call.
    with open_ui(Dashboard(peer.write())) as client:
        sign_in(client)
        hist = client.post("/api/history", json={})
        assert hist.status_code == 200
        assert len(hist.json()["samples"]) == 3
        assert hist.json()["samples"][1]["storage"] is None
        assert hist.json()["samples"][2]["cpu"] is None

        # Unsafe permissions on history file fail closed (503) instead of trusting untrusted data.
        if os.name != "nt":
            hist_file.chmod(0o644)
            bad = client.post("/api/history", json={})
            assert bad.status_code == 503
            assert bad.json()["error"] == "INTERNAL_ERROR"
            hist_file.chmod(0o600)

        # Audit tampering blocks history, policy, and actions endpoints (503 AUDIT_UNAVAILABLE).
        audit_file = next((peer.state / "audit").glob("*.jsonl"))
        audit_file.write_bytes(audit_file.read_bytes().replace(b"console.snapshot", b"bad.event"))
        for verb in ("history", "policy", "actions"):
            r = client.post("/api/" + verb, json={})
            assert r.status_code == 503 and r.json() == {"error": "AUDIT_UNAVAILABLE"}


def test_p4a_policy_view_roots_identity_pins_and_account_isolation(peer):  # noqa: F811
    peer.target["file_policy"] = {"read_roots": ["/demo-share"], "write_roots": []}
    view = Dashboard(peer.write())
    with open_ui(view) as client:
        sign_in(client)
        before = client.post("/api/policy", json={}).json()
        assert before["target"] == "local"
        assert before["approvals_enabled"] is False
        assert before["file_policy"]["read_roots"] == ["/demo-share"]
        assert before["file_policy"]["write_roots"] == []
        assert before["file_policy"]["write_enabled"] is False
        assert before["file_policy"]["readonly_in_console"] is True
        assert before["identity"]["observe_pin"]["status"] == "unpinned"
        assert before["identity"]["write_pin"]["status"] == "unpinned"
        assert before["accounts"]["isolated"] is True
        assert before["accounts"]["observe"]["configured"] is True
        assert before["accounts"]["observe"]["source"] == "keyring"
        assert before["accounts"]["observe"]["breaker_blocked"] is None

        # First snapshot pins [model, serial] digest; policy shows pinned prefix without serial.
        assert client.post("/api/snapshot", json={}).status_code == 200
        after = client.post("/api/policy", json={}).json()
        assert after["identity"]["observe_pin"]["status"] == "pinned"
        assert len(after["identity"]["observe_pin"]["prefix"]) == 12
        body = json.dumps([before, after])
        for forbidden in (
            SECRET,
            "test.invalid",
            "192.0.2.",
            "endpoint",
            "uid",
            "sid",
            "token",
            "SYNO.",
            str(peer.state),
        ):
            assert forbidden not in body

    # Shared observe/files account triggers isolation warning before any login attempt.
    saved_files = dict(peer.target["credentials"]["files"])
    peer.target["credentials"]["files"] = dict(peer.target["credentials"]["observe"])
    with open_ui(Dashboard(peer.write())) as client:
        sign_in(client)
        assert client.post("/api/snapshot", json={}).status_code == 503
        pol = client.post("/api/policy", json={}).json()
        assert pol["accounts"]["isolated"] is False
        assert any(h["code"] == "account_not_isolated" for h in pol["hints"])
        assert pol["accounts"]["observe"]["breaker_blocked"] is None
        assert SECRET not in json.dumps(pol)

    # Restore isolated files account and trigger login error -> breaker state surfaced safely.
    peer.target["credentials"]["files"] = saved_files
    peer.errors["login"] = [400]
    with open_ui(Dashboard(peer.write())) as client:
        sign_in(client)
        assert client.post("/api/snapshot", json={}).status_code == 503
        pol = client.post("/api/policy", json={}).json()
        assert pol["accounts"]["isolated"] is True
        assert pol["accounts"]["observe"]["breaker_blocked"] == "AUTH_FAILED"
        assert SECRET not in json.dumps(pol)


def test_p4a_actions_readonly_and_controlled_csrf_approvals(peer):  # noqa: F811
    from synology_dsm.state import private_dir

    peer.target["file_policy"] = {"read_roots": ["/demo-share"], "write_roots": ["/demo-share"]}
    cfg = peer.write()
    private_dir(peer.state)
    settings = Settings.load(cfg)
    conn = settings.targets["local"]
    policy_hash = live_approvals.policy_digest(conn, state=peer.state, target="local")

    # 1) Default read-only mode does not create actions.sqlite3 and returns 404 on approve/reject.
    with open_ui(Dashboard(cfg)) as client:
        sign_in(client)
        initial = client.post("/api/actions", json={})
        assert initial.status_code == 200
        assert initial.json() == {
            "actions": [],
            "approvals_enabled": False,
            "store_initialized": False,
        }
        assert not (peer.state / "live-actions" / "actions.sqlite3").exists()
        assert client.post("/api/approve", json={}).status_code == 404
        assert client.post("/api/reject", json={}).status_code == 404

    # Stage a PreparedAction with AES-256-GCM encrypted inline upload + _device hostname + real_path.
    inline_canary = b"SENSITIVE-UPLOAD-CONTENT-CANARY-P4A"
    prep = live_approvals.prepare(
        peer.state,
        target="local",
        tool="dsm.file.upload",
        principal="uid-501",
        params={
            "query": {
                "dest_dir": "/demo-share",
                "name": "report.txt",
                "conflict_policy": "overwrite",
                "source": {"kind": "inline", "encoding": "text", "content": ""},
            }
        },
        policy_hash=policy_hash,
        fingerprint={
            "/demo-share/report.txt": {
                "real_path": "/volume1/demo-share/report.txt",
                "size": 128,
                "mtime": 1700000000,
                "isdir": False,
            },
            "_device": {
                "spki_sha256": "deadbeefspki",
                "hostname": "secret-nas-host",
                "identity_pin": None,
                "write_identity_pin": None,
            },
        },
        summary="Overwrite existing file /demo-share/report.txt",
        impact={"paths": ["/demo-share/report.txt"], "count": 1, "existing_bytes": 128},
        inline_payload=inline_canary,
    )
    aid = prep["action_id"]
    blob_path = peer.state / "live-actions" / "blobs" / f"{aid}.bin"
    assert blob_path.is_file()

    # Stage a second action for another target; target-pinned console must never show or mutate it.
    other = live_approvals.prepare(
        peer.state,
        target="other-nas",
        tool="dsm.file.delete",
        principal="uid-501",
        params={"query": {"paths": ["/other/a.txt"], "recursive": False}},
        policy_hash="other-policy",
        fingerprint={},
        summary="Delete 1 path(s) (recursive=False)",
        impact={"paths": ["/other/a.txt"], "count": 1, "bytes": 10, "recursive": False},
    )

    # 2) Read-only console lists target action without leaking hostname/real_path/uid/blob/ciphertext.
    with open_ui(Dashboard(cfg)) as client:
        sign_in(client)
        listed = client.post("/api/actions", json={}).json()
        assert listed["approvals_enabled"] is False
        assert listed["store_initialized"] is True
        assert [a["action_id"] for a in listed["actions"]] == [aid]
        act = listed["actions"][0]
        assert act["policy_current"] is True
        assert act["resources"] == [
            {"path": "/demo-share/report.txt", "size": 128, "mtime": 1700000000, "isdir": False}
        ]
        dumped = json.dumps(listed)
        for leaked in (
            "secret-nas-host",
            "deadbeefspki",
            "/volume1",
            "uid-501",
            "blob_key",
            "params",
            inline_canary.decode(),
            other["action_id"],
            SECRET,
        ):
            assert leaked not in dumped
        assert client.post("/api/approve", json={}).status_code == 404

    # 3) Controlled approval mode (--allow-approvals): CSRF + secondary confirm + no execution.
    with open_ui(Dashboard(cfg, allow_approvals=True)) as client:
        login = client.post("/api/session", json={}).json()
        assert login["approvals_enabled"] is True and login["csrf"]
        client.headers["authorization"] = "Bearer " + login["session"]

        body = {
            "key": aid,
            "expected": "pending",
            "expected_expires_at": prep["expires_at"],
            "confirm": True,
        }
        r_nocsrf = client.post("/api/approve", json=body)
        assert r_nocsrf.status_code == 403 and r_nocsrf.json() == {"error": "csrf"}
        r_badcsrf = client.post("/api/approve", json=body, headers={"X-DSM-CSRF": "wrong-token"})
        assert r_badcsrf.status_code == 403 and r_badcsrf.json() == {"error": "csrf"}

        csrf_hdr = {"X-DSM-CSRF": login["csrf"]}
        r_noconfirm = client.post(
            "/api/approve", json={**body, "confirm": False}, headers=csrf_hdr
        )
        assert r_noconfirm.status_code == 400

        r_stale = client.post(
            "/api/approve",
            json={**body, "expected_expires_at": "2020-01-01T00:00:00+00:00"},
            headers=csrf_hdr,
        )
        assert r_stale.status_code == 409 and r_stale.json() == {"error": "stale_preview"}

        r_cross = client.post(
            "/api/approve",
            json={
                "key": other["action_id"],
                "expected": "pending",
                "expected_expires_at": other["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert r_cross.status_code == 409 and r_cross.json() == {"error": "not_found"}

        # Execute route is NEVER available in console even with allow_approvals=True.
        assert (
            client.post("/api/execute", json={"action_id": aid}, headers=csrf_hdr).status_code
            == 404
        )

        # Valid CSRF + secondary confirmation approves without calling NAS or removing needed blob.
        ok = client.post("/api/approve", json=body, headers=csrf_hdr)
        assert ok.status_code == 200
        assert ok.json()["updated"]["state"] == "approved"
        assert live_approvals.show(peer.state, aid)["state"] == "approved"
        assert blob_path.is_file()
        assert not peer.calls

        # Revoke approval -> state becomes cancelled and encrypted blob is immediately scrubbed.
        rev = client.post(
            "/api/reject",
            json={
                "key": aid,
                "expected": "approved",
                "expected_expires_at": prep["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert rev.status_code == 200
        assert rev.json()["updated"]["state"] == "cancelled"
        assert live_approvals.show(peer.state, aid)["state"] == "cancelled"
        assert not blob_path.exists()

    # 4) Policy change blocks approve (409 policy_changed) while still allowing reject to scrub blob.
    prep2 = live_approvals.prepare(
        peer.state,
        target="local",
        tool="dsm.file.upload",
        principal="uid-501",
        params={"query": {"dest_dir": "/demo-share", "name": "b.txt", "conflict_policy": "overwrite"}},
        policy_hash=policy_hash,
        fingerprint={},
        summary="Overwrite existing file /demo-share/b.txt",
        impact={"paths": ["/demo-share/b.txt"], "count": 1},
        inline_payload=b"POLICY-DRIFT-BLOB",
    )
    aid2 = prep2["action_id"]
    peer.target["file_policy"] = {"read_roots": ["/demo-share"], "write_roots": []}
    with open_ui(Dashboard(peer.write(), allow_approvals=True)) as client:
        login = client.post("/api/session", json={}).json()
        client.headers["authorization"] = "Bearer " + login["session"]
        csrf_hdr = {"X-DSM-CSRF": login["csrf"]}
        r_pol = client.post(
            "/api/approve",
            json={
                "key": aid2,
                "expected": "pending",
                "expected_expires_at": prep2["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert r_pol.status_code == 409 and r_pol.json() == {"error": "policy_changed"}
        r_rej = client.post(
            "/api/reject",
            json={
                "key": aid2,
                "expected": "pending",
                "expected_expires_at": prep2["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert r_rej.status_code == 200
        assert not (peer.state / "live-actions" / "blobs" / f"{aid2}.bin").exists()

    # Verify audit records exist and console/dashboard never import write execution modules.
    audit_events = [e["event"] for e in Dashboard(cfg).events()["events"]]
    assert "console.action.approve" in audit_events and "console.action.reject" in audit_events
    assert not peer.calls
    dashboard_mod = __import__("synology_dsm.transports.dashboard", fromlist=["Dashboard"])
    for src_path in (Path(console.__file__), Path(dashboard_mod.__file__)):
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        }
        assert not any(
            bad in m
            for m in imported
            for bad in ("WriteClient", "live_writes", "live_file_writes", "sources.webapi.writes")
        )


def test_p4a_cli_allow_approvals_flags_and_ui_assets(peer, tmp_path, monkeypatch):  # noqa: F811
    cfg = str(peer.write())
    runner = CliRunner()
    for cmd in (
        ["console", "--demo", "--allow-approvals"],
        ["--sandbox", str(tmp_path / "box"), "console", "--allow-approvals"],
        ["console", "--config", cfg, "--allow-approvals"],
    ):
        assert runner.invoke(app, cmd).exit_code != 0

    launched = []
    monkeypatch.setattr(console, "launch", lambda *a, **kw: launched.append((a, kw)))
    monkeypatch.setattr(cli_mod, "_has_tty", lambda: True)

    assert runner.invoke(app, ["console", "--config", cfg, "--no-browser"]).exit_code == 0
    assert launched[-1][1]["dashboard"].allow_approvals is False

    assert (
        runner.invoke(
            app, ["console", "--config", cfg, "--allow-approvals", "--no-browser"]
        ).exit_code
        == 0
    )
    assert launched[-1][1]["dashboard"].allow_approvals is True

    # Inspect served HTML/JS/CSS assets for P4A views and absence of secrets.
    with open_ui(Dashboard(peer.write(), allow_approvals=True)) as client:
        html = client.get("/").text
        js = client.get("/console.js").text
        css = client.get("/console.css").text
        assert "<dialog" in html and 'id="toast"' in html
        for marker in (
            "监控历史趋势",
            "策略与权限",
            "操作审批",
            "X-DSM-CSRF",
            "confirmCheck",
            "submit-decision",
        ):
            assert marker in js
        assert ".action-item" in css and ".confirm-box" in css
        assert SECRET not in html + js + css


def test_p4a_end_to_end_live_write_console_approve_and_cli_execute(write_nas):  # noqa: F811
    combo = write_nas.root / "combo.yaml"
    combo.write_text(
        json.dumps(
            {
                "default_target": "nas",
                "state_dir": str(write_nas.state),
                "targets": {
                    "nas": {
                        "endpoint": write_nas.url,
                        "tls": {"ca_file": str(write_nas.ca)},
                        "credentials": {
                            "files": {
                                "source": "keyring",
                                "ref": "nas_files",
                                "account": "demo-role-files",
                            },
                            "observe": {
                                "source": "keyring",
                                "ref": "nas_observe",
                                "account": "demo-role-observer",
                            },
                        },
                        "file_policy": {
                            "read_roots": ["/demo-share", "/readonly"],
                            "write_roots": ["/demo-share"],
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(combo, 0o600)

    payload_text = "P4A-E2E-OVERWRITE-CANARY"
    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "conflict_policy": "overwrite",
            "source": {"kind": "inline", "encoding": "text", "content": payload_text},
        },
        config=combo,
    )
    assert not req.ok and req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]

    with open_ui(Dashboard(combo, allow_approvals=True)) as client:
        login = client.post("/api/session", json={}).json()
        client.headers["authorization"] = "Bearer " + login["session"]
        csrf_hdr = {"X-DSM-CSRF": login["csrf"]}

        pol = client.post("/api/policy", json={}).json()
        assert pol["identity"]["write_pin"]["status"] == "pinned"
        assert pol["accounts"]["isolated"] is True

        listed = client.post("/api/actions", json={}).json()
        assert len(listed["actions"]) == 1
        act = listed["actions"][0]
        assert act["action_id"] == aid
        assert act["device_bound"] is True and act["device_current"] is True
        assert act["same_operator"] is True
        assert "nas-alpha" not in json.dumps(listed)
        assert payload_text not in json.dumps(listed)

        ok = client.post(
            "/api/approve",
            json={
                "key": aid,
                "expected": "pending",
                "expected_expires_at": act["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert ok.status_code == 200 and ok.json()["updated"]["state"] == "approved"

        # Expired action fails with 409 expired and scrubs staged blob.
        past = datetime.now(UTC) - timedelta(seconds=live_approvals.APPROVAL_TTL_S + 10)
        expired_prep = live_approvals.prepare(
            write_nas.state,
            target="nas",
            tool="dsm.file.upload",
            principal="uid-1",
            params={"query": {"dest_dir": "/demo-share", "name": "x.txt", "conflict_policy": "overwrite"}},
            policy_hash=live_approvals.policy_digest(
                Settings.load(combo).targets["nas"], state=write_nas.state, target="nas"
            ),
            fingerprint={},
            summary="expired item",
            impact={"paths": ["/demo-share/x.txt"], "count": 1},
            inline_payload=b"EXPIRED-BLOB-CANARY",
            now=past,
        )
        r_exp = client.post(
            "/api/approve",
            json={
                "key": expired_prep["action_id"],
                "expected": "pending",
                "expected_expires_at": expired_prep["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert r_exp.status_code == 409 and r_exp.json() == {"error": "expired"}
        assert not (
            write_nas.state / "live-actions" / "blobs" / f"{expired_prep['action_id']}.bin"
        ).exists()

    # Original CLI operator executes approved action; console never ran DSM writes.
    executed = live_writes.run("dsm.action.execute", {"action_id": aid}, config=combo)
    assert executed.ok and executed.data.outcome == "replaced"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == payload_text.encode()

    with open_ui(Dashboard(combo)) as client:
        sign_in(client)
        states = {a["action_id"]: a["state"] for a in client.post("/api/actions", json={}).json()["actions"]}
        assert states[aid] == "executed"
        assert states[expired_prep["action_id"]] == "expired"


def test_p4b_console_approval_final_audit_failure_rolls_back_and_blocks_execute(
    write_nas, monkeypatch  # noqa: F811
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    combo = write_nas.root / "combo_fault.yaml"
    combo.write_text(
        json.dumps(
            {
                "default_target": "nas",
                "state_dir": str(write_nas.state),
                "targets": {
                    "nas": {
                        "endpoint": write_nas.url,
                        "tls": {"ca_file": str(write_nas.ca)},
                        "credentials": {
                            "files": {
                                "source": "keyring",
                                "ref": "nas_files",
                                "account": "demo-role-files",
                            },
                            "observe": {
                                "source": "keyring",
                                "ref": "nas_observe",
                                "account": "demo-role-observer",
                            },
                        },
                        "file_policy": {
                            "read_roots": ["/demo-share", "/readonly"],
                            "write_roots": ["/demo-share"],
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(combo, 0o600)

    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "conflict_policy": "overwrite",
            "source": {"kind": "inline", "encoding": "text", "content": "MUST-NOT-EXECUTE"},
        },
        config=combo,
    )
    assert not req.ok and req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]
    blob = write_nas.state / "live-actions" / "blobs" / f"{aid}.bin"
    assert blob.is_file()

    # Inject fault ONLY on final "OK" audit event while holding lock/tx, AND race claim() against it.
    orig_event = Audit.event
    in_final_audit = Event()
    inject_fail = True

    def flaky_event(self, event: str, outcome: str, profile: str | None = None):
        if inject_fail and event in ("console.action.approve", "console.action.reject") and outcome == "OK":
            in_final_audit.set()
            import time as _time

            _time.sleep(0.05)
            self.failed = True
            return
        orig_event(self, event, outcome, profile)

    monkeypatch.setattr(Audit, "event", flaky_event)

    policy_hash = live_approvals.policy_digest(
        Settings.load(combo).targets["nas"], state=write_nas.state, target="nas"
    )

    with open_ui(Dashboard(combo, allow_approvals=True)) as client:
        login = client.post("/api/session", json={}).json()
        client.headers["authorization"] = "Bearer " + login["session"]
        csrf_hdr = {"X-DSM-CSRF": login["csrf"]}
        act = client.post("/api/actions", json={}).json()["actions"][0]

        def racing_claim():
            assert in_final_audit.wait(timeout=2.0)
            with pytest.raises(live_approvals.Failure) as exc:
                live_approvals.claim(
                    write_nas.state,
                    aid,
                    principal=live_writes.Caller.cli().principal,
                    policy_hashes={"nas": policy_hash},
                )
            return exc.value.error.reason

        with ThreadPoolExecutor(max_workers=1) as pool:
            claim_fut = pool.submit(racing_claim)
            res_approve = client.post(
                "/api/approve",
                json={
                    "key": aid,
                    "expected": "pending",
                    "expected_expires_at": act["expires_at"],
                    "confirm": True,
                },
                headers=csrf_hdr,
            )
            assert claim_fut.result() == "not_approved"

        assert res_approve.status_code == 503
        assert res_approve.json() == {"error": "AUDIT_UNAVAILABLE"}
        assert live_approvals.show(write_nas.state, aid)["state"] == "pending"

        # Inject fault on final reject audit too -> rolls back, blob preserved until audited reject.
        in_final_audit.clear()
        res_reject = client.post(
            "/api/reject",
            json={
                "key": aid,
                "expected": "pending",
                "expected_expires_at": act["expires_at"],
                "confirm": True,
            },
            headers=csrf_hdr,
        )
        assert res_reject.status_code == 503
        assert res_reject.json() == {"error": "AUDIT_UNAVAILABLE"}
        assert live_approvals.show(write_nas.state, aid)["state"] == "pending"
        assert blob.is_file()

    # Even after audit recovers, the failed approval MUST NOT be executable!
    inject_fail = False
    before_writes = sum(write_nas.count.values())
    res_exec = live_writes.run("dsm.action.execute", {"action_id": aid}, config=combo)
    assert not res_exec.ok
    assert res_exec.error.code == "CONFIRMATION_INVALID"
    assert res_exec.error.reason == "not_approved"
    assert sum(write_nas.count.values()) == before_writes
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == b"original-content"
    assert Audit(write_nas.state, "", "").verify() > 0
