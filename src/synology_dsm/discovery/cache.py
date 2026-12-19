"""Non-secret persistent capability matrix cache (ARCHITECTURE.md §4.1–4.2)."""

import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from synology_dsm.config import private_text
from synology_dsm.core.contract import Cache, CapabilityReport, Provenance, Warning
from synology_dsm.state import locked, private_dir, save

CACHE_VERSION = 1
POSITIVE_TTL_S = 6 * 3600
NEGATIVE_TTL_S = 15 * 60
PROVENANCE_LIST = TypeAdapter(list[Provenance])
WARNING_LIST = TypeAdapter(list[Warning])


def _digest(payload) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return sha256(canonical).hexdigest()


def config_fingerprint(settings, target: str) -> str:
    """Hash non-secret target & policy configuration so any config change invalidates cache."""
    conn = settings.targets[target]
    creds = {
        role: {
            "account_hash": _digest(cred.account),
            "ref": cred.ref,
            "source": cred.source,
            "password_file": cred.password_file,
            "device_file": cred.device_file,
        }
        for role, cred in sorted(conn.credentials.items())
    }
    return _digest(
        {
            "environment": settings.environment,
            "default": settings.default,
            "targets": sorted(settings.targets),
            "endpoint": conn.endpoint,
            "carriage": conn.carriage,
            "session_name": conn.session_name,
            "tls": conn.tls.model_dump(mode="json"),
            "file_policy": conn.file_policy.model_dump(mode="json"),
            "credentials": creds,
        }
    )


def breaker_fingerprint(state: Path, target: str, connection) -> str:
    """Hash local auth breaker files so login failures or auth resets invalidate cache."""
    records = {}
    for role, cred in sorted(connection.credentials.items()):
        key = sha256(json.dumps([target, cred.account]).encode()).hexdigest()
        path = state / (key + ".json")
        try:
            records[role] = private_text(path)
        except (FileNotFoundError, ValueError, OSError):
            records[role] = None
    return _digest(records)


def _paths(state: Path, target: str) -> tuple[Path, Path]:
    directory = private_dir(state / "capabilities")
    key = sha256(target.encode()).hexdigest()
    return directory / (key + ".json"), directory / (key + ".lock")


def load_cached(
    state: Path,
    target: str,
    cfg_hash: str,
    brk_hash: str,
    diagnostics: bool,
    *,
    now: datetime | None = None,
) -> tuple[CapabilityReport, list[Provenance], list[Warning], Cache] | None:
    try:
        path, guard = _paths(state, target)
        with locked(guard):
            raw = json.loads(private_text(path, limit=262144))
    except (FileNotFoundError, ValueError, OSError):
        return None
    if (
        not isinstance(raw, dict)
        or raw.get("version") != CACHE_VERSION
        or raw.get("config_hash") != cfg_hash
        or raw.get("breaker_hash") != brk_hash
        or (diagnostics and not raw.get("diagnostics"))
    ):
        return None
    try:
        cached_at = datetime.fromisoformat(raw["cached_at"])
        report = CapabilityReport.model_validate_json(json.dumps(raw["report"]))
        provenance = PROVENANCE_LIST.validate_json(json.dumps(raw.get("provenance", [])))
        warnings = WARNING_LIST.validate_json(json.dumps(raw.get("warnings", [])))
    except (KeyError, TypeError, ValueError):
        return None
    current = now or datetime.now(UTC)
    age_s = (current - cached_at).total_seconds()
    if age_s < 0:
        return None
    negative = any(cap.state in ("unavailable", "unknown") for cap in report.capabilities)
    ttl = NEGATIVE_TTL_S if negative else POSITIVE_TTL_S
    if age_s >= ttl:
        return None
    if not diagnostics:
        provenance = [p.model_copy(update={"api": None}) for p in provenance]
        report = report.model_copy(
            update={"capabilities": [c.model_copy(update={"apis": []}) for c in report.capabilities]}
        )
    return report, provenance, warnings, Cache(hit=True, age_ms=int(age_s * 1000))


def store_cached(
    state: Path,
    target: str,
    cfg_hash: str,
    brk_hash: str,
    diagnostics: bool,
    report: CapabilityReport,
    provenance: list[Provenance],
    warnings: list[Warning],
    *,
    now: datetime | None = None,
) -> None:
    try:
        path, guard = _paths(state, target)
        payload = {
            "version": CACHE_VERSION,
            "cached_at": (now or datetime.now(UTC)).isoformat(),
            "config_hash": cfg_hash,
            "breaker_hash": brk_hash,
            "diagnostics": diagnostics,
            "report": report.model_dump(mode="json", by_alias=True),
            "provenance": [p.model_dump(mode="json") for p in provenance],
            "warnings": [w.model_dump(mode="json") for w in warnings],
        }
        with locked(guard):
            save(path, payload)
    except (ValueError, OSError):
        pass
