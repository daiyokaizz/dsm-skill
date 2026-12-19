"""Device identity guard for normalized facts, independent of Tier B field names."""

import json
from hashlib import sha256
from pathlib import Path

from synology_dsm.config import private_text
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import locked, save


def verify_identity(state: Path, target: str, *, model: str, serial: str) -> None:
    """Remember only a digest. Call with authenticated, reviewed model/serial facts."""
    if not model or not serial:
        raise Failure("TLS_ERROR", "target_identity_missing")
    key = sha256(target.encode()).hexdigest()
    digest = sha256(json.dumps([model, serial]).encode()).hexdigest()
    path = state / f"identity-{key}.json"
    with locked(path.with_suffix(".lock")):
        try:
            stored = json.loads(private_text(path))
        except FileNotFoundError:
            save(path, {"digest": digest})
            return
        if stored != {"digest": digest}:
            raise Failure("TLS_ERROR", "target_identity_changed")


def read_identity_pin(state: Path, target: str) -> str | None:
    """Read the pinned model/serial digest for target, or None if not yet pinned."""
    key = sha256(target.encode()).hexdigest()
    path = state / f"identity-{key}.json"
    with locked(path.with_suffix(".lock")):
        try:
            stored = json.loads(private_text(path))
        except FileNotFoundError:
            return None
        if not isinstance(stored, dict) or not isinstance(stored.get("digest"), str):
            raise Failure("TLS_ERROR", "target_identity_changed")
        return stored["digest"]


def read_write_identity_pin(state: Path, target: str) -> str | None:
    """Read the pinned write-path peer certificate/hostname digest, or None if not yet pinned."""
    key = sha256(target.encode()).hexdigest()
    path = state / f"write-identity-{key}.json"
    with locked(path.with_suffix(".lock")):
        try:
            stored = json.loads(private_text(path))
        except FileNotFoundError:
            return None
        if not isinstance(stored, dict) or not isinstance(stored.get("digest"), str):
            raise Failure("TLS_ERROR", "target_identity_changed")
        return stored["digest"]


def verify_write_identity(
    state: Path, target: str, *, spki_sha256: str, fs_hostname: str | None = None
) -> str:
    """Pin and verify peer TLS SPKI + File Station hostname on every write session."""
    if not spki_sha256:
        raise Failure("TLS_ERROR", "target_identity_missing")
    key = sha256(target.encode()).hexdigest()
    digest = sha256(json.dumps([spki_sha256, fs_hostname or ""]).encode()).hexdigest()
    path = state / f"write-identity-{key}.json"
    with locked(path.with_suffix(".lock")):
        try:
            stored = json.loads(private_text(path))
        except FileNotFoundError:
            save(path, {"digest": digest})
            return digest
        if stored != {"digest": digest}:
            raise Failure("TLS_ERROR", "target_identity_changed")
        return digest


def reset_identity(state: Path, target: str) -> bool:
    """Clear pinned target digests so the operator can re-trust after hardware/cert replacement."""
    key = sha256(target.encode()).hexdigest()
    existed = False
    for prefix in ("identity", "write-identity"):
        path = state / f"{prefix}-{key}.json"
        with locked(path.with_suffix(".lock")):
            if path.exists():
                existed = True
                path.unlink(missing_ok=True)
    return existed
