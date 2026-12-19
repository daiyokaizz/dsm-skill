"""Persistent SQLite PreparedAction store for live destructive DSM writes (SECURITY.md §9).

Hardening invariants (P3D / P3E):
- policy_digest binds endpoint, TLS config/pins, files credential identity, file_policy,
  test_target, and pinned device identity digests (both model/serial and write-path peer SPKI).
- Inline upload payloads are NEVER stored in plaintext in SQLite or on disk:
  they are encrypted with per-action random AES-256-GCM (AAD = action_id:target:tool) into
  0600 files under live-actions/blobs/<action_id>.bin; keys live in a dedicated column with
  PRAGMA secure_delete=ON and are scrubbed on execute, failure, reject, or expiry.
- All blob staging, DB commits, and orphan/expired cleanups are serialized under one file lock
  (live-actions/.lock) to prevent concurrent purge races and cleanly reclaim crashed orphans.
"""

import base64
import json
import os
import secrets
import sqlite3
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from synology_dsm.audit import Audit
from synology_dsm.discovery.identity import read_identity_pin, read_write_identity_pin
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import locked, private_dir, read_fd

APPROVAL_TTL_S = 300
BLOB_MAGIC = b"DSM1"
NONCE_LEN = 12
SCHEMA = """
CREATE TABLE IF NOT EXISTS live_actions (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    tool TEXT NOT NULL,
    state TEXT NOT NULL,
    principal TEXT NOT NULL,
    params_json TEXT NOT NULL,
    params_digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    fingerprint_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    impact_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    blob_key TEXT
);
"""


def _canonical(value) -> str:
    return rfc8785.dumps(value).decode("utf-8")


def _digest(value) -> str:
    return sha256(rfc8785.dumps(value)).hexdigest()


def _escape_display(text: str) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _store_dir(state: Path) -> Path:
    return private_dir(state / "live-actions")


def _lock_path(state: Path) -> Path:
    return _store_dir(state) / ".lock"


def _blobs_dir(state: Path) -> Path:
    return private_dir(_store_dir(state) / "blobs")


def _blob_path(state: Path, action_id: str) -> Path:
    return _blobs_dir(state) / f"{action_id}.bin"


def _aad(action_id: str, target: str, tool: str) -> bytes:
    return f"{action_id}:{target}:{tool}".encode()


def _stage_encrypted_blob(
    state: Path, action_id: str, target: str, tool: str, raw: bytes
) -> tuple[dict, str]:
    """Encrypt raw bytes with fresh AES-256-GCM key+nonce and write atomically with mode 0600."""
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, raw, _aad(action_id, target, tool))
    envelope = BLOB_MAGIC + nonce + ciphertext
    path = _blob_path(state, action_id)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(envelope)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            os.chmod(path, 0o600)
    except Exception:
        with suppress(OSError):
            path.unlink(missing_ok=True)
        raise
    meta = {
        "sha256": sha256(raw).hexdigest(),
        "bytes": len(raw),
        "cipher": "aes-256-gcm",
    }
    return meta, base64.b64encode(key).decode("ascii")


def read_blob(
    state: Path,
    action_id: str,
    *,
    target: str,
    tool: str,
    blob_key: str | None,
    expected_sha256: str,
    expected_bytes: int,
) -> bytes:
    """Decrypt and authenticate a staged ephemeral inline upload payload."""
    if not blob_key:
        raise Failure("CONFIRMATION_INVALID", "source_changed")
    with locked(_lock_path(state)):
        path = _blob_path(state, action_id)
        if not path.is_file() or path.is_symlink():
            raise Failure("CONFIRMATION_INVALID", "source_changed")
        try:
            fd = read_fd(path)
            with os.fdopen(fd, "rb") as fh:
                envelope = fh.read()
            key = base64.b64decode(blob_key, validate=True)
        except (OSError, ValueError):
            raise Failure("CONFIRMATION_INVALID", "source_changed") from None
    if len(key) != 32 or len(envelope) < len(BLOB_MAGIC) + NONCE_LEN + 16:
        raise Failure("CONFIRMATION_INVALID", "source_changed")
    if envelope[: len(BLOB_MAGIC)] != BLOB_MAGIC:
        raise Failure("CONFIRMATION_INVALID", "source_changed")
    nonce = envelope[len(BLOB_MAGIC) : len(BLOB_MAGIC) + NONCE_LEN]
    ciphertext = envelope[len(BLOB_MAGIC) + NONCE_LEN :]
    try:
        raw = AESGCM(key).decrypt(nonce, ciphertext, _aad(action_id, target, tool))
    except InvalidTag:
        raise Failure("CONFIRMATION_INVALID", "source_changed") from None
    if len(raw) != expected_bytes or sha256(raw).hexdigest() != expected_sha256:
        raise Failure("CONFIRMATION_INVALID", "source_changed")
    return raw


def scrub_blob(state: Path, action_id: str) -> None:
    """Overwrite with zeroes (best effort) and delete any staged blob for action_id."""
    path = state / "live-actions" / "blobs" / f"{action_id}.bin"
    if not path.exists() and not path.is_symlink():
        return
    if path.is_file() and not path.is_symlink():
        with suppress(OSError):
            if path.stat().st_nlink != 1:
                return
            size = path.stat().st_size
            with path.open("r+b") as fh:
                remaining = size
                zero_chunk = b"\x00" * min(65536, max(1, size))
                while remaining > 0:
                    step = min(len(zero_chunk), remaining)
                    fh.write(zero_chunk[:step])
                    remaining -= step
                fh.flush()
                os.fsync(fh.fileno())
    with suppress(OSError):
        path.unlink(missing_ok=True)


def _purge_stale_locked(state: Path, conn: sqlite3.Connection, current: datetime) -> None:
    """Must be called while holding _lock_path(state). Reclaims expired & crashed-orphan blobs."""
    # Reclaim abandoned rows (expired pending/approved, or executing left behind after a crash).
    rows = conn.execute(
        "SELECT id, state, expires_at FROM live_actions WHERE state IN ('pending', 'approved', 'executing')"
    ).fetchall()
    for row in rows:
        if current >= datetime.fromisoformat(row["expires_at"]):
            new_state = "failed" if row["state"] == "executing" else "expired"
            conn.execute(
                "UPDATE live_actions SET state=?, params_json='{}', blob_key=NULL WHERE id=?",
                (new_state, row["id"]),
            )
            scrub_blob(state, row["id"])

    bdir = state / "live-actions" / "blobs"
    if not bdir.is_dir():
        return
    for entry in bdir.glob("*.bin"):
        aid = entry.stem
        row = conn.execute(
            "SELECT state, expires_at FROM live_actions WHERE id=?", (aid,)
        ).fetchone()
        if (
            row is None
            or row["state"] not in ("pending", "approved", "executing")
            or current >= datetime.fromisoformat(row["expires_at"])
        ):
            scrub_blob(state, aid)


def _sanitize_params_for_db(tool: str, params: dict) -> dict:
    """Defense-in-depth: guarantee zero inline file content bytes ever reach SQLite."""
    cleaned = json.loads(json.dumps(params))
    if tool == "dsm.file.upload":
        query = cleaned.get("query")
        if isinstance(query, dict) and isinstance(query.get("source"), dict):
            query["source"]["content"] = ""
    return cleaned


def _db(state: Path) -> sqlite3.Connection:
    directory = _store_dir(state)
    db_path = directory / "actions.sqlite3"
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute(SCHEMA)
    conn.execute("""CREATE TABLE IF NOT EXISTS action_receipts (
        request_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, target TEXT NOT NULL,
        event TEXT NOT NULL, outcome TEXT NOT NULL, phase TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS receipts_phase ON action_receipts(phase,action_id)")
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(live_actions)").fetchall()}
    if "blob_key" not in cols:
        conn.execute("ALTER TABLE live_actions ADD COLUMN blob_key TEXT")
    if os.name != "nt" and db_path.exists():
        os.chmod(db_path, 0o600)
    try:
        # All callers hold the interprocess actions lock. Resolve incomplete commits
        # before exposing any state, including to concurrent claimers.
        for entry in conn.execute("SELECT * FROM action_receipts WHERE phase='waiting'").fetchall():
            _reconcile(state, conn, entry)
    except BaseException:
        conn.close()
        raise
    return conn


def _queue(conn, action_id, audit, event, outcome):
    conn.execute(
        "INSERT INTO action_receipts VALUES (?,?,?,?,?,'waiting')",
        (audit.request_id, action_id, audit.target, event, outcome),
    )


def _verified(audit, event, outcome):
    try:
        return audit.contains(event, outcome)
    except (OSError, ValueError, RecursionError):
        raise Failure("INTERNAL_ERROR", "audit_unavailable") from None


def _reconcile(state, conn, entry, *, failed=False):
    """Never replay a decision or a NAS call. Only terminal execution logs may be replayed."""
    rid, aid, target, event, outcome = (
        entry[k] for k in ("request_id", "action_id", "target", "event", "outcome")
    )
    audit = Audit(state, target, rid)
    recorded = not failed and _verified(audit, event, outcome)
    if not recorded and event == "dsm.action.execute":
        audit.event(event, outcome, "files")
        if audit.failed or not _verified(audit, event, outcome):
            raise Failure("INTERNAL_ERROR", "audit_unavailable")
        recorded = True

    conn.execute("BEGIN IMMEDIATE")
    if not recorded:
        # No durable success: require fresh approval, even for a failed revocation.
        conn.execute("UPDATE live_actions SET state='pending' WHERE id=?", (aid,))
    elif event.endswith(".reject"):
        conn.execute("UPDATE live_actions SET params_json='{}',blob_key=NULL WHERE id=?", (aid,))
    conn.execute(
        "UPDATE action_receipts SET phase=? WHERE request_id=?",
        ("recorded" if recorded else "aborted", rid),
    )
    conn.execute("COMMIT")
    if recorded and event.endswith(".reject"):
        scrub_blob(state, aid)
    return recorded


def _deliver(state, conn, audit, event, outcome, profile=None):
    # A success can only describe an already committed business transition.
    audit.event(event, outcome, profile)
    entry = conn.execute(
        "SELECT * FROM action_receipts WHERE request_id=?", (audit.request_id,)
    ).fetchone()
    if audit.failed and event == "dsm.action.execute":
        # Preserve the terminal outbox for the next local open. No second DSM call.
        raise Failure("INTERNAL_ERROR", "audit_unavailable")
    if not _reconcile(state, conn, entry, failed=audit.failed):
        # Even a visible line may be undurable after fsync failure.
        Audit(state, audit.target, audit.request_id).event(event, "ABORTED")
        raise Failure("INTERNAL_ERROR", "audit_unavailable")


def policy_digest(connection, *, state: Path | None = None, target: str | None = None) -> str:
    """Cryptographically bind endpoint, TLS pins, files account, file policy, and device pins."""
    files_cred = connection.credentials.get("files")
    cred_summary = (
        {
            "account": files_cred.account,
            "ref": files_cred.ref,
            "source": files_cred.source,
        }
        if files_cred is not None
        else None
    )
    identity_pin = read_identity_pin(state, target) if state is not None and target else None
    write_identity_pin = (
        read_write_identity_pin(state, target) if state is not None and target else None
    )
    return _digest(
        {
            "endpoint": connection.endpoint,
            "tls": {
                "ca_file": connection.tls.ca_file,
                "pin_sha256": list(connection.tls.pin_sha256),
                "pin_only": connection.tls.pin_only,
                "insecure_skip_verify": connection.tls.insecure_skip_verify,
            },
            "files_credential": cred_summary,
            "session_name": connection.session_name,
            "carriage": connection.carriage,
            "test_target": connection.test_target,
            "identity_pin": identity_pin,
            "write_identity_pin": write_identity_pin,
            "read_roots": list(connection.file_policy.read_roots),
            "write_roots": list(connection.file_policy.write_roots),
            "reserved_segments": list(connection.file_policy.reserved_segments),
            "allow_admin_file_account": connection.file_policy.allow_admin_file_account,
            "fs_path_encoding_verified": connection.file_policy.fs_path_encoding_verified,
        }
    )


def _public_view(row, *, expected_policy_hash: str | None = None) -> dict:
    view = {
        "action_id": row["id"],
        "target": row["target"],
        "tool": row["tool"],
        "state": row["state"],
        "principal": row["principal"],
        "summary": row["summary"],
        "impact": json.loads(row["impact_json"]),
        "fingerprint": json.loads(row["fingerprint_json"]),
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
    }
    if expected_policy_hash is not None:
        view["policy_current"] = row["policy_digest"] == expected_policy_hash
    return view


def prepare(
    state: Path,
    *,
    target: str,
    tool: str,
    principal: str,
    params: dict,
    policy_hash: str,
    fingerprint: dict,
    summary: str,
    impact: dict,
    inline_payload: bytes | None = None,
    now: datetime | None = None,
) -> dict:
    created = now or datetime.now(UTC)
    expires = created + timedelta(seconds=APPROVAL_TTL_S)
    action_id = base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=")
    sanitized = _sanitize_params_for_db(tool, params)
    safe_summary = _escape_display(summary)

    with locked(_lock_path(state)):
        blob_key: str | None = None
        if inline_payload is not None:
            meta, blob_key = _stage_encrypted_blob(state, action_id, target, tool, inline_payload)
            sanitized["inline_blob"] = meta
        params_text = _canonical(sanitized)
        params_hash = sha256(params_text.encode("utf-8")).hexdigest()
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """INSERT INTO live_actions (
                    id, target, tool, state, principal, params_json, params_digest,
                    policy_digest, fingerprint_json, summary, impact_json, created_at,
                    expires_at, blob_key
                ) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    action_id,
                    target,
                    tool,
                    principal,
                    params_text,
                    params_hash,
                    policy_hash,
                    _canonical(fingerprint),
                    safe_summary,
                    _canonical(impact),
                    created.isoformat(),
                    expires.isoformat(),
                    blob_key,
                ),
            )
            _purge_stale_locked(state, conn, created)
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            scrub_blob(state, action_id)
            raise
        finally:
            conn.close()
    return {
        "action_id": action_id,
        "target": target,
        "tool": tool,
        "state": "pending",
        "summary": safe_summary,
        "impact": impact,
        "expires_at": expires.isoformat(),
        "approve_hint": f"dsm actions approve {action_id} --config <CONFIG>",
    }


def list_actions(
    state: Path,
    *,
    target: str | None = None,
    limit: int = 100,
    now: datetime | None = None,
    expected_policy_hash: str | None = None,
) -> list[dict]:
    current = now or datetime.now(UTC)
    with locked(_lock_path(state)):
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            _purge_stale_locked(state, conn, current)
            conn.execute("COMMIT")
            if target:
                rows = conn.execute(
                    "SELECT * FROM live_actions WHERE target=? ORDER BY created_at DESC LIMIT ?",
                    (target, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM live_actions ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [_public_view(r, expected_policy_hash=expected_policy_hash) for r in rows]
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def show(
    state: Path,
    action_id: str,
    *,
    now: datetime | None = None,
    expected_policy_hash: str | None = None,
) -> dict:
    current = now or datetime.now(UTC)
    with locked(_lock_path(state)):
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            _purge_stale_locked(state, conn, current)
            conn.execute("COMMIT")
            row = conn.execute("SELECT * FROM live_actions WHERE id=?", (action_id,)).fetchone()
            if row is None:
                raise Failure("CONFIRMATION_INVALID", "not_found")
            return _public_view(row, expected_policy_hash=expected_policy_hash)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def decide(
    state: Path,
    action_id: str,
    decision: str,
    *,
    now: datetime | None = None,
    expected_target: str | None = None,
    expected_state: str | None = None,
    expected_expires_at: str | None = None,
    expected_policy_hash: str | None = None,
    audit: Audit | None = None,
    console: bool = False,
) -> dict:
    if decision not in ("approve", "reject"):
        raise Failure("INVALID_ARGUMENT", "unknown_decision")
    current = now or datetime.now(UTC)
    with locked(_lock_path(state)):
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM live_actions WHERE id=?", (action_id,)).fetchone()
            if row is None or (expected_target is not None and row["target"] != expected_target):
                _purge_stale_locked(state, conn, current)
                conn.execute("COMMIT")
                raise Failure("CONFIRMATION_INVALID", "not_found")
            if row["state"] in ("pending", "approved") and current >= datetime.fromisoformat(
                row["expires_at"]
            ):
                conn.execute(
                    "UPDATE live_actions SET state='expired', params_json='{}', blob_key=NULL WHERE id=?",
                    (action_id,),
                )
                _purge_stale_locked(state, conn, current)
                conn.execute("COMMIT")
                scrub_blob(state, action_id)
                raise Failure("CONFIRMATION_INVALID", "expired")
            if row["state"] == "expired":
                raise Failure("CONFIRMATION_INVALID", "expired")
            if (expected_state is not None and row["state"] != expected_state) or (
                expected_expires_at is not None and row["expires_at"] != expected_expires_at
            ):
                raise Failure("CONFIRMATION_INVALID", "stale_preview")
            if decision == "approve":
                if row["state"] != "pending":
                    raise Failure("CONFIRMATION_INVALID", "not_pending")
                if (
                    expected_policy_hash is not None
                    and row["policy_digest"] != expected_policy_hash
                ):
                    raise Failure("CONFIRMATION_INVALID", "policy_changed")
                conn.execute("UPDATE live_actions SET state='approved' WHERE id=?", (action_id,))
            else:
                if row["state"] not in ("pending", "approved"):
                    raise Failure("CONFIRMATION_INVALID", "already_finished")
                conn.execute("UPDATE live_actions SET state='cancelled' WHERE id=?", (action_id,))
            audit = audit or Audit(state, row["target"], secrets.token_hex(16))
            if audit.target != row["target"] or audit.failed:
                raise Failure("INTERNAL_ERROR", "audit_unavailable")
            event = ("console.action." if console else "action.") + decision
            _queue(conn, action_id, audit, event, "OK")
            conn.execute("COMMIT")
            _deliver(state, conn, audit, event, "OK")
            updated = conn.execute("SELECT * FROM live_actions WHERE id=?", (action_id,)).fetchone()
            return _public_view(updated, expected_policy_hash=expected_policy_hash)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def claim(
    state: Path,
    action_id: str,
    *,
    principal: str,
    policy_hashes: dict[str, str],
    now: datetime | None = None,
) -> dict:
    """Atomically claim one approved action for single-use execution (approved -> executing)."""
    current = now or datetime.now(UTC)
    with locked(_lock_path(state)):
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM live_actions WHERE id=?", (action_id,)).fetchone()
            if row is None:
                _purge_stale_locked(state, conn, current)
                conn.execute("COMMIT")
                raise Failure("CONFIRMATION_INVALID", "not_found")
            if row["state"] == "pending":
                raise Failure("CONFIRMATION_INVALID", "not_approved")
            if row["state"] != "approved":
                raise Failure("CONFIRMATION_INVALID", "already_used")
            if current >= datetime.fromisoformat(row["expires_at"]):
                conn.execute(
                    "UPDATE live_actions SET state='expired', params_json='{}', blob_key=NULL WHERE id=?",
                    (action_id,),
                )
                conn.execute("COMMIT")
                scrub_blob(state, action_id)
                raise Failure("CONFIRMATION_INVALID", "expired")
            if row["principal"] != principal:
                raise Failure("CONFIRMATION_INVALID", "principal_mismatch")
            if sha256(row["params_json"].encode("utf-8")).hexdigest() != row["params_digest"]:
                raise Failure("CONFIRMATION_INVALID", "params_mismatch")
            expected_policy = policy_hashes.get(row["target"])
            if expected_policy != row["policy_digest"]:
                raise Failure("CONFIRMATION_INVALID", "policy_changed")
            receipt = conn.execute(
                """SELECT * FROM action_receipts WHERE action_id=? AND target=?
                   ORDER BY rowid DESC LIMIT 1""",
                (action_id, row["target"]),
            ).fetchone()
            if (
                not receipt
                or receipt["phase"] != "recorded"
                or receipt["event"] not in ("action.approve", "console.action.approve")
                or not _verified(
                    Audit(state, row["target"], receipt["request_id"]), receipt["event"], "OK"
                )
            ):
                raise Failure("CONFIRMATION_INVALID", "approval_receipt_missing")
            conn.execute("UPDATE live_actions SET state='executing' WHERE id=?", (action_id,))
            _purge_stale_locked(state, conn, current)
            conn.execute("COMMIT")
            return {
                "action_id": row["id"],
                "target": row["target"],
                "tool": row["tool"],
                "params": json.loads(row["params_json"]),
                "fingerprint": json.loads(row["fingerprint_json"]),
                "blob_key": row["blob_key"],
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def finish(state: Path, action_id: str, outcome: str, *, audit=None, result=None) -> None:
    if outcome not in ("executed", "failed"):
        raise ValueError("Invalid terminal state")
    with locked(_lock_path(state)):
        conn = _db(state)
        try:
            conn.execute("BEGIN IMMEDIATE")
            changed = conn.execute(
                "UPDATE live_actions SET state=?, params_json='{}', blob_key=NULL "
                "WHERE id=? AND state='executing'",
                (outcome, action_id),
            )
            if changed.rowcount != 1:
                raise Failure("CONFIRMATION_INVALID", "already_used")
            if audit is not None:
                _queue(conn, action_id, audit, "dsm.action.execute", result)
            conn.execute("COMMIT")
            scrub_blob(state, action_id)
            if audit is not None:
                _deliver(state, conn, audit, "dsm.action.execute", result, "files")
        finally:
            conn.close()
