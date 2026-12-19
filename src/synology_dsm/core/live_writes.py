"""Explicit --config runner for Tier A live File Station writes and operator approvals.

Fail-closed by default:
- Empty file_policy.write_roots rejects before login.
- Unwritable or tampered audit log rejects with INTERNAL_ERROR / audit_unavailable before mutation.
- Overwrites and deletions persist a bound PreparedAction requiring out-of-band operator approval.
- Never exposed through MCP or HTTP live_catalog().
"""

import hashlib
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic_ns

from ulid import ULID

from synology_dsm.actions import live_approvals
from synology_dsm.actions.store import Caller
from synology_dsm.adapters import live_file_writes as adapter
from synology_dsm.audit import Audit
from synology_dsm.auth.session import Session
from synology_dsm.config import Settings
from synology_dsm.core.contract import Error, Provenance, ToolResult, Warning
from synology_dsm.core.contract.writes import (
    Delete,
    Deleted,
    EntryResult,
    Execute,
    Mkdir,
    Relocate,
    Upload,
    UploadResult,
)
from synology_dsm.sources.webapi.client import AUTH, CHUNK_SIZE
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.sources.webapi.writes import (
    FS_COPY_MOVE,
    FS_CREATE_FOLDER,
    FS_DELETE,
    FS_UPLOAD,
    WriteClient,
)
from synology_dsm.state import private_dir

SPECS = {
    "dsm.file.mkdir": (Mkdir, EntryResult),
    "dsm.file.upload": (Upload, UploadResult),
    "dsm.file.copy": (Relocate, EntryResult),
    "dsm.file.move": (Relocate, EntryResult),
    "dsm.file.delete": (Delete, Deleted),
    "dsm.action.execute": (Execute, UploadResult | EntryResult | Deleted),
}
PRIMARY_API = {
    "dsm.file.mkdir": FS_CREATE_FOLDER,
    "dsm.file.upload": FS_UPLOAD,
    "dsm.file.copy": FS_COPY_MOVE,
    "dsm.file.move": FS_COPY_MOVE,
    "dsm.file.delete": FS_DELETE,
}


def _require_writable_audit(audit: Audit, event: str, profile: str | None = "files") -> None:
    """SECURITY §8 & Release Criterion #6: mutations MUST fail closed when audit is unavailable."""
    audit.event(event, "ATTEMPT", profile)
    if audit.failed:
        raise Failure("INTERNAL_ERROR", "audit_unavailable")


def _validate_local_file(local_file: Path | None) -> tuple[Path | None, dict | None]:
    if local_file is None:
        return None, None
    resolved = local_file.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise Failure("INVALID_ARGUMENT", "invalid_local_file")
    st = resolved.stat()
    digest = hashlib.sha256()
    with resolved.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return resolved, {
        "size": st.st_size,
        "mtime_ns": str(st.st_mtime_ns),
        "sha256": digest.hexdigest(),
    }


def _preflight_policy(name: str, query, policy) -> None:
    if not policy.write_roots:
        raise Failure("POLICY_DENIED", "outside_write_roots")
    if name == "dsm.file.mkdir":
        canonical = adapter.validate_write_path(query.path, policy)
        adapter.forbid_share_root(canonical)
        adapter.validate_filename(query.path.rsplit("/", 1)[1], policy)
    elif name == "dsm.file.upload":
        adapter.validate_write_path(query.dest_dir, policy)
        adapter.validate_filename(query.name, policy)
        adapter.validate_write_path(query.dest_dir.rstrip("/") + "/" + query.name, policy)
    elif name in ("dsm.file.copy", "dsm.file.move"):
        move = name == "dsm.file.move"
        src = (
            adapter.validate_write_path(query.source, policy)
            if move
            else adapter.validate_read_or_write_path(query.source, policy)
        )
        if move:
            adapter.forbid_share_root(src)
        dst = adapter.validate_write_path(query.destination, policy)
        adapter.forbid_share_root(dst)
        adapter.validate_filename(query.destination.rsplit("/", 1)[1], policy)
    elif name == "dsm.file.delete":
        adapter.check_encoding_gate(query.paths, policy)
        for path in query.paths:
            canonical = adapter.validate_write_path(path, policy)
            adapter.forbid_share_root(canonical)


def _dispatch(
    name: str,
    query,
    session,
    auth,
    inventory,
    policy,
    warnings,
    *,
    state: Path,
    target: str,
    approved_fingerprint: dict | None = None,
    local_file: Path | None = None,
    raw_payload: bytes | None = None,
    expected_sha256: str | None = None,
):
    if name == "dsm.file.mkdir":
        return adapter.mkdir(
            session, auth, inventory, policy, query, warnings, state=state, target=target
        )
    if name == "dsm.file.upload":
        return adapter.upload(
            session,
            auth,
            inventory,
            policy,
            query,
            warnings,
            state=state,
            target=target,
            approved_fingerprint=approved_fingerprint,
            local_file=local_file,
            raw_payload=raw_payload,
            expected_sha256=expected_sha256,
        )
    if name in ("dsm.file.copy", "dsm.file.move"):
        return adapter.relocate(
            session,
            auth,
            inventory,
            policy,
            query,
            warnings,
            state=state,
            target=target,
            move=name == "dsm.file.move",
            approved_fingerprint=approved_fingerprint,
        )
    if name == "dsm.file.delete":
        return adapter.delete(
            session,
            auth,
            inventory,
            policy,
            query,
            warnings,
            state=state,
            target=target,
            approved_fingerprint=approved_fingerprint,
        )
    raise ValueError(f"Unsupported write tool: {name}")


def run(
    name: str,
    arguments: dict,
    *,
    config: Path,
    local_file: Path | None = None,
    diagnostics: bool = False,
    principal: str | None = None,
):
    if name not in SPECS:
        raise ValueError(f"Unsupported live write tool: {name}")
    start = monotonic_ns()
    request_id = str(ULID())
    inputs, output = SPECS[name]
    caller_principal = principal or Caller.cli().principal
    data = error = observed = None
    target = ""
    warnings: list[Warning] = []
    provenance: list[Provenance] = []
    audit = None
    session = None
    outcome = "FAILED"
    query = None
    claimed_id = None
    state = None

    try:
        query = inputs.model_validate(arguments)
        settings = Settings.load(config)
        state = private_dir(Path(settings.state_dir).expanduser())

        if name == "dsm.action.execute":
            preview = live_approvals.show(state, query.action_id)
            target = preview["target"]
            if target not in settings.targets:
                raise Failure("TARGET_UNKNOWN", "unknown_target")
            connection = settings.targets[target]
            if connection.tls.insecure_skip_verify:
                warnings.append(
                    Warning(code="TLS_INSECURE", message="Local test server verification disabled.")
                )
            audit = Audit(state, target, request_id, forward=settings.audit.forward)
            _require_writable_audit(audit, "dsm.action.execute.attempt")

            policy_hashes = {
                tid: live_approvals.policy_digest(conn, state=state, target=tid)
                for tid, conn in settings.targets.items()
            }
            claimed = live_approvals.claim(
                state,
                query.action_id,
                principal=caller_principal,
                policy_hashes=policy_hashes,
            )
            claimed_id = query.action_id
            sub_tool = claimed["tool"]
            if sub_tool not in PRIMARY_API:
                raise Failure("CONFIRMATION_INVALID", "unsupported_tool")
            sub_inputs = SPECS[sub_tool][0]
            sub_query = sub_inputs.model_validate(claimed["params"]["query"])
            bound_local_raw = claimed["params"].get("local_file")
            bound_local = Path(bound_local_raw) if bound_local_raw else None
            raw_payload = None
            expected_sha256 = None
            if bound_local is not None:
                resolved_local, stat_now = _validate_local_file(bound_local)
                expected_stat = claimed["params"].get("local_file_stat")
                if not isinstance(expected_stat, dict) or stat_now != expected_stat:
                    raise Failure("CONFIRMATION_INVALID", "source_changed")
                bound_local = resolved_local
                expected_sha256 = expected_stat.get("sha256")
            elif sub_tool == "dsm.file.upload":
                blob_meta = claimed["params"].get("inline_blob")
                if not isinstance(blob_meta, dict):
                    raise Failure("CONFIRMATION_INVALID", "source_changed")
                raw_payload = live_approvals.read_blob(
                    state,
                    claimed_id,
                    target=target,
                    tool=sub_tool,
                    blob_key=claimed.get("blob_key"),
                    expected_sha256=blob_meta["sha256"],
                    expected_bytes=blob_meta["bytes"],
                )
                expected_sha256 = blob_meta["sha256"]

            if "files" not in connection.credentials:
                raise Failure("CAPABILITY_UNAVAILABLE", "not_configured")
            _preflight_policy(sub_tool, sub_query, connection.file_policy)

            client = WriteClient(connection)
            inventory = client.write_inventory()
            auth = inventory.apis.get(AUTH)
            if not auth or auth.selected_version != 6:
                raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
            session = Session(client, connection, target, "files", state, audit)
            result = _dispatch(
                sub_tool,
                sub_query,
                session,
                auth,
                inventory,
                connection.file_policy,
                warnings,
                state=state,
                target=target,
                approved_fingerprint=claimed["fingerprint"],
                local_file=bound_local,
                raw_payload=raw_payload,
                expected_sha256=expected_sha256,
            )
            if isinstance(result, adapter.NeedsConfirmation):
                raise Failure("CONFIRMATION_INVALID", "unexpected_reconfirm")
            data = result
            observed = datetime.now(UTC)
            api_name = PRIMARY_API[sub_tool]
            api_info = inventory.apis.get(api_name)
            provenance.append(
                Provenance(
                    domain=sub_tool.removeprefix("dsm."),
                    tier="A-webapi",
                    observed_at=observed,
                    api=api_name if diagnostics else None,
                    version=api_info.selected_version if api_info else None,
                )
            )
            outcome = "OK"
        else:
            target = query.target or settings.default or ""
            if not target:
                raise Failure("INVALID_ARGUMENT", "target_required")
            if target not in settings.targets:
                raise Failure("TARGET_UNKNOWN", "unknown_target")
            connection = settings.targets[target]
            if connection.tls.insecure_skip_verify:
                warnings.append(
                    Warning(code="TLS_INSECURE", message="Local test server verification disabled.")
                )
            audit = Audit(state, target, request_id, forward=settings.audit.forward)
            if "files" not in connection.credentials:
                raise Failure("CAPABILITY_UNAVAILABLE", "not_configured")
            resolved_local, local_stat = _validate_local_file(local_file)
            _preflight_policy(name, query, connection.file_policy)
            _require_writable_audit(audit, f"{name}.attempt")

            client = WriteClient(connection)
            inventory = client.write_inventory()
            auth = inventory.apis.get(AUTH)
            if not auth or auth.selected_version != 6:
                raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
            session = Session(client, connection, target, "files", state, audit)
            result = _dispatch(
                name,
                query,
                session,
                auth,
                inventory,
                connection.file_policy,
                warnings,
                state=state,
                target=target,
                local_file=resolved_local,
            )
            if isinstance(result, adapter.NeedsConfirmation):
                bound_params = {"query": query.model_dump(mode="json")}
                inline_payload = None
                if resolved_local is not None:
                    bound_params["local_file"] = str(resolved_local)
                    bound_params["local_file_stat"] = local_stat
                elif name == "dsm.file.upload":
                    inline_payload = adapter.decode_inline_source(query)
                    bound_params["query"]["source"]["content"] = ""
                prepared = live_approvals.prepare(
                    state,
                    target=target,
                    tool=name,
                    principal=caller_principal,
                    params=bound_params,
                    policy_hash=live_approvals.policy_digest(
                        connection, state=state, target=target
                    ),
                    fingerprint=result.fingerprint,
                    summary=result.summary,
                    impact=result.impact,
                    inline_payload=inline_payload,
                )
                outcome = "CONFIRMATION_REQUIRED"
                error = Error(
                    code="CONFIRMATION_REQUIRED",
                    reason="approval_required",
                    message="Operator confirmation required before executing this live write.",
                    details={"action": prepared},
                )
            else:
                data = result
                observed = datetime.now(UTC)
                api_name = PRIMARY_API[name]
                api_info = inventory.apis.get(api_name)
                provenance.append(
                    Provenance(
                        domain=name.removeprefix("dsm."),
                        tier="A-webapi",
                        observed_at=observed,
                        api=api_name if diagnostics else None,
                        version=api_info.selected_version if api_info else None,
                    )
                )
                outcome = "OK"
    except Failure as exc:
        outcome = exc.error.code
        error = exc.error
        if error.upstream and not diagnostics:
            error.upstream.api = None
            error.upstream.method = None
    except (ValueError, TypeError):
        outcome = "INVALID_ARGUMENT"
        if query is None:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_input",
                message="Invalid tool arguments.",
            )
        else:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_config",
                message="Cannot use local configuration or private state.",
            )
    except (OSError, sqlite3.Error):
        outcome = "IO_ERROR"
        if query is not None and audit is None:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_config",
                message="Cannot use local configuration or private state.",
            )
        else:
            error = Failure("IO_ERROR", "local_transfer_failed").error
    finally:
        if session is not None:
            session.close()
        if audit is not None:
            if claimed_id is not None:
                try:
                    live_approvals.finish(
                        state, claimed_id, "executed" if outcome == "OK" else "failed",
                        audit=audit, result=outcome,
                    )
                except (OSError, sqlite3.Error, Failure):
                    # Effect may already exist on DSM. Never repeat it or report success.
                    audit.failed = True
                    data = None
                    error = Error(code="INTERNAL_ERROR", reason="execution_uncertain",
                                  message="Cannot confirm completion. Check state before retrying.")
            else:
                audit.event(name, outcome, "files")
            if audit.failed:
                warnings.append(
                    Warning(code="AUDIT_UNAVAILABLE", message="Write audit unavailable.")
                )

    return ToolResult[output](
        ok=error is None,
        target=target,
        tool=name,
        request_id=request_id,
        observed_at=observed if data is not None else None,
        duration_ms=(monotonic_ns() - start) // 1_000_000,
        data=data,
        error=error,
        warnings=warnings,
        provenance=provenance,
    )


def manage_actions(config: Path, verb: str, action_id: str | None = None):
    """Operator management for live PreparedAction records under --config."""
    settings = Settings.load(config)
    state = private_dir(Path(settings.state_dir).expanduser())
    if verb == "list":
        return {"actions": live_approvals.list_actions(state)}
    if verb == "show":
        return live_approvals.show(state, action_id)
    if verb in ("approve", "reject"):
        preview = live_approvals.show(state, action_id)
        audit = Audit(state, preview["target"], str(ULID()), forward=settings.audit.forward)
        _require_writable_audit(audit, f"action.{verb}", None)

        try:
            return live_approvals.decide(
                state,
                action_id,
                verb,
                expected_target=preview["target"],
                audit=audit,
                expected_state=preview["state"],
                expected_expires_at=preview["expires_at"],
                expected_policy_hash=live_approvals.policy_digest(
                    settings.targets[preview["target"]], state=state, target=preview["target"]
                ) if preview["target"] in settings.targets else "unknown",
            )
        except Failure as exc:
            if exc.error.reason != "audit_unavailable":
                audit.event(f"action.{verb}", exc.error.code, None)
            raise
    raise Failure("INVALID_ARGUMENT", "unknown_action_verb")
