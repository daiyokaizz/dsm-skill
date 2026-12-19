"""Tier A live File Station write adapter (official Synology S2 APIs only).

Enforces fail-closed write_roots, non-admin is_manager checks, K1 conflict_policy
(never sends overwrite on fail), K10 transitional multi-path encoding gate, K15 explicit
Delete.recursive, streaming multipart upload with exact Content-Length, and .bak rollback.
"""

import base64
import hashlib
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, monotonic_ns

from ulid import ULID

from synology_dsm.adapters.live_files import (
    ADDITIONAL,
    POLL_INTERVAL_S,
    SHARE_ADDITIONAL,
    _api,
    _entry,
    _poll_md5,
    _real_path,
    _require_share,
    _same_path,
)
from synology_dsm.config import UNSAFE_PATH_RE, FilePolicy
from synology_dsm.core.contract import Warning
from synology_dsm.core.contract.writes import Deleted, EntryResult, UploadResult
from synology_dsm.discovery.identity import read_identity_pin, verify_write_identity
from synology_dsm.sources.webapi.client import CHUNK_SIZE, FILES, FS_INFO
from synology_dsm.sources.webapi.errors import Failure, normalize
from synology_dsm.sources.webapi.writes import (
    FS_CHECK_PERM,
    FS_COPY_MOVE,
    FS_CREATE_FOLDER,
    FS_DELETE,
    FS_RENAME,
    FS_UPLOAD,
)


@dataclass(frozen=True)
class NeedsConfirmation:
    tool: str
    summary: str
    impact: dict
    fingerprint: dict


def _validate_under(path: str, roots: list[str], reserved: list[str], *, reason: str) -> str:
    if not path.startswith("/") or len(path.encode()) > 4096 or UNSAFE_PATH_RE.search(path):
        raise Failure("INVALID_ARGUMENT", "unsafe_path")
    canonical = unicodedata.normalize("NFC", path)
    parts = canonical.split("/")[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise Failure("INVALID_ARGUMENT", "unsafe_segment")
    blocked = {seg.casefold() for seg in reserved}
    if any(part.casefold() in blocked for part in parts):
        raise Failure("POLICY_DENIED", reason)
    allowed = [unicodedata.normalize("NFC", r) for r in roots]
    if not allowed or not any(canonical == r or canonical.startswith(r + "/") for r in allowed):
        raise Failure("POLICY_DENIED", reason)
    return canonical


def validate_write_path(path: str, policy: FilePolicy) -> str:
    return _validate_under(
        path, policy.write_roots, policy.reserved_segments, reason="outside_write_roots"
    )


def validate_read_or_write_path(path: str, policy: FilePolicy) -> str:
    return _validate_under(
        path,
        [*policy.read_roots, *policy.write_roots],
        policy.reserved_segments,
        reason="outside_read_roots",
    )


def validate_filename(name: str, policy: FilePolicy) -> str:
    if (
        not name
        or len(name.encode()) > 255
        or "/" in name
        or "\\" in name
        or name in (".", "..")
        or UNSAFE_PATH_RE.search(name)
    ):
        raise Failure("INVALID_ARGUMENT", "unsafe_filename")
    if name.casefold() in {seg.casefold() for seg in policy.reserved_segments}:
        raise Failure("POLICY_DENIED", "outside_write_roots")
    return name


def forbid_share_root(canonical: str) -> None:
    if len(canonical.split("/")[1:]) <= 1:
        raise Failure("POLICY_DENIED", "share_root_protected")


def check_encoding_gate(paths: list[str], policy: FilePolicy) -> None:
    """K10 transitional gate: block multi-path mutations containing ',' or '\\' until verified."""
    if (
        len(paths) > 1
        and not policy.fs_path_encoding_verified
        and any("," in p or "\\" in p for p in paths)
    ):
        raise Failure("INVALID_ARGUMENT", "encoding_unverified")


def _real_roots(roots: list[str], shares: dict, policy: FilePolicy) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for root in roots:
        root_nfc = unicodedata.normalize("NFC", root)
        parts = root_nfc.split("/")[1:]
        share = shares.get(parts[0])
        if not share:
            continue
        if not _same_path(share, "/" + parts[0]):
            raise Failure("POLICY_DENIED", "unverified_share")
        base = _real_path(share, policy).rstrip("/")
        suffix = "/" + "/".join(parts[1:]) if len(parts) > 1 else ""
        resolved[root_nfc] = (base + suffix) or "/"
    return resolved


def _check_real_path_under(row: dict, real_roots: dict[str, str], policy: FilePolicy) -> None:
    raw_path = row.get("path")
    if not isinstance(raw_path, str):
        raise Failure("DSM_ERROR", "invalid_response")
    logical = unicodedata.normalize("NFC", raw_path)
    physical = _real_path(row, policy)
    for root_logical, root_physical in real_roots.items():
        if (logical == root_logical or logical.startswith(root_logical + "/")) and (
            physical == root_physical or physical.startswith(root_physical + "/")
        ):
            return
    raise Failure("POLICY_DENIED", "symlink_escape")


def _ensure_write_context(
    session, auth, inventory, policy: FilePolicy, warnings, *, state: Path, target: str
):
    if not policy.write_roots:
        raise Failure("POLICY_DENIED", "outside_write_roots")
    info_api = _api(inventory, FS_INFO)
    info = session.read(auth, info_api, "get")
    if not isinstance(info, dict):
        raise Failure("DSM_ERROR", "invalid_response")
    if type(info.get("is_manager")) is not bool:
        raise Failure("POLICY_DENIED", "unverified_file_account")
    if info["is_manager"]:
        if not policy.allow_admin_file_account:
            raise Failure("POLICY_DENIED", "admin_file_account_forbidden")
        warnings.append(
            Warning(
                code="ELEVATED_ACCOUNT",
                domain="file",
                message="File profile uses a DSM administrator account.",
            )
        )
    fs_hostname = info.get("hostname") if isinstance(info.get("hostname"), str) else None
    write_pin = verify_write_identity(
        state, target, spki_sha256=session.client.peer_spki or "", fs_hostname=fs_hostname
    )
    device_fp = {
        "spki_sha256": session.client.peer_spki,
        "hostname": fs_hostname,
        "identity_pin": read_identity_pin(state, target),
        "write_identity_pin": write_pin,
    }
    list_api = _api(inventory, FILES)
    data = session.read(auth, list_api, "list_share", params={"additional": SHARE_ADDITIONAL})
    if not isinstance(data, dict) or not isinstance(data.get("shares"), list):
        raise Failure("DSM_ERROR", "invalid_response")
    shares = {}
    for row in data["shares"]:
        if isinstance(row, dict) and isinstance(row.get("name"), str) and row["name"]:
            key = unicodedata.normalize("NFC", row["name"])
            if key in shares:
                raise Failure("DSM_ERROR", "ambiguous_share")
            shares[key] = row
    write_real = _real_roots(policy.write_roots, shares, policy)
    read_real = _real_roots([*policy.read_roots, *policy.write_roots], shares, policy)
    return list_api, shares, write_real, read_real, device_fp


def _verify_device_fingerprint(approved_fingerprint: dict, device_fp: dict) -> None:
    if approved_fingerprint.get("_device") != device_fp:
        raise Failure("TLS_ERROR", "target_identity_changed")


def _stat_optional(
    session, auth, list_api, path: str, real_roots: dict[str, str], policy: FilePolicy
) -> dict | None:
    data = session.read(auth, list_api, "getinfo", params={"path": [path], "additional": ADDITIONAL})
    if not isinstance(data, dict) or not isinstance(data.get("files"), list) or not data["files"]:
        raise Failure("DSM_ERROR", "invalid_response")
    row = data["files"][0]
    if not isinstance(row, dict):
        raise Failure("DSM_ERROR", "invalid_response")
    code = row.get("code")
    if code == 408:
        return None
    if type(code) is int:
        raise normalize(FILES, "getinfo", {"code": code})
    _check_real_path_under(row, real_roots, policy)
    return row


def _fingerprint(row: dict) -> dict:
    extra = row.get("additional") if isinstance(row.get("additional"), dict) else {}
    times = extra.get("time") if isinstance(extra.get("time"), dict) else {}
    return {
        "real_path": extra.get("real_path"),
        "size": extra.get("size"),
        "mtime": times.get("mtime"),
        "isdir": row.get("isdir"),
    }


def _check_ancestor_real_path(
    session, auth, list_api, path: str, real_roots: dict[str, str], policy: FilePolicy
):
    parent = path.rsplit("/", 1)[0]
    while parent and "/" in parent:
        row = _stat_optional(session, auth, list_api, parent, real_roots, policy)
        if row is not None:
            return
        if parent.count("/") <= 1:
            break
        parent = parent.rsplit("/", 1)[0]


def _best_effort_delete(session, auth, inventory, path: str):
    del_api = inventory.apis.get(FS_DELETE)
    if not del_api or not del_api.selected_version:
        return
    try:
        session.mutate(
            auth,
            del_api,
            "delete",
            params={"path": [path], "recursive": False},
        )
    except Failure:
        pass


def mkdir(
    session, auth, inventory, policy: FilePolicy, query, warnings, *, state: Path, target: str
) -> EntryResult:
    list_api, shares, write_real, _, _ = _ensure_write_context(
        session, auth, inventory, policy, warnings, state=state, target=target
    )
    canonical = validate_write_path(query.path, policy)
    forbid_share_root(canonical)
    _require_share(canonical, shares)
    create_api = _api(inventory, FS_CREATE_FOLDER)

    existing = _stat_optional(session, auth, list_api, query.path, write_real, policy)
    if existing is not None:
        if existing.get("isdir") is False:
            raise Failure("CONFLICT", "file_exists")
        if query.conflict_policy == "skip":
            return EntryResult(entry=_entry(existing), outcome="skipped")
        raise Failure("ALREADY_EXISTS", "destination_exists")

    parent, name = query.path.rsplit("/", 1)
    validate_filename(name, policy)
    if not query.parents:
        parent_row = _stat_optional(session, auth, list_api, parent, write_real, policy)
        if parent_row is None:
            raise Failure("NOT_FOUND", "missing_parent")
        if parent_row.get("isdir") is not True:
            raise Failure("CONFLICT", "parent_not_directory")
    else:
        _check_ancestor_real_path(session, auth, list_api, query.path, write_real, policy)

    data = session.mutate(
        auth,
        create_api,
        "create",
        params={
            "folder_path": [parent],
            "name": [name],
            "force_parent": query.parents,
            "additional": ADDITIONAL,
        },
    )
    folders = data.get("folders") if isinstance(data, dict) else None
    if isinstance(folders, list) and folders and isinstance(folders[0], dict):
        return EntryResult(entry=_entry(folders[0]), outcome="created")
    created = _stat_optional(session, auth, list_api, query.path, write_real, policy)
    if created is None:
        raise Failure("DSM_ERROR", "invalid_response")
    return EntryResult(entry=_entry(created), outcome="created")


def decode_inline_source(query) -> bytes:
    src = query.source
    try:
        return (
            base64.b64decode(src.content, validate=True)
            if src.encoding == "base64"
            else src.content.encode("utf-8")
        )
    except ValueError:
        raise Failure("INVALID_ARGUMENT", "invalid_base64") from None


def _source_stream(query, local_file: Path | None, raw_payload: bytes | None = None):
    if local_file is not None:
        size = local_file.stat().st_size

        def file_chunks():
            with local_file.open("rb") as fh:
                while True:
                    chunk = fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk

        return size, file_chunks()

    raw = raw_payload if raw_payload is not None else decode_inline_source(query)

    def mem_chunks():
        for offset in range(0, len(raw), CHUNK_SIZE):
            yield raw[offset : offset + CHUNK_SIZE]

    return len(raw), mem_chunks()


def upload(
    session,
    auth,
    inventory,
    policy: FilePolicy,
    query,
    warnings,
    *,
    state: Path,
    target: str,
    approved_fingerprint: dict | None = None,
    local_file: Path | None = None,
    raw_payload: bytes | None = None,
    expected_sha256: str | None = None,
) -> UploadResult | NeedsConfirmation:
    start = monotonic_ns()
    list_api, shares, write_real, _, device_fp = _ensure_write_context(
        session, auth, inventory, policy, warnings, state=state, target=target
    )
    if approved_fingerprint is not None:
        _verify_device_fingerprint(approved_fingerprint, device_fp)
    dest_canonical = validate_write_path(query.dest_dir, policy)
    _require_share(dest_canonical, shares)
    validate_filename(query.name, policy)
    final_path = query.dest_dir.rstrip("/") + "/" + query.name
    validate_write_path(final_path, policy)

    upload_api = _api(inventory, FS_UPLOAD)
    rename_api = _api(inventory, FS_RENAME)

    existing = _stat_optional(session, auth, list_api, final_path, write_real, policy)
    replacing = existing is not None
    if approved_fingerprint is not None:
        if existing is None or existing.get("isdir") is True:
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
        if approved_fingerprint.get(final_path) != _fingerprint(existing):
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
    elif existing is not None:
        if existing.get("isdir") is True:
            raise Failure("CONFLICT", "is_directory")
        if query.conflict_policy == "fail":
            raise Failure("ALREADY_EXISTS", "destination_exists")
        if query.conflict_policy == "skip":
            elapsed = max(1, monotonic_ns() - start)
            return UploadResult(
                remote_path=final_path,
                local_path=str(local_file) if local_file else None,
                bytes=0,
                sha256=hashlib.sha256(b"").hexdigest(),
                md5_local=hashlib.md5(b"", usedforsecurity=False).hexdigest(),
                md5_remote=None,
                verified="none",
                outcome="skipped",
                duration_ms=elapsed // 1_000_000,
                throughput_bytes_per_s=0.0,
            )
        fp = _fingerprint(existing)
        return NeedsConfirmation(
            tool="dsm.file.upload",
            summary=f"Overwrite existing file {final_path}",
            impact={"paths": [final_path], "count": 1, "existing_bytes": fp.get("size")},
            fingerprint={final_path: fp, "_device": device_fp},
        )
    else:
        _check_ancestor_real_path(session, auth, list_api, final_path, write_real, policy)

    ulid = str(ULID())
    temp_name = f".dsmskill-{ulid}.part"
    temp_path = query.dest_dir.rstrip("/") + "/" + temp_name
    bak_name = f".dsmskill-{ulid}.bak"
    bak_path = query.dest_dir.rstrip("/") + "/" + bak_name

    # Optional early permission check before streaming bytes (S2 CheckPermission.write v3).
    perm_api = inventory.apis.get(FS_CHECK_PERM)
    if perm_api and perm_api.selected_version and not query.create_parents:
        session.write_read(
            auth,
            perm_api,
            "write",
            params={"path": query.dest_dir, "filename": temp_name, "create_only": True},
        )

    size, raw_chunks = _source_stream(query, local_file, raw_payload)
    sha = hashlib.sha256()
    md5_h = hashlib.md5(usedforsecurity=False)

    def hashed_chunks():
        for chunk in raw_chunks:
            sha.update(chunk)
            md5_h.update(chunk)
            yield chunk

    # SECURITY §7.5: upload to temp name with overwrite OMITTED (K1).
    upload_params = {"path": query.dest_dir, "create_parents": query.create_parents}
    if local_file is not None and query.preserve_mtime:
        upload_params["mtime"] = int(local_file.stat().st_mtime * 1000)

    uploaded = False
    try:
        session.upload(
            auth,
            upload_api,
            params=upload_params,
            filename=temp_name,
            size=size,
            chunks=hashed_chunks(),
        )
        uploaded = True
        if expected_sha256 is not None and sha.hexdigest() != expected_sha256:
            raise Failure("CONFIRMATION_INVALID", "source_changed")
        temp_row = _stat_optional(session, auth, list_api, temp_path, write_real, policy)
        if temp_row is None:
            raise Failure("INTEGRITY_ERROR", "uploaded_file_missing")
        extra = temp_row.get("additional") if isinstance(temp_row.get("additional"), dict) else {}
        remote_size = extra.get("size")
        if type(remote_size) is int and remote_size != size:
            raise Failure("INTEGRITY_ERROR", "size_mismatch")
        md5_remote = None
        if query.verify == "md5":
            md5_remote = _poll_md5(session, auth, inventory, temp_path, 60)
            if md5_remote != md5_h.hexdigest():
                raise Failure("INTEGRITY_ERROR", "md5_mismatch")

        if replacing:
            # Re-verify target fingerprint right before swap and use .bak rollback.
            latest = _stat_optional(session, auth, list_api, final_path, write_real, policy)
            if latest is None or _fingerprint(latest) != approved_fingerprint.get(final_path):
                raise Failure("CONFIRMATION_INVALID", "resource_changed")
            session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [final_path], "name": [bak_name]},
            )
            try:
                session.mutate(
                    auth,
                    rename_api,
                    "rename",
                    params={"path": [temp_path], "name": [query.name]},
                )
                uploaded = False
            except Failure:
                # Roll back .bak -> final_path on swap failure.
                try:
                    session.mutate(
                        auth,
                        rename_api,
                        "rename",
                        params={"path": [bak_path], "name": [query.name]},
                    )
                except Failure:
                    pass
                raise
            _best_effort_delete(session, auth, inventory, bak_path)
        else:
            session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [temp_path], "name": [query.name]},
            )
            uploaded = False
    finally:
        if uploaded:
            _best_effort_delete(session, auth, inventory, temp_path)

    elapsed = max(1, monotonic_ns() - start)
    return UploadResult(
        remote_path=final_path,
        local_path=str(local_file) if local_file else None,
        bytes=size,
        sha256=sha.hexdigest(),
        md5_local=md5_h.hexdigest(),
        md5_remote=md5_remote,
        verified=query.verify,
        outcome="replaced" if replacing else "created",
        duration_ms=elapsed // 1_000_000,
        throughput_bytes_per_s=size * 1e9 / elapsed,
    )


def relocate(
    session,
    auth,
    inventory,
    policy: FilePolicy,
    query,
    warnings,
    *,
    state: Path,
    target: str,
    move: bool,
    approved_fingerprint: dict | None = None,
) -> EntryResult | NeedsConfirmation:
    list_api, shares, write_real, read_real, device_fp = _ensure_write_context(
        session, auth, inventory, policy, warnings, state=state, target=target
    )
    if approved_fingerprint is not None:
        _verify_device_fingerprint(approved_fingerprint, device_fp)
    src_canonical = (
        validate_write_path(query.source, policy)
        if move
        else validate_read_or_write_path(query.source, policy)
    )
    if move:
        forbid_share_root(src_canonical)
    dst_canonical = validate_write_path(query.destination, policy)
    forbid_share_root(dst_canonical)
    _require_share(src_canonical, shares)
    _require_share(dst_canonical, shares)

    src_row = _stat_optional(
        session, auth, list_api, query.source, write_real if move else read_real, policy
    )
    if src_row is None:
        if approved_fingerprint is not None:
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
        raise Failure("NOT_FOUND", "missing_source")

    dst_row = _stat_optional(session, auth, list_api, query.destination, write_real, policy)
    replacing = dst_row is not None
    if approved_fingerprint is not None:
        if approved_fingerprint.get(query.source) != _fingerprint(src_row):
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
        if dst_row is None or dst_row.get("isdir") is True:
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
        if approved_fingerprint.get(query.destination) != _fingerprint(dst_row):
            raise Failure("CONFIRMATION_INVALID", "resource_changed")
    elif dst_row is not None:
        if dst_row.get("isdir") is True:
            raise Failure("CONFLICT", "is_directory")
        if query.conflict_policy == "fail":
            raise Failure("ALREADY_EXISTS", "destination_exists")
        if query.conflict_policy == "skip":
            return EntryResult(entry=_entry(dst_row), outcome="skipped", skipped_count=1)
        src_fp = _fingerprint(src_row)
        dst_fp = _fingerprint(dst_row)
        verb = "Move" if move else "Copy"
        return NeedsConfirmation(
            tool="dsm.file.move" if move else "dsm.file.copy",
            summary=f"{verb} {query.source} overwriting {query.destination}",
            impact={
                "source": query.source,
                "destination": query.destination,
                "source_bytes": src_fp.get("size"),
                "existing_bytes": dst_fp.get("size"),
            },
            fingerprint={
                query.source: src_fp,
                query.destination: dst_fp,
                "_device": device_fp,
            },
        )

    src_parent, src_name = query.source.rsplit("/", 1)
    dst_parent, dst_name = query.destination.rsplit("/", 1)
    validate_filename(dst_name, policy)
    _check_ancestor_real_path(session, auth, list_api, query.destination, write_real, policy)

    # Same-parent move uses Rename directly (TOOL-CONTRACT §3), with .bak rollback on replace.
    if move and src_parent == dst_parent:
        rename_api = _api(inventory, FS_RENAME)
        if not replacing:
            data = session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [query.source], "name": [dst_name], "additional": ADDITIONAL},
            )
            files = data.get("files") if isinstance(data, dict) else None
            if isinstance(files, list) and files and isinstance(files[0], dict):
                return EntryResult(entry=_entry(files[0]), outcome="created")
            row = _stat_optional(session, auth, list_api, query.destination, write_real, policy)
            if row is None:
                raise Failure("DSM_ERROR", "invalid_response")
            return EntryResult(entry=_entry(row), outcome="created")
        bak_name = f".dsmskill-{ULID()}.bak"
        bak_path = dst_parent.rstrip("/") + "/" + bak_name
        session.mutate(
            auth,
            rename_api,
            "rename",
            params={"path": [query.destination], "name": [bak_name]},
        )
        try:
            session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [query.source], "name": [dst_name]},
            )
        except Failure:
            try:
                session.mutate(
                    auth,
                    rename_api,
                    "rename",
                    params={"path": [bak_path], "name": [dst_name]},
                )
            except Failure:
                pass
            raise
        _best_effort_delete(session, auth, inventory, bak_path)
        row = _stat_optional(session, auth, list_api, query.destination, write_real, policy)
        if row is None:
            raise Failure("DSM_ERROR", "invalid_response")
        return EntryResult(entry=_entry(row), outcome="replaced")

    landed = dst_parent.rstrip("/") + "/" + src_name
    if (
        dst_name != src_name
        and landed != query.destination
        and _stat_optional(session, auth, list_api, landed, write_real, policy) is not None
    ):
        raise Failure("CONFLICT", "intermediate_exists")

    cm_api = _api(inventory, FS_COPY_MOVE)
    params = {
        "path": [query.source],
        "dest_folder_path": dst_parent,
        "remove_src": move,
    }
    # K1: NEVER send overwrite when conflict_policy == "fail".
    if query.conflict_policy == "overwrite" and approved_fingerprint is not None and dst_name == src_name:
        params["overwrite"] = True
    started = session.mutate(auth, cm_api, "start", params=params)
    if not isinstance(started, dict) or not isinstance(started.get("taskid"), str):
        raise Failure("DSM_ERROR", "invalid_response")
    task_id = started["taskid"]
    deadline = monotonic() + max(1, query.wait_s)
    while True:
        status = session.write_read(auth, cm_api, "status", params={"taskid": task_id})
        if not isinstance(status, dict):
            raise Failure("DSM_ERROR", "invalid_response")
        if status.get("finished") is True:
            break
        if monotonic() >= deadline:
            raise Failure("TIMEOUT", "outcome_unknown")
        time.sleep(min(POLL_INTERVAL_S, max(0.0, deadline - monotonic())))

    if dst_name != src_name:
        rename_api = _api(inventory, FS_RENAME)
        if replacing:
            bak_name = f".dsmskill-{ULID()}.bak"
            bak_path = dst_parent.rstrip("/") + "/" + bak_name
            session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [query.destination], "name": [bak_name]},
            )
            try:
                session.mutate(
                    auth,
                    rename_api,
                    "rename",
                    params={"path": [landed], "name": [dst_name]},
                )
            except Failure:
                try:
                    session.mutate(
                        auth,
                        rename_api,
                        "rename",
                        params={"path": [bak_path], "name": [dst_name]},
                    )
                except Failure:
                    pass
                raise
            _best_effort_delete(session, auth, inventory, bak_path)
        else:
            session.mutate(
                auth,
                rename_api,
                "rename",
                params={"path": [landed], "name": [dst_name]},
            )
    final_row = _stat_optional(session, auth, list_api, query.destination, write_real, policy)
    if final_row is None:
        raise Failure("DSM_ERROR", "invalid_response")
    return EntryResult(entry=_entry(final_row), outcome="replaced" if replacing else "created")


def delete(
    session,
    auth,
    inventory,
    policy: FilePolicy,
    query,
    warnings,
    *,
    state: Path,
    target: str,
    approved_fingerprint: dict | None = None,
) -> Deleted | NeedsConfirmation:
    list_api, shares, write_real, _, device_fp = _ensure_write_context(
        session, auth, inventory, policy, warnings, state=state, target=target
    )
    if approved_fingerprint is not None:
        _verify_device_fingerprint(approved_fingerprint, device_fp)
    check_encoding_gate(query.paths, policy)
    for path in query.paths:
        canonical = validate_write_path(path, policy)
        forbid_share_root(canonical)
        _require_share(canonical, shares)

    fingerprints = {}
    total_bytes = 0
    for path in query.paths:
        row = _stat_optional(session, auth, list_api, path, write_real, policy)
        if row is None:
            if approved_fingerprint is not None:
                raise Failure("CONFIRMATION_INVALID", "resource_changed")
            raise Failure("NOT_FOUND", "missing_path")
        fp = _fingerprint(row)
        fingerprints[path] = fp
        if type(fp.get("size")) is int:
            total_bytes += fp["size"]

    if approved_fingerprint is None:
        return NeedsConfirmation(
            tool="dsm.file.delete",
            summary=f"Delete {len(query.paths)} path(s) (recursive={query.recursive})",
            impact={
                "paths": list(query.paths),
                "count": len(query.paths),
                "bytes": total_bytes,
                "recursive": query.recursive,
                "recoverable": "unknown",
            },
            fingerprint={**fingerprints, "_device": device_fp},
        )
    expected_paths = {k: v for k, v in approved_fingerprint.items() if k != "_device"}
    if expected_paths != fingerprints:
        raise Failure("CONFIRMATION_INVALID", "resource_changed")

    del_api = _api(inventory, FS_DELETE)
    # K15: ALWAYS send recursive explicitly (DSM defaults recursive=true!).
    started = session.mutate(
        auth,
        del_api,
        "start",
        params={"path": list(query.paths), "recursive": query.recursive},
    )
    if not isinstance(started, dict) or not isinstance(started.get("taskid"), str):
        raise Failure("DSM_ERROR", "invalid_response")
    task_id = started["taskid"]
    deadline = monotonic() + 60
    while True:
        status = session.write_read(auth, del_api, "status", params={"taskid": task_id})
        if not isinstance(status, dict):
            raise Failure("DSM_ERROR", "invalid_response")
        if status.get("finished") is True:
            break
        if monotonic() >= deadline:
            raise Failure("TIMEOUT", "outcome_unknown")
        time.sleep(min(POLL_INTERVAL_S, max(0.0, deadline - monotonic())))
    return Deleted(deleted=list(query.paths), errors=[])
