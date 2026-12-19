"""Tier A live read-only File Station adapter (official Synology S2 APIs only)."""

import base64
import hashlib
import os
import re
import stat
import time
import unicodedata
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from time import monotonic, monotonic_ns

from synology_dsm.config import UNSAFE_PATH_RE, FilePolicy
from synology_dsm.core.contract import Warning
from synology_dsm.core.contract.reads import (
    Access,
    DirectorySize,
    FileEntry,
    FilePage,
    FileStats,
    ItemError,
    Matches,
    Owner,
    Transfer,
)
from synology_dsm.discovery.access import rights
from synology_dsm.sources.webapi.client import (
    FILES,
    FS_DIRSIZE,
    FS_DOWNLOAD,
    FS_INFO,
    FS_MD5,
    FS_SEARCH,
)
from synology_dsm.sources.webapi.errors import Failure, normalize

ADDITIONAL = ["real_path", "size", "owner", "time", "perm", "type"]
SHARE_ADDITIONAL = ["real_path", "owner", "time", "perm", "volume_status"]
POLL_INTERVAL_S = 0.05


def _api(inventory, name):
    api = inventory.apis.get(name)
    if not api:
        raise Failure("CAPABILITY_UNAVAILABLE", "not_installed")
    if not api.selected_version:
        raise Failure("API_VERSION_UNSUPPORTED", "version_unsupported")
    return api


def _dt(value):
    if type(value) in (int, float) and value > 0:
        try:
            return datetime.fromtimestamp(value, tz=UTC)
        except (ValueError, OSError, OverflowError):
            return None
    return None


def _owner(raw):
    if not isinstance(raw, dict):
        return None
    return Owner(
        user=raw.get("user") if isinstance(raw.get("user"), str) else None,
        group=raw.get("group") if isinstance(raw.get("group"), str) else None,
        uid=raw.get("uid") if type(raw.get("uid")) is int else None,
        gid=raw.get("gid") if type(raw.get("gid")) is int else None,
    )


def _access(perm):
    if not isinstance(perm, dict):
        return None
    flags = rights({"perm": perm})
    if None in flags.values():
        return None
    # An RW share alone is no evidence for delete, append or execute.
    acl = perm.get("acl")
    acl = acl if isinstance(acl, dict) else {}
    return Access(
        **flags,
        delete=acl.get("del") is True,
        append=acl.get("append") is True,
        exec=acl.get("exec") is True,
    )


def _entry(row, *, md5_hex=None, dir_size=None):
    path = row.get("path")
    name = row.get("name")
    if not isinstance(path, str) or not isinstance(name, str) or name != path.rsplit("/", 1)[-1]:
        raise Failure("DSM_ERROR", "invalid_response")
    isdir = row.get("isdir")
    kind = "dir" if isdir is True else "file" if isdir is False else "unknown"
    extra = row.get("additional") if isinstance(row.get("additional"), dict) else {}
    times = extra.get("time") if isinstance(extra.get("time"), dict) else {}
    perm = extra.get("perm") if isinstance(extra.get("perm"), dict) else {}
    size = extra.get("size")
    posix = perm.get("posix")
    acl_mode = perm.get("is_acl_mode")
    return FileEntry(
        path=path,
        name=name,
        type=kind,
        size_bytes=size if kind == "file" and type(size) is int else None,
        mtime=_dt(times.get("mtime")),
        ctime=_dt(times.get("ctime")),
        atime=_dt(times.get("atime")),
        crtime=_dt(times.get("crtime")),
        owner=_owner(extra.get("owner")),
        posix_mode=str(posix) if type(posix) is int else None,
        acl_mode=acl_mode if type(acl_mode) is bool else None,
        access=_access(perm),
        md5=md5_hex,
        dir_size=dir_size,
    )


def validate_remote_path(path: str, policy: FilePolicy) -> str:
    """Validate path against SECURITY.md §7.2. Returns NFC form for comparisons."""
    if not path.startswith("/") or len(path.encode()) > 4096 or UNSAFE_PATH_RE.search(path):
        raise Failure("INVALID_ARGUMENT", "unsafe_path")
    canonical = unicodedata.normalize("NFC", path)
    parts = canonical.split("/")[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise Failure("INVALID_ARGUMENT", "unsafe_segment")
    blocked = {seg.casefold() for seg in policy.reserved_segments}
    roots = [unicodedata.normalize("NFC", r) for r in policy.read_roots]
    if not roots or not any(canonical == r or canonical.startswith(r + "/") for r in roots):
        raise Failure("POLICY_DENIED", "outside_read_roots")
    if any(part.casefold() in blocked for part in parts):
        raise Failure("POLICY_DENIED", "outside_read_roots")
    return canonical


def path_in_policy(path: str, policy: FilePolicy) -> bool:
    try:
        validate_remote_path(path, policy)
    except Failure:
        return False
    return True


def _real_path(row, policy):
    extra = row.get("additional")
    raw = extra.get("real_path") if isinstance(extra, dict) else None
    if not isinstance(raw, str) or not raw.startswith("/") or UNSAFE_PATH_RE.search(raw):
        raise Failure("POLICY_DENIED", "unverified_real_path")
    path = unicodedata.normalize("NFC", raw)
    blocked = {s.casefold() for s in policy.reserved_segments}
    if any(p in ("", ".", "..") or p.casefold() in blocked for p in path.split("/")[1:]):
        raise Failure("POLICY_DENIED", "symlink_escape")
    return path


def _check_real_path(row, real_roots, policy):
    path = validate_remote_path(row["path"], policy)
    real_path = _real_path(row, policy)
    # A different allowed share must not validate an unrelated response.
    for logical, physical in real_roots.items():
        if (path == logical or path.startswith(logical + "/")) and (
            real_path == physical or real_path.startswith(physical + "/")
        ):
            return
    raise Failure("POLICY_DENIED", "symlink_escape")


def _same_path(row, expected):
    return (
        isinstance(row, dict)
        and isinstance(row.get("path"), str)
        and unicodedata.normalize("NFC", row["path"]) == unicodedata.normalize("NFC", expected)
    )


def _metadata(session, auth, api, path, policy, real_roots, *, directory):
    data = session.read(
        auth,
        api,
        "getinfo",
        params={
            "path": [path],
            "additional": ["real_path"] if directory else ["real_path", "size"],
        },
    )
    rows = data.get("files") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) != 1 or not _same_path(rows[0], path):
        raise Failure("DSM_ERROR", "unverified_target")
    row = rows[0]
    if type(row.get("code")) is int:
        raise normalize(FILES, "getinfo", {"code": row["code"]})
    _check_real_path(row, real_roots, policy)
    if type(row.get("isdir")) is not bool:
        raise Failure("DSM_ERROR", "unknown_file_type")
    if row["isdir"] != directory:
        raise Failure("INVALID_ARGUMENT", "not_directory" if directory else "is_directory")
    return row


def _child(path, parent, recursive):
    path = unicodedata.normalize("NFC", path)
    prefix = unicodedata.normalize("NFC", parent) + "/"
    return path.startswith(prefix) and (recursive or "/" not in path[len(prefix) :])


def _ensure_file_context(session, auth, inventory, policy: FilePolicy, warnings):
    """Enforce non-admin file account guard and resolve accessible shares + real paths."""
    if not policy.read_roots:
        raise Failure("POLICY_DENIED", "outside_read_roots")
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
    real_roots = {}
    for root in policy.read_roots:
        root_nfc = unicodedata.normalize("NFC", root)
        parts = root_nfc.split("/")[1:]
        share = shares.get(parts[0])
        if not share:
            continue
        if not _same_path(share, "/" + parts[0]):
            raise Failure("POLICY_DENIED", "unverified_share")
        base = _real_path(share, policy)
        suffix = "/" + "/".join(parts[1:]) if len(parts) > 1 else ""
        real_roots[root_nfc] = base + suffix
        if rights(share.get("additional"))["write"] is True and not any(
            w.code == "WRITABLE_SHARE" for w in warnings
        ):
            warnings.append(
                Warning(
                    code="WRITABLE_SHARE",
                    domain="file",
                    message="A configured share reports write access. DSM Skill only issues read requests.",
                )
            )
    return list_api, shares, real_roots


def _require_share(canonical: str, shares: dict):
    share_name = canonical.split("/")[1]
    if share_name not in shares:
        raise Failure("PERMISSION_DENIED", "share_not_accessible")


def _poll_md5(session, auth, inventory, file_path: str, timeout_s: int) -> str:
    md5_api = _api(inventory, FS_MD5)
    started = session.read(auth, md5_api, "start", params={"file_path": file_path})
    if not isinstance(started, dict) or not isinstance(started.get("taskid"), str):
        raise Failure("DSM_ERROR", "invalid_response")
    task_id = started["taskid"]
    deadline = monotonic() + timeout_s
    finished = False
    try:
        while True:
            status = session.read(auth, md5_api, "status", params={"taskid": task_id})
            if not isinstance(status, dict):
                raise Failure("DSM_ERROR", "invalid_response")
            if status.get("finished") is True:
                finished = True
                digest = status.get("md5")
                if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", digest):
                    raise Failure("DSM_ERROR", "invalid_response")
                return digest.lower()
            if monotonic() >= deadline:
                raise Failure("TIMEOUT", "md5_timeout")
            time.sleep(min(POLL_INTERVAL_S, max(0.0, deadline - monotonic())))
    finally:
        if not finished:
            try:
                session.read(auth, md5_api, "stop", params={"taskid": task_id})
            except Failure:
                pass


def _poll_dir_size(session, auth, inventory, dir_path: str, timeout_s: int) -> DirectorySize:
    ds_api = _api(inventory, FS_DIRSIZE)
    started = session.read(auth, ds_api, "start", params={"path": dir_path})
    if not isinstance(started, dict) or not isinstance(started.get("taskid"), str):
        raise Failure("DSM_ERROR", "invalid_response")
    task_id = started["taskid"]
    deadline = monotonic() + timeout_s
    finished = False
    try:
        while True:
            status = session.read(auth, ds_api, "status", params={"taskid": task_id})
            if not isinstance(status, dict):
                raise Failure("DSM_ERROR", "invalid_response")
            if status.get("finished") is True:
                finished = True
                total = status.get("total_size")
                files_n = status.get("num_file")
                dirs_n = status.get("num_dir")
                if not all(type(v) is int and v >= 0 for v in (total, files_n, dirs_n)):
                    raise Failure("DSM_ERROR", "invalid_response")
                return DirectorySize(bytes=total, files=files_n, dirs=dirs_n)
            if monotonic() >= deadline:
                raise Failure("TIMEOUT", "dir_size_timeout")
            time.sleep(min(POLL_INTERVAL_S, max(0.0, deadline - monotonic())))
    finally:
        if not finished:
            try:
                session.read(auth, ds_api, "stop", params={"taskid": task_id})
            except Failure:
                pass


def listing(session, auth, inventory, policy: FilePolicy, query, warnings):
    list_api, shares, real_roots = _ensure_file_context(session, auth, inventory, policy, warnings)
    if query.path is None:
        roots_nfc = {unicodedata.normalize("NFC", r) for r in policy.read_roots}
        entries = []
        for name, row in shares.items():
            if "/" + name not in roots_nfc:
                continue
            item = _entry({**row, "isdir": True})
            if query.type not in ("all", "dir"):
                continue
            if query.pattern and not fnmatchcase(item.name, query.pattern):
                continue
            entries.append(item)
        entries.sort(
            key=lambda e: (
                {
                    "name": e.name,
                    "mtime": e.mtime or datetime.min.replace(tzinfo=UTC),
                    "size": e.size_bytes or 0,
                }[query.sort_by],
                e.name,
            ),
            reverse=query.sort_dir == "desc",
        )
        end = query.offset + query.limit
        return FilePage(
            path=None,
            entries=entries[query.offset : end],
            total=len(entries),
            offset=query.offset,
            truncated=len(entries) > end,
        )

    canonical = validate_remote_path(query.path, policy)
    _require_share(canonical, shares)
    if "/" in canonical[1:]:
        _metadata(session, auth, list_api, query.path, policy, real_roots, directory=True)
    params = {
        "folder_path": query.path,
        "offset": query.offset,
        "limit": query.limit,
        "sort_by": query.sort_by,
        "sort_direction": query.sort_dir,
        "filetype": query.type,
        "additional": ADDITIONAL,
    }
    if query.pattern is not None:
        params["pattern"] = query.pattern
    data = session.read(auth, list_api, "list", params=params)
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise Failure("DSM_ERROR", "invalid_response")
    entries = []
    for row in data["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            continue
        if not path_in_policy(row["path"], policy):
            continue
        if not _child(row["path"], canonical, False):
            continue
        _check_real_path(row, real_roots, policy)
        entries.append(_entry(row))
    total = data.get("total") if type(data.get("total")) is int else len(entries)
    offset = data.get("offset") if type(data.get("offset")) is int else query.offset
    return FilePage(
        path=query.path,
        entries=entries,
        total=total,
        offset=offset,
        truncated=offset + len(data["files"]) < total,
    )


def stats(session, auth, inventory, policy: FilePolicy, query, warnings, *, diagnostics=False):
    list_api, shares, real_roots = _ensure_file_context(session, auth, inventory, policy, warnings)
    valid, errors = [], []
    for path in query.paths:
        try:
            canonical = validate_remote_path(path, policy)
            _require_share(canonical, shares)
            valid.append(path)
        except Failure as exc:
            errors.append(ItemError(path=path, error=exc.error))
    entries = []
    if valid:
        data = session.read(
            auth,
            list_api,
            "getinfo",
            params={"path": valid, "additional": ADDITIONAL},
        )
        if not isinstance(data, dict) or not isinstance(data.get("files"), list):
            raise Failure("DSM_ERROR", "invalid_response")
        rows = data["files"]
        if len(rows) != len(valid):
            raise Failure("DSM_ERROR", "unverified_target")
        for item_path, row in zip(valid, rows, strict=True):
            if not _same_path(row, item_path):
                errors.append(
                    ItemError(path=item_path, error=Failure("DSM_ERROR", "unverified_target").error)
                )
                continue
            if type(row.get("code")) is int:
                err = normalize(FILES, "getinfo", {"code": row["code"]}).error
                errors.append(ItemError(path=item_path, error=err))
                continue
            try:
                _check_real_path(row, real_roots, policy)
                item = _entry(row)
                md5_hex = None
                size_info = None
                if query.checksum == "md5" and item.type == "file":
                    md5_hex = _poll_md5(session, auth, inventory, item.path, query.timeout_s)
                if query.dir_size and item.type == "dir":
                    size_info = _poll_dir_size(session, auth, inventory, item.path, query.timeout_s)
                entries.append(
                    item.model_copy(update={"md5": md5_hex, "dir_size": size_info})
                    if (md5_hex is not None or size_info is not None)
                    else item
                )
            except Failure as exc:
                errors.append(ItemError(path=item_path, error=exc.error))
    if not diagnostics:
        for item_error in errors:
            if upstream := item_error.error.upstream:
                upstream.api = None
                upstream.method = None
    if not entries:
        exc = Failure("PARTIAL_FAILURE", "all_paths_failed")
        exc.error.details = {"errors": [e.model_dump(mode="json") for e in errors]}
        raise exc
    return FileStats(entries=entries, errors=errors)


def search(session, auth, inventory, policy: FilePolicy, query, warnings):
    list_api, shares, real_roots = _ensure_file_context(session, auth, inventory, policy, warnings)
    canonical = validate_remote_path(query.root, policy)
    _require_share(canonical, shares)
    _metadata(session, auth, list_api, query.root, policy, real_roots, directory=True)
    search_api = _api(inventory, FS_SEARCH)
    params = {"folder_path": query.root, "recursive": query.recursive, "filetype": query.type}
    if query.name_pattern is not None:
        params["pattern"] = query.name_pattern
    if query.extension is not None:
        params["extension"] = query.extension.lstrip(".")
    if query.size_min_bytes is not None:
        params["size_from"] = query.size_min_bytes
    if query.size_max_bytes is not None:
        params["size_to"] = query.size_max_bytes
    if query.modified_after is not None:
        params["mtime_from"] = int(query.modified_after.timestamp())
    if query.modified_before is not None:
        params["mtime_to"] = int(query.modified_before.timestamp())

    started = session.read(auth, search_api, "start", params=params)
    if not isinstance(started, dict) or not isinstance(started.get("taskid"), str):
        raise Failure("DSM_ERROR", "invalid_response")
    task_id = started["taskid"]
    deadline = monotonic() + query.timeout_s
    complete = False
    last_data = None
    try:
        while True:
            last_data = session.read(
                auth,
                search_api,
                "list",
                params={
                    "taskid": task_id,
                    "offset": 0,
                    "limit": query.limit,
                    "additional": ADDITIONAL,
                },
            )
            if not isinstance(last_data, dict) or not isinstance(last_data.get("files"), list):
                raise Failure("DSM_ERROR", "invalid_response")
            if last_data.get("finished") is True:
                complete = True
                break
            if monotonic() >= deadline:
                break
            time.sleep(min(POLL_INTERVAL_S, max(0.0, deadline - monotonic())))
    finally:
        # TOOL-CONTRACT §4.18: always stop + clean the DSM search task.
        for method in ("stop", "clean"):
            try:
                session.read(auth, search_api, method, params={"taskid": task_id})
            except Failure:
                pass

    entries = []
    for row in last_data["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            continue
        if not path_in_policy(row["path"], policy):
            continue
        if not _child(row["path"], canonical, query.recursive):
            continue
        try:
            _check_real_path(row, real_roots, policy)
        except Failure:
            continue
        entries.append(_entry(row))
    filtered = len(entries) != len(last_data["files"])
    total = last_data.get("total") if type(last_data.get("total")) is int else None
    return Matches(
        entries=entries[: query.limit],
        complete=complete,
        total_matched=None if filtered else total,
        truncated=filtered
        or not complete
        or len(entries) > query.limit
        or (total is not None and total > len(entries)),
    )


def _prepare_local_dir(root: Path | None, name: str):
    if root is None or not re.fullmatch(r"[^./\\\x00-\x1f][^/\\\x00-\x1f]{0,199}", name):
        raise Failure("POLICY_DENIED", "outside_local_roots")
    if os.name == "nt":
        from pathlib import PureWindowsPath

        from synology_dsm import windows

        if (
            PureWindowsPath(name).is_reserved()
            or name.endswith((".", " "))
            or re.search(r'[":<>|?*]', name)
        ):
            raise Failure("POLICY_DENIED", "unsafe_destination")
        windows.directory(root)
        return None
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def download(
    session, auth, inventory, policy: FilePolicy, query, *, local_root, request_id, warnings
):
    start = monotonic_ns()
    list_api, shares, real_roots = _ensure_file_context(session, auth, inventory, policy, warnings)
    canonical = validate_remote_path(query.path, policy)
    _require_share(canonical, shares)
    dl_api = _api(inventory, FS_DOWNLOAD)

    # Pre-check metadata: verify exists, not a directory, and real_path stays inside policy.
    row = _metadata(session, auth, list_api, query.path, policy, real_roots, directory=False)
    size = row["additional"].get("size")
    expected_size = size if type(size) is int and size >= 0 else None
    if query.verify == "size" and expected_size is None:
        raise Failure("INTEGRITY_ERROR", "size_unavailable")

    dest = query.destination
    sha = hashlib.sha256()
    md5_h = hashlib.md5(usedforsecurity=False)
    total_bytes = 0
    content = None
    local_path = None
    outcome = "created"
    md5_remote = None

    if dest.kind == "inline":
        if expected_size is not None and expected_size > dest.max_bytes:
            raise Failure("POLICY_DENIED", "inline_too_large")
        buf = bytearray()

        def on_chunk(chunk: bytes):
            nonlocal total_bytes
            total_bytes += len(chunk)
            sha.update(chunk)
            md5_h.update(chunk)
            buf.extend(chunk)

        session.download(
            auth,
            dl_api,
            params={"path": [query.path], "mode": "download"},
            on_chunk=on_chunk,
            max_bytes=dest.max_bytes,
        )
        if query.verify != "none" and expected_size is not None and total_bytes != expected_size:
            raise Failure("INTEGRITY_ERROR", "size_mismatch")
        if query.verify == "md5":
            md5_remote = _poll_md5(session, auth, inventory, query.path, 60)
            if md5_h.hexdigest() != md5_remote:
                raise Failure("INTEGRITY_ERROR", "md5_mismatch")
        raw_bytes = bytes(buf)
        try:
            content = (
                base64.b64encode(raw_bytes).decode()
                if dest.encoding == "base64"
                else raw_bytes.decode()
            )
        except UnicodeError:
            raise Failure("INVALID_ARGUMENT", "use_base64") from None
    else:
        local_path = dest.local_path
        directory = _prepare_local_dir(local_root, local_path)
        temp = ".part-" + request_id
        created = False
        try:
            try:
                existing = (
                    (local_root / local_path).lstat()
                    if directory is None
                    else os.stat(local_path, dir_fd=directory, follow_symlinks=False)
                )
            except FileNotFoundError:
                existing = None
            if existing:
                if not stat.S_ISREG(existing.st_mode) or (
                    directory is None
                    and existing.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    raise Failure("POLICY_DENIED", "unsafe_destination")
                if dest.conflict_policy == "skip":
                    outcome = "skipped"
                elif dest.conflict_policy == "overwrite":
                    raise Failure("POLICY_DENIED", "overwrite_disabled")
                else:
                    raise Failure("ALREADY_EXISTS", "destination_exists")
            if outcome != "skipped":
                fd = (
                    os.open(
                        local_root / temp, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_BINARY, 0o600
                    )
                    if directory is None
                    else os.open(
                        temp,
                        os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=directory,
                    )
                )
                created = True
                with os.fdopen(fd, "w+b") as stream:

                    def write_chunk(chunk: bytes):
                        nonlocal total_bytes
                        stream.write(chunk)
                        total_bytes += len(chunk)
                        sha.update(chunk)
                        md5_h.update(chunk)

                    session.download(
                        auth,
                        dl_api,
                        params={"path": [query.path], "mode": "download"},
                        on_chunk=write_chunk,
                    )
                    stream.flush()
                    os.fsync(stream.fileno())
                if (
                    query.verify != "none"
                    and expected_size is not None
                    and total_bytes != expected_size
                ):
                    raise Failure("INTEGRITY_ERROR", "size_mismatch")
                if query.verify == "md5":
                    md5_remote = _poll_md5(session, auth, inventory, query.path, 60)
                    if md5_h.hexdigest() != md5_remote:
                        raise Failure("INTEGRITY_ERROR", "md5_mismatch")
                try:
                    if directory is None:
                        os.rename(local_root / temp, local_root / local_path)
                        created = False
                    else:
                        os.link(
                            temp,
                            local_path,
                            src_dir_fd=directory,
                            dst_dir_fd=directory,
                            follow_symlinks=False,
                        )
                except FileExistsError:
                    raise Failure("ALREADY_EXISTS", "destination_exists") from None
        finally:
            try:
                if created:
                    os.unlink(local_root / temp if directory is None else temp, dir_fd=directory)
            finally:
                if directory is not None:
                    os.close(directory)

    elapsed = max(1, monotonic_ns() - start)
    skipped = outcome == "skipped"
    return Transfer(
        remote_path=query.path,
        local_path=local_path,
        content=content,
        bytes=0 if skipped else total_bytes,
        sha256=hashlib.sha256(b"").hexdigest() if skipped else sha.hexdigest(),
        md5_local=hashlib.md5(b"", usedforsecurity=False).hexdigest()
        if skipped
        else md5_h.hexdigest(),
        md5_remote=None if skipped else md5_remote,
        verified="none" if skipped else query.verify,
        outcome=outcome,
        duration_ms=elapsed // 1_000_000,
        throughput_bytes_per_s=0.0 if skipped else (total_bytes * 1e9 / elapsed),
    )
