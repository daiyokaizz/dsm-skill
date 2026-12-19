"""File Station simulation. Remote names are keys in memory, never host paths."""

import base64
import hashlib
import os
import re
import stat
import unicodedata
from contextvars import ContextVar
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from time import monotonic_ns

from synology_dsm.core.contract.reads import (
    Access,
    DirectorySize,
    FileEntry,
    FilePage,
    FileStats,
    ItemError,
    Matches,
    Transfer,
)
from synology_dsm.sources.webapi.errors import Failure

ROOTS = ("/AI", "/backup")
# Directory nodes are None. No remote operation reads the local filesystem.
TREE = {
    "/AI": None,
    "/AI/README.txt": b"DSM Skill synthetic sample. No real NAS data.\n",
    "/AI/reports": None,
    "/AI/reports/容量.csv": b"volume,used_pct\nvolume1,62\n",
    "/AI/reports/a,b.txt": b"alpha,beta\n",
    "/AI/reports/log\\01.txt": b"test log\n",
    "/AI/raw.bin": bytes(range(256)) * 512,
    "/backup": None,
    "/backup/inventory.json": b'{"source":"synthetic"}\n',
}
MTIME = datetime(2026, 9, 29, 12, tzinfo=UTC)
BLOCKED = {"#recycle", "#snapshot", "@eadir", "@tmp"}


current_roots = ContextVar("current_roots", default=ROOTS)
write_roots = ContextVar("write_roots", default=())
current_tree = ContextVar("current_tree", default=TREE)
updated_at = ContextVar("updated_at", default=None)


def validate_path(path: str) -> str:
    if (
        not path.startswith("/")
        or len(path.encode()) > 4096
        or re.search(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|%[a-fA-F0-9]{2}", path)
    ):
        raise Failure("INVALID_ARGUMENT", "unsafe_path")
    canonical = unicodedata.normalize("NFC", path)
    parts = canonical.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise Failure("INVALID_ARGUMENT", "unsafe_segment")
    if not any(canonical == r or canonical.startswith(r + "/") for r in current_roots.get()) or any(
        p.casefold() in BLOCKED for p in parts
    ):
        raise Failure("POLICY_DENIED", "outside_read_roots")
    return canonical


def resolve(path: str) -> str:
    canonical = validate_path(path)
    if canonical not in current_tree.get():
        raise Failure("NOT_FOUND", "missing_path")
    return canonical


def children(root, recursive=False):
    if root is None:
        return list(current_roots.get())
    root = resolve(root)
    if current_tree.get()[root] is not None:
        raise Failure("INVALID_ARGUMENT", "not_directory")
    return [
        p
        for p in current_tree.get()
        if p.startswith(root + "/")
        and (recursive or p.rpartition("/")[0] == root)
        and resolve(p) == p
    ]


def md5(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def entry(path, checksum=None, dir_size=False):
    data = current_tree.get()[path]
    size = None
    if data is None and dir_size:
        items = children(path, True)
        files = [current_tree.get()[p] for p in items if current_tree.get()[p] is not None]
        size = DirectorySize(
            bytes=sum(map(len, files)), files=len(files), dirs=len(items) - len(files)
        )
    writable = any(path.startswith(root + "/") for root in write_roots.get())
    return FileEntry(
        access=Access(write=writable or path in write_roots.get(), delete=writable),
        path=path,
        name=path.rsplit("/", 1)[1],
        type="dir" if data is None else "file",
        mtime=(updated_at.get() or {}).get(path, MTIME),
        size_bytes=len(data) if data is not None else None,
        md5=md5(data) if checksum and data is not None else None,
        dir_size=size,
    )


def matches(item, kind, pattern):
    return (kind == "all" or item.type == kind) and (not pattern or fnmatchcase(item.name, pattern))


def listing(query):
    entries = [entry(p) for p in children(query.path)]
    items = [e for e in entries if matches(e, query.type, query.pattern)]

    def key(e):
        return (
            {"name": e.name, "mtime": e.mtime, "size": e.size_bytes or 0}[query.sort_by],
            e.name,
        )

    items.sort(key=key, reverse=query.sort_dir == "desc")
    end = query.offset + query.limit
    return FilePage(
        path=query.path,
        entries=items[query.offset : end],
        total=len(items),
        offset=query.offset,
        truncated=len(items) > end,
    )


def stats(query):
    entries, errors = [], []
    for path in query.paths:
        try:
            entries.append(entry(resolve(path), query.checksum, query.dir_size))
        except Failure as exc:
            errors.append(ItemError(path=path, error=exc.error))
    if not entries:
        exc = Failure("PARTIAL_FAILURE", "all_paths_failed")
        exc.error.details = {"errors": [e.model_dump(mode="json") for e in errors]}
        raise exc
    return FileStats(entries=entries, errors=errors)


def search(query):
    results = []
    for path in sorted(children(query.root, query.recursive)):
        item = entry(path)
        if not matches(item, query.type, query.name_pattern):
            continue
        if query.extension and (
            item.type != "file"
            or not item.name.casefold().endswith("." + query.extension.lstrip(".").casefold())
        ):
            continue
        if query.size_min_bytes is not None and (
            item.size_bytes is None or item.size_bytes < query.size_min_bytes
        ):
            continue
        if query.size_max_bytes is not None and (
            item.size_bytes is None or item.size_bytes > query.size_max_bytes
        ):
            continue
        if query.modified_after and item.mtime <= query.modified_after:
            continue
        if query.modified_before and item.mtime >= query.modified_before:
            continue
        results.append(item)
    return Matches(
        entries=results[: query.limit],
        total_matched=len(results),
        truncated=len(results) > query.limit,
        complete=True,
    )


def verify_bytes(original, received, verify):
    if verify != "none" and len(received) != len(original):
        raise Failure("INTEGRITY_ERROR", "size_mismatch")
    if verify == "md5" and md5(received) != md5(original):
        raise Failure("INTEGRITY_ERROR", "md5_mismatch")


def save_local(root: Path | None, destination, data, request_id, verify):
    # Only the CLI operator may supply a directory. Never follow a caller-supplied symlink.
    name = destination.local_path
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
        directory = None
    else:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp = ".part-" + request_id
    created = False
    try:
        try:
            existing = (
                (root / name).lstat()
                if directory is None
                else os.stat(name, dir_fd=directory, follow_symlinks=False)
            )
        except FileNotFoundError:
            existing = None
        if existing:
            if not stat.S_ISREG(existing.st_mode) or (
                directory is None
                and existing.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise Failure("POLICY_DENIED", "unsafe_destination")
            if destination.conflict_policy == "skip":
                return "skipped"
            if destination.conflict_policy == "overwrite":
                raise Failure("POLICY_DENIED", "overwrite_disabled")
            raise Failure("ALREADY_EXISTS", "destination_exists")
        fd = (
            os.open(root / temp, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_BINARY, 0o600)
            if directory is None
            else os.open(
                temp, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory
            )
        )
        created = True
        with os.fdopen(fd, "w+b") as stream:
            for offset in range(0, len(data), 65536):
                stream.write(data[offset : offset + 65536])
            stream.flush()
            os.fsync(stream.fileno())
            if verify != "none" and stream.tell() != len(data):
                raise Failure("INTEGRITY_ERROR", "size_mismatch")
            if verify == "md5":
                stream.seek(0)
                actual = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False))
                if actual.hexdigest() != md5(data):
                    raise Failure("INTEGRITY_ERROR", "md5_mismatch")
        # Atomic no-clobber publication even if a competing writer wins the race.
        if directory is None:
            os.rename(root / temp, root / name)
            created = False
        else:
            os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        return "created"
    except FileExistsError:
        raise Failure("ALREADY_EXISTS", "destination_exists") from None
    finally:
        try:
            if created:
                os.unlink(root / temp if directory is None else temp, dir_fd=directory)
        finally:
            if directory is not None:
                os.close(directory)


def download(query, *, local_root, request_id):
    start = monotonic_ns()
    path = resolve(query.path)
    data = current_tree.get()[path]
    if data is None:
        raise Failure("INVALID_ARGUMENT", "is_directory")
    dest = query.destination
    content = local_path = None
    outcome = "created"
    if dest.kind == "inline":
        if len(data) > dest.max_bytes:
            raise Failure("POLICY_DENIED", "inline_too_large")
        try:
            content = (
                base64.b64encode(data).decode() if dest.encoding == "base64" else data.decode()
            )
            verify_bytes(
                data,
                base64.b64decode(content) if dest.encoding == "base64" else content.encode(),
                query.verify,
            )
        except UnicodeError:
            raise Failure("INVALID_ARGUMENT", "use_base64") from None
    else:
        local_path = dest.local_path
        outcome = save_local(local_root, dest, data, request_id, query.verify)
    skipped = outcome == "skipped"
    transferred = b"" if skipped else data
    digest = md5(transferred)
    elapsed = max(1, monotonic_ns() - start)
    return Transfer(
        remote_path=path,
        local_path=local_path,
        content=content,
        bytes=len(transferred),
        sha256=hashlib.sha256(transferred).hexdigest(),
        md5_local=digest,
        md5_remote=md5(data) if query.verify == "md5" and not skipped else None,
        verified="none" if skipped else query.verify,
        outcome=outcome,
        duration_ms=elapsed // 1000000,
        throughput_bytes_per_s=len(transferred) * 1e9 / elapsed,
    )
