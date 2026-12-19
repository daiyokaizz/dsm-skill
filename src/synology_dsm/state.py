"""Private state files shared by CLI processes."""

import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

if os.name == "nt":
    from synology_dsm import windows
else:
    import fcntl


def local_id():
    return windows.sid() if os.name == "nt" else os.getuid()


def private_dir(path: Path):
    if os.name == "nt":
        return windows.directory(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise PermissionError("Private directory required")
    return path


@contextmanager
def locked(path: Path):
    if os.name == "nt":
        with os.fdopen(windows.open_private(path, True), "r+b") as stream:
            windows.lock(stream)
            yield stream
        return
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CREAT | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a+b") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise PermissionError("Unsafe state file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield stream


def save_bytes(path: Path, data: bytes):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        if os.name != "nt":
            os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)


def save(path: Path, value: dict):
    save_bytes(path, json.dumps(value).encode())


def read_fd(path):
    if os.name == "nt":
        return windows.open_private(path, False)
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
