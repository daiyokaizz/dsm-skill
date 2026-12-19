"""Windows state protection. Only imported on Windows, with the pywin32 extra."""

import msvcrt
import os
import stat
from contextlib import contextmanager

import pywintypes
import win32api
import win32con
import win32file
import win32security as security


@contextmanager
def native_errors():
    try:
        yield
    except pywintypes.error as exc:
        if exc.winerror in (2, 3):
            raise FileNotFoundError("Missing state") from None
        raise PermissionError("Windows state access denied") from None


def sid():
    with native_errors():
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            return security.ConvertSidToStringSid(
                security.GetTokenInformation(token, security.TokenUser)[0]
            )
        finally:
            token.Close()


def attributes():
    user = sid()
    attr = pywintypes.SECURITY_ATTRIBUTES()
    attr.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)", 1
    )
    return attr


def check_acl(path, handle=None):
    with native_errors():
        flags = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
        sd = (
            security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, flags)
            if handle is None
            else security.GetSecurityInfo(handle, security.SE_FILE_OBJECT, flags)
        )
        permitted = {sid(), "S-1-5-18", "S-1-5-32-544"}
        acl = sd.GetSecurityDescriptorDacl()
        if (
            security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in permitted
            or acl is None
        ):
            raise PermissionError("Unsafe Windows state owner or missing DACL")
        for i in range(acl.GetAceCount()):
            header, _, *rest = acl.GetAce(i)
            if header[0] == security.ACCESS_DENIED_ACE_TYPE:
                continue
            if (
                header[0] != security.ACCESS_ALLOWED_ACE_TYPE
                or security.ConvertSidToStringSid(rest[-1]) not in permitted
            ):
                raise PermissionError("Private Windows ACL required")


def directory(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with native_errors():
        try:
            win32file.CreateDirectory(str(path), attributes())
        except pywintypes.error as exc:
            if exc.winerror != 183:  # ERROR_ALREADY_EXISTS
                raise
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise PermissionError("Unsafe Windows directory")
    check_acl(path)
    return path


def open_private(path, create):
    with native_errors():
        h = win32file.CreateFile(
            str(path),
            win32con.GENERIC_READ | (win32con.GENERIC_WRITE if create else 0),
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
            attributes() if create else None,
            win32con.OPEN_ALWAYS if create else win32con.OPEN_EXISTING,
            win32file.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        try:
            info = win32file.GetFileInformationByHandle(h)
            if (
                info[0] & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY)
                or info[7] != 1
            ):
                raise PermissionError("Unsafe Windows state file")
            check_acl(path, h)
        except BaseException:
            h.Close()
            raise
        return msvcrt.open_osfhandle(
            h.Detach(), os.O_BINARY | (os.O_RDWR if create else os.O_RDONLY)
        )


def lock(stream):
    # Serialize small state files without occupying the SQLite lock-byte range.
    stream.seek(1 << 29)
    msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
    stream.seek(0, os.SEEK_END)
