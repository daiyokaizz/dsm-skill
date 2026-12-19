from pathlib import Path

import pytest

from synology_dsm.discovery.identity import verify_identity
from synology_dsm.sources.webapi.errors import Failure, normalize
from synology_dsm.state import private_dir


def test_namespace_error_mapping():
    for prefix, family, expected in [
        ("SYNO.API.Auth", "auth", "PERMISSION_DENIED"),
        ("SYNO.FileStation.List", "file_station", "BUSY"),
        ("SYNO.Virtualization.API.Guest", "vmm", "DSM_ERROR"),
        ("SYNO.Docker.Container", "docker", "DSM_ERROR"),
    ]:
        err = normalize(prefix, "list", {"code": 402}).error
        assert err.code == expected and err.upstream.family == family
    assert normalize("SYNO.API.Auth", "login", {"code": 403}).error.code == "AUTH_OTP_REQUIRED"
    assert (
        normalize("SYNO.FileStation.List", "list", {"code": 403}).error.code == "PERMISSION_DENIED"
    )
    assert (
        normalize("SYNO.Virtualization.API.Guest", "list", {"code": 403}).error.code
        == "ALREADY_EXISTS"
    )
    wrapped = normalize(
        "SYNO.FileStation.List",
        "list",
        {"code": 900, "errors": [{"code": 415, "path": "private-file"}]},
    ).error
    assert wrapped.code == "QUOTA_EXCEEDED" and "private-file" not in wrapped.model_dump_json()


def test_identity_guard_with_normalized_facts(tmp_path):
    state = private_dir(tmp_path / "state")
    for _ in range(2):
        verify_identity(state, "one", model="test", serial="private-serial")
    verify_identity(state, "two", model="test", serial="other")
    with pytest.raises(Failure) as exc:
        verify_identity(state, "one", model="test", serial="other")
    assert exc.value.error.reason == "target_identity_changed"
    assert "private-serial" not in "".join(p.read_text() for p in state.iterdir())


def test_secrets_unwrapped_only_inside_auth():
    src = Path(__file__).parents[2] / "src" / "synology_dsm"
    assert not [
        p
        for p in src.rglob("*.py")
        if "auth" not in p.parts and ".get_secret_value(" in p.read_text()
    ]


@pytest.mark.parametrize(
    ("platform", "module", "backend"),
    [
        ("darwin", "macOS", "Keyring"),
        ("linux", "SecretService", "Keyring"),
        ("win32", "Windows", "WinVaultKeyring"),
    ],
)
def test_keyring_is_native_and_fails_closed(monkeypatch, platform, module, backend):
    import importlib
    from types import SimpleNamespace

    import keyring

    native_module = importlib.import_module("keyring.backends." + module)

    from synology_dsm.auth import credentials
    from synology_dsm.config import Credential

    monkeypatch.setattr(credentials, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(keyring, "get_keyring", lambda: pytest.fail("unexpected fallback"))
    native = SimpleNamespace()
    monkeypatch.setattr(native_module, backend, lambda: native)
    assert credentials.secret_backend() is native
    if platform == "win32":
        assert native.persist == "local machine"

    def locked():
        raise RuntimeError("private-canary")

    monkeypatch.setattr(native_module, backend, locked)
    cred = Credential(account="synthetic", ref="demo")
    with pytest.raises(Failure) as exc:
        credentials.read(cred, "password")
    assert exc.value.error.reason == "credential_unavailable"
    assert "private-canary" not in exc.value.error.model_dump_json()


def test_private_platform_state(tmp_path):
    import os

    from synology_dsm.actions.store import Caller
    from synology_dsm.config import private_text
    from synology_dsm.state import locked

    root = private_dir(tmp_path / "state")
    path = root / "lock"
    with locked(path) as stream:
        stream.write(b"test")
    assert private_text(path) == "test"
    if os.name == "nt":
        import win32security as security

        from synology_dsm import windows

        assert Caller.cli().principal.startswith("sid-")
        windows.check_acl(root)
        windows.check_acl(path)
        # Use only a new empty test folder to exercise rejection of public read access.
        unsafe = private_dir(tmp_path / "public-example")
        sd = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"D:P(A;;FA;;;{windows.sid()})(A;;FR;;;WD)", 1
        )
        security.SetNamedSecurityInfo(
            str(unsafe),
            security.SE_FILE_OBJECT,
            security.DACL_SECURITY_INFORMATION,
            None,
            None,
            sd.GetSecurityDescriptorDacl(),
            None,
        )
        with pytest.raises(PermissionError):
            private_dir(unsafe)
    else:
        assert Caller.cli().principal == f"uid-{os.getuid()}"
        assert root.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o600
        (tmp_path / "link").symlink_to(root)
        with pytest.raises(PermissionError):
            private_dir(tmp_path / "link")


def test_windows_acl_reparse_and_binary_blob_guards(tmp_path, monkeypatch):
    """Exercise Windows security-descriptor, reparse-point, hardlink, and O_BINARY paths offline."""
    import importlib
    import os
    import stat
    import sys
    from types import ModuleType, SimpleNamespace

    from synology_dsm.actions import live_approvals

    user_sid = "S-1-5-21-1000-2000-3000-1001"

    class FakeWinError(Exception):
        def __init__(self, winerror):
            super().__init__(winerror)
            self.winerror = winerror

    class FakeSecurityAttributes:
        SECURITY_DESCRIPTOR = None

    class FakeACL:
        def __init__(self, aces):
            self._aces = aces

        def GetAceCount(self):
            return len(self._aces)

        def GetAce(self, idx):
            return self._aces[idx]

    class FakeSD:
        def __init__(self, owner, aces):
            self._owner = owner
            self._aces = aces

        def GetSecurityDescriptorOwner(self):
            return self._owner

        def GetSecurityDescriptorDacl(self):
            return None if self._aces is None else FakeACL(self._aces)

    class FakeHandle:
        def __init__(self, fd):
            self.fd = fd
            self.closed = False

        def Detach(self):
            return self.fd

        def Close(self):
            self.closed = True

    state_box = {
        "owner": user_sid,
        "aces": [((0, 0), 0, user_sid), ((0, 0), 0, "S-1-5-18")],
        "attrs": 0,
        "nlink": 1,
        "sddl": None,
        "osf_flags": None,
    }

    pywintypes_mod = ModuleType("pywintypes")
    pywintypes_mod.error = FakeWinError
    pywintypes_mod.SECURITY_ATTRIBUTES = FakeSecurityAttributes

    win32api_mod = ModuleType("win32api")
    win32api_mod.GetCurrentProcess = lambda: 1

    win32con_mod = ModuleType("win32con")
    win32con_mod.TOKEN_QUERY = 8
    win32con_mod.GENERIC_READ = 1
    win32con_mod.GENERIC_WRITE = 2
    win32con_mod.FILE_SHARE_READ = 1
    win32con_mod.FILE_SHARE_WRITE = 2
    win32con_mod.OPEN_ALWAYS = 4
    win32con_mod.OPEN_EXISTING = 3

    win32sec_mod = ModuleType("win32security")
    win32sec_mod.TokenUser = 1
    win32sec_mod.OWNER_SECURITY_INFORMATION = 1
    win32sec_mod.DACL_SECURITY_INFORMATION = 4
    win32sec_mod.SE_FILE_OBJECT = 1
    win32sec_mod.ACCESS_ALLOWED_ACE_TYPE = 0
    win32sec_mod.ACCESS_DENIED_ACE_TYPE = 1
    win32sec_mod.OpenProcessToken = lambda _p, _f: SimpleNamespace(Close=lambda: None)
    win32sec_mod.GetTokenInformation = lambda _t, _k: (user_sid,)
    win32sec_mod.ConvertSidToStringSid = lambda s: s

    def _parse_sddl(sddl, _rev):
        state_box["sddl"] = sddl
        return FakeSD(user_sid, state_box["aces"])

    win32sec_mod.ConvertStringSecurityDescriptorToSecurityDescriptor = _parse_sddl
    win32sec_mod.GetNamedSecurityInfo = lambda _p, _t, _f: FakeSD(
        state_box["owner"], state_box["aces"]
    )
    win32sec_mod.GetSecurityInfo = lambda _h, _t, _f: FakeSD(
        state_box["owner"], state_box["aces"]
    )

    win32file_mod = ModuleType("win32file")
    win32file_mod.FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    win32file_mod.CreateDirectory = lambda p, _a: Path(p).mkdir(exist_ok=True)
    win32file_mod.CreateFile = lambda *_args: FakeHandle(42)
    win32file_mod.GetFileInformationByHandle = lambda _h: (
        state_box["attrs"],
        0,
        0,
        0,
        0,
        0,
        0,
        state_box["nlink"],
    )

    msvcrt_mod = ModuleType("msvcrt")
    msvcrt_mod.LK_LOCK = 1
    msvcrt_mod.locking = lambda *_args: None

    def _open_osfhandle(fd, flags):
        state_box["osf_flags"] = flags
        return fd

    msvcrt_mod.open_osfhandle = _open_osfhandle

    for name, mod in (
        ("pywintypes", pywintypes_mod),
        ("win32api", win32api_mod),
        ("win32con", win32con_mod),
        ("win32file", win32file_mod),
        ("win32security", win32sec_mod),
        ("msvcrt", msvcrt_mod),
    ):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr(os, "O_BINARY", 0x8000, raising=False)
    monkeypatch.setattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400, raising=False)
    monkeypatch.setattr(stat, "FILE_ATTRIBUTE_DIRECTORY", 0x10, raising=False)

    # Loading a fake under the real package name would poison later native tests.
    spec = importlib.util.spec_from_file_location(
        "mock_windows", Path(__file__).parents[2] / "src/synology_dsm/windows.py"
    )
    win = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(win)
    assert win.sid() == user_sid
    win.attributes()
    assert state_box["sddl"] == f"O:{user_sid}D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)"
    win.check_acl(tmp_path)

    # Everyone (WD) ACE or foreign owner MUST be rejected.
    state_box["aces"] = [((0, 0), 0, user_sid), ((0, 0), 0, "S-1-1-0")]
    with pytest.raises(PermissionError):
        win.check_acl(tmp_path)
    state_box["aces"] = [((0, 0), 0, user_sid)]
    state_box["owner"] = "S-1-5-21-9999"
    with pytest.raises(PermissionError):
        win.check_acl(tmp_path)
    state_box["owner"] = user_sid

    # open_private passes O_BINARY and rejects reparse points / hardlinks.
    assert win.open_private(tmp_path / "f", True) == 42
    assert state_box["osf_flags"] & os.O_BINARY
    state_box["attrs"] = stat.FILE_ATTRIBUTE_REPARSE_POINT
    with pytest.raises(PermissionError):
        win.open_private(tmp_path / "f", False)
    state_box["attrs"] = 0
    state_box["nlink"] = 2
    with pytest.raises(PermissionError):
        win.open_private(tmp_path / "f", False)

    # Verify encrypted blob staging passes O_BINARY whenever defined (Windows binary mode guard).
    seen_flags = []
    real_open = os.open

    def spy_open(path, flags, mode=0o777):
        seen_flags.append(flags)
        return real_open(path, flags & ~0x8000, mode)

    monkeypatch.setattr(live_approvals.os, "open", spy_open)
    state_dir = private_dir(tmp_path / "win-blob-state")
    live_approvals._stage_encrypted_blob(
        state_dir, "TESTACTION0000000000000001", "nas", "dsm.file.upload", b"line1\nline2\n"
    )
    assert seen_flags and (seen_flags[0] & 0x8000) == 0x8000
