"""Secrets are unwrapped only inside auth and never become public tool arguments."""

import os
import sys
from pathlib import Path

from pydantic import SecretStr

from synology_dsm.auth import encrypted
from synology_dsm.config import Credential, private_text
from synology_dsm.sources.webapi.errors import Failure

SERVICE = "synology-dsm-skill"


def secret_backend():
    # Do not allow keyring plugin selection to redirect Mac secrets to a file backend.
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring

        return Keyring()
    if sys.platform == "win32":
        from keyring.backends.Windows import WinVaultKeyring

        backend = WinVaultKeyring()
        backend.persist = "local machine"
        return backend
    if sys.platform.startswith("linux"):
        from keyring.backends.SecretService import Keyring

        return Keyring()
    raise RuntimeError("Unsupported credential backend")


def read(
    credential: Credential, kind: str, scope: encrypted.Scope | None = None
) -> SecretStr | None:
    try:
        if credential.source == "encrypted":
            if scope is None:
                raise ValueError
            value = encrypted.load(credential, scope) if kind == "password" else None
        elif credential.source == "file":
            path = credential.password_file if kind == "password" else credential.device_file
            value = private_text(Path(path), 8192).rstrip("\r\n") if path else None
        elif credential.source == "env":
            prefix = credential.ref.upper().replace("-", "_")
            value = os.environ.get(f"DSM_SKILL_CRED_{prefix}_{kind.upper()}")
        else:
            value = secret_backend().get_password(SERVICE, f"{credential.ref}:{kind}")
        if not value and kind == "password":
            raise ValueError
        return SecretStr(value) if value else None
    except Exception:  # noqa: BLE001 - backend exceptions can contain secret values
        raise Failure("AUTH_FAILED", "credential_unavailable") from None


def _set_native(backend, name, value, *, create=False):
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring

        if isinstance(backend, Keyring):
            from synology_dsm.auth.mac_store import set_item

            existing = not create and backend.get_password(SERVICE, name) is not None
            set_item(SERVICE, name, value, existing=existing)
            return
    backend.set_password(SERVICE, name, value)


def store_device(credential, device):
    try:
        _set_native(secret_backend(), f"{credential.ref}:device_id", device)
    except Exception:  # noqa: BLE001 - backend exceptions can contain secret values
        raise Failure("AUTH_FAILED", "device_store_failed") from None


def available() -> bool:
    """Check native backend access with a disposable lookup, never a real profile."""
    from secrets import token_hex

    try:
        secret_backend().get_password(SERVICE, "probe-" + token_hex(16))
        return True
    except Exception:  # noqa: BLE001 - suppress backend details
        return False


def change(
    credential: Credential, scope: encrypted.Scope, password: SecretStr | None, *, create=False
):
    if not credential.protected:
        raise ValueError
    if password is not None:
        value = password.get_secret_value()
        if not value or len(value.encode()) > 8192 or "\x00" in value:
            raise ValueError
    if credential.source == "encrypted":
        encrypted.change(credential, scope, password, create=create)
        return
    backend = secret_backend()
    name = credential.ref + ":password"
    device = credential.ref + ":device_id"
    if password is None:
        for item in (device, name):
            if backend.get_password(SERVICE, item) is not None:
                backend.delete_password(SERVICE, item)
                if backend.get_password(SERVICE, item) is not None:
                    raise ValueError
        return
    if create and any(backend.get_password(SERVICE, item) is not None for item in (name, device)):
        raise FileExistsError
    _set_native(backend, name, value, create=create)
    try:
        if backend.get_password(SERVICE, name) != value:
            raise ValueError
    except BaseException:
        if create and backend.get_password(SERVICE, name) == value:
            backend.delete_password(SERVICE, name)
        raise
