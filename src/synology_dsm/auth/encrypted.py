"""Local password envelopes. The operator owns both files, in separate directories."""

import base64
import json
import os
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from synology_dsm.config import Credential, private_text
from synology_dsm.state import locked, private_dir, save_bytes

Scope = tuple[str, str, str]  # target, endpoint, profile


def paths(cred: Credential):
    name = sha256(cred.ref.encode()).hexdigest()
    home = Path.home()
    return (
        home / ".config" / "dsm-skill" / "credentials" / (name + ".enc"),
        home / ".dsm-skill-keys" / (name + ".key"),
    )


def _aad(cred, scope):
    return json.dumps(["synology-dsm-skill/v1", *scope, cred.ref, cred.account]).encode()


def _decode(path):
    return base64.b64decode(private_text(path, 16384), validate=True)


def _open(blob, key, aad):
    raw = _decode(blob)
    material = _decode(key)
    if len(material) != 32:
        raise ValueError
    return AESGCM(material).decrypt(raw[:12], raw[12:], aad)


def load(cred: Credential, scope: Scope) -> str:
    blob, key = paths(cred)
    for path in (blob, key):
        if not path.parent.is_dir():
            raise FileNotFoundError
        private_dir(path.parent)
    return _open(blob, key, _aad(cred, scope)).decode()


def change(cred: Credential, scope: Scope, password: SecretStr | None, *, create=False):
    blob, key = paths(cred)
    private_dir(blob.parent.parent)
    private_dir(blob.parent)
    private_dir(key.parent)
    aad = _aad(cred, scope)
    with locked(blob.with_suffix(".lock")):
        exists = os.path.lexists(blob) or os.path.lexists(key)
        if exists:
            if create:
                raise FileExistsError
            # Authenticate both files before replacing or removing an existing pair.
            _open(blob, key, aad)
        if password is None:
            if exists:
                key.unlink()
                blob.unlink()
            return
        material = _decode(key) if exists else AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        sealed = AESGCM(material).encrypt(nonce, password.get_secret_value().encode(), aad)
        if not exists:
            save_bytes(key, base64.b64encode(material))
        try:
            save_bytes(blob, base64.b64encode(nonce + sealed))
        except BaseException:
            if not exists:
                key.unlink()
            raise
