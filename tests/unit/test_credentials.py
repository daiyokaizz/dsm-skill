"""No native credential provider, user home or network is used here."""

import os
import secrets
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from synology_dsm.audit import Audit
from synology_dsm.auth import credentials, encrypted
from synology_dsm.config import Credential, Settings
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.transports import credential_cli as cli
from synology_dsm.transports.cli import app


class Memory(dict):
    def get_password(self, service, name):
        return self.get((service, name))

    def set_password(self, service, name, value):
        self[service, name] = value

    def delete_password(self, service, name):
        del self[service, name]


@pytest.fixture
def local(tmp_path, monkeypatch, caplog):
    store = Memory()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(credentials, "secret_backend", lambda: store)
    monkeypatch.setattr(cli, "_terminal", lambda: True)
    a, b, c = [secrets.token_urlsafe(26) for _ in range(3)]
    answers = iter([a, a, b, b, c, c])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))

    def run(*args, ok=True, answer="", options="\n\n", endpoint="https://nas.invalid:5001"):
        if args[0] == "setup":
            answer = endpoint + "\n" + options + answer + "user-one\nuser-two\n"
        result = CliRunner().invoke(app, list(args), input=answer)
        for secret in (a, b, c):
            assert secret not in result.output + caplog.text
            assert all(
                secret.encode() not in p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
            )
        assert result.exit_code == (0 if ok else 1), result.output
        return result.output

    return SimpleNamespace(store=store, run=run, path=cli._path(None), a=a, b=b, c=c)


def profiles(local):
    cfg = Settings.load(local.path)
    conn = cfg.targets["nas"]
    assert not conn.file_policy.read_roots and not conn.file_policy.write_roots
    return conn.credentials["observe"], ("nas", conn.endpoint, "observe")


@pytest.mark.parametrize("source", ["keyring", "encrypted"])
def test_lifecycle(local, source):
    local.run("setup", *(() if source == "keyring" else ("--source", source)))
    cred, scope = profiles(local)
    assert cred.source == source
    assert credentials.read(cred, "password", scope) == SecretStr(local.a)
    local.run("setup", ok=False)
    out = local.run("credential", "status")
    assert "user-one" not in out and out.count("readable") == 2
    if source == "keyring":
        credentials.store_device(cred, local.c)
    else:
        assert not local.store
        blob, key = encrypted.paths(cred)
        assert blob.parent != key.parent
        if os.name != "nt":
            for p in (local.path, blob, key):
                assert p.stat().st_mode & 0o777 == 0o600
    local.run("credential", "update", "observe")
    assert credentials.read(cred, "password", scope) == SecretStr(local.c)
    local.run("credential", "remove", "observe", answer="n\n", ok=False)
    assert credentials.read(cred, "password", scope) == SecretStr(local.c)
    local.run("credential", "remove", "observe", answer="y\n")
    out = local.run("credential", "status", ok=False)
    assert "unavailable" in out and "files " + source + " readable" in out
    assert credentials.read(cred, "device_id", scope) is None
    assert not any(p.exists() for p in encrypted.paths(cred))
    log = Audit(local.path.parent / "state", "nas", "")
    assert log.verify()
    events = log.recent()["events"]
    assert any(e["event"] == "credential.remove" and e["outcome"] == "OK" for e in events)
    assert any(e["event"] == "credential.status" and e["outcome"] == "FAILED" for e in events)


def test_explicit_fallback(local, monkeypatch):
    def denied():
        raise RuntimeError(local.a)

    monkeypatch.setattr(credentials, "secret_backend", denied)
    local.run("setup", "--source", "keyring", ok=False)
    local.run("setup", ok=False, answer="n\n")
    assert not local.path.exists()
    local.run("setup", answer="y\n")
    assert profiles(local)[0].source == "encrypted"
    local.run("credential", "status")


def test_partial_native_failure_rollback(local, monkeypatch):
    def fail_second(service, name, value):
        if local.store:
            raise RuntimeError(value)
        local.store[service, name] = value

    monkeypatch.setattr(local.store, "set_password", fail_second)
    local.run("setup", ok=False)
    assert not local.store and not local.path.exists()
    assert not (Path.home() / ".dsm-skill-keys").exists()


@pytest.mark.parametrize("damage", ["missing", "blob", "key", "permissions", "link"])
def test_damaged_pair_fails_closed(local, damage, monkeypatch):
    local.run("setup", "--source", "encrypted")
    cred, scope = profiles(local)
    blob, key = encrypted.paths(cred)
    monkeypatch.setattr(credentials, "secret_backend", lambda: pytest.fail("no fallback"))
    if damage == "missing":
        key.unlink()
    elif damage == "blob":
        blob.write_bytes(blob.read_bytes()[4:])
    elif damage == "key":
        key.write_bytes(b"A" * 43 + b"=")
    elif damage == "link":
        os.link(key, key.with_suffix(".alias"))
    else:
        if os.name == "nt":
            pytest.skip("POSIX mode")
        key.chmod(0o644)
    before = blob.read_bytes()
    local.run("credential", "status", ok=False)
    local.run("credential", "update", "observe", ok=False)
    assert blob.read_bytes() == before and key.exists() == (damage != "missing")
    with pytest.raises(Failure):
        credentials.read(cred, "password", scope)


def test_context_binding(local):
    local.run("setup", "--source", "encrypted")
    cred, scope = profiles(local)
    for i in range(3):
        new_scope = list(scope)
        new_scope[i] = "changed"
        with pytest.raises(Failure):
            credentials.read(cred, "password", tuple(new_scope))
    with pytest.raises(Failure):
        credentials.read(cred.model_copy(update={"account": "other"}), "password", scope)


def test_terminal_and_audit_fail_closed(local, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(cli, "_terminal", lambda: False)
        local.run("setup", ok=False)

    def unsafe(prompt):
        warnings.warn("unsafe", cli.getpass.GetPassWarning, stacklevel=2)
        return local.a

    with monkeypatch.context() as m:
        m.setattr(cli.getpass, "getpass", unsafe)
        local.run("setup", ok=False)
    assert not local.store and not local.path.exists()
    local.run("setup")
    before = dict(local.store)
    monkeypatch.setattr(Audit, "event", lambda self, *args: setattr(self, "failed", True))
    local.run("credential", "update", "files", ok=False)
    assert local.store == before


def test_failed_create_does_not_remove_competing_entry(local, monkeypatch):
    cred = Credential(account="one", ref="test")

    def collision(service, name, value):
        local.store[service, name] = local.b
        raise FileExistsError

    monkeypatch.setattr(local.store, "set_password", collision)
    with pytest.raises(FileExistsError):
        credentials.change(
            cred, ("test", "https://test.invalid", "observe"), SecretStr(local.a), create=True
        )
    assert credentials.read(cred, "password") == SecretStr(local.b)


@pytest.mark.parametrize(
    "root", ["/", "/volume1/team", "/share/../other", "/share/#recycle", "/a/%2f", "/a\\b", "/a/"]
)
def test_setup_bad_root_before_credentials(local, monkeypatch, root):
    monkeypatch.setattr(credentials, "available", lambda: pytest.fail("unexpected store access"))
    local.run("setup", options=f"\n{root}\n", ok=False)
    assert not local.path.exists() and not local.store


def test_setup_confirmed_scopes_and_trust(local, tmp_path):
    from tests.contract.test_readonly import certificate

    _, ca, _ = certificate(tmp_path, "valid")
    local.run("setup", options=f"{ca}\n/Team/资料\n/Team/资料\n/Notes\n\ny\n")
    cfg = Settings.load(local.path)
    conn = cfg.targets["nas"]
    assert conn.file_policy.read_roots == ["/Team/资料", "/Notes"]
    assert not conn.file_policy.write_roots
    assert conn.tls.ca_file == str(Path(ca).resolve())
    assert not conn.tls.insecure_skip_verify


def test_setup_invalid_inputs_and_refused_scope(local, tmp_path, monkeypatch):
    monkeypatch.setattr(credentials, "available", lambda: pytest.fail("unexpected store access"))
    bad = tmp_path / "invalid.pem"
    bad.write_text("invalid")
    local.run("setup", options=f"{bad}\n", ok=False)
    local.run("setup", endpoint="http://test.invalid", ok=False)
    local.run("setup", options="\n/Team\n\nn\n", ok=False)
    assert not local.path.exists() and not local.store
