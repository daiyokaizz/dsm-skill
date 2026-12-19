"""No backend, network, real config, state writes or sensitive diagnostics."""

import json
import os
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synology_dsm.auth import credentials
from synology_dsm.transports import cli


@pytest.fixture
def check(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def blocked(*args, **kwargs):
        pytest.fail("unexpected credential or network access")

    monkeypatch.setattr(credentials, "secret_backend", blocked)
    monkeypatch.setattr(credentials, "read", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    path = tmp_path / "sensitive-config.yaml"
    conn = {
        "endpoint": "https://sensitive.invalid",
        "credentials": {
            "observe": {"account": "sensitive-monitor", "ref": "sensitive-one"},
            "files": {"account": "sensitive-files", "ref": "sensitive-two", "source": "encrypted"},
        },
        "file_policy": {"read_roots": ["/sensitive"]},
    }
    cfg = {"state_dir": str(tmp_path / "sensitive-state"), "targets": {"sensitive-id": conn}}

    def run(*args, write=True):
        if write:
            path.write_text(json.dumps(cfg))
            path.chmod(0o600)
        before = set(tmp_path.iterdir())
        result = CliRunner().invoke(cli.app, ["doctor", "--config", str(path), *args])
        assert "sensitive" not in result.output and not result.stderr
        doc = json.loads(result.stdout)
        assert doc["mode"] == "offline"
        assert {
            "credentials",
            "tls_handshake",
            "remote_permissions",
            "dsm_login",
            "audit_chain",
        } <= set(doc["not_checked"])
        assert result.exit_code == int(bool(doc["errors"]))
        assert set(tmp_path.iterdir()) == before
        if write:
            assert path.read_text() == json.dumps(cfg)
        return doc

    return run, cfg, conn, path


def test_static_checks_and_warnings(check):
    run, _, conn, path = check
    report = run()
    assert not report["errors"] and not report["warnings"]
    conn["file_policy"] = {"write_roots": ["/sensitive"]}
    conn["tls"] = {"ca_file": str(path.with_name("sensitive-missing.pem"))}
    report = run()
    assert not report["errors"]
    assert "ca_file" in report["not_checked"]
    assert set(report["warnings"]) == {"file_reads_disabled", "write_roots_configured_outside_mcp"}


def test_target_selection_and_tls(check):
    run, cfg, conn, _ = check
    cfg["targets"]["other"] = conn
    assert run()["errors"] == ["target_required"]
    assert run("--target", "sensitive-unknown")["errors"] == ["unknown_target"]
    assert not run("--target", "other")["errors"]
    cfg["environment"] = "development"
    cfg["default_target"] = "other"
    conn.update(endpoint="https://127.0.0.1", tls={"insecure_skip_verify": True})
    assert run()["errors"] == ["tls_verification_disabled"]


@pytest.mark.parametrize("field", ["account", "ref"])
def test_roles_and_policy(check, field):
    run, _, conn, _ = check
    roles = conn["credentials"]
    roles["files"][field] = roles["observe"][field].upper()
    assert "profiles_not_isolated" in run()["errors"]
    del roles["files"]
    roles["observe"]["source"] = "env"
    assert set(run()["errors"]) == {
        "monitoring_requires_protected_source",
        "read_roots_without_files_profile",
    }


def test_broken_launcher_and_config(check, monkeypatch):
    run, _, _, path = check
    monkeypatch.setattr(cli, "_launcher", lambda: None)
    assert run(write=False)["errors"] == [
        "launcher_missing_or_unsafe",
        "private_config_invalid_or_unreadable",
    ]
    path.write_text("sensitive: [")
    path.chmod(0o600)
    assert "private_config_invalid_or_unreadable" in run(write=False)["errors"]
    assert run()["errors"] == ["launcher_missing_or_unsafe"]
    if os.name == "posix":
        alias = path.rename(path.with_suffix(".bak"))
        path.symlink_to(alias)
        assert "private_config_invalid_or_unreadable" in run(write=False)["errors"]
    result = CliRunner().invoke(cli.app, ["--sandbox", "box", "doctor", "--config", str(path)])
    assert result.exit_code != 0 and not Path("box").exists()
