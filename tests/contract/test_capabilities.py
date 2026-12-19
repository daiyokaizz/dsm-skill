import json
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from synology_dsm.core.registry import REGISTRY, CapabilitiesResult, capabilities
from synology_dsm.sources.synthetic import load_fixture
from synology_dsm.transports.cli import app

FIXTURES = Path(__file__).parents[1] / "fixtures" / "synthetic"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("P1A must not access the network")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def invoke(*args, status=0):
    result = CliRunner().invoke(app, ["capabilities", *args])
    assert result.exit_code == status, (result.output, result.exception)
    CapabilitiesResult.model_validate_json(result.stdout)
    return json.loads(result.stdout)


@pytest.mark.parametrize("target", EXPECTED)
def test_synthetic_scenarios(target):
    result = invoke("--target", target)
    assert result["ok"] and result["target"] == target
    assert result["error"] is None and result["cache"] is None
    assert result["tool"] == "dsm.capabilities"
    assert result["observed_at"].endswith("Z")
    assert "SYNO." not in json.dumps(result)
    codes = {w["code"] for w in result["warnings"]}
    assert "SYNTHETIC_DATA" in codes
    assert ("AUTH_FAILED" in codes) == (target == "auth-failed")
    caps = result["data"]["capabilities"]
    assert [c["name"] for c in caps] == ["file.list", "vm.list", "container.list"]
    assert [c["state"] + ("/" + c["reason"] if c["reason"] else "") for c in caps] == EXPECTED[
        target
    ]
    for c in caps:
        assert c["checked_at"] == result["observed_at"]
        assert c["evidence"] != "VERIFIED_LIVE"
        assert c["privilege"] == {"status": "UNKNOWN_PENDING_PROBE", "satisfied_by": []}
        assert c["operations"][0]["class"] in ("OBSERVE", "READ")
        assert bool(c["tiers"]) == (c["state"] in ("available", "degraded"))


def test_default_refresh_and_auth_diagnostics():
    assert REGISTRY["dsm.capabilities"].run is capabilities
    a = invoke()
    assert a["target"] == "demo"
    assert {t["id"] for t in a["data"]["targets"]} == set(EXPECTED)
    b = invoke("--target", "auth-failed", "--diagnostics", "--refresh")
    assert a["request_id"] != b["request_id"]
    api = b["data"]["capabilities"][0]["apis"][0]
    assert api["name"] == "SYNO.FileStation.List" and api["request_format"] == "JSON"
    assert api["selected_version"] == 2
    assert invoke()["data"]["capabilities"][0]["state"] == "available"


def test_target_resolution_and_isolation(tmp_path):
    path = tmp_path / "synthetic.json"
    dataset = load_fixture(None)
    dataset.default_target = None
    path.write_text(dataset.model_dump_json())
    result = invoke("--fixture", str(path), status=1)
    assert result["error"]["reason"] == "target_required"
    result = invoke("--target", "bad", status=1)
    assert result["error"]["code"] == "TARGET_UNKNOWN"
    assert result["observed_at"] is None and result["data"] is None
    dataset.targets = {"single": dataset.targets["partial"]}
    path.write_text(dataset.model_dump_json())
    result = invoke("--fixture", str(path))
    assert result["target"] == "single"
    assert result["data"]["policy"]["enabled_classes"] == ["OBSERVE"]
    assert invoke()["data"]["policy"]["enabled_classes"] == ["OBSERVE", "READ"]


def test_inventory_timeout_and_missing_check(tmp_path):
    path = tmp_path / "fixture.json"
    dataset = load_fixture(None)
    dataset.targets["demo"].checks.clear()
    path.write_text(dataset.model_dump_json())
    result = capabilities({}, fixture=path)
    assert all(c.state == "unknown" for c in result.data.capabilities)
    dataset.inventories["standard"].entry = "timeout"
    path.write_text(dataset.model_dump_json())
    result = invoke("--fixture", str(path), "--refresh", status=1)
    assert result["error"]["code"] == "TIMEOUT" and result["error"]["retryable"]


def test_safe_validation_errors(tmp_path):
    path = tmp_path / "canary-private.json"
    assert invoke("--fixture", str(path), status=1)["error"]["reason"] == "invalid_fixture"
    dataset = load_fixture(None).model_dump()
    dataset["password"] = "canary-secret"
    path.write_text(json.dumps(dataset))
    result = invoke("--fixture", str(path), status=1)
    assert "canary" not in json.dumps(result)
    assert result["error"]["reason"] == "invalid_fixture"
    for args in [{"target": "https://canary.example"}, {"refresh": 1}, {"passwd": "canary"}]:
        result = capabilities(args)
        assert result.error.reason == "invalid_input" and "canary" not in result.model_dump_json()


def test_newer_version_warns_and_never_upgrades_blindly(tmp_path):
    dataset = load_fixture(None)
    dataset.inventories["standard"].entry["SYNO.FileStation.List"].maximum = 99
    path = tmp_path / "newer.json"
    path.write_text(dataset.model_dump_json())
    result = invoke("--fixture", str(path), "--diagnostics")
    assert result["data"]["capabilities"][0]["apis"][0]["selected_version"] == 2
    assert any(w["code"] == "NEWER_API_VERSION_AVAILABLE" for w in result["warnings"])


def test_unknown_auth_version_never_implies_available(tmp_path):
    dataset = load_fixture(None)
    dataset.inventories["standard"].entry["SYNO.API.Auth"].maximum = 5
    path = tmp_path / "older.json"
    path.write_text(dataset.model_dump_json())
    result = invoke("--fixture", str(path))
    assert all(
        c["state"] == "unknown" and c["reason"] == "version_unsupported"
        for c in result["data"]["capabilities"]
    )
    assert "AUTH_UNAVAILABLE" in {w["code"] for w in result["warnings"]}
