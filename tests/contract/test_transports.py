"""Exercise the wheel entry points with the official MCP client and real loopback HTTP."""

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from typer.testing import CliRunner

from synology_dsm.core.registry import REGISTRY
from synology_dsm.transports.cli import app

EXE = Path(sys.executable).with_name("dsm.exe" if os.name == "nt" else "dsm")
CASES = {
    "dsm.capabilities": ({}, ["capabilities"]),
    "dsm.file.list": ({"path": "/AI"}, ["file", "list", "--path", "/AI"]),
    "dsm.file.stat": ({"paths": ["/AI/README.txt"]}, ["file", "stat", "/AI/README.txt"]),
    "dsm.file.search": (
        {"root": "/AI", "modified_after": "2020-01-01T00:00:00Z"},
        ["file", "search", "/AI", "--modified-after", "2020-01-01T00:00:00Z"],
    ),
    "dsm.file.download": (
        {"path": "/AI/README.txt", "destination": {"kind": "inline"}},
        ["file", "download", "/AI/README.txt"],
    ),
    "dsm.vm.list": ({}, ["vm", "list"]),
    "dsm.vm.get": ({"vm_id": "vm-101"}, ["vm", "get", "vm-101"]),
    "dsm.health.report": ({"target": "stopped"}, ["health", "report", "--target", "stopped"]),
}


def stable(obj):
    if isinstance(obj, dict):
        return {
            k: stable(v)
            for k, v in obj.items()
            if k
            not in {
                "duration_ms",
                "throughput_bytes_per_s",
                "request_id",
                "generated_at",
                "checked_at",
                "observed_at",
                "discovered_at",
            }
        }
    if isinstance(obj, list):
        return [stable(v) for v in obj]
    return obj


def validate(name, result):
    assert (
        result["ok"]
        and result["tool"] == name
        and result["warnings"][0]["code"] == "SYNTHETIC_DATA"
    )
    schema = REGISTRY[name].output_model.model_json_schema(mode="serialization")
    Draft202012Validator(schema).validate(result)
    assert stable(result) == stable(REGISTRY[name].run(CASES[name][0]).model_dump(mode="json"))


@contextmanager
def loopback(*args, admin_token=None):
    token = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [EXE, *args, "serve", "--port", str(port)],
        env={
            **os.environ,
            "DSM_SKILL_HTTP_TOKEN": token,
            "DSM_SKILL_ADMIN_TOKEN": admin_token or "",
        },
    )
    try:
        for _ in range(150):
            if proc.poll() is not None:
                pytest.fail("server failed to start")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("startup timeout")
        yield url, {"Authorization": "Bearer " + token}
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.fixture(scope="module")
def service():
    with loopback() as config:
        yield config


def test_http_and_cli(service):
    url, auth = service
    with httpx.Client(base_url=url, trust_env=False, timeout=5) as client:
        for endpoint in ("/v1/openapi.json", "/mcp", "/v1/tools/dsm.capabilities"):
            assert client.get(endpoint).status_code == 401
        assert (
            client.get(
                "/v1/openapi.json", headers={**auth, "Origin": "https://untrusted.invalid"}
            ).status_code
            == 403
        )
        assert (
            client.get("/v1/openapi.json", headers={"Authorization": "Bearer wrong"}).status_code
            == 401
        )
        client.headers.update(auth)
        schema = client.get("/v1/openapi.json").json()
        assert set(schema["paths"]) == {"/v1/tools/" + name for name in CASES}
        for name, (payload, cmd) in CASES.items():
            response = client.post("/v1/tools/" + name, json=payload)
            assert response.status_code == 200, response.text
            validate(name, response.json())
            cli = CliRunner().invoke(app, cmd)
            assert cli.exit_code == 0, (cmd, cli.exception, cli.output)
            validate(name, json.loads(cli.stdout))
        assert client.post("/v1/tools/dsm.file.delete", json={}).status_code == 404
        for field in ("config", "fixture", "endpoint", "password", "local_root"):
            bad = client.post("/v1/tools/dsm.capabilities", json={field: "private-canary"})
            assert bad.status_code == 400 and "private-canary" not in bad.text
        assert client.post("/v1/tools/dsm.file.list", json={"path": "/AI2"}).status_code == 403
        assert client.post("/v1/tools/dsm.file.list", content=b"x" * 524289).status_code == 413


async def check_session(streams):
    async with ClientSession(*streams[:2]) as client:
        await client.initialize()
        tools = (await client.list_tools()).tools
        assert {t.name for t in tools} == set(CASES) == set(REGISTRY)
        for tool in tools:
            assert tool.annotations.readOnlyHint
            result = await client.call_tool(tool.name, CASES[tool.name][0])
            assert not result.isError, result
            validate(tool.name, result.structuredContent)
        bad = await client.call_tool("dsm.capabilities", {"config": "private-canary"})
        assert bad.isError and "private-canary" not in str(bad)
        assert (await client.call_tool("dsm.vm.action", {})).isError


def test_mcp_stdio():
    async def main():
        async with (
            asyncio.timeout(30),
            stdio_client(StdioServerParameters(command=str(EXE), args=["mcp"])) as streams,
        ):
            await check_session(streams)

    asyncio.run(main())


def test_mcp_streamable(service):
    url, auth = service

    async def main():
        async with (
            asyncio.timeout(30),
            httpx.AsyncClient(headers=auth, trust_env=False) as client,
            streamable_http_client(url + "/mcp", http_client=client) as streams,
        ):
            await check_session(streams)

    asyncio.run(main())


def test_sandbox_cli(tmp_path):
    runner = CliRunner()
    prefix = ["--sandbox", str(tmp_path / "simulation")]
    assert runner.invoke(app, ["file", "mkdir", "/home/one"]).exit_code != 0
    assert runner.invoke(app, [*prefix, "capabilities", "--config", "invalid"]).exit_code != 0
    assert (
        runner.invoke(app, [*prefix, "grants", "set", "/backup", "write"], input="y\n").exit_code
        != 0
    )
    result = runner.invoke(app, [*prefix, "file", "upload", "/home", "one"], input="test")
    assert result.exit_code == 0, result.output
    action = runner.invoke(app, [*prefix, "file", "delete", "/home/one"])
    key = json.loads(action.output)["error"]["details"]["action"]["action_id"]
    assert runner.invoke(app, [*prefix, "actions", "approve", key], input="y\n").exit_code != 0
    assert "not_approved" in runner.invoke(app, [*prefix, "actions", "execute", key]).output
    assert runner.invoke(app, [*prefix, "audit", "verify"]).exit_code == 0


def test_sandbox_http_and_mcp(tmp_path):
    token = secrets.token_urlsafe(32)
    admin = {"Authorization": "Bearer " + token}
    with loopback("--sandbox", str(tmp_path / "box"), admin_token=token) as (url, auth):
        with httpx.Client(base_url=url, headers=auth, trust_env=False) as client:
            tools = "/v1/tools/dsm."
            assert client.post(tools + "file.mkdir", json={"path": "/home/ex"}).status_code == 200
            assert client.post(tools + "file.list", json={"path": "/AI"}).status_code == 403
            assert (
                client.post(
                    tools + "file.delete", json={"paths": ["/home/ex"], "approve": True}
                ).status_code
                == 400
            )
            resp = client.post(tools + "file.delete", json={"paths": ["/home/ex"]})
            assert resp.status_code == 409
            key = resp.json()["error"]["details"]["action"]["action_id"]
            path = "/v1/admin/actions/" + key
            assert client.post(path + "/approve").status_code == 401
            assert client.get(path, headers=admin).json()["state"] == "pending"
            assert client.post(path + "/approve", headers=admin).json()["state"] == "approved"
            assert (
                client.post(
                    tools + "action.execute", headers=admin, json={"action_id": key}
                ).status_code
                == 401
            )
            assert client.post(tools + "action.execute", json={"action_id": key}).status_code == 200
            assert client.post(tools + "action.execute", json={"action_id": key}).status_code == 409

        async def main():
            async with (
                asyncio.timeout(30),
                httpx.AsyncClient(headers=auth, trust_env=False) as http,
                streamable_http_client(url + "/mcp", http_client=http) as streams,
                ClientSession(*streams[:2]) as first,
                streamable_http_client(url + "/mcp", http_client=http) as other,
                ClientSession(*other[:2]) as second,
            ):
                await first.initialize()
                await second.initialize()
                names = {t.name for t in (await first.list_tools()).tools}
                assert len(names) == 17 and "dsm.action.approve" not in names
                made = await first.call_tool("dsm.file.mkdir", {"path": "/home/mcp"})
                assert not made.isError, made
                delete = await first.call_tool("dsm.file.delete", {"paths": ["/home/mcp"]})
                assert delete.isError
                key = delete.structuredContent["error"]["details"]["action"]["action_id"]
                approved = await http.post(
                    url + "/v1/admin/actions/" + key + "/approve", headers=admin
                )
                assert approved.status_code == 200
                args = {"action_id": key}
                wrong = await second.call_tool("dsm.action.execute", args)
                assert wrong.structuredContent["error"]["reason"] == "caller_mismatch"
                done = await first.call_tool("dsm.action.execute", args)
                assert not done.isError, done

        asyncio.run(main())


def test_freeze_shared_with_running_http(tmp_path):
    runner = CliRunner()
    prefix = ["--sandbox", str(tmp_path / "live-sim")]
    token = secrets.token_urlsafe(32)
    with (
        loopback(*prefix, admin_token=token) as (url, auth),
        httpx.Client(base_url=url, headers=auth, trust_env=False) as client,
    ):
        call = "/v1/tools/dsm."
        assert client.post(call + "file.mkdir", json={"path": "/home/a"}).status_code == 200
        assert runner.invoke(app, [*prefix, "safety", "freeze"]).exit_code == 0
        assert (
            client.post(call + "file.mkdir", json={"path": "/home/b"}).json()["error"]["reason"]
            == "writes_frozen"
        )
        assert client.post(call + "file.list", json={"path": "/home"}).json()["data"]["total"] == 1
        assert client.post(call + "safety.resume", json={}).status_code == 404
        assert runner.invoke(app, [*prefix, "safety", "resume"], input="y\n").exit_code != 0
        assert runner.invoke(app, [*prefix, "trash", "restore", "bad"], input="y\n").exit_code != 0
        result = runner.invoke(app, [*prefix, "audit", "independent", "--events"])
        assert result.exit_code == 0, result.output
        report = json.loads(result.stdout)
        assert any(e["event"] == "freeze" for e in report["events"])
        assert token not in result.stdout
        assert (
            runner.invoke(
                app, [*prefix, "audit", "independent", "--expected-head", "wrong"]
            ).exit_code
            == 1
        )
