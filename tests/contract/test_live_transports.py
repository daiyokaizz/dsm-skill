"""Contract and security parity tests for read-only live MCP and loopback HTTP transports."""

import asyncio
import hashlib
import json
import secrets
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from jsonschema import Draft202012Validator
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr
from typer.testing import CliRunner

from synology_dsm.actions.sandbox import Sandbox
from synology_dsm.audit import Audit
from synology_dsm.auth import credentials
from synology_dsm.config import Settings
from synology_dsm.sources.webapi.client import (
    AUTH,
    FILES,
    FS_DOWNLOAD,
    FS_INFO,
    FS_MD5,
    FS_SEARCH,
    GUESTS,
    INFO,
    UTILIZATION,
)
from synology_dsm.sources.webapi.monitor import IDENTITY, PACKAGE, SYSTEM
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app as cli_app
from synology_dsm.transports.dashboard import Dashboard
from synology_dsm.transports.http import create_app
from synology_dsm.transports.mcp import create_server
from tests.contract.test_readonly import SECRET, certificate
from tests.contract.test_transports import stable

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas" / "tools"
EXPECTED_LIVE_TOOLS = {
    "dsm.capabilities",
    "dsm.file.list",
    "dsm.file.stat",
    "dsm.file.search",
    "dsm.file.download",
    "dsm.vm.list",
    "dsm.vm.get",
    "dsm.system.overview",
    "dsm.system.resources",
    "dsm.storage.overview",
    "dsm.storage.disks",
    "dsm.network.overview",
    "dsm.health.report",
}
FULL_INVENTORY = {
    AUTH: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 7},
    FS_INFO: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FILES: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_MD5: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_SEARCH: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_DOWNLOAD: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    GUESTS: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1, "requestFormat": "JSON"},
    IDENTITY: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    SYSTEM: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 3, "requestFormat": "JSON"},
    PACKAGE: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    UTILIZATION: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1, "requestFormat": "JSON"},
}


@pytest.fixture
def combined_nas(tmp_path, monkeypatch, request):
    root = private_dir(tmp_path / "private")
    ctx, ca, _ = certificate(root, "ok")
    body = b"inline-canary-content\n"
    md5_hex = hashlib.md5(body, usedforsecurity=False).hexdigest()
    mock = SimpleNamespace(
        count=Counter(),
        calls=[],
        path=root / "config.yaml",
        state=root / "state",
        body=body,
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            fields = {
                k: v[0]
                for k, v in parse_qs(
                    self.rfile.read(int(self.headers["Content-Length"])).decode()
                ).items()
            }
            api, method = fields["api"], fields["method"]
            mock.count[(api, method)] += 1
            mock.count[method] += 1
            mock.calls.append((self.path, fields, self.headers))

            if api == INFO and method == "query":
                self._json({"success": True, "data": FULL_INVENTORY})
                return
            if api == AUTH and method == "login":
                tag = "F" if fields["account"].endswith("Files") else "O"
                self._json(
                    {
                        "success": True,
                        "data": {"sid": f"{SECRET}SID{tag}", "synotoken": f"{SECRET}TOK{tag}"},
                    }
                )
                return
            if api == AUTH and method == "logout":
                self._json({"success": True, "data": {}})
                return

            cookie = self.headers.get("Cookie", "")
            if not cookie.startswith(f"id={SECRET}SID"):
                self._json({"success": False, "error": {"code": 119}})
                return

            if api == FS_INFO and method == "get":
                self._json({"success": True, "data": {"is_manager": False}})
                return
            if api == FILES and method == "list_share":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "shares": [
                                {
                                    "name": "demo-share",
                                    "path": "/demo-share",
                                    "isdir": True,
                                    "additional": {
                                        "real_path": "/volume1/demo-share",
                                        "perm": {
                                            "share_right": "RO",
                                            "acl": {"read": True, "write": False},
                                        },
                                    },
                                }
                            ],
                            "total": 1,
                        },
                    }
                )
                return
            if api == FILES and method == "list":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "files": [
                                {
                                    "path": "/demo-share/note.txt",
                                    "name": "note.txt",
                                    "isdir": False,
                                    "additional": {
                                        "real_path": "/volume1/demo-share/note.txt",
                                        "size": len(body),
                                        "time": {"mtime": 1760000100},
                                    },
                                }
                            ],
                            "total": 1,
                            "offset": 0,
                        },
                    }
                )
                return
            if api == FILES and method == "getinfo":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "files": [
                                {
                                    "path": "/demo-share/note.txt",
                                    "name": "note.txt",
                                    "isdir": False,
                                    "additional": {
                                        "real_path": "/volume1/demo-share/note.txt",
                                        "size": len(body),
                                        "time": {"mtime": 1760000100},
                                    },
                                }
                            ]
                        },
                    }
                )
                return
            if api == FS_MD5 and method == "start":
                self._json({"success": True, "data": {"taskid": "md5-1"}})
                return
            if api == FS_MD5 and method == "status":
                self._json({"success": True, "data": {"finished": True, "md5": md5_hex}})
                return
            if api == FS_DOWNLOAD and method == "download":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if api == GUESTS and method == "list":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "guests": [
                                {
                                    "guest_id": "vm-01",
                                    "guest_name": "app-vm",
                                    "status": "running",
                                    "autorun": 2,
                                    "vcpu_num": 2,
                                    "vram_size": 2048,
                                }
                            ]
                        },
                    }
                )
                return
            if api == IDENTITY and method == "getinfo":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "model": "DemoNAS",
                            "version": "12345",
                            "version_string": "DSM 7.2.0-12345 Update 2",
                            "uptime": 86400,
                            "temperature": 38,
                            "temperature_warn": False,
                        },
                    }
                )
                return
            if api == SYSTEM and method == "info":
                kind = json.loads(fields["type"]) if "type" in fields else None
                if kind == "storage_v2":
                    self._json(
                        {
                            "success": True,
                            "data": {
                                "hdd_info": [
                                    {
                                        "diskno": "Drive 1",
                                        "model": "WDC WD40",
                                        "diskType": "HDD",
                                        "temp": 34,
                                        "status": "normal",
                                        "smart_status": "normal",
                                        "size_total": "4000787030016",
                                    }
                                ],
                                "vol_info": [
                                    {
                                        "name": "volume_1",
                                        "status": "normal",
                                        "total_size": "3800000000000",
                                        "used_size": "1000000000000",
                                    }
                                ],
                            },
                        }
                    )
                elif kind == "network":
                    self._json(
                        {
                            "success": True,
                            "data": {
                                "hostname": "nas-lab",
                                "gateway": "192.0.2.1",
                                "dns": "192.0.2.53",
                                "nif": [
                                    {
                                        "id": "eth0",
                                        "type": "lan",
                                        "status": "connected",
                                        "addr": "192.0.2.10",
                                        "mask": "255.255.255.0",
                                        "mac": "02:00:00:00:00:01",
                                        "mtu": 1500,
                                        "speed": 1000,
                                        "duplex": "full",
                                    }
                                ],
                            },
                        }
                    )
                else:
                    self._json(
                        {
                            "success": True,
                            "data": {
                                "model": "DemoNAS",
                                "firmware_ver": "DSM 7.2.0-12345 Update 2",
                                "cpu_cores": "4",
                                "cpu_clock_speed": 2000,
                                "cpu_family": "Intel",
                                "cpu_series": "J4125",
                                "ram_size": 4096,
                                "sys_temp": 38,
                                "time_zone": "Asia/Shanghai",
                                "up_time": "86400",
                            },
                        }
                    )
                return
            if api == PACKAGE and method == "list":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "packages": [
                                {
                                    "id": "ContainerManager",
                                    "name": "Container Manager",
                                    "version": "24.0.2-1543",
                                    "additional": {},
                                }
                            ],
                            "total": 1,
                        },
                    }
                )
                return
            if api == UTILIZATION and method == "get":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "cpu": {
                                "user_load": 5,
                                "system_load": 3,
                                "other_load": 1,
                                "1min_load": 25,
                                "5min_load": 20,
                                "15min_load": 15,
                            },
                            "memory": {
                                "total_real": 4194304,
                                "avail_real": 2097152,
                                "cached": 1048576,
                                "buffer": 131072,
                                "real_usage": 30,
                                "total_swap": 2097152,
                                "avail_swap": 2097152,
                            },
                            "disk": {
                                "disk": [
                                    {
                                        "device": "sata1",
                                        "read_byte": 1024,
                                        "write_byte": 512,
                                        "utilization": 2,
                                    }
                                ]
                            },
                            "network": [
                                {"device": "eth0", "rx": 2048, "tx": 4096},
                                {"device": "total", "rx": 2048, "tx": 4096},
                            ],
                        },
                    }
                )
                return
            self._json({"success": False, "error": {"code": 103}})

        def _json(self, obj):
            raw = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()

    cfg = {
        "environment": "production",
        "state_dir": str(mock.state),
        "default_target": "home",
        "targets": {
            "home": {
                "endpoint": f"https://127.0.0.1:{server.server_port}",
                "tls": {"ca_file": ca},
                "file_policy": {"read_roots": ["/demo-share"]},
                "credentials": {
                    "files": {"ref": "kr-files", "account": SECRET + "Files", "source": "keyring"},
                    "observe": {
                        "ref": "kr-observe",
                        "account": SECRET + "Observe",
                        "source": "keyring",
                    },
                },
            }
        },
    }
    use_encrypted = getattr(request, "param", None) == "encrypted"
    if use_encrypted:
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        for item in cfg["targets"]["home"]["credentials"].values():
            item["source"] = "encrypted"
    mock.path.write_text(json.dumps(cfg))
    mock.path.chmod(0o600)

    def fake_keyring(cred, kind):
        if kind != "password":
            return None
        return SecretStr(SECRET + ("FilesPw" if cred.ref == "kr-files" else "ObservePw"))

    if use_encrypted:
        monkeypatch.setattr(credentials, "secret_backend", lambda: pytest.fail("unexpected keyring"))
        conn = Settings.load(mock.path).targets["home"]
        for role, cred in conn.credentials.items():
            credentials.change(cred, ("home", conn.endpoint, role), fake_keyring(cred, "password"))
    else:
        monkeypatch.setattr(credentials, "read", fake_keyring)
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _validate_schema(name: str, result: dict):
    schema = json.loads((SCHEMAS / f"{name}.output.json").read_text())
    Draft202012Validator(schema).validate(result)


@pytest.mark.parametrize("combined_nas", ["keyring", "encrypted"], indirect=True)
def test_live_mcp_and_http_parity_and_security(combined_nas):
    token = secrets.token_urlsafe(32)
    auth = {"Authorization": "Bearer " + token}
    http_app = create_app(token, config=combined_nas.path)

    async def exercise():
        # 1. MCP in-memory server/client: verify 13 read-only tools, annotations, and execution.
        mcp_server = create_server(config=combined_nas.path)
        async with create_connected_server_and_client_session(mcp_server) as session:
            listed = await session.list_tools()
            names = {tool.name for tool in listed.tools}
            assert names == EXPECTED_LIVE_TOOLS
            for tool in listed.tools:
                assert tool.annotations.readOnlyHint is True
                assert tool.annotations.destructiveHint is False
                assert tool.annotations.openWorldHint is False

            # Local file export must be rejected BEFORE any NAS login.
            logins_before = combined_nas.count["login"]
            denied = await session.call_tool(
                "dsm.file.download",
                {
                    "path": "/demo-share/note.txt",
                    "destination": {"kind": "local", "local_path": "evil.txt"},
                },
            )
            assert denied.isError is True
            assert denied.structuredContent["error"]["code"] == "POLICY_DENIED"
            assert denied.structuredContent["error"]["reason"] == "outside_local_roots"
            assert combined_nas.count["login"] == logins_before

            # Unknown/write tool rejected cleanly.
            unknown = await session.call_tool("dsm.file.delete", {"paths": ["/demo-share/note.txt"]})
            assert unknown.isError is True

            mcp_results = {}
            cases = {
                "dsm.capabilities": {},
                "dsm.file.list": {"path": "/demo-share"},
                "dsm.file.download": {
                    "path": "/demo-share/note.txt",
                    "destination": {"kind": "inline", "encoding": "text"},
                },
                "dsm.vm.list": {},
                "dsm.system.overview": {},
                "dsm.system.resources": {},
                "dsm.storage.overview": {},
                "dsm.storage.disks": {},
                "dsm.network.overview": {},
                "dsm.health.report": {},
            }
            for name, args in cases.items():
                reply = await session.call_tool(name, args)
                assert reply.isError is False, (name, reply)
                doc = reply.structuredContent
                _validate_schema(name, doc)
                assert SECRET not in json.dumps(doc)
                assert "SYNO." not in json.dumps(doc)
                mcp_results[name] = doc

        # 2. HTTP REST + OpenAPI + Streamable HTTP /mcp over ASGI transport.
        async with http_app.router.lifespan_context(http_app):
            transport = httpx.ASGITransport(app=http_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765"
            ) as client:
                assert (await client.get("/v1/openapi.json")).status_code == 401
                assert (await client.post("/mcp", json={})).status_code == 401
                assert (
                    await client.get(
                        "/v1/openapi.json", headers={**auth, "Origin": "https://evil.invalid"}
                    )
                ).status_code == 403

                spec = (await client.get("/v1/openapi.json", headers=auth)).json()
                assert spec["info"]["title"] == "DSM Skill · Read-only NAS"
                assert set(spec["paths"]) == {f"/v1/tools/{name}" for name in EXPECTED_LIVE_TOOLS}
                assert not any(p.startswith("/v1/admin/") for p in spec["paths"])

                # Unknown fields must be rejected without echoing input values; >512 KiB -> 413.
                bad_arg = await client.post(
                    "/v1/tools/dsm.capabilities", headers=auth, json={"password": "private-canary"}
                )
                assert bad_arg.status_code == 400 and "private-canary" not in bad_arg.text
                assert (
                    await client.post("/v1/tools/dsm.file.list", headers=auth, content=b"x" * 524289)
                ).status_code == 413

                # Local export denied over HTTP with 403 and zero new logins.
                logins_before = combined_nas.count["login"]
                bad_dl = await client.post(
                    "/v1/tools/dsm.file.download",
                    headers=auth,
                    json={
                        "path": "/demo-share/note.txt",
                        "destination": {"kind": "local", "local_path": "evil.txt"},
                    },
                )
                assert bad_dl.status_code == 403
                assert bad_dl.json()["error"]["reason"] == "outside_local_roots"
                assert combined_nas.count["login"] == logins_before

                for name, args in cases.items():
                    logins_before = combined_nas.count["login"]
                    resp = await client.post(f"/v1/tools/{name}", headers=auth, json=args)
                    assert resp.status_code == 200, (name, resp.text)
                    doc = resp.json()
                    _validate_schema(name, doc)
                    if name == "dsm.capabilities":
                        assert doc["cache"]["hit"] is True
                        assert combined_nas.count["login"] == logins_before
                        assert doc["data"]["target"]["model"] == "DemoNAS"
                        assert len(doc["data"]["capabilities"]) == 7
                        doc = {**doc, "cache": None}
                    assert stable(doc) == stable(mcp_results[name]), name

                # Streamable HTTP /mcp initialize + tools/list works with Bearer auth.
                mcp_headers = {
                    **auth,
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                init = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"},
                        },
                    },
                )
                assert init.status_code == 200, init.text
                listed_http = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                assert listed_http.status_code == 200, listed_http.text
                http_tool_names = {t["name"] for t in listed_http.json()["result"]["tools"]}
                assert http_tool_names == EXPECTED_LIVE_TOOLS

        return mcp_results

    mcp_results = asyncio.run(exercise())

    # 3. CLI parity check on representative tools.
    runner = CliRunner()
    cli_sys = runner.invoke(cli_app, ["system", "overview", "--config", str(combined_nas.path)])
    assert cli_sys.exit_code == 0, cli_sys.output
    assert stable(json.loads(cli_sys.stdout)) == stable(mcp_results["dsm.system.overview"])

    cli_file = runner.invoke(
        cli_app, ["file", "list", "--path", "/demo-share", "--config", str(combined_nas.path)]
    )
    assert cli_file.exit_code == 0, cli_file.output
    assert stable(json.loads(cli_file.stdout)) == stable(mcp_results["dsm.file.list"])

    # 4. All sessions closed cleanly, audit chain verified, zero secrets or file contents logged.
    assert combined_nas.count["login"] == combined_nas.count["logout"] > 0
    assert Audit(combined_nas.state, "home", "").verify() > 0
    audit_text = "".join(p.read_text() for p in (combined_nas.state / "audit").glob("*.jsonl"))
    assert SECRET not in audit_text
    assert "inline-canary-content" not in audit_text
    assert all("?" not in path for path, _, _ in combined_nas.calls)


@pytest.mark.parametrize("combined_nas", ["encrypted"], indirect=True)
def test_encrypted_dashboard(combined_nas):
    dashboard = Dashboard(combined_nas.path)
    snapshot = dashboard.snapshot()
    assert snapshot and SECRET not in json.dumps(snapshot)


def test_live_transport_guards_and_tampered_audit_blocks_startup(combined_nas, tmp_path):
    token = secrets.token_urlsafe(32)
    admin = secrets.token_urlsafe(32)
    sim = Sandbox(tmp_path / "sim")

    # Reject combining sandbox with live config, or enabling admin token in live mode.
    with pytest.raises(ValueError):
        create_server(sim, config=combined_nas.path)
    with pytest.raises(ValueError):
        create_app(token, sandbox=sim, config=combined_nas.path)
    with pytest.raises(ValueError):
        create_app(token, admin_token=admin, config=combined_nas.path)

    runner = CliRunner()
    assert (
        runner.invoke(
            cli_app, ["--sandbox", str(tmp_path / "sim2"), "mcp", "--config", str(combined_nas.path)]
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            cli_app,
            ["serve", "--config", str(combined_nas.path)],
            env={"DSM_SKILL_HTTP_TOKEN": token, "DSM_SKILL_ADMIN_TOKEN": admin},
        ).exit_code
        != 0
    )

    # Create a valid audit record, then tamper with it; startup must fail closed.
    audit = Audit(private_dir(combined_nas.state), "home", "01J00000000000000000000000")
    audit.event("dsm.capabilities", "OK", "files")
    log_file = next((combined_nas.state / "audit").glob("audit-*.jsonl"))
    log_file.write_text(log_file.read_text().replace('"OK"', '"FAILED"'))

    with pytest.raises(ValueError):
        create_server(config=combined_nas.path)
    with pytest.raises(ValueError):
        create_app(token, config=combined_nas.path)
    assert runner.invoke(cli_app, ["mcp", "--config", str(combined_nas.path)]).exit_code == 1
