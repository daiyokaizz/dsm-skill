"""Generated stdio configurations must work without an actual NAS or a password."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from typer.testing import CliRunner

from synology_dsm.auth import credentials
from synology_dsm.transports import cli
from synology_dsm.transports.cli import app
from tests.contract.test_live_transports import EXPECTED_LIVE_TOOLS


@pytest.fixture
def local_yaml(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(credentials, "secret_backend", lambda: pytest.fail("credential access"))
    monkeypatch.setenv("DSM_SKILL_HTTP_TOKEN", "hidden-test-marker")
    path = tmp_path / "资料 $name (draft).yaml"
    path.write_text(
        json.dumps(
            {
                "state_dir": str(tmp_path / "state"),
                "targets": {
                    "test": {
                        "endpoint": "https://offline.invalid:5001",
                        "credentials": {
                            "observe": {"account": "hidden-test-marker", "ref": "private-reference"}
                        },
                    }
                },
            }
        )
    )
    path.chmod(0o600)
    return path


def test_generated_config_starts_readonly_stdio(local_yaml):
    result = CliRunner().invoke(app, ["mcp-config", "--config", local_yaml.name])
    assert result.exit_code == 0 and not result.stderr
    assert all(
        x not in result.stdout
        for x in ("hidden-test-marker", "private-reference", "offline.invalid")
    )
    assert not Path("state").exists()
    server = json.loads(result.stdout)["mcpServers"]["synology-dsm"]
    assert set(server) == {"command", "args"}
    assert Path(server["command"]).is_absolute()
    assert server["args"] == ["mcp", "--config", str(local_yaml)]

    async def verify():
        async with (
            asyncio.timeout(20),
            stdio_client(StdioServerParameters(**server)) as streams,
            ClientSession(*streams) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert {tool.name for tool in tools} == EXPECTED_LIVE_TOOLS
            assert all(tool.annotations.readOnlyHint for tool in tools)

    asyncio.run(verify())


@pytest.mark.parametrize("scenario", ["missing", "invalid", "sandbox", "omitted"])
def test_generation_fails_closed(local_yaml, scenario):
    args = ["mcp-config", "--config", str(local_yaml)]
    if scenario == "missing":
        local_yaml.unlink()
    elif scenario == "invalid":
        local_yaml.write_text("hidden-test-marker: invalid")
    elif scenario == "sandbox":
        args = ["--sandbox", "sandbox", *args]
    else:
        args = ["mcp-config"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code != 0
    assert "hidden-test-marker" not in result.output and "mcpServers" not in result.output
    assert not Path("state").exists() and not Path("sandbox").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and filenames")
def test_escaped_path_and_untrusted_files(local_yaml, monkeypatch):
    path = local_yaml.rename('a "quoted"\nconfig.yaml').absolute()
    args = ["mcp-config", "--config", str(path)]
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert json.loads(result.stdout)["mcpServers"]["synology-dsm"]["args"][-1] == str(path)
    path.chmod(0o644)
    assert runner.invoke(app, args).exit_code == 1
    path.chmod(0o600)
    link = path.with_name("linked.yaml")
    link.symlink_to(path)
    assert runner.invoke(app, [*args[:-1], str(link)]).exit_code == 1
    monkeypatch.setattr(cli, "sys", SimpleNamespace(executable=str(path.with_name("python"))))
    launcher = path.with_name("dsm")
    launcher.touch()
    launcher.chmod(0o777)
    assert runner.invoke(app, args).exit_code == 1
    launcher.unlink()
    launcher.symlink_to(path)
    assert runner.invoke(app, args).exit_code == 1
