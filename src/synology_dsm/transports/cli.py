import json
import os
import sqlite3
import sys
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated

import typer

from synology_dsm.actions.sandbox import Sandbox
from synology_dsm.actions.store import Caller
from synology_dsm.core.registry import REGISTRY
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.transports.credential_cli import credential_app, setup

app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)


active: ContextVar[Sandbox | None] = ContextVar("sandbox", default=None)


def _has_tty() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def box():
    if active.get() is None:
        raise typer.BadParameter(
            "Use --sandbox DIR before the command. Only simulated changes are supported."
        )
    return active.get()


def catalog():
    return box().catalog(Caller.cli()) if active.get() else REGISTRY


@app.callback()
def main(
    ctx: typer.Context,
    sandbox: Annotated[
        Path | None,
        typer.Option(help="Private directory for simulated writes. Never a DSM endpoint."),
    ] = None,
    operate: Annotated[
        bool,
        typer.Option("--operate", help="Enable simulated VM/container requests with approval."),
    ] = False,
):
    """DSM Skill. Explicitly select --sandbox DIR for persistent simulation."""
    if operate and not sandbox:
        raise typer.BadParameter("--operate requires --sandbox DIR.")
    if sandbox and ctx.invoked_subcommand in {"mcp-config", "doctor"}:
        raise typer.BadParameter("MCP configuration is unavailable in the simulator.")
    token = active.set(Sandbox(sandbox, operate) if sandbox else None)
    ctx.call_on_close(lambda: active.reset(token))
    if sandbox and ctx.invoked_subcommand in {"auth", "setup", "credential"}:
        raise typer.BadParameter("DSM authentication is unavailable in the simulator.")


@app.command()
def capabilities(
    target: Annotated[
        str | None,
        typer.Option(help="Target ID. Defaults to demo for bundled scenarios."),
    ] = None,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    fixture: Annotated[
        Path | None, typer.Option(help="Local synthetic dataset JSON. No URLs or credentials.")
    ] = None,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Re-read the selected source (always done in P1B).")
    ] = False,
    diagnostics: Annotated[
        bool,
        typer.Option("--diagnostics", help="Include API names, formats and negotiated versions."),
    ] = False,
):
    """Show capability JSON from synthetic scenarios or a configured DSM."""
    if active.get() and (config or fixture):
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    result = catalog()["dsm.capabilities"].run(
        {"target": target, "refresh": refresh},
        fixture=fixture,
        config=config,
        diagnostics=diagnostics,
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


auth_app = typer.Typer(no_args_is_help=True)
audit_app = typer.Typer(no_args_is_help=True)
app.command()(setup)
app.add_typer(credential_app, name="credential")
app.add_typer(auth_app, name="auth")
app.add_typer(audit_app, name="audit")


def operator(config, target, profile, action):
    import sys
    from getpass import getpass

    from pydantic import SecretStr
    from ulid import ULID

    from synology_dsm.audit import Audit
    from synology_dsm.auth.session import Session
    from synology_dsm.config import Settings
    from synology_dsm.sources.webapi.client import AUTH, Client
    from synology_dsm.sources.webapi.errors import Failure
    from synology_dsm.state import private_dir

    try:
        settings = Settings.load(config)
        state = private_dir(Path(settings.state_dir).expanduser())
        if action == "verify":
            count = Audit(state, "", "").verify()
            typer.echo(f"Verified {count} audit records.")
            return
        connection = settings.targets[target]
        if profile not in connection.credentials:
            raise ValueError
        audit = Audit(state, target, str(ULID()))
        client = Client(connection) if action == "enroll" else None
        session = Session(client, connection, target, profile, state, audit)
        if action == "reset":
            session.reset()
        else:
            if (
                not sys.stdin.isatty()
                or connection.credentials[profile].source != "keyring"
                or connection.tls.insecure_skip_verify
            ):
                raise Failure("POLICY_DENIED", "secure_tty_keyring_required")
            auth = client.inventory().apis[AUTH]
            try:
                session.acquire(auth, otp=SecretStr(getpass("One-time code: ")))
            finally:
                session.close()
        typer.echo("Done." if not audit.failed else "Done. Audit unavailable.")
    except Failure as exc:
        typer.echo(exc.error.code, err=True)
        raise typer.Exit(1) from None
    except (ValueError, KeyError, OSError, EOFError):
        typer.echo(
            "Operator command failed. Check configuration, state and audit integrity.", err=True
        )
        raise typer.Exit(1) from None


@auth_app.command()
def reset(
    config: Annotated[Path, typer.Option()],
    target: Annotated[str, typer.Option()],
    profile: Annotated[str, typer.Option()],
):
    """Reset the local login breaker after correcting credentials. No network access."""
    operator(config, target, profile, "reset")


@auth_app.command()
def enroll(
    config: Annotated[Path, typer.Option()],
    target: Annotated[str, typer.Option()],
    profile: Annotated[str, typer.Option()],
):
    """Enroll a trusted device via an interactive terminal and OS keyring."""
    operator(config, target, profile, "enroll")


@audit_app.command()
def verify(config: Annotated[Path | None, typer.Option()] = None):
    """Check the local audit hash chain without contacting DSM."""
    if active.get() and config is None:
        admin("verify")
    elif config and not active.get():
        operator(config, None, None, "verify")
    else:
        raise typer.BadParameter("Choose a sandbox or --config.")


file_app = typer.Typer(no_args_is_help=True)
vm_app = typer.Typer(no_args_is_help=True)
health_app = typer.Typer(no_args_is_help=True)
app.add_typer(file_app, name="file", help="Synthetic File Station reads.")
app.add_typer(vm_app, name="vm", help="Synthetic virtual machines.")
app.add_typer(health_app, name="health", help="Health reports. Use --config for live observations.")


def emit(name, arguments, *, config: Path | None = None, diagnostics: bool = False, **options):
    if config is not None:
        if active.get():
            raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
        from synology_dsm.core import live_reads, live_writes

        runner = live_writes.run if name in live_writes.SPECS else live_reads.run
        result = runner(
            name,
            {k: v for k, v in arguments.items() if v is not None},
            config=config,
            diagnostics=diagnostics,
            **options,
        )
    else:
        tools = catalog()
        if name not in tools:
            box()
        result = tools[name].run({k: v for k, v in arguments.items() if v is not None}, **options)
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


@file_app.command("list")
def file_list(
    path: str | None = None,
    target: str | None = None,
    offset: int = 0,
    limit: int = 200,
    pattern: str | None = None,
    type: str = "all",
    sort_by: str = "name",
    sort_dir: str = "asc",
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """List shares or one directory."""
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.list", args, config=config, diagnostics=diagnostics)


@file_app.command("stat")
def file_stat(
    paths: list[str],
    target: str | None = None,
    checksum: str | None = None,
    dir_size: bool = False,
    timeout_s: int = 60,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """Read metadata for one or more paths."""
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.stat", args, config=config, diagnostics=diagnostics)


@file_app.command("search")
def file_search(
    root: str,
    target: str | None = None,
    name_pattern: str | None = None,
    extension: str | None = None,
    type: str = "all",
    size_min_bytes: int | None = None,
    size_max_bytes: int | None = None,
    modified_after: str | None = None,
    modified_before: str | None = None,
    recursive: bool = True,
    limit: int = 200,
    timeout_s: int = 30,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """Find matching files and directories."""
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.search", args, config=config, diagnostics=diagnostics)


@file_app.command("download")
def file_download(
    path: str,
    target: str | None = None,
    encoding: str = "text",
    max_bytes: int = 65536,
    verify: str = "md5",
    local_root: Path | None = None,
    local_path: str | None = None,
    conflict_policy: str = "fail",
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """Read inline or export to one new filename in an explicitly chosen directory."""
    if (local_root is None) != (local_path is None):
        raise typer.BadParameter("Provide both --local-root and --local-path for a local export.")
    dest = (
        {"kind": "local", "local_path": local_path, "conflict_policy": conflict_policy}
        if local_root is not None
        else {"kind": "inline", "encoding": encoding, "max_bytes": max_bytes}
    )
    emit(
        "dsm.file.download",
        {"path": path, "target": target, "destination": dest, "verify": verify},
        config=config,
        diagnostics=diagnostics,
        local_root=local_root,
    )


@vm_app.command("list")
def vm_list(
    target: str | None = None,
    include_usage: bool = True,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """List simulated or configured VMs."""
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.vm.list", args, config=config, diagnostics=diagnostics)


@vm_app.command("get")
def vm_get(
    vm_id: str,
    target: str | None = None,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for read-only HTTPS.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """Read details by ID."""
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.vm.get", args, config=config, diagnostics=diagnostics)


system_app = typer.Typer(no_args_is_help=True)
storage_app = typer.Typer(no_args_is_help=True)
network_app = typer.Typer(no_args_is_help=True)
app.add_typer(system_app, name="system", help="Read DSM system information.")
app.add_typer(storage_app, name="storage", help="Read volume and disk summaries.")
app.add_typer(network_app, name="network", help="Read interface status and traffic.")


@system_app.command("overview")
def system_overview(
    config: Annotated[Path, typer.Option()], target: str | None = None, diagnostics: bool = False
):
    emit("dsm.system.overview", {"target": target}, config=config, diagnostics=diagnostics)


@system_app.command("resources")
def system_resources(
    config: Annotated[Path, typer.Option()], target: str | None = None, diagnostics: bool = False
):
    emit("dsm.system.resources", {"target": target}, config=config, diagnostics=diagnostics)


@system_app.command("events")
def system_events(
    target: str | None = None,
    since: str | None = None,
    limit: int = 50,
    min_level: str = "warning",
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML (fail-closed until verified).")
    ] = None,
):
    """Read synthetic system events (configured live mode fails closed until verified)."""
    from datetime import datetime

    from synology_dsm.core import extras

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    args = {"target": target, "limit": limit, "min_level": min_level}
    if since is not None:
        try:
            args["since"] = datetime.fromisoformat(since)
        except ValueError:
            raise typer.BadParameter("Invalid ISO datetime for --since.") from None
    result = extras.run(
        "dsm.system.events", {k: v for k, v in args.items() if v is not None}, config=config
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


@storage_app.command("overview")
def storage_overview(
    config: Annotated[Path, typer.Option()], target: str | None = None, diagnostics: bool = False
):
    emit("dsm.storage.overview", {"target": target}, config=config, diagnostics=diagnostics)


@storage_app.command("disks")
def storage_disks(
    config: Annotated[Path, typer.Option()],
    target: str | None = None,
    disk_id: str | None = None,
    include_smart: bool = False,
    diagnostics: bool = False,
):
    emit(
        "dsm.storage.disks",
        {"target": target, "disk_id": disk_id, "include_smart": include_smart},
        config=config,
        diagnostics=diagnostics,
    )


@network_app.command("overview")
def network_overview(
    config: Annotated[Path, typer.Option()], target: str | None = None, diagnostics: bool = False
):
    emit("dsm.network.overview", {"target": target}, config=config, diagnostics=diagnostics)


@health_app.command("report")
def health_report(
    target: str | None = None,
    domains: Annotated[list[str] | None, typer.Option("--domain")] = None,
    max_age_s: int = 30,
    config: Path | None = None,
    diagnostics: bool = False,
):
    """Report all domains or repeat --domain for a subset."""
    emit(
        "dsm.health.report",
        {"target": target, "domains": domains or None, "max_age_s": max_age_s},
        config=config,
        diagnostics=diagnostics,
    )


def _launcher() -> Path | None:
    import stat

    # Keep the venv path even when its Python executable is a symlink.
    try:
        command = Path(sys.executable).with_name("dsm.exe" if os.name == "nt" else "dsm")
        info = command.lstat()
        if (
            not command.is_absolute()
            or not stat.S_ISREG(info.st_mode)
            or not os.access(command, os.X_OK)
        ):
            return None
        if os.name == "posix" and (info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022):
            return None
        return command
    except (OSError, ValueError):
        return None


@app.command()
def doctor(
    config: Annotated[Path, typer.Option(help="Private operator YAML to check offline.")],
    target: Annotated[
        str | None, typer.Option(help="Check this target or the configured default.")
    ] = None,
):
    """Check local MCP prerequisites without opening credentials or contacting DSM."""
    from synology_dsm.transports.diagnostics import diagnose

    report = diagnose(config, target, launcher_ok=_launcher() is not None)
    typer.echo(json.dumps(report, ensure_ascii=False, indent=2))
    if report["errors"]:
        raise typer.Exit(1)


@app.command("mcp-config")
def mcp_config(
    config: Annotated[Path, typer.Option(help="Private operator YAML for read-only MCP.")],
):
    """Print an MCP stdio JSON snippet without starting the server or reading passwords."""
    from synology_dsm.config import Settings

    try:
        command = _launcher()
        path = config.expanduser().absolute()
        if command is None:
            typer.echo(
                "Installed dsm launcher unavailable. Check the virtual environment.", err=True
            )
            raise typer.Exit(1)
        Settings.load(path)
    except (ValueError, OSError, RuntimeError):
        typer.echo("Check the private YAML path, permissions and configuration.", err=True)
        raise typer.Exit(1) from None
    # Pass argv directly. Never serialize settings, client environment or shell commands.
    server = {"command": str(command), "args": ["mcp", "--config", str(path)]}
    typer.echo(json.dumps({"mcpServers": {"synology-dsm": server}}, indent=2))


@app.command()
def mcp(
    config: Annotated[
        Path | None,
        typer.Option(help="Explicit operator YAML for audited read-only live DSM access."),
    ] = None,
):
    """Run the MCP server over stdio (synthetic by default, or read-only live with --config)."""
    import asyncio

    from synology_dsm.transports.mcp import stdio

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    try:
        asyncio.run(stdio(active.get(), config=config))
    except (ValueError, OSError):
        typer.echo("Check private configuration, permissions and audit integrity.", err=True)
        raise typer.Exit(1) from None


@app.command()
def serve(
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8765,
    config: Annotated[
        Path | None,
        typer.Option(help="Explicit operator YAML for audited read-only live DSM access."),
    ] = None,
):
    """Start REST and MCP on 127.0.0.1 with DSM_SKILL_HTTP_TOKEN (synthetic or read-only live)."""

    import uvicorn

    from synology_dsm.transports.http import create_app

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    raw_admin = os.environ.pop("DSM_SKILL_ADMIN_TOKEN", None)
    if config is not None and raw_admin:
        raise typer.BadParameter("DSM_SKILL_ADMIN_TOKEN is not allowed in read-only live mode.")
    try:
        application = create_app(
            os.environ.pop("DSM_SKILL_HTTP_TOKEN", ""),
            sandbox=active.get(),
            admin_token=raw_admin if active.get() else None,
            config=config,
        )
    except ValueError as exc:
        if config is not None:
            typer.echo(
                "Check private configuration, audit integrity and random HTTP bearer token.",
                err=True,
            )
            raise typer.Exit(1) from None
        raise typer.BadParameter(
            "Use separate random HTTP and operator tokens (32+ URL-safe characters)."
        ) from exc
    except OSError:
        typer.echo("Check private configuration, permissions and audit integrity.", err=True)
        raise typer.Exit(1) from None
    uvicorn.run(application, host="127.0.0.1", port=port, access_log=False, proxy_headers=False)


actions_app = typer.Typer(no_args_is_help=True)
container_app = typer.Typer(no_args_is_help=True)
app.add_typer(actions_app, name="actions", help="Review, decide and execute sandbox actions.")
app.add_typer(container_app, name="container", help="Simulated container actions.")


def admin(verb, key=None, **options):
    try:
        if verb in ("approve", "reject"):
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                box().denied(Caller.cli(), "admin." + verb, "tty_required")
                raise typer.BadParameter("An interactive operator terminal is required.")
            typer.echo(
                json.dumps(
                    box().manage("show", key, operator=Caller.cli()), ensure_ascii=False, indent=2
                )
            )
            if not typer.confirm(f"{verb.upper()} this simulated action?"):
                box().denied(Caller.cli(), "admin." + verb, "operator_aborted")
                raise typer.Abort()
        result = box().manage(verb, key, operator=Caller.cli(), **options)
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    except Failure as exc:
        typer.echo(exc.error.model_dump_json(), err=True)
        raise typer.Exit(1) from None


def live_admin(config: Path, verb: str, key: str | None = None):
    if active.get():
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    from synology_dsm.core import live_writes

    try:
        if verb in ("approve", "reject"):
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise typer.BadParameter("An interactive operator terminal is required.")
            typer.echo(
                json.dumps(live_writes.manage_actions(config, "show", key), ensure_ascii=False, indent=2)
            )
            if not typer.confirm(f"{verb.upper()} this LIVE DSM action?"):
                raise typer.Abort()
        result = live_writes.manage_actions(config, verb, key)
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    except Failure as exc:
        typer.echo(exc.error.model_dump_json(), err=True)
        raise typer.Exit(1) from None
    except (ValueError, OSError, sqlite3.Error):
        typer.echo("Check private configuration, permissions and audit integrity.", err=True)
        raise typer.Exit(1) from None


@actions_app.command("list")
def action_list(
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live prepared actions.")
    ] = None,
):
    if config is not None:
        live_admin(config, "list")
    else:
        admin("list")


@actions_app.command("show")
def show(
    action_id: str,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live prepared actions.")
    ] = None,
):
    if config is not None:
        live_admin(config, "show", action_id)
    else:
        admin("show", action_id)


@actions_app.command()
def approve(
    action_id: str,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live prepared actions.")
    ] = None,
):
    if config is not None:
        live_admin(config, "approve", action_id)
    else:
        admin("approve", action_id)


@actions_app.command()
def reject(
    action_id: str,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live prepared actions.")
    ] = None,
):
    if config is not None:
        live_admin(config, "reject", action_id)
    else:
        admin("reject", action_id)


@actions_app.command()
def execute(
    action_id: str,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live prepared actions.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    emit("dsm.action.execute", {"action_id": action_id}, config=config, diagnostics=diagnostics)


@audit_app.command()
def events():
    """Show recent sandbox audit records, newest first."""
    admin("events")


@file_app.command()
def mkdir(
    path: str,
    target: str | None = None,
    parents: bool = False,
    conflict_policy: str = "fail",
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live File Station writes.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.mkdir", args, config=config, diagnostics=diagnostics)


@file_app.command()
def upload(
    dest_dir: str,
    name: str,
    target: str | None = None,
    conflict_policy: str = "fail",
    create_parents: bool = False,
    preserve_mtime: bool = True,
    verify: str = "md5",
    local_file: Annotated[
        Path | None,
        typer.Option(help="Operator local file path to stream with exact Content-Length (--config only)."),
    ] = None,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live File Station writes.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    """Upload inline stdin (<=1 MiB) or stream a local file with --config --local-file."""
    import base64

    if config is None:
        if local_file is not None:
            raise typer.BadParameter("--local-file is only available with --config.")
        box()
        data = sys.stdin.buffer.read(1048577)
        if len(data) > 1048576:
            raise typer.BadParameter("Simulated upload exceeds 1 MiB.")
        source = {
            "kind": "inline",
            "content": base64.b64encode(data).decode(),
            "encoding": "base64",
        }
    elif local_file is not None:
        source = {"kind": "inline", "content": "", "encoding": "text"}
    else:
        data = sys.stdin.buffer.read(1048577)
        if len(data) > 1048576:
            raise typer.BadParameter("Inline upload exceeds 1 MiB; use --local-file to stream.")
        source = {
            "kind": "inline",
            "content": base64.b64encode(data).decode(),
            "encoding": "base64",
        }
    emit(
        "dsm.file.upload",
        {
            "target": target,
            "dest_dir": dest_dir,
            "name": name,
            "conflict_policy": conflict_policy,
            "create_parents": create_parents,
            "preserve_mtime": preserve_mtime,
            "verify": verify,
            "source": source,
        },
        config=config,
        diagnostics=diagnostics,
        **({"local_file": local_file} if config is not None else {}),
    )


@file_app.command()
def copy(
    source: str,
    destination: str,
    target: str | None = None,
    conflict_policy: str = "fail",
    wait_s: int = 30,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live File Station writes.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.copy", args, config=config, diagnostics=diagnostics)


@file_app.command()
def move(
    source: str,
    destination: str,
    target: str | None = None,
    conflict_policy: str = "fail",
    wait_s: int = 30,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live File Station writes.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.move", args, config=config, diagnostics=diagnostics)


@file_app.command()
def delete(
    paths: list[str],
    target: str | None = None,
    recursive: bool = False,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML for live File Station writes.")
    ] = None,
    diagnostics: Annotated[
        bool, typer.Option("--diagnostics", help="Include API names and versions.")
    ] = False,
):
    args = {k: v for k, v in locals().items() if k not in ("config", "diagnostics")}
    emit("dsm.file.delete", args, config=config, diagnostics=diagnostics)


@vm_app.command("action")
def vm_action(vm_id: str, action: str, wait_s: int = 0, host_id: str | None = None):
    emit("dsm.vm.action", locals())


@container_app.command("list")
def container_list(
    target: str | None = None,
    include_stats: bool = False,
    state: str | None = None,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML (fail-closed until verified).")
    ] = None,
):
    """List synthetic containers (configured live mode fails closed until verified)."""
    from synology_dsm.core import extras

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    args = {"target": target, "include_stats": include_stats, "state": state}
    result = extras.run(
        "dsm.container.list", {k: v for k, v in args.items() if v is not None}, config=config
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


@container_app.command("get")
def container_get(
    name: str,
    target: str | None = None,
    include_stats: bool = True,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML (fail-closed until verified).")
    ] = None,
):
    """Read details for one synthetic container."""
    from synology_dsm.core import extras

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    args = {"name": name, "target": target, "include_stats": include_stats}
    result = extras.run(
        "dsm.container.get", {k: v for k, v in args.items() if v is not None}, config=config
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


@container_app.command("logs")
def container_logs(
    name: str,
    target: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 200,
    max_bytes: int = 262144,
    keyword: str | None = None,
    config: Annotated[
        Path | None, typer.Option(help="Explicit operator YAML (fail-closed until verified).")
    ] = None,
):
    """Read redacted logs for one synthetic container."""
    from datetime import datetime

    from synology_dsm.core import extras

    if active.get() and config is not None:
        raise typer.BadParameter("Sandbox mode only accepts built-in mock data.")
    args = {
        "name": name,
        "target": target,
        "limit": limit,
        "max_bytes": max_bytes,
        "keyword": keyword,
    }
    for key, val in (("since", since), ("until", until)):
        if val is not None:
            try:
                args[key] = datetime.fromisoformat(val)
            except ValueError:
                raise typer.BadParameter(f"Invalid ISO datetime for --{key}.") from None
    result = extras.run(
        "dsm.container.logs", {k: v for k, v in args.items() if v is not None}, config=config
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)


@container_app.command("action")
def container_action(name: str, action: str, wait_s: int = 0):
    emit("dsm.container.action", locals())


@app.command("task")
def task(task_id: str):
    emit("dsm.task.get", locals())


grants_app = typer.Typer(no_args_is_help=True)
app.add_typer(
    grants_app, name="grants", help="Manage explicit shared directory access in a sandbox."
)


@grants_app.command("list")
def grant_list(principal: str | None = None):
    admin("grants", principal=principal)


@grants_app.command("set")
def set_grant(
    path: str,
    mode: str,
    principal: str | None = None,
    ttl: Annotated[int, typer.Option(min=1, max=86400, help="Lifetime in seconds")] = 3600,
):
    """Grant read or write (includes read), or revoke one shared directory."""
    principal = principal or Caller.cli().principal
    duration = "" if mode == "revoke" else f" for {ttl}s"
    confirm_admin("grant", f"Apply {mode!r} to {path!r} for {principal!r}{duration}?")
    admin("grant", principal=principal, path=path, mode=mode, ttl=ttl)


safety_app = typer.Typer(no_args_is_help=True)
trash_app = typer.Typer(no_args_is_help=True)
app.add_typer(safety_app, name="safety", help="Emergency controls for the whole sandbox.")
app.add_typer(
    trash_app, name="trash", help="Inspect and restore simulated deletions and overwritten files."
)


def confirm_admin(verb, prompt):
    local = box()
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        local.denied(Caller.cli(), "admin." + verb, "tty_required")
        raise typer.BadParameter("An interactive operator terminal is required.")
    if not typer.confirm(prompt):
        local.denied(Caller.cli(), "admin." + verb, "operator_aborted")
        raise typer.Abort()


@safety_app.command()
def freeze():
    """Immediately stop all sandbox mutations and invalidate previous approvals."""
    admin("freeze")


@safety_app.command()
def resume():
    confirm_admin("resume", "Allow new simulated writes in this sandbox?")
    admin("resume")


@safety_app.command("status")
def safety_status():
    admin("status")


@trash_app.command("list")
def trash_list(principal: str | None = None):
    admin("trash", principal=principal)


@trash_app.command()
def restore(action_id: str, principal: str | None = None):
    principal = principal or Caller.cli().principal
    try:
        records = box().manage("trash", operator=Caller.cli(), principal=principal)["entries"]
        selected = next((entry for entry in records if entry["id"] == action_id), None)
        if not selected:
            raise typer.BadParameter("Cannot find an accessible recycle entry with that ID.")
        typer.echo(json.dumps(selected, ensure_ascii=True, indent=2))
    except Failure as exc:
        typer.echo(exc.error.model_dump_json(), err=True)
        raise typer.Exit(1) from None
    confirm_admin(
        "restore", f"Restore {action_id!r} for {principal!r} to original paths without overwriting?"
    )
    admin("restore", action_id, principal=principal)


@audit_app.command("independent")
def independent(events: bool = False, expected_head: str | None = None):
    """Verify the independent audit copy without opening the primary database."""
    from synology_dsm.actions import store

    try:
        typer.echo(
            json.dumps(
                store.check_ledger(box().root, events=events, expected_head=expected_head), indent=2
            )
        )
    except (OSError, sqlite3.Error, store.AuditFailure):
        typer.echo("Independent audit unavailable or invalid", err=True)
        raise typer.Exit(1) from None


@app.command()
def console(
    demo: Annotated[bool, typer.Option("--demo", help="Use a disposable seeded sandbox.")] = False,
    port: Annotated[int, typer.Option(min=0, max=65535)] = 0,
    no_browser: Annotated[bool, typer.Option("--no-browser")] = False,
    config: Annotated[
        Path | None, typer.Option(help="Private configuration for read-only monitoring.")
    ] = None,
    target: str | None = None,
    allow_approvals: Annotated[
        bool,
        typer.Option(
            "--allow-approvals",
            help="Enable CSRF-protected approve/reject for PreparedActions (--config and TTY required).",
        ),
    ] = False,
):
    """Open the local dashboard for read-only monitoring or a separate sandbox."""
    if sum((demo, active.get() is not None, config is not None)) != 1:
        raise typer.BadParameter("Choose --demo, --sandbox DIR console or console --config FILE.")
    if target is not None and config is None:
        raise typer.BadParameter("--target requires --config.")
    if allow_approvals and config is None:
        raise typer.BadParameter("--allow-approvals requires --config.")
    if not demo and not _has_tty():
        raise typer.BadParameter("An interactive operator terminal is required.")
    from synology_dsm.transports.console import launch

    try:
        if config is not None:
            from synology_dsm.transports.dashboard import Dashboard

            try:
                dashboard = Dashboard(config, target, allow_approvals=allow_approvals)
            except (ValueError, OSError):
                raise typer.BadParameter(
                    "Check private configuration, target, TLS and protected observe profile."
                ) from None
            launch(None, port, no_browser, dashboard=dashboard)
        else:
            launch(active.get(), port, no_browser)
    except OSError:
        typer.echo("Cannot start the local server. Check port and private storage.", err=True)
        raise typer.Exit(1) from None


@auth_app.command("verify-access")
def verify_access(config: Annotated[Path, typer.Option()], target: Annotated[str, typer.Option()]):
    """Compare two protected profiles via read-only checks. No real file operations."""
    from synology_dsm.config import Settings
    from synology_dsm.discovery.access import compare_access

    try:
        report = compare_access(Settings.load(config), target)
    except Failure as exc:
        typer.echo(exc.error.code + " / " + (exc.error.reason or "verification_failed"), err=True)
        raise typer.Exit(1) from None
    except (ValueError, OSError, KeyError):
        typer.echo("Check private configuration, target and audit integrity.", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps(report, indent=2))
    if not report["distinct_sessions"] or any(
        p.get("logout") != "ok" for p in report["profiles"].values()
    ):
        raise typer.Exit(1)


@app.command()
def trust(
    config: Annotated[Path, typer.Option(help="Explicit operator YAML configuration.")],
    target: Annotated[str | None, typer.Option(help="Target ID (defaults to config default).")] = None,
    show_only: Annotated[
        bool, typer.Option("--show-only", help="Display certificate details without modifying config.")
    ] = False,
    reset_identity: Annotated[
        bool,
        typer.Option(
            "--reset-identity",
            help="Clear the pinned target model/serial digest after hardware replacement.",
        ),
    ] = False,
):
    """Inspect a DSM TLS certificate, pin its SPKI SHA-256 fingerprint, or reset target identity."""
    from ulid import ULID

    from synology_dsm.audit import Audit
    from synology_dsm.config import Settings
    from synology_dsm.discovery.identity import reset_identity as clear_identity
    from synology_dsm.discovery.trust import inspect_peer_cert, pin_config
    from synology_dsm.state import private_dir

    if active.get():
        raise typer.BadParameter("Trust management is unavailable in sandbox mode.")
    if show_only and reset_identity:
        raise typer.BadParameter("Choose either --show-only or --reset-identity.")
    try:
        settings = Settings.load(config)
        chosen = target or settings.default
        if not chosen or chosen not in settings.targets:
            raise ValueError("Unknown target")
        state = private_dir(Path(settings.state_dir).expanduser())
        audit = Audit(state, chosen, str(ULID()))
        if reset_identity:
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise typer.BadParameter("An interactive operator terminal is required.")
            if not typer.confirm(f"Reset pinned device identity for target '{chosen}'?"):
                raise typer.Exit(1)
            existed = clear_identity(state, chosen)
            audit.event("identity.reset", "OK")
            typer.echo("Identity pin cleared." if existed else "No pinned identity was stored.")
            return
        info = inspect_peer_cert(settings.targets[chosen].endpoint)
        typer.echo(json.dumps(info, indent=2))
        if show_only:
            return
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise typer.BadParameter("An interactive operator terminal is required.")
        if not typer.confirm(f"Pin SPKI {info['spki_sha256']} for target '{chosen}'?"):
            raise typer.Exit(1)
        added = pin_config(config, chosen, info["spki_sha256"])
        audit.event("tls.pin", "OK")
        typer.echo("Pinned SPKI fingerprint." if added else "SPKI fingerprint already pinned.")
    except typer.BadParameter:
        raise
    except Failure as exc:
        typer.echo(exc.error.code + " / " + (exc.error.reason or "trust_failed"), err=True)
        raise typer.Exit(1) from None
    except (ValueError, OSError):
        typer.echo("Check private configuration, target and permissions.", err=True)
        raise typer.Exit(1) from None
