"""Operator-only local configuration. Never register these actions as tools."""

import getpass
import os
import re
import secrets
import ssl
import sys
import warnings
from contextlib import ExitStack, contextmanager
from pathlib import Path

import typer
import yaml
from pydantic import SecretStr
from ulid import ULID

from synology_dsm.audit import Audit
from synology_dsm.auth import credentials
from synology_dsm.config import Connection, FilePolicy, Settings
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir

credential_app = typer.Typer(no_args_is_help=True, help="Manage local DSM passwords only.")


def _path(config):
    return (config or Path.home() / ".config/dsm-skill/config.local.yaml").expanduser().absolute()


def _terminal():
    return all(s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr))


def _password(profile):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = SecretStr(getpass.getpass(f"{profile} password: "))
        if not value or value != SecretStr(getpass.getpass("Repeat password: ")):
            typer.echo("密码不能为空，且两次输入需要一致。", err=True)
            raise typer.Exit(1)
        return value


@contextmanager
def _safe():
    try:
        if not _terminal():
            typer.echo("Private interactive terminal required.", err=True)
            raise typer.Exit(1)
        yield
    except typer.Exit:
        raise
    except (KeyboardInterrupt, EOFError, typer.Abort):
        typer.echo("Cancelled. Check local status before retrying.", err=True)
        raise typer.Exit(1) from None
    except Exception:  # noqa: BLE001 - suppress backend details
        # Native and validation errors can contain passwords or configuration data.
        typer.echo(
            "Local operation failed. Check configuration, permissions and credential status.",
            err=True,
        )
        raise typer.Exit(1) from None


@contextmanager
def _audit(settings, target, action, profile=None):
    log = Audit(private_dir(Path(settings.state_dir).expanduser()), target, str(ULID()))
    event = "credential." + action
    log.event(event, "ATTEMPT", profile)
    if log.failed:
        raise ValueError
    try:
        yield
    except BaseException:
        log.event(event, "FAILED", profile)
        raise
    log.event(event, "OK", profile)
    if log.failed:
        typer.echo("Operation completed but audit receipt failed. Check local status.", err=True)
        raise typer.Exit(1)


def _publish(path, settings):
    data = yaml.safe_dump(settings.model_dump(mode="json", exclude_defaults=True)).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if Settings.load(path) != settings:
            raise ValueError
    except BaseException:
        path.unlink()
        raise


def _connection_options():
    typer.echo("1/4 连接地址与证书 · 仅检查本地格式，不连接 DSM。")
    endpoint = typer.prompt("DSM HTTPS 地址（如 https://nas.example:5001，勿填写密码）").strip()
    try:
        Connection(endpoint=endpoint, credentials={})
    except ValueError:
        typer.echo("请输入直接 HTTPS 地址，不要包含账号、路径或 QuickConnect 地址。", err=True)
        raise typer.Exit(1) from None
    ca = typer.prompt(
        "可信 CA 证书文件（回车使用系统信任库）", default="", show_default=False
    ).strip()
    if ca:
        try:
            path = Path(ca).expanduser().resolve(strict=True)
            if not path.is_file():
                raise ValueError
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=str(path))
            ca = str(path)
        except (ValueError, OSError, RuntimeError):
            typer.echo("无法加载 CA，请检查文件路径和 PEM 格式。", err=True)
            raise typer.Exit(1) from None
    return endpoint, ca or None


def _read_roots():
    typer.echo("2/4 只读范围 · 每行一个共享目录，如 /Team/资料。直接回车结束，默认禁止文件访问。")
    roots = []
    while True:
        root = typer.prompt("只读目录", default="", show_default=False)
        if not root:
            break
        try:
            if (
                root != root.strip()
                or re.match(r"^/volume[0-9]+(?:/|$)", root, re.IGNORECASE)
                or "\\" in root
            ):
                raise ValueError
            if root not in roots:
                FilePolicy(read_roots=[*roots, root])
                roots.append(root)
        except ValueError:
            typer.echo(
                "目录无效。请使用 /共享名/子目录，避开系统路径和保留目录，最多 64 项。", err=True
            )
            raise typer.Exit(1) from None
    if roots:
        typer.echo("将允许读取以下目录及其子目录")
        for root in roots:
            typer.echo(f"  {root}")
        if not typer.confirm("确认授权上述只读范围？", default=False):
            raise typer.Abort()
    return roots


def setup(config: Path | None = None, source: str = "auto", target: str = "nas"):
    """Create a private, deny-by-default config. Sources: auto, keyring, encrypted."""
    with _safe():
        path = _path(config)
        if os.path.lexists(path):
            typer.echo(
                "配置已存在，未覆盖。需要更新本地密码时请使用 dsm credential update。", err=True
            )
            raise typer.Exit(1)
        private_dir(path.parent)
        if source not in ("auto", "keyring", "encrypted"):
            raise ValueError
        endpoint, ca = _connection_options()
        roots = _read_roots()
        typer.echo("3/4 凭据存储 · 优先使用系统凭据库。锁定时可取消，先解锁再重试。")
        if source != "encrypted":
            if credentials.available():
                source = "keyring"
            elif source == "auto" and typer.confirm(
                "系统库不可用。是否改用加密文件？当前系统用户可同时读取密钥和密文。",
                default=False,
            ):
                source = "encrypted"
            else:
                typer.echo("系统凭据库不可用，未保存任何密码。", err=True)
                raise typer.Exit(1)
        typer.echo(f"本地凭据来源 {source}")
        if source == "encrypted":
            typer.echo("密钥与密文分开保存，同一系统用户可读取两者。")
        typer.echo("4/4 独立账号 · observe 仅授予监控权限，files 使用非管理员账号。")
        typer.echo("先输入两个用户名，再依次输入密码。密码输入不回显。")
        profiles = {}
        for role in ("observe", "files"):
            account = typer.prompt(f"{role} account").strip()
            profiles[role] = {
                "account": account,
                "ref": "cred-" + secrets.token_hex(16),
                "source": source,
            }
        if profiles["observe"]["account"].casefold() == profiles["files"]["account"].casefold():
            typer.echo("请为两个角色使用不同账号。", err=True)
            raise typer.Exit(1)
        settings = Settings.model_validate(
            {
                "state_dir": str(path.parent / "state"),
                "default_target": target,
                "targets": {
                    target: {
                        "endpoint": endpoint,
                        "credentials": profiles,
                        "tls": {"ca_file": ca},
                        "file_policy": {"read_roots": roots},
                    }
                },
            }
        )
        with _audit(settings, target, "setup"), ExitStack() as rollback:
            values = {role: _password(role) for role in profiles}
            if values["observe"] == values["files"]:
                typer.echo("请为两个角色设置不同密码。", err=True)
                raise typer.Exit(1)
            for role, cred in settings.targets[target].credentials.items():
                scope = (target, endpoint, role)
                credentials.change(cred, scope, values[role], create=True)
                rollback.callback(credentials.change, cred, scope, None)
            _publish(path, settings)
            rollback.pop_all()
        typer.echo(f"配置已保存至 {path}。只读目录 {len(roots)} 项，写入目录 0 项。")
        typer.echo(
            "尚未连接 DSM。可用 dsm credential status 检查本地凭据，自定义配置需附带 --config 路径。"
        )


def _manage(action, config, target, profile=None):
    with _safe():
        settings = Settings.load(_path(config))
        target = target or settings.default
        conn = settings.targets[target]
        roles = [profile] if profile is not None else list(conn.credentials)
        if not roles:
            raise ValueError
        failed = False
        for role in roles:
            cred = conn.credentials[role]
            scope = (target, conn.endpoint, role)
            if not cred.protected:
                if action != "status":
                    raise ValueError
                typer.echo(f"{role} {cred.source} unmanaged")
                failed = True
                continue
            if action == "status":
                try:
                    with _audit(settings, target, action, role):
                        credentials.read(cred, "password", scope)
                except Failure:
                    typer.echo(f"{role} {cred.source} unavailable")
                    failed = True
                else:
                    typer.echo(f"{role} {cred.source} readable")
                continue
            with _audit(settings, target, action, role):
                if (
                    sum(
                        c.ref.casefold() == cred.ref.casefold()
                        for t in settings.targets.values()
                        for c in t.credentials.values()
                    )
                    != 1
                ):
                    raise ValueError
                if action == "remove":
                    if not typer.confirm(
                        f"Remove local {target}/{role} password and device token?", default=False
                    ):
                        raise typer.Abort()
                    value = None
                else:
                    value = _password(role)
                credentials.change(cred, scope, value)
            typer.echo("Local change complete. DSM was not contacted.")
        if failed:
            raise typer.Exit(1)


@credential_app.command()
def status(config: Path | None = None, target: str | None = None):
    """Check local readability only. Does not test DSM login."""
    _manage("status", config, target)


@credential_app.command()
def update(profile: str, config: Path | None = None, target: str | None = None):
    """Set the local password for observe or files."""
    _manage("update", config, target, profile)


@credential_app.command()
def remove(profile: str, config: Path | None = None, target: str | None = None):
    """Remove a local credential. Keeps the configuration reference."""
    _manage("remove", config, target, profile)
