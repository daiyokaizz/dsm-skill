"""Install the trusted source tree into a new Linux user venv, then run local setup."""

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def install(destination, wheels):
    import venv

    source = Path(__file__).resolve().parents[1]
    python = destination / "bin/python"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_", "PYTHON"))}
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    options = []
    if wheels:
        env.update(PIP_NO_INDEX="1", PIP_FIND_LINKS=wheels.as_uri())
        options = ["--no-index", "--find-links", wheels.as_uri(), "--no-cache-dir"]
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        venv.EnvBuilder(with_pip=True).create(destination)
        with tempfile.TemporaryDirectory() as work:
            # Avoid copying the checkout's local config, build tree, tests or virtualenv.
            shutil.copyfile(source / "pyproject.toml", Path(work) / "pyproject.toml")
            shutil.copyfile(source / "LICENSE", Path(work) / "LICENSE")
            package = Path("src/synology_dsm")
            shutil.copytree(
                source / package,
                Path(work) / package,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.local.yaml"),
            )

            def run(*args):
                subprocess.run(
                    [python, "-I", *args],
                    check=True,
                    env=env,
                    cwd=work,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

            run("-m", "pip", "install", *options, ".")
            run("-m", "pip", "check")
            run("-c", "from synology_dsm.transports.cli import app; app()", "setup", "--help")
    except BaseException:
        # Only this invocation's exclusively created directory can reach this cleanup.
        shutil.rmtree(destination)
        raise
    return destination / "bin/dsm"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--venv",
        type=Path,
        default=Path.home() / ".local/share/dsm-skill/venv",
        help="New private virtual environment directory",
    )
    parser.add_argument(
        "--wheelhouse", type=Path, help="Trusted local dependency wheels, offline only"
    )
    parser.add_argument("--install-only", action="store_true", help="Skip interactive setup")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("请在 Linux 下使用普通用户运行，无需 sudo。")
    if sys.version_info[:2] not in ((3, 12), (3, 13)):
        parser.error("请使用 Python 3.12 或 3.13，并安装对应的 venv 模块。")
    dest = args.venv.expanduser().absolute()
    wheels = args.wheelhouse.expanduser().resolve() if args.wheelhouse else None
    if any(parent.is_symlink() for parent in dest.parents):
        parser.error("请使用不含符号链接的安装路径。")
    if os.path.lexists(dest):
        parser.error(
            "安装目录已存在，不会覆盖。请直接运行已有的 bin/dsm setup，或用 --venv 指定新目录。"
        )
    if wheels and (not wheels.is_dir() or not any(wheels.glob("*.whl"))):
        parser.error("离线依赖目录无效。请指定包含构建和运行依赖的 wheel 目录。")
    os.umask(0o077)
    print("正在创建独立环境并检查依赖…" if not wheels else "正在离线安装并检查依赖…", flush=True)
    try:
        dsm = install(dest, wheels)
    except (OSError, ValueError, subprocess.CalledProcessError, ImportError):
        parser.error("安装未完成。请检查目录权限、Python venv、ensurepip 和依赖来源。")
    command = shlex.quote(str(dsm))
    print(f"安装完成。命令路径 {command}", flush=True)
    if args.install_only or not all(s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr)):
        print(f"请在私人终端运行 {command} setup")
        return 0
    if os.path.lexists(Path.home() / ".config/dsm-skill/config.local.yaml"):
        print("检测到现有配置，跳过向导。未读取、迁移或修改已有凭据。")
        return 0
    status = subprocess.call([dsm, "setup"])
    if status:
        print(f"程序已安装。检查本地配置后，可运行 {command} setup 重试。")
    else:
        print(f"检查本地凭据可运行 {command} credential status")
    return status


if __name__ == "__main__":
    sys.exit(main())
