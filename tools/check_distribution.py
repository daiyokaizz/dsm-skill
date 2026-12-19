"""Verify both release archives and smoke-test the installed wheel without DSM access."""

import gzip
import io
import secrets
import sys
import tarfile
import zipfile
from importlib import metadata, resources
from pathlib import Path, PurePosixPath

ASSETS = {
    "transports/console_ui/" + name
    for name in (
        "index.html",
        "console.css",
        "console.js",
        "monitor.html",
        "monitor.css",
        "monitor.js",
    )
} | {"projection/monitor.yaml", "sources/synthetic.json"}


def check_members(names):
    seen = set()
    for name in names:
        path = PurePosixPath(name)
        if path in seen:
            raise ValueError("Duplicate archive member")
        seen.add(path)
        if (
            path.is_absolute()
            or ".." in path.parts
            or {"recon", ".venv", ".git", "live-actions", "monitor-history"} & set(path.parts)
            or path.name in {".env", "config.local.yaml", "snmp.conf"}
            or path.suffix in {".pem", ".key", ".sqlite3", ".bin", ".jsonl", ".pyc"}
        ):
            raise ValueError("Private or unexpected package entry")


def normalize_sdist(folder):
    """Strip host identifiers from a freshly built, local sdist before sharing."""
    (source,) = folder.glob("*.tar.gz")
    out = io.BytesIO()
    with (
        tarfile.open(source, "r:gz") as original,
        gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as stream,
        tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as clean,
    ):
        check_members(original.getnames())
        for entry in original:
            if not (entry.isfile() or entry.isdir()):
                raise ValueError("Unexpected archive member type")
            info = tarfile.TarInfo(entry.name)
            info.type = entry.type
            info.mode = 0o755 if entry.isdir() or entry.mode & 0o111 else 0o644
            if entry.isfile():
                info.size = entry.size
                clean.addfile(info, original.extractfile(entry))
            else:
                clean.addfile(info)
    source.write_bytes(out.getvalue())


def check_archives(folder, installed):
    (wheel,) = folder.glob("*.whl")
    (source,) = folder.glob("*.tar.gz")
    root = Path(__file__).resolve().parents[1] / "src" / "synology_dsm"
    expected = ASSETS | {p.relative_to(root).as_posix() for p in root.rglob("*.py")}
    with zipfile.ZipFile(wheel) as archive, tarfile.open(source) as sdist:
        check_members(archive.namelist())
        check_members(sdist.getnames())
        if any(
            m.uid or m.gid or m.uname or m.gname or m.pax_headers or not (m.isfile() or m.isdir())
            for m in sdist
        ):
            raise ValueError("Source archive contains unsafe metadata or links")
        packaged = {
            n.removeprefix("synology_dsm/")
            for n in archive.namelist()
            if n.startswith("synology_dsm/") and not n.endswith("/")
        }
        if expected != packaged:
            raise ValueError("Missing required package files")
        license_text = (root.parents[1] / "LICENSE").read_bytes()
        licenses = [n for n in archive.namelist() if n.endswith(".dist-info/licenses/LICENSE")]
        license_file = sdist.extractfile(source.name.removesuffix(".tar.gz") + "/LICENSE")
        if (
            len(licenses) != 1
            or archive.read(licenses[0]) != license_text
            or license_file is None
            or license_file.read() != license_text
        ):
            raise ValueError("Missing or inconsistent license")
        for asset in packaged:
            path = "synology_dsm/" + asset
            data = archive.read(path)
            member = sdist.extractfile(source.name.removesuffix(".tar.gz") + "/src/" + path)
            if asset in ASSETS and not data:
                raise ValueError("Empty package asset")
            if member is None or data != member.read():
                raise ValueError("Wheel and source archive differ")
            if data != installed.joinpath(asset).read_bytes():
                raise ValueError("Installed package differs from wheel")
            if data != (root / asset).read_bytes():
                raise ValueError("Wheel differs from source tree")


def main(folder):
    from synology_dsm.transports import cli, console, http, mcp

    if metadata.metadata("synology-dsm-skill").get("License-Expression") != "Apache-2.0":
        raise ValueError("Unexpected package license")
    version = metadata.version("synology-dsm-skill")
    if not Path(cli.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise ValueError("Expected an installation in this Python environment")
    check_archives(folder, resources.files("synology_dsm"))
    if mcp.create_server().version != version:
        raise ValueError("MCP version mismatch")
    if http.create_app(secrets.token_urlsafe(32)).version != version:
        raise ValueError("HTTP version mismatch")
    if not callable(console.create_console) or not callable(cli.app):
        raise TypeError("Missing console or CLI entry point")
    print(f"Verified archives and installed transports for {version}")


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "--normalize-sdist":
        normalize_sdist(Path(sys.argv[2]))
    else:
        main(Path(sys.argv[1]))
