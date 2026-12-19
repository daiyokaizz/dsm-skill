"""AST-enforced architectural and secret-boundary invariants (ARCHITECTURE §1, SECURITY §2)."""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "synology_dsm"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(), filename=str(path))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_core_adapters_projection_never_import_transports():
    forbidden = ("fastapi", "mcp", "typer", "uvicorn", "synology_dsm.transports")
    for layer in ("core", "adapters", "projection", "discovery", "sources"):
        for path in (SRC / layer).rglob("*.py"):
            mods = _imports(path)
            bad = [
                m
                for m in mods
                if any(m == f or m.startswith(f + ".") for f in forbidden)
            ]
            assert not bad, f"{path.relative_to(SRC)} imports transport dependency: {bad}"


def test_projection_never_imports_sources_or_auth():
    forbidden = ("synology_dsm.sources", "synology_dsm.auth")
    for path in (SRC / "projection").rglob("*.py"):
        mods = _imports(path)
        bad = [
            m
            for m in mods
            if any(m == f or m.startswith(f + ".") for f in forbidden)
        ]
        assert not bad, f"{path.relative_to(SRC)} imports I/O layer: {bad}"


def test_get_secret_value_restricted_to_auth_package():
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC)
        if rel.parts[0] == "auth":
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "get_secret_value":
                offenders.append(f"{rel}:{node.lineno}")
    assert not offenders, f"SecretStr.get_secret_value() used outside auth/: {offenders}"


def test_adapters_never_bypass_dsm_call_firewall():
    """Release Criterion #18: adapters never open raw sockets or HTTP clients directly."""
    forbidden = ("http.client", "httpx", "urllib.request", "requests", "socket", "ssl")
    for path in (SRC / "adapters").rglob("*.py"):
        mods = _imports(path)
        bad = [m for m in mods if any(m == f or m.startswith(f + ".") for f in forbidden)]
        assert not bad, f"{path.relative_to(SRC)} bypasses DSM call firewall: {bad}"


def test_no_shell_execution_in_product_code():
    """Release Criterion #2: product package never invokes subprocess or os.system/popen."""
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC)
        mods = _imports(path)
        if any(m == "subprocess" or m.startswith("subprocess.") for m in mods):
            offenders.append(f"{rel}: imports subprocess")
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in ("system", "popen")
            ):
                offenders.append(f"{rel}:{node.lineno}: os.{node.attr}")
    assert not offenders, f"Shell execution primitive found: {offenders}"
