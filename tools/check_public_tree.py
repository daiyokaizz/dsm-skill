"""Check the Git index, including staged files, without printing file contents or names."""

import re
import subprocess

FILES = {
    ".gitattributes",
    ".gitignore",
    ".github/workflows/ci.yml",
    "pyproject.toml",
    "SKILL.md",
    "LICENSE",
    "CONTRIBUTING.md",
    "README.md",
    "README.zh-CN.md",
    "SECURITY.md",
    "SECURITY.zh-CN.md",
    "docs/ACCOUNTS.md",
    "docs/SUPPORT.md",
    "docs/mcp.example.json",
    "src/synology_dsm/projection/monitor.yaml",
    "src/synology_dsm/sources/synthetic.json",
    "tests/__init__.py",
    "tests/fixtures/synthetic/expected.json",
    "tools/check_public_tree.py",
    "tools/check_distribution.py",
    "tools/install_linux.py",
    "tools/generate_schemas.py",
}
PATTERN = re.compile(
    r"src/synology_dsm/(?:[a-z_]+/)*[a-z_]+\.py"
    r"|src/synology_dsm/transports/console_ui/[a-z]+\.(?:html|css|js)"
    r"|tests/(?:unit|contract|tools)/(?:test_[a-z0-9_]+|__init__)\.py"
    r"|schemas/tools/dsm\.[a-z_.]+\.(?:input|output)\.json"
)


def check(raw):
    names = set()
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        path = name.decode("utf-8")
        mode, _, stage = meta.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise ValueError("Review non-regular or conflicted entries")
        if path not in FILES and not PATTERN.fullmatch(path):
            raise ValueError("Unexpected file. Review the staged inventory before expanding it.")
        if path.casefold() in names:
            raise ValueError("Case-insensitive path collision")
        names.add(path.casefold())
    return len(names)


if __name__ == "__main__":
    index = subprocess.check_output(["git", "ls-files", "--stage", "-z"])
    print(f"Checked {check(index)} public files")
