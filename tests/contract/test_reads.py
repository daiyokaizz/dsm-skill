import base64
import hashlib
import os
import socket
from datetime import UTC, datetime

import pytest

from synology_dsm.adapters import files
from synology_dsm.core.contract.reads import HealthQuery
from synology_dsm.core.registry import REGISTRY
from synology_dsm.projection.health import project


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("A synthetic tool attempted to connect")

    monkeypatch.setattr(socket.socket, "connect", unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)


def run(name, **args):
    result = REGISTRY["dsm." + name].run(args)
    assert result.warnings[0].code == "SYNTHETIC_DATA"
    return result


def test_list_and_search():
    assert [e.path for e in run("file.list").data.entries] == ["/AI", "/backup"]
    page = run("file.list", path="/AI", sort_by="size", sort_dir="desc", limit=1).data
    assert page.entries[0].name == "raw.bin" and page.truncated and page.total == 3
    assert run("file.list", path="/AI", offset=2, limit=1).data.truncated is False
    assert run("file.list", path="/AI", type="dir").data.entries[0].name == "reports"
    assert run("file.list", path="/AI", limit=1001).error.code == "INVALID_ARGUMENT"
    query = run("file.search", root="/AI", extension=".txt", name_pattern="*.txt", limit=1).data
    assert query.total_matched == 3 and query.truncated and query.complete
    assert run("file.search", root="/AI", recursive=False, type="file").data.total_matched == 2
    assert run("file.search", root="/AI", extension="csv").data.entries[0].name == "容量.csv"
    assert run("file.search", root="/AI", size_min_bytes=100).data.total_matched == 1
    assert (
        run("file.search", root="/AI", modified_before="2019-01-01T00:00:00Z").data.total_matched
        == 0
    )
    assert run("file.search", root="/AI", modified_before="2020-01-01").error
    assert run("file.search", root="/AI", size_min_bytes=4, size_max_bytes=1).error


def test_stat_mixed_batch():
    result = run(
        "file.stat",
        paths=[
            "/AI/reports",
            "/AI/reports/a,b.txt",
            r"/AI/reports/log\01.txt",
            "/AI/no",
            "/private",
        ],
        checksum="md5",
        dir_size=True,
    )
    assert result.ok and len(result.data.entries) == 3
    assert [e.error.code for e in result.data.errors] == ["NOT_FOUND", "POLICY_DENIED"]
    assert result.data.entries[0].dir_size.files == 3
    assert result.data.entries[1].md5 == files.md5(b"alpha,beta\n")
    assert run("file.stat", paths=["/AI/no"]).error.code == "PARTIAL_FAILURE"


@pytest.mark.parametrize(
    "path",
    [
        "/AI2",
        "/AI/..",
        "/AI/./reports",
        "/AI//reports",
        "/AI/%2e%2e",
        "/AI/%252e",
        "/AI/\x00",
        "/AI/\u202e",
        "/AI/#recycle",
        "/AI/@eaDir",
        "/volume1/AI",
        "AI",
        "/AI/" + "长" * 1500,
    ],
)
def test_path_scope(path):
    for tool, args in [
        ("file.list", {"path": path}),
        ("file.search", {"root": path}),
        ("file.download", {"path": path, "destination": {"kind": "inline"}}),
    ]:
        result = run(tool, **args)
        assert result.error.code in ("POLICY_DENIED", "INVALID_ARGUMENT") and result.error.reason


def test_inline_limits_and_binary():
    payload = {"kind": "inline", "encoding": "base64"}
    assert (
        run("file.download", path="/AI/raw.bin", destination=payload).error.reason
        == "inline_too_large"
    )
    data = run(
        "file.download", path="/AI/raw.bin", destination={**payload, "max_bytes": 131072}
    ).data
    raw = base64.b64decode(data.content)
    assert len(raw) == data.bytes == 131072 and data.sha256 == hashlib.sha256(raw).hexdigest()
    assert data.md5_remote == data.md5_local
    assert run("file.download", path="/AI", destination=payload).error.reason == "is_directory"
    assert (
        run(
            "file.download", path="/AI/raw.bin", destination={"kind": "inline", "max_bytes": 131072}
        ).error.reason
        == "use_base64"
    )


def test_export_is_opt_in_and_no_clobber(tmp_path, monkeypatch):
    if os.name == "nt":
        from synology_dsm.state import private_dir

        tmp_path = private_dir(tmp_path / "export")

    def download(filename, policy="fail", root=tmp_path):
        return REGISTRY["dsm.file.download"].run(
            {
                "path": "/AI/README.txt",
                "destination": {"kind": "local", "local_path": filename, "conflict_policy": policy},
            },
            local_root=root,
        )

    assert download("test", root=None).error.code == "POLICY_DENIED"
    for name in ("../test", "/tmp/bad", "name/subfile", ".hidden"):
        assert download(name).error.code == "POLICY_DENIED"
    result = download("copy.txt")
    assert result.ok and (tmp_path / "copy.txt").read_bytes() == files.TREE["/AI/README.txt"]
    assert download("copy.txt").error.code == "ALREADY_EXISTS"
    assert download("copy.txt", "overwrite").error.code == "POLICY_DENIED"
    assert download("copy.txt", "skip").data.outcome == "skipped"
    if os.name == "nt":
        for name in ("NUL.txt", "bad:alt", "name."):
            assert download(name).error.code == "POLICY_DENIED"
        (tmp_path / "link").mkdir()
    else:
        (tmp_path / "link").symlink_to(tmp_path / "copy.txt")
    assert download("link").error.code == "POLICY_DENIED"
    monkeypatch.setattr(files, "md5", lambda data: "broken")
    assert download("corrupt").error.code == "INTEGRITY_ERROR"
    assert not (tmp_path / "corrupt").exists() and not list(tmp_path.glob(".part-*"))


def test_vm_id_and_usage():
    brief = run("vm.list", include_usage=False).data.vms
    assert brief[1].state == "stopped" and brief[1].state_raw == "shutdown"
    assert all(vm.cpu_usage_pct is None and vm.memory_used_bytes is None for vm in brief)
    full = run("vm.get", vm_id=brief[0].id).data
    assert full.cpu_usage_pct and full.disks and full.nics
    assert run("vm.get", vm_id=full.name).error.code == "NOT_FOUND"
    assert run("vm.list", target="missing").error.code == "CAPABILITY_UNAVAILABLE"
    assert run("file.list", target="denied").error.code == "PERMISSION_DENIED"
    assert run("file.list", target="partial").error.code == "POLICY_DENIED"
    assert run("vm.list", target="auth-failed").error.code == "AUTH_FAILED"
    assert run("vm.list", target="timeout").error.code == "TIMEOUT"


def test_health_degradation_and_issue_order():
    assert run("health.report").data.overall == "healthy"
    missing = run("health.report", target="missing").data
    assert missing.overall == "healthy" and missing.coverage.not_applicable == [
        "virtualization",
        "containers",
    ]
    for target in ("partial", "timeout", "auth-failed"):
        report = run("health.report", target=target).data
        assert report.overall == "unknown" and report.coverage.unknown
    incident = run("health.report", target="stopped").data
    assert incident.overall == "critical" and incident.notices
    assert [i.severity for i in incident.issues] == ["critical", "critical", "warning", "warning"]
    assert [i.id for i in incident.issues] == [
        i.id for i in run("health.report", target="stopped").data.issues
    ]
    single = run("health.report", target="stopped", domains=["system"]).data
    assert (
        single.overall == "warning"
        and single.coverage.observed == ["system"]
        and not single.coverage.unknown
    )
    assert run("health.report", domains=["network"], target="partial").data.overall == "unknown"


def test_incomplete_facts_never_healthy():
    for data in ({}, {"cpu_pct": 1}, {"cpu_pct": 0, "memory_free_pct": None}):
        report = project(HealthQuery(domains=["system"]), {"system": data}, {}, datetime.now(UTC))
        assert report.overall == "unknown" and report.coverage.unknown == ["system"]
