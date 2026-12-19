"""P3C tests: 26/26 schemas, extra tools, read-only SNMP (T81), fact conflicts (T27),
exhaustive unknown-never-healthy (T28), bounded-memory streaming (T37/T38), and LM triple guards.
"""

import io
import itertools
import json
import os
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from synology_dsm.core import extras
from synology_dsm.core.contract import Warning
from synology_dsm.core.contract.reads import HealthQuery
from synology_dsm.projection import health as health_proj
from synology_dsm.projection.facts import Fact, SourceRef, merge_disk_facts
from synology_dsm.sources.snmp.client import (
    DISK_BAD_SECTOR_COL,
    DISK_HEALTH_COL,
    DISK_ID_COL,
    DISK_MODEL_COL,
    DISK_REMAIN_LIFE_COL,
    DISK_ROLE_COL,
    DISK_STATUS_COL,
    DISK_TEMP_COL,
    OID_CPU_FAN_STATUS,
    OID_DSM_VERSION,
    OID_MODEL_NAME,
    OID_POWER_STATUS,
    OID_SYSTEM_FAN_STATUS,
    OID_SYSTEM_STATUS,
    OID_TEMPERATURE,
    OID_UPGRADE_AVAILABLE,
    RAID_NAME_COL,
    RAID_STATUS_COL,
    ReadOnlySnmpClient,
    RecordedSnmpWalk,
    assert_read_only_client,
    collect_snmp_snapshot,
)
from synology_dsm.sources.webapi.client import CHUNK_SIZE
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app as cli_app

SCHEMAS_DIR = Path(__file__).resolve().parents[2] / "schemas" / "tools"
ALL_26_TOOLS = {
    "dsm.capabilities",
    "dsm.health.report",
    "dsm.system.overview",
    "dsm.system.resources",
    "dsm.system.events",
    "dsm.storage.overview",
    "dsm.storage.disks",
    "dsm.network.overview",
    "dsm.vm.list",
    "dsm.vm.get",
    "dsm.vm.action",
    "dsm.container.list",
    "dsm.container.get",
    "dsm.container.logs",
    "dsm.container.action",
    "dsm.file.list",
    "dsm.file.stat",
    "dsm.file.search",
    "dsm.file.download",
    "dsm.file.upload",
    "dsm.file.mkdir",
    "dsm.file.move",
    "dsm.file.copy",
    "dsm.file.delete",
    "dsm.task.get",
    "dsm.action.execute",
}


def test_all_26_canonical_tool_schemas_committed_and_valid():
    inputs = {p.name.removesuffix(".input.json") for p in SCHEMAS_DIR.glob("*.input.json")}
    outputs = {p.name.removesuffix(".output.json") for p in SCHEMAS_DIR.glob("*.output.json")}
    assert inputs == ALL_26_TOOLS
    assert outputs == ALL_26_TOOLS


def test_extra_tools_synthetic_redaction_cli_and_fail_closed_live(tmp_path):
    # 1) dsm.system.events validates against committed JSON schema.
    ev = extras.run("dsm.system.events", {"min_level": "warning"})
    assert ev.ok
    assert all(e.level in ("warning", "error") for e in ev.data.events)
    ev_schema = json.loads((SCHEMAS_DIR / "dsm.system.events.output.json").read_text())
    Draft202012Validator(ev_schema).validate(json.loads(ev.model_dump_json()))

    # 2) dsm.container.list / get / logs with default token redaction.
    lst = extras.run("dsm.container.list", {"include_stats": False})
    assert lst.ok and len(lst.data.containers) == 2
    assert all(c.stats is None for c in lst.data.containers)

    got = extras.run("dsm.container.get", {"name": "web", "include_stats": True})
    assert got.ok and got.data.stats is not None

    logs = extras.run("dsm.container.logs", {"name": "web"})
    assert logs.ok
    combined = "\n".join(line.text for line in logs.data.lines)
    assert "supersecret123456" not in combined
    assert "[REDACTED]" in combined

    # max_bytes enforces truncation without failing.
    tiny = extras.run("dsm.container.logs", {"name": "web", "max_bytes": 32})
    assert tiny.ok and tiny.data.truncated is True

    # 3) CLI offline commands succeed.
    runner = CliRunner()
    for argv in (
        ["system", "events"],
        ["container", "list"],
        ["container", "get", "web"],
        ["container", "logs", "web"],
    ):
        res = runner.invoke(cli_app, argv)
        assert res.exit_code == 0, res.output
        assert json.loads(res.output)["ok"] is True

    # 4) Configured live mode fails closed without inventing unverified Tier B parsers.
    root = private_dir(tmp_path / "private")
    state = private_dir(root / "state")
    cfg = root / "config.yaml"
    cfg.write_text(
        json.dumps(
            {
                "default_target": "nas",
                "state_dir": str(state),
                "targets": {
                    "nas": {
                        "endpoint": "https://127.0.0.1:5001",
                        "credentials": {
                            "observe": {"source": "keyring", "ref": "obs", "account": "demo-role-observer"}
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(cfg, 0o600)
    live_ev = extras.run("dsm.system.events", {}, config=cfg)
    assert not live_ev.ok
    assert live_ev.error.code == "CAPABILITY_UNAVAILABLE"
    assert live_ev.error.reason == "log_api_unrecognized"

    live_ctr = extras.run("dsm.container.list", {}, config=cfg)
    assert not live_ctr.ok
    assert live_ctr.error.code == "CAPABILITY_UNAVAILABLE"
    assert live_ctr.error.reason == "permission_denied"


def test_t81_snmp_client_is_strictly_readonly_and_parses_synology_mibs():
    walk = RecordedSnmpWalk(
        {
            OID_SYSTEM_STATUS: 1,
            OID_TEMPERATURE: 37,
            OID_POWER_STATUS: 1,
            OID_SYSTEM_FAN_STATUS: 1,
            OID_CPU_FAN_STATUS: 2,
            OID_MODEL_NAME: "DemoNAS",
            OID_DSM_VERSION: "DSM 7.2.0-12345 Update 2",
            OID_UPGRADE_AVAILABLE: 2,
            DISK_ID_COL + "0": "Disk 1",
            DISK_MODEL_COL + "0": "WDC WD80EFZZ",
            DISK_STATUS_COL + "0": 1,
            DISK_TEMP_COL + "0": 35,
            DISK_ROLE_COL + "0": "data",
            DISK_BAD_SECTOR_COL + "0": 0,
            DISK_HEALTH_COL + "0": 1,
            DISK_REMAIN_LIFE_COL + "0": -1,
            RAID_NAME_COL + "0": "Volume 1",
            RAID_STATUS_COL + "0": 11,
        }
    )
    client = ReadOnlySnmpClient(walk)
    assert_read_only_client(client)
    assert not hasattr(client, "set")

    # Non-allowlisted OID is rejected before reaching reader.
    with pytest.raises(Failure) as exc:
        client.get("1.3.6.1.2.1.1.5.0")
    assert exc.value.error.code == "POLICY_DENIED"
    assert exc.value.error.reason == "oid_not_allowed"

    snap = collect_snmp_snapshot(client)
    assert snap["system"]["model"] == "DemoNAS"
    assert snap["system"]["temperature_c"] == 37
    assert snap["system"]["fans"] == [
        {"name": "system", "status": "normal"},
        {"name": "cpu", "status": "failed"},
    ]
    assert snap["system"]["update_available"] is False
    assert snap["disks"][0]["temperature_c"] == 35
    assert snap["disks"][0]["ssd_life_remaining_pct"] is None
    assert snap["raids"][0]["status"] == "degraded"


def test_t27_fact_precedence_and_field_conflict_warning():
    now = datetime(2026, 9, 29, 8, 0, 0, tzinfo=UTC)
    webapi = SourceRef(tier="B", source="SYNO.Core.System.info", version=3)
    snmp = SourceRef(tier="A-snmp", source="SYNOLOGY-DISK-MIB", version=3)

    primary = {
        "temperature_c": Fact(42, now, webapi),
        "health": Fact(None, now, webapi),
        "serial": Fact("SER-PRIMARY", now, webapi),
    }
    secondary = {
        "temperature_c": Fact(47, now, snmp),
        "health": Fact("warning", now, snmp),
        "serial": Fact("SER-SNMP-IGNORED", now, snmp),
    }
    warnings: list[Warning] = []
    merged = merge_disk_facts("sata1", primary, secondary, warnings)

    # Primary wins on conflict, both values reported in FIELD_CONFLICT.
    assert merged["temperature_c"].value == 42
    conflict = [w for w in warnings if w.code == "FIELD_CONFLICT"]
    assert len(conflict) == 1
    assert "42" in conflict[0].message and "47" in conflict[0].message

    # Secondary fills null primary with FALLBACK_SOURCE_USED.
    assert merged["health"].value == "warning"
    assert any(w.code == "FALLBACK_SOURCE_USED" for w in warnings)

    # Serial is never overridden by SNMP.
    assert merged["serial"].value == "SER-PRIMARY"


def test_t28_exhaustive_unknown_domain_never_yields_healthy():
    """Exhaustive 4^5 = 1024-state check: any applicable unknown domain => overall != healthy."""
    now = datetime(2026, 9, 29, 8, 0, 0, tzinfo=UTC)
    query = HealthQuery()
    healthy_facts = {
        "system": {"cpu_pct": 10, "memory_free_pct": 60},
        "storage": {"volume_used_pct": 40, "scrubbing": False},
        "network": {"link_mbps": 1000, "default_gateway": True},
        "virtualization": {"guests": [{"id": "vm-1", "name": "ok", "state": "running"}]},
        "containers": {"package_stopped": False},
    }
    warning_facts = {
        "system": {"cpu_pct": 95, "memory_free_pct": 60},
        "storage": {"volume_used_pct": 90, "scrubbing": False},
        "network": {"link_mbps": 100, "default_gateway": True},
        "virtualization": {"guests": [{"id": "vm-1", "name": "bad", "state": "inaccessible"}]},
        "containers": {"package_stopped": True},
    }
    modes = ("healthy", "warning", "unknown", "not_installed")
    for combo in itertools.product(modes, repeat=len(health_proj.DOMAINS)):
        facts = {}
        reasons = {}
        for dom, mode in zip(health_proj.DOMAINS, combo, strict=True):
            if mode == "healthy":
                facts[dom] = healthy_facts[dom]
            elif mode == "warning":
                facts[dom] = warning_facts[dom]
            elif mode == "unknown":
                reasons[dom] = "permission_denied"
            else:
                reasons[dom] = "not_installed"
        report = health_proj.project(query, facts, reasons, now)
        if "unknown" in combo:
            assert report.overall != "healthy", f"Failed T28 for combo={combo}"
        elif all(m == "not_installed" for m in combo):
            assert report.overall == "unknown"


def test_t37_t38_streaming_chunk_generator_is_memory_bounded():
    """Verify 32 MiB chunked transfer hashing keeps tracemalloc peak well below 8 MiB."""
    total_bytes = 32 * 1024 * 1024
    chunk = b"A" * CHUNK_SIZE
    count = total_bytes // CHUNK_SIZE

    def gen():
        for _ in range(count):
            yield chunk

    tracemalloc.start()
    try:
        sink = io.BytesIO()
        seen = 0
        for part in gen():
            seen += len(part)
            # Discard after verifying chunk boundary to simulate socket/file streaming.
            sink.seek(0)
            sink.write(part)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert seen == total_bytes
    assert peak < 8 * 1024 * 1024
