"""Synthetic TLS server for the reviewed monitor subset. Never use a real profile."""

import json

import pytest
from typer.testing import CliRunner

from synology_dsm.adapters import monitor as adapt
from synology_dsm.audit import Audit
from synology_dsm.config import Settings
from synology_dsm.core import live_reads
from synology_dsm.sources.webapi.client import FILES, UTILIZATION, Client
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.sources.webapi.monitor import ENTRY, IDENTITY, PACKAGE, SYSTEM, MonitorClient
from synology_dsm.transports.cli import app
from tests.contract.test_readonly import SECRET, access_fixture, nas  # noqa: F401


@pytest.fixture
def peer(nas, monkeypatch):  # noqa: F811
    access_fixture(nas, monkeypatch)
    for api, low, high in ((IDENTITY, 2, 2), (SYSTEM, 1, 3), (PACKAGE, 1, 2)):
        nas.inventory[api] = {
            "path": ENTRY,
            "minVersion": low,
            "maxVersion": high,
            "requestFormat": "JSON",
        }
    nas.monitor = {
        (IDENTITY, None): {
            "version_string": "DSM 7.2.0-12345 Update 2",
            "model": "DemoNAS",
            "serial": SECRET,
            "temperature": 40,
            "temperature_warn": False,
            "uptime": 200,
        },
        (SYSTEM, None): {
            "cpu_family": "Test",
            "cpu_cores": "4",
            "ram_size": 10240,
            "time_zone": "UTC",
        },
        (SYSTEM, "storage_v2"): {
            "hdd_info": [
                {
                    "id": "sata1",
                    "name": "Drive 1",
                    "size_total": "4000787030016",
                    "diskType": "SATA",
                    "isSsd": False,
                    "status": "normal",
                    "smart_status": "normal",
                    "temp": 36,
                    "serial": SECRET,
                },
                {
                    "id": "nvme0n1",
                    "size_total": "1000000000000",
                    "isSsd": True,
                    "remain_life": {"value": 95},
                },
            ],
            "vol_info": [
                {
                    "volume": "volume_1",
                    "total_size": "1000000000000",
                    "used_size": "420000000000",
                    "status": "normal",
                    "desc": SECRET,
                }
            ],
        },
        (SYSTEM, "network"): {
            "hostname": "test.invalid",
            "gateway": "192.0.2.1",
            "dns": "192.0.2.2, 192.0.2.3",
            "nif": [
                {
                    "id": "ovs_eth0",
                    "addr": "192.0.2.10",
                    "mask": "255.255.255.0",
                    "status": "connected",
                    "speed": 2500,
                    "mtu": 1500,
                    "duplex": True,
                }
            ],
        },
        (PACKAGE, None): {
            "packages": [
                {
                    "id": "ContainerManager",
                    "name": "Container Manager",
                    "version": "24.0.2-1543",
                    "timestamp": 1760000000,
                    "additional": {},
                },
                {
                    "id": "FileStation",
                    "name": "File Station",
                    "version": "1.4.2-1510",
                    "additional": {"status": "running"},
                },
            ],
            "total": 2,
        },
        (UTILIZATION, None): {
            "cpu": {"user_load": 10, "system_load": 5, "other_load": 1, "1min_load": 123},
            "memory": {
                "total_real": 3000,
                "avail_real": 20,
                "real_usage": 30,
                "cached": 2000,
                "total_swap": 1024,
                "avail_swap": 768,
            },
            "network": [
                {"device": "total", "rx": 999, "tx": 999},
                {"device": "eth0", "rx": 42, "tx": 0},
            ],
            "disk": {
                "disk": [{"device": "sata1", "read_byte": 512, "write_byte": 3, "utilization": 2}]
            },
        },
    }
    nas.invoke = lambda name, **kw: live_reads.run("dsm." + name, kw, config=nas.write())
    return nas


def test_six_configured_cli_commands(peer):
    for name in (
        "system overview",
        "system resources",
        "storage overview",
        "storage disks",
        "network overview",
        "health report",
    ):
        output = CliRunner().invoke(app, [*name.split(), "--config", str(peer.write())])
        assert output.exit_code == 0, output.stdout
        result = json.loads(output.stdout)
        assert result["ok"] and result["data"] and result["provenance"]
        assert all(v["tier"] == "B" for v in result["provenance"])
        assert "SYNO." not in output.stdout and SECRET not in output.stdout
    assert peer.count["login"] == peer.count["logout"] == 6
    assert all(
        f["account"] == SECRET + "observe" for _, f, _ in peer.calls if f["method"] == "login"
    )
    assert all("?" not in url and "device_id" not in f for url, f, _ in peer.calls)
    assert Audit(peer.state, "local", "").verify() > 0
    for p in (peer.state / "audit").glob("*.jsonl"):
        assert not any(
            value in p.read_text() for value in (SECRET, "192.0.2.", "test.invalid", "sata1")
        )


def test_system_and_rates(peer):
    o = peer.invoke("system.overview").data
    assert (o.dsm.version, o.dsm.build, o.dsm.update) == ("7.2.0", 12345, 2)
    assert o.cpu.cores == 4 and o.memory_bytes == 10240 * 1024**2 and o.serial is None
    assert [(p.id, p.version, p.status) for p in o.packages] == [
        ("ContainerManager", "24.0.2-1543", "unknown"),
        ("FileStation", "1.4.2-1510", "running"),
    ]
    # Packages failure degrades gracefully while keeping the rest of system overview intact.
    peer.errors["list"] = [105]
    degraded = peer.invoke("system.overview")
    assert degraded.ok and degraded.data.packages is None
    assert any(w.code == "PERMISSION_DENIED" and w.domain == "packages" for w in degraded.warnings)
    data = peer.invoke("system.resources").data
    assert data.cpu.total_pct == 16 and data.cpu.load_1 == 1.23
    assert data.memory.total_bytes == 3000 * 1024 and data.memory.available_bytes is None
    assert data.swap.free_bytes == 768 * 1024 and data.disks_io[0].read_bytes_per_s == 512
    assert len(data.network) == 1 and data.network[0].rx_bytes_per_s == 42
    assert data.sample_window_s is None


def test_storage_honors_disk_filters_and_skips_smart(peer):
    v = peer.invoke("storage.overview").data.volumes[0]
    assert v.size_bytes == 1000000000000 and v.free_bytes == 580000000000
    r = peer.invoke("storage.disks", disk_id="nvme0n1", include_smart=True)
    assert r.ok and len(r.data.disks) == 1 and r.data.disks[0].type == "nvme"
    assert r.data.disks[0].smart_attributes is None and any(
        w.code == "SMART_UNAVAILABLE" for w in r.warnings
    )
    assert peer.invoke("storage.disks", disk_id="missing").error.code == "NOT_FOUND"
    assert all("Smart" not in f["api"] and "Storage.CGI" not in f["api"] for _, f, _ in peer.calls)


def test_ovs_identity_and_counters(peer):
    n = peer.invoke("network.overview").data
    nic = n.interfaces[0]
    assert nic.state == "up" and nic.duplex == "full" and nic.ipv4[0].prefix_len == 24
    assert nic.rx_bytes_per_s == 42 and nic.tx_bytes_per_s == 0 and nic.rx_bytes is None
    assert n.default_gateway_v4 == "192.0.2.1" and len(n.dns_servers) == 2
    peer.monitor[(SYSTEM, "network")]["nif"].append({"id": "eth0"})
    rows = peer.invoke("network.overview").data.interfaces
    assert rows[0].rx_bytes_per_s is None and rows[1].rx_bytes_per_s == 42


def test_health_missing_coverage_and_severity(peer):
    report = peer.invoke("health.report").data
    assert peer.count["login"] == peer.count["logout"] == peer.count["get"] == 1
    assert peer.count["info"] == 3 and peer.count["getinfo"] == 1
    assert report.overall == "unknown" and not report.issues
    assert report.coverage.unknown == ["virtualization", "containers"]
    assert report.storage.coverage == "partial" and report.storage.summary["pools"] is None
    peer.monitor[(SYSTEM, "storage_v2")]["vol_info"][0]["used_size"] = "950000000000"
    peer.monitor[(SYSTEM, "storage_v2")]["hdd_info"][0]["temp"] = 52
    peer.monitor[(UTILIZATION, None)]["cpu"]["user_load"] = 90
    r = peer.invoke("health.report", domains=["storage"]).data
    assert r.overall == "critical" and [i.code for i in r.issues] == [
        "VOLUME_SPACE_CRITICAL",
        "DISK_TEMPERATURE_HIGH",
    ]
    assert r.issues[0].resource.id == "volume_1" and r.coverage.observed == ["storage"]
    assert peer.count["get"] == 1
    peer.calls.clear()
    assert peer.invoke("health.report", domains=["containers"]).data.overall == "unknown"
    assert not peer.calls


def test_denied_domain_does_not_prevent_other_reads(peer):
    peer.errors["info"] = [None, 105, None]
    r = peer.invoke("health.report")
    assert r.ok and r.data.storage.unavailable_reason == "permission_denied"
    assert r.data.coverage.observed == ["system", "network"] and peer.count["info"] == 3
    peer.errors["info"] = [105]
    assert peer.invoke("storage.overview").error.code == "PERMISSION_DENIED"
    peer.errors["get"] = [105]
    n = peer.invoke("network.overview")
    assert n.ok and n.data.interfaces[0].tx_bytes_per_s is None


def test_version_allowlist_and_bad_shapes(peer):
    peer.inventory[SYSTEM]["maxVersion"] = 2
    assert peer.invoke("storage.disks").ok
    assert next(f for _, f, _ in peer.calls if f["method"] == "info")["version"] == "1"
    peer.inventory[SYSTEM]["minVersion"] = 2
    assert peer.invoke("storage.disks").error.code == "API_VERSION_UNSUPPORTED"
    peer.monitor[UTILIZATION, None] = {"unexpected": SECRET}
    r = peer.invoke("system.resources")
    assert not r.ok and SECRET not in r.model_dump_json()
    assert adapt.number(True) is None and adapt.number("-1") is None
    assert adapt.number("9" * 50) is None


def test_dedicated_transport_cannot_be_used_for_other_actions(peer):
    conn = Settings.load(peer.write()).targets["local"]
    client = MonitorClient(conn)
    for api, method, args in [
        (SYSTEM, "shutdown", {}),
        (SYSTEM, "info", {"type": '"other"'}),
        (PACKAGE, "start", {}),
        (PACKAGE, "list", {"extra": "1"}),
        (FILES, "list_share", {}),
        (UTILIZATION, "get", {"extra": "1"}),
    ]:
        with pytest.raises(Failure):
            client.post(api, method, 1, ENTRY, fields=args)
    with pytest.raises(Failure):
        client.post(PACKAGE, "list", 1, ENTRY)  # Only v2 is allowed (v1 returned 105).
    with pytest.raises(Failure):
        Client(conn).post(SYSTEM, "info", 1, ENTRY)
    assert not peer.calls


def test_login_denial_does_not_retry_or_report_healthy(peer):
    peer.errors["login"] = [402]
    r = peer.invoke("health.report")
    assert (
        r.ok and r.data.overall == "unknown" and r.data.system.unavailable_reason == "auth_failed"
    )
    assert peer.count["login"] == 1 and peer.count["info"] == 0
    assert SECRET not in r.model_dump_json()


def test_no_config_no_live_or_sandbox(peer, tmp_path):
    runner = CliRunner()
    assert runner.invoke(app, ["system", "overview"]).exit_code != 0
    assert (
        runner.invoke(
            app,
            [
                "--sandbox",
                str(tmp_path / "box"),
                "storage",
                "overview",
                "--config",
                str(peer.write()),
            ],
        ).exit_code
        != 0
    )
    assert not peer.calls


@pytest.mark.parametrize("address,alarm", [("169.254.20.50", False), ("192.0.2.23", True)])
def test_down_links_keep_evidence_without_assuming_dhcp(peer, address, alarm):
    peer.monitor[SYSTEM, "network"]["nif"][0].update(status="disconnected", addr=address)
    h = peer.invoke("health.report", domains=["network"]).data
    assert h.network.summary["links_up"] == 0
    if alarm:
        assert h.overall == "warning" and h.issues[0].code == "INTERFACE_DOWN"
    else:
        assert not h.issues and h.overall == "unknown"
        assert h.notices[0].code == "NOTICE_LINK_LOCAL_DOWN"


def test_unverified_shapes_and_duplicate_traffic(peer):
    peer.monitor[UTILIZATION, None]["network"].append({"device": "eth0", "rx": 55, "tx": 18})
    assert peer.invoke("network.overview").data.interfaces[0].rx_bytes_per_s is None
    row = peer.monitor[SYSTEM, "storage_v2"]["vol_info"][0]
    row.update(total_size="20", used_size="30", status="new_status")
    volume = peer.invoke("storage.overview").data.volumes[0]
    assert volume.used_bytes is None and volume.free_bytes is None
    assert volume.status == "unknown" and volume.status_raw == "new_status"


def test_disabled_profile_never_connects(peer):
    peer.target["credentials"]["observe"]["source"] = "env"
    assert peer.invoke("system.resources").error.code == "POLICY_DENIED"
    assert not peer.calls
