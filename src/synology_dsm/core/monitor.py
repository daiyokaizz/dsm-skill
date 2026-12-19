"""One protected session per configured observation. Share reads within a report."""

from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic

from synology_dsm.adapters import monitor as adapt
from synology_dsm.auth.session import ProbeSession
from synology_dsm.core.contract import Provenance, Warning
from synology_dsm.core.contract import monitor as m
from synology_dsm.core.contract.reads import HealthQuery, HealthReport, Query
from synology_dsm.discovery.access import record
from synology_dsm.discovery.identity import verify_identity
from synology_dsm.projection.health import DOMAINS
from synology_dsm.projection.monitor import project
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.sources.webapi.monitor import READS, MonitorClient, fetch

SPECS = {
    "dsm.system.overview": (Query, m.SystemOverview),
    "dsm.system.resources": (Query, m.SystemResources),
    "dsm.storage.overview": (Query, m.StorageOverview),
    "dsm.storage.disks": (m.DiskQuery, m.Disks),
    "dsm.network.overview": (Query, m.NetworkOverview),
    "dsm.health.report": (HealthQuery, HealthReport),
}
SOURCES = {
    "dsm.system.overview": ("identity", "system", "network", "packages"),
    "dsm.system.resources": ("resources",),
    "dsm.storage.overview": ("storage",),
    "dsm.storage.disks": ("storage",),
    "dsm.network.overview": ("network", "resources"),
}
HEALTH_SOURCES = {
    "system": ("identity", "system", "resources"),
    "storage": ("storage",),
    "network": ("network",),
}
EXPECTED = {
    "identity": {"model", "temperature", "temperature_warn", "version_string", "uptime"},
    "system": {"model", "cpu_cores", "ram_size", "firmware_ver", "sys_temp"},
    "storage": {"vol_info", "hdd_info"},
    "resources": {"cpu", "memory", "disk", "network"},
    "network": {"nif", "dns", "gateway", "hostname"},
    "packages": {"packages"},
}


def valid(label, data):
    if not EXPECTED[label].intersection(data):
        return False
    if label == "packages":
        return isinstance(data.get("packages"), list)
    if label == "storage":
        return any(isinstance(data.get(k), list) for k in ("vol_info", "hdd_info"))
    if label == "network":
        return isinstance(data.get("nif"), list) or any(
            adapt.text(data.get(k)) for k in ("hostname", "gateway", "dns")
        )
    if label == "resources":
        return any(adapt.obj(data.get(k)) for k in ("cpu", "memory", "disk")) or bool(
            adapt.rows(data.get("network"))
        )
    return any(type(data.get(k)) in (int, str, bool) for k in EXPECTED[label])


def collect(labels, conn, target, state, audit, warnings, provenance, diagnostics):
    data, failed = {}, {}
    if not labels:
        return data, failed
    cred = conn.credentials["observe"]
    files = conn.credentials.get("files")
    if not cred.protected or (
        files
        and (
            files.account.casefold() == cred.account.casefold()
            or files.ref.casefold() == cred.ref.casefold()
        )
    ):
        raise Failure("POLICY_DENIED", "separate_keyring_profiles_required")
    client = MonitorClient(conn)
    session = ProbeSession(client, conn, target, "observe", state, audit)
    deadline = monotonic() + 20
    record(audit, "monitor.start", "OK", "observe")
    try:
        auth, apis = client.monitor_inventory()
        record(audit, "monitor.inventory", "OK", "observe")
        session.prepare()
        session.acquire(auth)
        if audit.failed:
            raise Failure("INTERNAL_ERROR", "audit_unavailable")
        for index, label in enumerate(labels):
            event = "monitor." + label
            try:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise Failure("TIMEOUT", "observation_deadline")
                raw, version = fetch(session, apis, label, min(5, remaining))
                if not valid(label, raw):
                    raise Failure("DSM_ERROR", "unknown_shape")
                if label == "identity":
                    model_id = adapt.text(raw.get("model"))
                    serial_id = adapt.text(raw.get("serial"))
                    if model_id and serial_id:
                        verify_identity(state, target, model=model_id, serial=serial_id)
            except Failure as exc:
                record(audit, event, exc.error.code, "observe")
                if exc.error.code in ("TLS_ERROR", "POLICY_DENIED"):
                    raise
                failed[label] = exc
                if exc.error.code.startswith("AUTH_"):
                    for remaining_label in labels[index + 1 :]:
                        failed[remaining_label] = exc
                    break
                continue
            data[label] = raw
            provenance.append(
                Provenance(
                    domain=label,
                    tier="B",
                    observed_at=datetime.now(UTC),
                    api=READS[label][0] if diagnostics else None,
                    version=version,
                )
            )
            record(audit, event, "OK", "observe")
    finally:
        session.forget()
        if session.ticket and not session.close():
            warnings.append(
                Warning(
                    code="LOGOUT_FAILED", message="Could not confirm observation session logout."
                )
            )
    return data, failed


def reason(exc):
    if not exc:
        return "probe_failed"
    code = exc.error.code
    if code.startswith("AUTH_") or exc.error.reason in ("login_denied", "breaker_open"):
        return "auth_failed"
    return {
        "PERMISSION_DENIED": "permission_denied",
        "API_VERSION_UNSUPPORTED": "version_unsupported",
        "CAPABILITY_UNAVAILABLE": "probe_failed",
    }.get(code, "probe_failed")


@dataclass(frozen=True)
class Snapshot:
    at: datetime
    sources: set[str]
    failed: dict[str, Failure]
    overview: m.SystemOverview
    resources: m.SystemResources
    storage: m.StorageOverview
    disks: m.Disks
    network: m.NetworkOverview

    def report(self, selected):
        reasons = {}
        for d in selected:
            if d not in HEALTH_SOURCES:
                reasons[d] = "not_configured"
            elif not any(source in self.sources for source in HEALTH_SOURCES[d]):
                reasons[d] = reason(
                    next((self.failed[k] for k in HEALTH_SOURCES[d] if k in self.failed), None)
                )
        return project(
            selected,
            self.at,
            self.overview if {"identity", "system"} & self.sources else None,
            self.resources if "resources" in self.sources else None,
            self.storage if "storage" in self.sources else None,
            self.disks,
            self.network if "network" in self.sources else None,
            reasons,
        )


def normalize(data, failed):
    info = data.get("identity", {})
    system = data.get("system", {})
    net = data.get("network", {})
    storage = data.get("storage", {})
    util = adapt.resources(data.get("resources", {}))
    devices = adapt.disks(storage)
    volumes = adapt.storage(storage, devices)
    network = adapt.network(net, util)
    overview = adapt.overview(info, system, net, data.get("packages"))

    return Snapshot(datetime.now(UTC), set(data), failed, overview, util, volumes, devices, network)


def read(name, query, conn, target, state, audit, warnings, provenance, diagnostics):
    health = isinstance(query, HealthQuery)
    selected = set(query.domains or DOMAINS) if health else set()
    labels = (
        tuple(k for d, group in HEALTH_SOURCES.items() if d in selected for k in group)
        if health
        else SOURCES[name]
    )
    try:
        data, failed = collect(
            labels, conn, target, state, audit, warnings, provenance, diagnostics
        )
    except Failure as exc:
        if not health or reason(exc) != "auth_failed":
            raise
        data, failed = {}, dict.fromkeys(labels, exc)
    if failed:
        for label, exc in failed.items():
            warnings.append(
                Warning(code=exc.error.code, domain=label, message="Observation unavailable.")
            )
    if not data and failed:
        first = next(iter(failed.values()))
        if not health or all(
            x.error.code in ("TIMEOUT", "CONNECTION_FAILED") for x in failed.values()
        ):
            raise first

    snapshot = normalize(data, failed)
    devices = snapshot.disks

    def partial(message):
        warnings.append(Warning(code="PARTIAL_DATA", message=message))

    if health:
        partial("Summary coverage only. Unobserved checks remain unknown.")
        return snapshot.report(selected)
    if name == "dsm.system.overview":
        partial(
            "Power, fan failure, package run state and update checks are unavailable."
            if "packages" in data
            else "Power, fan failure, packages and update checks are unavailable."
        )
        return snapshot.overview
    if name == "dsm.system.resources":
        partial("Kernel available memory is not reported. Free memory is not equivalent.")
        return snapshot.resources
    if name == "dsm.network.overview":
        if "network" not in data:
            raise failed["network"]
        partial("Interface summaries only. Cumulative traffic counters are unavailable.")
        return snapshot.network
    storage = data.get("storage", {})
    if name == "dsm.storage.overview":
        if not isinstance(storage.get("vol_info"), list):
            raise Failure("CAPABILITY_UNAVAILABLE", "volume_summary_unavailable")
        partial("Pool layout, RAID and authoritative disk health are unavailable.")
        return snapshot.storage
    if not isinstance(storage.get("hdd_info"), list):
        raise Failure("CAPABILITY_UNAVAILABLE", "disk_summary_unavailable")
    if query.disk_id is not None:
        devices.disks = [d for d in devices.disks if d.id == query.disk_id]
        if not devices.disks:
            raise Failure("NOT_FOUND", "disk_id_unknown")
    if query.include_smart:
        warnings.append(
            Warning(
                code="SMART_UNAVAILABLE",
                domain="storage",
                message="Only the SMART summary is available.",
            )
        )
    partial("Disk summary only. No detailed SMART data or pool membership.")
    return devices
