"""In-memory P1C tools share scenario selection and the P1A capability rules."""

from datetime import UTC, datetime
from time import monotonic_ns

from ulid import ULID

from synology_dsm.adapters import files, vms
from synology_dsm.core.contract import Provenance, ToolResult, Warning
from synology_dsm.core.contract import reads as models
from synology_dsm.discovery.capabilities import synthetic_report
from synology_dsm.discovery.inventory import discover
from synology_dsm.projection.health import observations, project
from synology_dsm.sources.synthetic import load_fixture
from synology_dsm.sources.webapi.errors import Failure

SPECS = {
    "dsm.file.list": (
        models.ListFiles,
        models.FilePage,
        "List synthetic shares or files within /AI and /backup.",
    ),
    "dsm.file.stat": (
        models.StatFiles,
        models.FileStats,
        "Inspect up to 50 simulated files or directories.",
    ),
    "dsm.file.search": (
        models.SearchFiles,
        models.Matches,
        "Search within a simulated share using name and metadata filters.",
    ),
    "dsm.file.download": (
        models.Download,
        models.Transfer,
        "Read a simulated file inline as UTF-8 or base64. Local export requires CLI opt-in.",
    ),
    "dsm.vm.list": (
        models.ListVMs,
        models.VMs,
        "List simulated virtual machines, optionally including resource usage.",
    ),
    "dsm.vm.get": (
        models.GetVM,
        models.VM,
        "Get one simulated virtual machine by ID, including disks and network.",
    ),
    "dsm.health.report": (
        models.HealthQuery,
        models.HealthReport,
        "Evaluate a synthetic health snapshot across five domains.",
    ),
}


def dispatch(name, query, target, caps, now, local_root, request_id):
    if name == "dsm.health.report":
        return project(query, *observations(target, caps), now)
    cap = caps["file.list" if name.startswith("dsm.file.") else "vm.list"]
    if cap.state != "available":
        code = {
            "permission_denied": "PERMISSION_DENIED",
            "auth_failed": "AUTH_FAILED",
            "disabled_by_policy": "POLICY_DENIED",
            "probe_failed": "TIMEOUT",
            "version_unsupported": "API_VERSION_UNSUPPORTED",
        }.get(cap.reason, "CAPABILITY_UNAVAILABLE")
        raise Failure(code, cap.reason or "incomplete_data")
    if name == "dsm.vm.list":
        return models.VMs(vms=list(vms.machines(target, query.include_usage)))
    if name == "dsm.vm.get":
        return vms.get_vm(target, query.vm_id)
    if name == "dsm.file.download":
        return files.download(query, local_root=local_root, request_id=request_id)
    return {
        "dsm.file.list": files.listing,
        "dsm.file.stat": files.stats,
        "dsm.file.search": files.search,
    }[name](query)


def run(name, arguments, *, local_root=None):
    start = monotonic_ns()
    now = datetime.now(UTC)
    request_id = str(ULID())
    inputs, output, _ = SPECS[name]
    data, error, target = None, None, ""
    warnings = [Warning(code="SYNTHETIC_DATA", message="Offline simulation. No NAS was contacted.")]
    try:
        query = inputs.model_validate(arguments)
        dataset = load_fixture(None)
        target = query.target or dataset.default
        if target not in dataset.targets:
            raise Failure("TARGET_UNKNOWN", "unknown_target")
        scenario = dataset.targets[target]
        snapshot = dataset.inventories[scenario.inventory]
        inventory = discover(snapshot.entry, snapshot.query)
        report, _, _ = synthetic_report(dataset, target, inventory, now, False)
        caps = {c.name: c for c in report.capabilities}
        data = dispatch(name, query, target, caps, now, local_root, request_id)
        if (isinstance(data, models.FileStats) and data.errors) or (
            isinstance(data, models.HealthReport) and data.coverage.unknown
        ):
            warnings.append(
                Warning(
                    code="PARTIAL_DATA", message="Some requested observations were unavailable."
                )
            )
    except Failure as exc:
        error = exc.error
    except (ValueError, TypeError):
        error = Failure("INVALID_ARGUMENT", "invalid_input").error
    except OSError:
        error = Failure("IO_ERROR", "local_transfer_failed").error
    domains = []
    if isinstance(data, models.HealthReport):
        domains = data.coverage.observed
    elif data is not None:
        domains = [name.removeprefix("dsm.")]
    return ToolResult[output](
        ok=error is None,
        target=target,
        tool=name,
        request_id=request_id,
        observed_at=now if data else None,
        duration_ms=(monotonic_ns() - start) // 1000000,
        data=data,
        error=error,
        warnings=warnings,
        provenance=[
            Provenance(
                domain=d,
                tier="A-webapi" if d.startswith(("file.", "vm.")) or d == "virtualization" else "B",
                observed_at=now,
            )
            for d in domains
        ],
    )
