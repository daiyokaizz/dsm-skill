"""Explicit --config runner for live read-only tools."""

import json
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from threading import Lock, Semaphore
from time import monotonic, monotonic_ns

from ulid import ULID

from synology_dsm.adapters import live_files, live_vms
from synology_dsm.audit import Audit
from synology_dsm.auth.session import Session
from synology_dsm.config import Settings
from synology_dsm.core import monitor, reads
from synology_dsm.core.contract import Cache, Error, Provenance, ToolResult, Warning
from synology_dsm.core.contract import reads as models
from synology_dsm.discovery.cache import breaker_fingerprint, config_fingerprint
from synology_dsm.sources.webapi.client import (
    AUTH,
    FILES,
    FS_DOWNLOAD,
    FS_SEARCH,
    GUESTS,
    Client,
)
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir

PRIMARY_API = {
    "dsm.file.list": FILES,
    "dsm.file.stat": FILES,
    "dsm.file.search": FS_SEARCH,
    "dsm.file.download": FS_DOWNLOAD,
    "dsm.vm.list": GUESTS,
    "dsm.vm.get": GUESTS,
}
MONITOR_DESCRIPTIONS = {
    "dsm.system.overview": "Read DSM model, firmware version, CPU, memory, uptime, timezone and temperature.",
    "dsm.system.resources": "Read CPU, load average, memory, swap, disk I/O and network rate summaries.",
    "dsm.storage.overview": "Read storage volume capacity and disk health summaries.",
    "dsm.storage.disks": "List observed disks with temperature, status and SMART summary.",
    "dsm.network.overview": "Read hostname, DNS, gateways, interface status and traffic rates.",
    "dsm.health.report": "Evaluate configured NAS health across observed domains using versioned rules.",
}
PER_TARGET_CONCURRENCY = 4
OBSERVE_CACHE_TTL_S = 5.0
OBSERVE_CACHE_MAX_ENTRIES = 64
OBSERVE_TOOLS = frozenset({"dsm.vm.list", "dsm.vm.get", *monitor.SPECS})


def run(
    name: str,
    arguments: dict,
    *,
    config: Path,
    local_root: Path | None = None,
    diagnostics: bool = False,
):
    if name not in PRIMARY_API and name not in monitor.SPECS:
        raise ValueError(f"Unsupported live read tool: {name}")
    start = monotonic_ns()
    request_id = str(ULID())
    inputs, output = monitor.SPECS[name] if name in monitor.SPECS else reads.SPECS[name][:2]
    data = error = observed = None
    target = ""
    warnings: list[Warning] = []
    provenance: list[Provenance] = []
    audit = None
    session = None
    profile = "files" if name.startswith("dsm.file.") else "observe"
    outcome = "FAILED"
    query = None
    try:
        query = inputs.model_validate(arguments)
        target = query.target or ""
        settings = Settings.load(config)
        target = query.target or settings.default or ""
        if not target:
            raise Failure("INVALID_ARGUMENT", "target_required")
        if target not in settings.targets:
            raise Failure("TARGET_UNKNOWN", "unknown_target")
        connection = settings.targets[target]
        if connection.tls.insecure_skip_verify:
            warnings.append(
                Warning(code="TLS_INSECURE", message="Local test server verification disabled.")
            )
        state = private_dir(Path(settings.state_dir).expanduser())
        audit = Audit(state, target, request_id, forward=settings.audit.forward)
        if profile not in connection.credentials:
            raise Failure("CAPABILITY_UNAVAILABLE", "not_configured")
        if profile == "files":
            policy = connection.file_policy
            if not policy.read_roots:
                raise Failure("POLICY_DENIED", "outside_read_roots")
            if isinstance(query, models.StatFiles):
                # Mixed batches retain per-item errors. Never send a wholly denied batch.
                if not any(live_files.path_in_policy(path, policy) for path in query.paths):
                    raise Failure("POLICY_DENIED", "outside_read_roots")
            else:
                path = query.root if isinstance(query, models.SearchFiles) else query.path
                if path is not None:
                    live_files.validate_remote_path(path, policy)
            if isinstance(query, models.Download) and isinstance(query.destination, models.Local):
                if local_root is None:
                    raise Failure("POLICY_DENIED", "outside_local_roots")
                if query.destination.conflict_policy == "overwrite":
                    raise Failure("POLICY_DENIED", "overwrite_disabled")
        if name in monitor.SPECS:
            data = monitor.read(
                name, query, connection, target, state, audit, warnings, provenance, diagnostics
            )
            observed = datetime.now(UTC)
        else:
            client = Client(connection)
            inventory = client.inventory()
            auth = inventory.apis.get(AUTH)
            if not auth or auth.selected_version != 6:
                raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
            session = Session(client, connection, target, profile, state, audit)
            if name == "dsm.file.list":
                data = live_files.listing(
                    session, auth, inventory, connection.file_policy, query, warnings
                )
            elif name == "dsm.file.stat":
                data = live_files.stats(
                    session,
                    auth,
                    inventory,
                    connection.file_policy,
                    query,
                    warnings,
                    diagnostics=diagnostics,
                )
            elif name == "dsm.file.search":
                data = live_files.search(
                    session, auth, inventory, connection.file_policy, query, warnings
                )
            elif name == "dsm.file.download":
                data = live_files.download(
                    session,
                    auth,
                    inventory,
                    connection.file_policy,
                    query,
                    local_root=local_root,
                    request_id=request_id,
                    warnings=warnings,
                )
            elif name == "dsm.vm.list":
                data = live_vms.list_vms(session, auth, inventory, query)
            elif name == "dsm.vm.get":
                data = live_vms.get_vm(session, auth, inventory, query)
            observed = datetime.now(UTC)
            if isinstance(data, models.FileStats) and data.errors:
                warnings.append(
                    Warning(
                        code="PARTIAL_DATA", message="Some requested observations were unavailable."
                    )
                )
            api_name = PRIMARY_API[name]
            api_info = inventory.apis.get(api_name)
            provenance.append(
                Provenance(
                    domain=name.removeprefix("dsm."),
                    tier="A-webapi",
                    observed_at=observed,
                    api=api_name if diagnostics else None,
                    version=api_info.selected_version if api_info else None,
                )
            )
        outcome = "OK"
    except Failure as exc:
        outcome = exc.error.code
        error = exc.error
        if error.upstream and not diagnostics:
            error.upstream.api = None
            error.upstream.method = None
    except (ValueError, TypeError):
        outcome = "INVALID_ARGUMENT"
        if query is None:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_input",
                message="Invalid tool arguments.",
            )
        else:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_config",
                message="Cannot use local configuration or private state.",
            )
    except OSError:
        outcome = "IO_ERROR"
        if query is not None and audit is None:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_config",
                message="Cannot use local configuration or private state.",
            )
        else:
            error = Failure("IO_ERROR", "local_transfer_failed").error
    finally:
        if session is not None:
            session.close()
        if audit is not None:
            audit.event(name, outcome, profile)
            if audit.failed:
                warnings.append(
                    Warning(code="AUDIT_UNAVAILABLE", message="Read-only audit unavailable.")
                )
    return ToolResult[output](
        ok=error is None,
        target=target,
        tool=name,
        request_id=request_id,
        observed_at=observed if data is not None else None,
        duration_ms=(monotonic_ns() - start) // 1_000_000,
        data=data,
        error=error,
        warnings=warnings,
        provenance=provenance,
    )


class ObservationCache:
    """In-memory 5 s OBSERVE cache scoped to one MCP/HTTP server instance (ARCHITECTURE §7)."""

    def __init__(self, *, ttl_s: float = OBSERVE_CACHE_TTL_S, clock=monotonic):
        self.ttl_s = ttl_s
        self.clock = clock
        self._lock = Lock()
        self._entries: dict[tuple, tuple[float, object]] = {}

    def _key_and_ttl(self, name: str, arguments: dict, settings: Settings):
        inputs = monitor.SPECS[name][0] if name in monitor.SPECS else reads.SPECS[name][0]
        query = inputs.model_validate(arguments)
        target = query.target or settings.default or ""
        if not target or target not in settings.targets:
            return None, None, None, None, None
        conn = settings.targets[target]
        state = private_dir(Path(settings.state_dir).expanduser())
        cfg_hash = config_fingerprint(settings, target)
        brk_hash = breaker_fingerprint(state, target, conn)
        dumped = query.model_dump(mode="json")
        max_age = self.ttl_s
        if name == "dsm.health.report":
            max_age = min(self.ttl_s, float(query.max_age_s))
            dumped.pop("max_age_s", None)
            if isinstance(dumped.get("domains"), list):
                dumped["domains"] = sorted(set(dumped["domains"]))
        dumped["target"] = target
        key = (name, target, json.dumps(dumped, sort_keys=True, separators=(",", ":")), cfg_hash, brk_hash)
        return key, max_age, target, state, conn

    def get(self, name: str, arguments: dict, config: Path):
        if name not in OBSERVE_TOOLS or not isinstance(arguments, dict):
            return None
        start = monotonic_ns()
        try:
            settings = Settings.load(config)
            key, max_age, target, state, _ = self._key_and_ttl(name, arguments, settings)
        except (ValueError, OSError):
            return None
        if key is None or max_age <= 0:
            return None
        now = self.clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            stored_at, result = entry
            age_s = now - stored_at
            if age_s < 0 or age_s > max_age:
                self._entries.pop(key, None)
                return None
        request_id = str(ULID())
        audit = Audit(state, target, request_id)
        audit.event(name, "CACHED", "observe")
        warnings = list(result.warnings)
        if audit.failed:
            warnings.append(Warning(code="AUDIT_UNAVAILABLE", message="Read-only audit unavailable."))
        return result.model_copy(
            update={
                "request_id": request_id,
                "duration_ms": (monotonic_ns() - start) // 1_000_000,
                "warnings": warnings,
                "cache": Cache(hit=True, age_ms=int(age_s * 1000)),
            }
        )

    def put(self, name: str, arguments: dict, config: Path, result) -> None:
        if name not in OBSERVE_TOOLS or not result.ok or not isinstance(arguments, dict):
            return
        try:
            settings = Settings.load(config)
            key, max_age, _, _, _ = self._key_and_ttl(name, arguments, settings)
        except (ValueError, OSError):
            return
        if key is None or max_age <= 0:
            return
        now = self.clock()
        with self._lock:
            if len(self._entries) >= OBSERVE_CACHE_MAX_ENTRIES:
                expired = [k for k, (ts, _) in self._entries.items() if now - ts > self.ttl_s]
                for k in expired:
                    self._entries.pop(k, None)
                if len(self._entries) >= OBSERVE_CACHE_MAX_ENTRIES:
                    self._entries.pop(next(iter(self._entries)))
            self._entries[key] = (now, result)


def live_catalog(config: Path, *, observe_cache: ObservationCache | None = None) -> dict:
    """Build a strictly read-only live tool catalog for MCP and loopback HTTP.

    Validates local configuration and verifies the audit hash chain on startup.
    Local file exports and diagnostic API names are permanently disabled.
    """
    from synology_dsm.core.registry import Tool, capabilities

    settings = Settings.load(config)
    state = private_dir(Path(settings.state_dir).expanduser())
    audit = Audit(state, "", "")
    if audit.directory.exists():
        audit.verify()

    obs_cache = observe_cache if observe_cache is not None else ObservationCache()
    guard = Lock()
    limiters: dict[str, Semaphore] = {}

    def limiter(target: str) -> Semaphore:
        with guard:
            sem = limiters.get(target)
            if sem is None:
                sem = Semaphore(PER_TARGET_CONCURRENCY)
                limiters[target] = sem
            return sem

    def invoke(fn, arguments: dict, *, cache_name: str | None = None):
        if cache_name is not None:
            cached = obs_cache.get(cache_name, arguments, config)
            if cached is not None:
                return cached
        key = (
            arguments.get("target")
            if isinstance(arguments, dict) and isinstance(arguments.get("target"), str)
            else "__default__"
        )
        with limiter(key):
            if cache_name is not None:
                cached = obs_cache.get(cache_name, arguments, config)
                if cached is not None:
                    return cached
            result = fn(arguments)
            if cache_name is not None:
                obs_cache.put(cache_name, arguments, config, result)
            return result

    from synology_dsm.core.contract import CapabilitiesInput
    from synology_dsm.core.registry import CapabilitiesResult

    catalog = {
        "dsm.capabilities": Tool(
            CapabilitiesInput,
            CapabilitiesResult,
            partial(invoke, partial(capabilities, config=config, diagnostics=False)),
            "Describe configured NAS capabilities, read roots and permission limitations.",
        )
    }
    for name in (
        "dsm.file.list",
        "dsm.file.stat",
        "dsm.file.search",
        "dsm.file.download",
        "dsm.vm.list",
        "dsm.vm.get",
    ):
        inputs, output, description = reads.SPECS[name]
        desc = (
            "Read a configured NAS file inline as UTF-8 or base64 (local export disabled over MCP/HTTP)."
            if name == "dsm.file.download"
            else description.replace("simulated", "configured NAS").replace("synthetic", "configured NAS")
        )
        catalog[name] = Tool(
            inputs,
            ToolResult[output],
            partial(
                invoke,
                partial(run, name, config=config, local_root=None, diagnostics=False),
                cache_name=name if name in OBSERVE_TOOLS else None,
            ),
            desc,
        )
    for name, (inputs, output) in monitor.SPECS.items():
        catalog[name] = Tool(
            inputs,
            ToolResult[output],
            partial(
                invoke,
                partial(run, name, config=config, local_root=None, diagnostics=False),
                cache_name=name,
            ),
            MONITOR_DESCRIPTIONS[name],
        )
    return catalog
