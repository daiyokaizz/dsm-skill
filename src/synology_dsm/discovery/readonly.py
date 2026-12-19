"""Explicit configured reads: Tier A canaries, reviewed Tier B summary matrix, and TTL cache."""

from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from synology_dsm.adapters import monitor as adapt
from synology_dsm.audit import Audit
from synology_dsm.auth.session import Session
from synology_dsm.core import monitor
from synology_dsm.core.contract import (
    Capability,
    CapabilityReport,
    Operation,
    Policy,
    Privilege,
    Provenance,
    Target,
    TargetRef,
    Warning,
)
from synology_dsm.discovery.cache import (
    breaker_fingerprint,
    config_fingerprint,
    load_cached,
    store_cached,
)
from synology_dsm.sources.webapi.client import AUTH, FILES, GUESTS, INFO, Client
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.sources.webapi.monitor import (
    IDENTITY,
    PACKAGE,
    SYSTEM,
    UTILIZATION,
    MonitorClient,
)
from synology_dsm.state import private_dir

CHECKS = {
    "file.list": (FILES, "list_share", "files", "shares", "READ"),
    "vm.list": (GUESTS, "list", "observe", "guests", "OBSERVE"),
}
TIERB_LABELS = ("identity", "system", "resources", "storage", "network", "packages")
TIERB_APIS = (IDENTITY, SYSTEM, UTILIZATION, PACKAGE)


def evidence_for(status, reason, hostname, environment):
    if reason == "permission_denied":
        return "PERMISSION_BLOCKED"
    if reason == "not_installed":
        return "UNAVAILABLE_ON_TARGET"
    if status != "available" or environment != "production" or hostname.rstrip(".") == "localhost":
        return "UNKNOWN"
    try:
        if ip_address(hostname).is_loopback:
            return "UNKNOWN"
    except ValueError:
        pass  # DNS hostname
    return "VERIFIED_LIVE"


def check(session, inventory, api_name, method, field, warnings, domain, *, retry=True):
    api = inventory.apis.get(api_name)
    auth = inventory.apis.get(AUTH)
    if not api:
        return "unavailable", "not_installed", api
    if not api.selected_version or (auth and not auth.selected_version):
        return "unavailable", "version_unsupported", api
    if not session:
        return "unavailable", "not_configured", api
    if not auth:
        return "unknown", "auth_failed", api
    try:
        data = session.read(auth, api, method)
    except Failure as exc:
        err = exc.error
        if err.code == "TLS_ERROR":
            raise
        if (
            retry
            and err.upstream
            and err.upstream.api == api_name
            and err.upstream.code in (102, 103, 104)
        ):
            refreshed = session.client.inventory()
            if refreshed.inventory_hash != inventory.inventory_hash:
                session.close()
            return check(session, refreshed, api_name, method, field, warnings, domain, retry=False)
        warnings.append(Warning(code=err.code, domain=domain, message=err.message))
        if err.code.startswith("AUTH_") or err.reason in ("login_denied", "breaker_open"):
            return "unknown", "auth_failed", api
        if err.code == "PERMISSION_DENIED":
            return "unavailable", "permission_denied", api
        if err.code == "POLICY_DENIED":
            return "unavailable", "disabled_by_policy", api
        if err.reason == "license_required":
            return "unavailable", "license_required", api
        if err.code == "API_VERSION_UNSUPPORTED":
            return "unavailable", "version_unsupported", api
        if err.code == "CAPABILITY_UNAVAILABLE":
            return "unavailable", "not_installed", api
        return "unknown", "probe_failed", api
    if not isinstance(data, dict) or not isinstance(data.get(field), list):
        warnings.append(
            Warning(code="PARTIAL_DATA", domain=domain, message="Unrecognized response shape.")
        )
        return "degraded", None, api
    return "available", None, api


def _can_probe_tier_b(connection) -> bool:
    if connection.tls.insecure_skip_verify:
        return False
    observe = connection.credentials.get("observe")
    if not observe or not observe.protected:
        return False
    files = connection.credentials.get("files")
    return not (
        files
        and (
            files.account.casefold() == observe.account.casefold()
            or files.ref.casefold() == observe.ref.casefold()
        )
    )


def _tier_b_state(ok: bool, exc: Failure | None):
    if ok:
        return "available", None
    if exc is None:
        return "unavailable", "not_installed"
    reason = monitor.reason(exc)
    if reason == "auth_failed":
        return "unknown", "auth_failed"
    if reason in ("permission_denied", "version_unsupported"):
        return "unavailable", reason
    return "unknown", "probe_failed"


def _probe_tier_b(
    connection, target, state, audit, warnings, provenance, diagnostics, hostname, environment
):
    """Probe verified Tier B monitor domains using the separate protected observe profile."""
    try:
        mclient = MonitorClient(connection)
        _, apis = mclient.monitor_inventory()
    except Failure as exc:
        if exc.error.code == "TLS_ERROR":
            raise
        return Target(id=target), []
    if not any(api in apis for api in TIERB_APIS):
        return Target(id=target), []
    try:
        data, failed = monitor.collect(
            TIERB_LABELS, connection, target, state, audit, warnings, provenance, diagnostics
        )
    except Failure as exc:
        if exc.error.code == "TLS_ERROR":
            raise
        data, failed = {}, dict.fromkeys(TIERB_LABELS, exc)

    checked = datetime.now(UTC)
    target_info = Target(id=target)
    if "identity" in data or "system" in data:
        ov = adapt.overview(data.get("identity", {}), data.get("system", {}), {}, None)
        target_info = Target(
            id=target,
            model=ov.model,
            dsm_version=ov.dsm.version,
            dsm_build=ov.dsm.build,
        )

    storage = data.get("storage", {})
    specs = [
        (
            "system.overview",
            "identity" in data or "system" in data,
            failed.get("identity") or failed.get("system"),
        ),
        ("system.resources", "resources" in data, failed.get("resources")),
        (
            "storage.overview",
            "storage" in data and isinstance(storage.get("vol_info"), list),
            failed.get("storage"),
        ),
        (
            "storage.disks",
            "storage" in data and isinstance(storage.get("hdd_info"), list),
            failed.get("storage"),
        ),
        ("network.overview", "network" in data, failed.get("network")),
    ]
    caps = []
    for name, ok, exc in specs:
        status, reason = _tier_b_state(ok, exc)
        usable = status in ("available", "degraded")
        caps.append(
            Capability(
                name=name,
                state=status,
                reason=reason,
                tiers=["B"] if usable else [],
                evidence=evidence_for(status, reason, hostname, environment),
                privilege=Privilege(status="UNKNOWN_PENDING_PROBE", satisfied_by=[]),
                apis=[],
                operations=[
                    Operation(
                        name=name,
                        **{"class": "OBSERVE"},
                        allowed_by_policy=True,
                        needs_confirmation=False,
                    )
                ],
                checked_at=checked,
            )
        )
    return target_info, caps


def connected_report(settings, target, request_id, diagnostics, warnings, *, refresh=False):
    connection = settings.targets[target]
    if connection.tls.insecure_skip_verify:
        warnings.append(
            Warning(code="TLS_INSECURE", message="Local test server verification disabled.")
        )
    state = private_dir(Path(settings.state_dir).expanduser())
    audit = Audit(state, target, request_id, forward=settings.audit.forward)
    cfg_hash = config_fingerprint(settings, target)
    brk_hash = breaker_fingerprint(state, target, connection)
    if not refresh:
        cached = load_cached(state, target, cfg_hash, brk_hash, diagnostics)
        if cached is not None:
            report, provenance, cached_warnings, cache_info = cached
            warnings.extend(cached_warnings)
            audit.event("dsm.capabilities", "CACHED")
            if audit.failed:
                warnings.append(
                    Warning(code="AUDIT_UNAVAILABLE", message="Read-only audit unavailable.")
                )
            return report, provenance, cache_info

    sessions = {}
    outcome = "FAILED"
    try:
        client = Client(connection)
        started = datetime.now(UTC)
        inventory = client.inventory()
        provenance = [
            Provenance(
                domain="inventory",
                tier="A-webapi",
                observed_at=started,
                api=INFO if diagnostics else None,
                version=1,
            )
        ]
        caps = []
        for domain, (api_name, method, profile, field, permission) in CHECKS.items():
            if profile in connection.credentials:
                sessions[profile] = Session(client, connection, target, profile, state, audit)
            session = sessions.get(profile)
            checked = datetime.now(UTC)
            status, reason, api = check(
                session, inventory, api_name, method, field, warnings, domain
            )
            usable = status in ("available", "degraded")
            if usable:
                provenance.append(
                    Provenance(
                        domain=domain,
                        tier="A-webapi",
                        observed_at=checked,
                        api=api_name if diagnostics else None,
                        version=api.selected_version,
                    )
                )
            if api and api.selected_version and api.max_version > api.selected_version:
                warnings.append(
                    Warning(
                        code="NEWER_API_VERSION_AVAILABLE",
                        domain=domain,
                        message="Using a tested API version.",
                    )
                )
            audit.event(domain, status.upper(), profile)
            caps.append(
                Capability(
                    name=domain,
                    state=status,
                    reason=reason,
                    tiers=["A-webapi"] if usable else [],
                    evidence=evidence_for(
                        status, reason, client.url.hostname, settings.environment
                    ),
                    privilege=Privilege(status="UNKNOWN_PENDING_PROBE", satisfied_by=[]),
                    apis=[api] if diagnostics and api else [],
                    operations=[
                        Operation(
                            name=domain,
                            **{"class": permission},
                            allowed_by_policy=reason != "disabled_by_policy"
                            and (profile != "files" or bool(connection.file_policy.read_roots)),
                            needs_confirmation=False,
                        )
                    ],
                    checked_at=checked,
                )
            )
        target_info = Target(id=target)
        if _can_probe_tier_b(connection):
            target_info, tier_b_caps = _probe_tier_b(
                connection,
                target,
                state,
                audit,
                warnings,
                provenance,
                diagnostics,
                client.url.hostname,
                settings.environment,
            )
            caps.extend(tier_b_caps)
        outcome = "OK"
        write_roots = list(connection.file_policy.write_roots)
        enabled = ["OBSERVE", "READ", "WRITE", "DESTRUCTIVE"] if write_roots else ["OBSERVE", "READ"]
        report = CapabilityReport(
            target=target_info,
            targets=[TargetRef(id=k, is_default=k == settings.default) for k in settings.targets],
            capabilities=caps,
            policy=Policy(
                enabled_classes=enabled,
                confirmation="out_of_band",
                read_roots=list(connection.file_policy.read_roots),
                write_roots=write_roots or None,
            ),
            discovered_at=started,
        )
        store_cached(
            state,
            target,
            cfg_hash,
            breaker_fingerprint(state, target, connection),
            diagnostics,
            report,
            provenance,
            warnings,
        )
        return report, provenance, None
    except Failure as exc:
        outcome = exc.error.code
        raise
    finally:
        for session in sessions.values():
            session.close()
        audit.event("dsm.capabilities", outcome)
        if audit.failed:
            warnings.append(
                Warning(code="AUDIT_UNAVAILABLE", message="Read-only audit unavailable.")
            )
