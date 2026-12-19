"""Derive a report from a synthetic inventory and independent read checks."""

from datetime import datetime

from synology_dsm.core.contract import (
    Capability,
    CapabilityReport,
    DiscoveredApi,
    Operation,
    Policy,
    Privilege,
    Provenance,
    Reason,
    Target,
    TargetRef,
    Warning,
)
from synology_dsm.discovery.inventory import Inventory
from synology_dsm.sources.synthetic import Canary, Dataset

# Capability names describe DSM reads. They do not register callable tools.
READS = {
    "file.list": ("SYNO.FileStation.List", "READ", "A-webapi"),
    "vm.list": ("SYNO.Virtualization.API.Guest", "OBSERVE", "A-webapi"),
    "container.list": ("SYNO.Docker.Container", "OBSERVE", "B"),
}

OUTCOMES = {
    "ok": ("available", None),
    "denied": ("unavailable", "permission_denied"),
    "stopped": ("unavailable", "package_stopped"),
    "not_configured": ("unavailable", "not_configured"),
    "incomplete": ("degraded", None),
    "timeout": ("unknown", "probe_failed"),
}


def evaluate(
    api: DiscoveredApi | None, allowed: bool, auth_problem: Reason | None, check: Canary | None
) -> tuple[str, Reason | None]:
    if api is None:
        return "unavailable", "not_installed"
    if not allowed:
        return "unavailable", "disabled_by_policy"
    if api.selected_version is None:
        return "unavailable", "version_unsupported"
    if auth_problem:
        return "unknown", auth_problem
    # Presence alone cannot prove availability.
    return OUTCOMES.get(check, ("unknown", "probe_failed"))


def synthetic_report(
    dataset: Dataset, target: str, inventory: Inventory, observed: datetime, diagnostics: bool
) -> tuple[CapabilityReport, list[Warning], list[Provenance]]:
    scenario = dataset.targets[target]
    warnings = [Warning(code="SYNTHETIC_DATA", message="Offline simulation. No NAS was contacted.")]
    auth = inventory.apis.get("SYNO.API.Auth")
    auth_problem = None
    if not auth or auth.selected_version is None:
        auth_problem = "version_unsupported" if auth else "probe_failed"
        warnings.append(
            Warning(code="AUTH_UNAVAILABLE", message="No compatible authentication API.")
        )
    elif scenario.auth == "failed":
        auth_problem = "auth_failed"
        warnings.append(
            Warning(code="AUTH_FAILED", message="Login failed. Only inventory is available.")
        )

    provenance = [
        Provenance(
            domain="inventory",
            tier="A-webapi",
            observed_at=observed,
            api="SYNO.API.Info" if diagnostics else None,
            version=1,
        )
    ]
    capabilities = []
    for name, (api_name, permission, tier) in READS.items():
        api = inventory.apis.get(api_name)
        allowed = permission in scenario.enabled
        state, reason = evaluate(api, allowed, auth_problem, scenario.checks.get(name))
        if api and api.selected_version is not None and api.max_version > api.selected_version:
            warnings.append(
                Warning(
                    code="NEWER_API_VERSION_AVAILABLE",
                    domain=name,
                    message="Using a tested version below the advertised maximum.",
                )
            )
        usable = state in ("available", "degraded")
        if usable:
            provenance.append(
                Provenance(
                    domain=name,
                    tier=tier,
                    observed_at=observed,
                    api=api_name if diagnostics else None,
                    version=api.selected_version,
                )
            )
        if state == "degraded":
            warnings.append(
                Warning(
                    code="PARTIAL_DATA",
                    domain=name,
                    message="Required fields were missing in the simulated response.",
                )
            )
        capabilities.append(
            Capability(
                name=name,
                state=state,
                reason=reason,
                tiers=[tier] if usable else [],
                evidence="COMMUNITY_EVIDENCE" if tier == "B" else "VERIFIED_OFFICIAL_ONLY",
                privilege=Privilege(status="UNKNOWN_PENDING_PROBE", satisfied_by=[]),
                apis=[api] if diagnostics and api else [],
                operations=[
                    Operation(
                        name=name,
                        **{"class": permission},
                        allowed_by_policy=allowed,
                        needs_confirmation=False,
                    )
                ],
                checked_at=observed,
            )
        )
    report = CapabilityReport(
        target=Target(id=target),
        targets=[TargetRef(id=t, is_default=t == dataset.default) for t in dataset.targets],
        capabilities=capabilities,
        policy=Policy(enabled_classes=scenario.enabled, confirmation="out_of_band"),
        discovered_at=observed,
    )
    return report, warnings, provenance
