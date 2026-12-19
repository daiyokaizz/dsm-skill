"""Project synthetic facts to health. Only applicable, requested domains affect overall."""

from hashlib import sha256
from typing import get_args

from synology_dsm.adapters.vms import machines
from synology_dsm.core.contract.reads import (
    Coverage,
    Domain,
    DomainHealth,
    Evidence,
    HealthPolicy,
    HealthReport,
    Issue,
    Notice,
    Resource,
)

ORDER = ("healthy", "unknown", "warning", "critical")
DOMAINS = get_args(Domain)


def observations(target, caps):
    # The stopped scenario exercises several correlated problems in one snapshot.
    incident = target == "stopped"
    facts = {
        "system": {"cpu_pct": 94 if incident else 18, "memory_free_pct": 31},
        "storage": {"volume_used_pct": 96 if incident else 62, "scrubbing": incident},
        "network": {"link_mbps": 1000, "default_gateway": True},
        "virtualization": {
            "guests": [{"id": vm.id, "name": vm.name, "state": vm.state} for vm in machines(target)]
        },
        "containers": {"package_stopped": caps["container.list"].reason == "package_stopped"},
    }
    reasons = {}
    if all(c.reason == "auth_failed" for c in caps.values()):
        reasons.update(dict.fromkeys(DOMAINS, "auth_failed"))
    if target == "partial":
        reasons["network"] = "permission_denied"
    for domain, tool in (("virtualization", "vm.list"), ("containers", "container.list")):
        cap = caps[tool]
        if cap.state != "available" and cap.reason != "package_stopped":
            reasons[domain] = cap.reason or "probe_failed"
    return facts, reasons


def evaluate(domain, values, notices, now):
    found = []

    def issue(code, rule, severity, text, fact, value, threshold=None, unit=None, resource=None):
        key = resource.id if resource else domain
        found.append(
            Issue(
                id=sha256(f"{code}:{key}".encode()).hexdigest()[:20],
                code=code,
                policy_rule=rule,
                severity=severity,
                domain=domain,
                resource=resource,
                summary=text,
                observed_at=now,
                evidence=[Evidence(fact=fact, value=value, threshold=threshold, unit=unit)],
            )
        )

    if domain == "system":
        if values["cpu_pct"] >= 90:
            issue(
                "CPU_SATURATED",
                "sys.cpu",
                "warning",
                "单次采样的 CPU 使用率达到 90% 或以上。",
                "cpu.total_pct",
                values["cpu_pct"],
                90,
                "%",
            )
        if values["memory_free_pct"] < 5:
            issue(
                "MEMORY_PRESSURE",
                "sys.mem",
                "warning",
                "可用内存不足 5%。",
                "memory.free_pct",
                values["memory_free_pct"],
                5,
                "%",
            )
    elif domain == "storage":
        pct = values["volume_used_pct"]
        if pct >= 85:
            critical = pct >= 95
            issue(
                "VOLUME_SPACE_CRITICAL" if critical else "VOLUME_SPACE_LOW",
                "vol.space",
                "critical" if critical else "warning",
                f"存储空间已使用 {pct}%。",
                "volume.used_pct",
                pct,
                95 if critical else 85,
                "%",
                Resource(kind="volume", id="volume-1", name="volume1"),
            )
        if values["scrubbing"]:
            notices.append(
                Notice(
                    code="NOTICE_SCRUBBING",
                    domain=domain,
                    summary="正在进行数据校验，可能降低读写性能。",
                    resource=None,
                )
            )
    elif domain == "network":
        if values["link_mbps"] <= 100:
            issue(
                "LINK_SPEED_DEGRADED",
                "net.speed",
                "warning",
                "链路速率较低。",
                "speed_mbps",
                values["link_mbps"],
                100,
                "Mbit/s",
            )
        if not values["default_gateway"]:
            issue(
                "NO_DEFAULT_GATEWAY",
                "net.gw",
                "warning",
                "未检测到默认网关。",
                "default_gateway",
                False,
            )
    elif domain == "virtualization":
        for guest in values["guests"]:
            if guest["state"] in ("crashed", "inaccessible"):
                crashed = guest["state"] == "crashed"
                issue(
                    "VM_CRASHED" if crashed else "VM_INACCESSIBLE",
                    "vm.crashed" if crashed else "vm.inacc",
                    "critical" if crashed else "warning",
                    "虚拟机崩溃。" if crashed else "虚拟机无法访问。",
                    "vm.state",
                    guest["state"],
                    resource=Resource(kind="vm", id=guest["id"], name=guest["name"]),
                )
    elif domain == "containers" and values["package_stopped"]:
        issue(
            "CONTAINER_MANAGER_STOPPED",
            "ctr.pkg",
            "warning",
            "Container Manager 已停止。",
            "package_stopped",
            True,
        )
    return found


def complete(domain, values):
    if not values or any(x is None for x in values.values()):
        return False
    required = {
        "system": {"cpu_pct", "memory_free_pct"},
        "storage": {"volume_used_pct", "scrubbing"},
        "network": {"link_mbps", "default_gateway"},
        "virtualization": {"guests"},
        "containers": {"package_stopped"},
    }
    return required[domain] <= values.keys() and all(
        g.get("state") not in (None, "unknown") for g in values.get("guests", ())
    )


def project(query, facts, reasons, now):
    selected = set(query.domains or DOMAINS)
    observed, unknown, absent = [], [], []
    issues, notices = [], []
    results = {}
    for domain in DOMAINS:
        requested = domain in selected
        reason = reasons.get(domain) if requested else None
        applicable = reason != "not_installed"
        if not requested or reason or not complete(domain, facts.get(domain)):
            if requested:
                (unknown if applicable else absent).append(domain)
            results[domain] = DomainHealth(
                status="unknown",
                applicable=applicable,
                coverage="none",
                observed_at=None,
                unavailable_reason=(reason or "probe_failed") if requested else None,
                issue_ids=[],
                summary={},
            )
            continue
        observed.append(domain)
        values = facts[domain]
        found = evaluate(domain, values, notices, now)
        issues.extend(found)
        status = max((i.severity for i in found), key=ORDER.index, default="healthy")
        results[domain] = DomainHealth(
            status=status,
            applicable=True,
            coverage="full",
            observed_at=now,
            unavailable_reason=None,
            issue_ids=[i.id for i in found],
            summary=values,
        )

    issues.sort(key=lambda i: -ORDER.index(i.severity))
    overall = max(
        (results[d].status for d in selected if results[d].applicable),
        key=ORDER.index,
        default="unknown",
    )
    reason = f"已观测 {len(observed)} 个领域，{len(unknown)} 个未知，{len(absent)} 个不适用。"
    if issues:
        reason = issues[0].summary + " " + reason
    return HealthReport(
        overall=overall,
        overall_reason=reason,
        generated_at=now,
        **results,
        issues=issues,
        notices=notices,
        coverage=Coverage(observed=observed, unknown=unknown, not_applicable=absent),
        policy=HealthPolicy(id="synthetic-readonly", version="1"),
    )
