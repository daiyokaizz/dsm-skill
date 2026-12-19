"""Evaluate available facts only. No complete health verdict from summary APIs."""

from hashlib import sha256
from importlib.resources import files
from ipaddress import IPv4Address

import yaml

from synology_dsm.core.contract import reads as r
from synology_dsm.projection.health import DOMAINS, ORDER

POLICY = yaml.safe_load(files(__package__).joinpath("monitor.yaml").read_text(encoding="utf8"))


def project(selected, now, overview, resources, storage, disks, network, reasons):
    summaries = {}
    issues = []
    notices = []

    def issue(
        domain,
        rule,
        code,
        message,
        fact,
        value,
        *,
        critical=False,
        resource=None,
        threshold=None,
        unit=None,
    ):
        key = resource.id if resource else domain
        issues.append(
            r.Issue(
                id=sha256(f"{code}:{key}".encode()).hexdigest()[:20],
                code=code,
                domain=domain,
                policy_rule=rule,
                severity="critical" if critical else "warning",
                resource=resource,
                summary=message,
                observed_at=now,
                evidence=[r.Evidence(fact=fact, value=value, threshold=threshold, unit=unit)],
            )
        )

    if "system" in selected and (overview or resources):
        cpu = resources.cpu.total_pct if resources else None
        temp = overview.temperature_c if overview else None
        summaries["system"] = {
            "cpu_pct": cpu,
            "temperature_c": temp,
            "memory_used_pct": resources.memory.used_pct if resources else None,
        }
        if overview and overview.temperature_warning:
            issue(
                "system",
                "sys.temp",
                "SYSTEM_TEMPERATURE_HIGH",
                "DSM 报告系统温度告警。",
                "temperature_warning",
                True,
            )
        if cpu is not None and cpu >= POLICY["cpu_pct"]:
            issue(
                "system",
                "sys.cpu",
                "CPU_SATURATED",
                "单次采样显示 CPU 使用率偏高。",
                "cpu.total_pct",
                cpu,
                threshold=POLICY["cpu_pct"],
                unit="%",
            )
        swap = resources.swap if resources else None
        if swap and swap.total_bytes and swap.free_bytes is not None:
            pct = 100 * (swap.total_bytes - swap.free_bytes) / swap.total_bytes
            if pct > POLICY["swap_used_pct"]:
                issue(
                    "system",
                    "sys.swap",
                    "SWAP_PRESSURE",
                    "交换空间使用率偏高。",
                    "swap.used_pct",
                    pct,
                    threshold=POLICY["swap_used_pct"],
                    unit="%",
                )

    if storage:
        usages = []
        for v in storage.volumes:
            ref = r.Resource(kind="volume", id=v.id, name=v.id)
            if v.status in ("crashed", "read_only"):
                issue(
                    "storage",
                    "vol.state",
                    "VOLUME_" + v.status.upper(),
                    "存储卷已损毁或处于只读状态。",
                    "volume.status",
                    v.status,
                    critical=True,
                    resource=ref,
                )
            if v.size_bytes and v.used_bytes is not None:
                pct = 100 * v.used_bytes / v.size_bytes
                usages.append(pct)
                warn, crit = POLICY["volume_used_pct"]
                if pct >= warn:
                    issue(
                        "storage",
                        "vol.space",
                        "VOLUME_SPACE_CRITICAL" if pct >= crit else "VOLUME_SPACE_LOW",
                        f"存储卷空间已使用 {pct:.1f}%。",
                        "volume.used_pct",
                        pct,
                        critical=pct >= crit,
                        threshold=crit if pct >= crit else warn,
                        unit="%",
                        resource=ref,
                    )
        summaries["storage"] = {
            "volumes": len(storage.volumes),
            "disks": len(disks.disks),
            "max_volume_used_pct": max(usages, default=None),
            "pools": None,
        }
        for disk in disks.disks:
            ref = r.Resource(kind="disk", id=disk.id, name=disk.slot or disk.id)
            if disk.status in ("crashed", "system_partition_failed"):
                issue(
                    "storage",
                    "disk.status",
                    "DISK_" + disk.status.upper(),
                    "DSM 报告硬盘状态异常。",
                    "disk.status",
                    disk.status,
                    critical=disk.status == "crashed",
                    resource=ref,
                )
            if disk.smart_status in ("warning", "failing"):
                critical = disk.smart_status == "failing"
                issue(
                    "storage",
                    "disk.health",
                    "DISK_HEALTH_CRITICAL" if critical else "DISK_HEALTH_WARNING",
                    "DSM 的 SMART 摘要报告异常。",
                    "disk.smart_status",
                    disk.smart_status,
                    critical=critical,
                    resource=ref,
                )
            t = disk.temperature_c
            if t is not None and disk.type in POLICY["disk_celsius"]:
                warn, crit = POLICY["disk_celsius"][disk.type]
                if t >= warn:
                    issue(
                        "storage",
                        "disk.temp",
                        "DISK_TEMPERATURE_HIGH",
                        "硬盘温度偏高。",
                        "disk.temperature_c",
                        t,
                        critical=t >= crit,
                        threshold=crit if t >= crit else warn,
                        unit="°C",
                        resource=ref,
                    )
            life = disk.ssd_life_remaining_pct
            warn, crit = POLICY["life_remaining_pct"]
            if life is not None and life <= warn:
                issue(
                    "storage",
                    "disk.wear",
                    "DISK_SSD_WEAR",
                    "固态硬盘剩余寿命偏低。",
                    "disk.ssd_life_remaining_pct",
                    life,
                    critical=life <= crit,
                    threshold=crit if life <= crit else warn,
                    unit="%",
                    resource=ref,
                )

    if network and "network" in selected:
        summaries["network"] = {
            "interfaces": len(network.interfaces),
            "links_up": sum(i.state == "up" for i in network.interfaces),
            "default_gateway": True
            if network.default_gateway_v4 or network.default_gateway_v6
            else None,
        }
        for i in network.interfaces:
            ref = r.Resource(kind="interface", id=i.name, name=i.name)
            if (
                i.state == "down"
                and i.ipv4
                and all(
                    IPv4Address(ip.address).is_link_local and ip.source == "unknown"
                    for ip in i.ipv4
                )
            ):
                notices.append(
                    r.Notice(
                        code="NOTICE_LINK_LOCAL_DOWN",
                        domain="network",
                        summary="接口未连接，只观察到链路本地 IPv4 地址。",
                        resource=ref,
                    )
                )
            elif i.state == "down" and i.ipv4:
                issue(
                    "network",
                    "net.down",
                    "INTERFACE_DOWN",
                    "配置了 IPv4 的接口处于断开状态。",
                    "interface.state",
                    "down",
                    resource=ref,
                )
            if (
                i.kind == "physical"
                and i.state == "up"
                and i.speed_mbps
                and i.speed_mbps <= POLICY["link_mbps"]
            ):
                issue(
                    "network",
                    "net.speed",
                    "LINK_SPEED_DEGRADED",
                    "物理链路速率偏低。",
                    "speed_mbps",
                    i.speed_mbps,
                    resource=ref,
                    threshold=POLICY["link_mbps"],
                    unit="Mbit/s",
                )

    issues.sort(key=lambda i: -ORDER.index(i.severity))
    results = {}
    for domain in DOMAINS:
        found = [i for i in issues if i.domain == domain]
        seen = domain in summaries
        results[domain] = r.DomainHealth(
            status=found[0].severity if found else "unknown",
            coverage="partial" if seen else "none",
            applicable=True,
            observed_at=now if seen else None,
            unavailable_reason=reasons.get(domain) if domain in selected else None,
            issue_ids=[i.id for i in found],
            summary=summaries.get(domain, {}),
        )
    overall = issues[0].severity if issues else "unknown"
    unknown = [d for d in DOMAINS if d in selected and d not in summaries]
    reason = f"部分观测 {len(summaries)} 个领域，未观测 {len(unknown)} 个领域。"
    if issues:
        reason = issues[0].summary + " " + reason
    return r.HealthReport(
        overall=overall,
        overall_reason=reason,
        generated_at=now,
        **results,
        issues=issues,
        notices=notices,
        coverage=r.Coverage(observed=list(summaries), unknown=unknown, not_applicable=[]),
        policy=r.HealthPolicy(id=POLICY["id"], version=POLICY["version"]),
    )
