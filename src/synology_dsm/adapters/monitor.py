"""Pure projections of reviewed DSM Info Center shapes. Never forward raw objects."""

import re
from collections import Counter
from ipaddress import IPv4Network, ip_address
from typing import get_args

from synology_dsm.core.contract import monitor as m


def text(value):
    if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
        return value.strip() or None
    return None


def number(value, maximum=2**63 - 1):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,19}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= maximum else None


def obj(value):
    return value if isinstance(value, dict) else {}


def rows(value):
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def state(raw, allowed):
    value = (text(raw) or "").lower()
    return value if value in allowed else "unknown"


def scaled(value, unit):
    n = number(value, (2**63 - 1) // unit)
    return n * unit if n is not None else None


def packages(data):
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        return None
    items = []
    for row in rows(data.get("packages")):
        pkg_id = text(row.get("id"))
        if not pkg_id:
            continue
        extra = obj(row.get("additional"))
        items.append(
            m.Package(
                id=pkg_id,
                name=text(row.get("name")),
                version=text(row.get("version")),
                status=state(extra.get("status"), ("running", "stopped")),
            )
        )
    return items


def overview(identity, system, network, package_data=None):
    version = text(identity.get("version_string")) or text(system.get("firmware_ver"))
    match = re.fullmatch(
        r"(?:DSM )?(\d+\.\d+(?:\.\d+)?)(?:-(\d+))?(?: Update (\d+))?", version or ""
    )
    flag = identity.get("temperature_warn")
    temp = number(identity.get("temperature"), 150)
    return m.SystemOverview(
        model=text(identity.get("model")) or text(system.get("model")),
        hostname=text(network.get("hostname")),
        dsm=m.Version(
            version_string=version,
            version=match[1] if match else None,
            build=number(match[2] if match and match[2] else identity.get("version")),
            update=number(match[3]) if match else None,
        ),
        uptime_s=number(identity.get("uptime")),
        timezone=text(system.get("time_zone")),
        cpu=m.Processor(
            model=" ".join(
                x for x in (text(system.get("cpu_family")), text(system.get("cpu_series"))) if x
            )
            or None,
            cores=number(system.get("cpu_cores")),
            clock_mhz=number(system.get("cpu_clock_speed")),
        ),
        memory_bytes=scaled(system.get("ram_size"), 1024**2),
        temperature_c=temp if temp is not None else number(system.get("sys_temp"), 150),
        temperature_warning=flag if type(flag) is bool else None,
        packages=packages(package_data),
    )


def resources(data):
    cpu = obj(data.get("cpu"))
    mem = obj(data.get("memory"))
    loads = [number(cpu.get(k + "_load"), 100) for k in ("user", "system", "other")]
    total = sum(loads) if None not in loads else None

    def avg(key):
        val = number(cpu.get(key))
        return val / 100 if val is not None else None

    # avail_real is free memory, not the kernel's MemAvailable estimate.
    swap = scaled(mem.get("total_swap"), 1024)
    free = scaled(mem.get("avail_swap"), 1024)
    return m.SystemResources(
        cpu=m.CPU(
            user_pct=loads[0],
            system_pct=loads[1],
            other_pct=loads[2],
            total_pct=number(total, 100),
            load_1=avg("1min_load"),
            load_5=avg("5min_load"),
            load_15=avg("15min_load"),
        ),
        memory=m.Memory(
            total_bytes=scaled(mem.get("total_real"), 1024),
            available_bytes=None,
            used_pct=number(mem.get("real_usage"), 100),
            cached_bytes=scaled(mem.get("cached"), 1024),
            buffers_bytes=scaled(mem.get("buffer"), 1024),
        ),
        swap=m.Swap(
            total_bytes=swap, free_bytes=free if free is not None and free <= swap else None
        )
        if swap is not None
        else None,
        disks_io=[
            m.DiskIO(
                device=name,
                read_bytes_per_s=number(x.get("read_byte")),
                write_bytes_per_s=number(x.get("write_byte")),
                utilization_pct=number(x.get("utilization"), 100),
            )
            for x in rows(obj(data.get("disk")).get("disk"))
            if (name := text(x.get("device"))) and name != "total"
        ],
        network=[
            m.Traffic(
                interface=name,
                rx_bytes_per_s=number(x.get("rx")),
                tx_bytes_per_s=number(x.get("tx")),
            )
            for x in rows(data.get("network"))
            if (name := text(x.get("device"))) and name != "total"
        ],
    )


def disks(data):
    result = []
    for row in rows(data.get("hdd_info")):
        key = text(row.get("id"))
        if not key:
            continue
        bus = (text(row.get("diskType")) or "").lower()
        nvme = "nvme" in bus or bool(re.fullmatch(r"nvme\d+n\d+", key))
        solid = row.get("isSsd")
        kind = (
            "nvme" if nvme else "ssd" if solid is True else "hdd" if solid is False else "unknown"
        )
        raw = text(row.get("status"))
        result.append(
            m.Disk(
                id=key,
                slot=text(row.get("name")),
                vendor=text(row.get("vendor")),
                model=text(row.get("model")),
                type=kind,
                interface="nvme" if nvme else state(bus, ("sata", "sas", "usb")),
                size_bytes=number(row.get("size_total")),
                temperature_c=number(row.get("temp"), 150),
                status_raw=raw,
                status=state(raw, get_args(m.DiskStatus)),
                smart_status=state(row.get("smart_status"), ("normal", "warning", "failing")),
                ssd_life_remaining_pct=number(obj(row.get("remain_life")).get("value"), 100)
                if kind in ("ssd", "nvme")
                else None,
            )
        )
    return m.Disks(disks=result)


def storage(data, devices):
    volumes = []
    for row in rows(data.get("vol_info")):
        key = text(row.get("volume")) or text(row.get("name"))
        if not key:
            continue
        size = number(row.get("total_size"))
        used = number(row.get("used_size"))
        if size is not None and used is not None and used > size:
            used = None
        raw = text(row.get("status"))
        status = state(raw, get_args(m.VolumeStatus))
        volumes.append(
            m.Volume(
                id=key,
                path=key if key.startswith("/") else None,
                size_bytes=size,
                used_bytes=used,
                free_bytes=size - used if size is not None and used is not None else None,
                status=status,
                status_raw=raw,
                read_only=True if status == "read_only" else None,
            )
        )
    return m.StorageOverview(
        pools=[],
        volumes=volumes,
        disks_summary=m.DiskSummary(
            total=len(devices.disks),
            by_type=dict(Counter(d.type for d in devices.disks)),
            by_health=dict(Counter(d.health for d in devices.disks)),
        ),
    )


def address(value):
    try:
        ip = ip_address(text(value) or "")
        return None if ip.is_unspecified else ip
    except ValueError:
        return None


def network(data, util):
    rates = util.network
    counts = Counter(r.interface for r in rates)
    unique = {r.interface: r for r in rates if counts[r.interface] == 1}
    nifs = rows(data.get("nif"))
    names = {text(x.get("id")) for x in nifs}
    interfaces = []
    for x in nifs:
        name = text(x.get("id"))
        if not name:
            continue
        # The reviewed device reports ovs_ethN in Info Center and ethN in utilization.
        # Never assign a physical interface's rate to two rows or use the aggregate.
        rate = unique.get(name)
        if re.fullmatch(r"ovs_eth\d+", name) and name not in counts and name[4:] not in names:
            rate = unique.get(name[4:])
        kind = next(
            (
                k
                for prefix, k in (
                    ("ovs_", "ovs"),
                    ("eth", "physical"),
                    ("bond", "bond"),
                    ("br", "bridge"),
                )
                if name.startswith(prefix)
            ),
            "unknown",
        )
        status = (text(x.get("status")) or "").lower()
        link = {"connected": "up", "disconnected": "down", "up": "up", "down": "down"}.get(
            status, "unknown"
        )
        duplex = x.get("duplex")
        ip = address(x.get("addr"))
        mask = text(x.get("mask"))
        try:
            prefix = IPv4Network("0.0.0.0/" + mask).prefixlen if mask else None
        except ValueError:
            prefix = None
        mac = text(x.get("mac"))
        interfaces.append(
            m.NetworkInterface(
                name=name,
                kind=kind,
                state=link,
                mac=mac
                if mac and re.fullmatch(r"[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}", mac)
                else None,
                speed_mbps=number(x.get("speed")) if link == "up" else None,
                duplex=("full" if duplex else "half")
                if type(duplex) is bool and link == "up"
                else "unknown",
                mtu=number(x.get("mtu")),
                ipv4=[m.IPv4(address=str(ip), prefix_len=prefix)] if ip and ip.version == 4 else [],
                rx_bytes_per_s=rate.rx_bytes_per_s if rate else None,
                tx_bytes_per_s=rate.tx_bytes_per_s if rate else None,
            )
        )
    gw = address(data.get("gateway"))
    dns = re.split(r"[,;\s]+", text(data.get("dns")) or "")
    return m.NetworkOverview(
        hostname=text(data.get("hostname")),
        interfaces=interfaces,
        default_gateway_v4=str(gw) if gw and gw.version == 4 else None,
        default_gateway_v6=str(gw) if gw and gw.version == 6 else None,
        dns_servers=[str(addr) for item in dns if (addr := address(item))],
    )
