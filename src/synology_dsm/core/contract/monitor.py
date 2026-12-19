"""Read-only observation contract (TOOL-CONTRACT §§6.2–6.7)."""

from typing import Literal

from pydantic import Field

from synology_dsm.core.contract import Model
from synology_dsm.core.contract.reads import Query

State = Literal["normal", "failed", "unknown"]


class Version(Model):
    version: str | None
    build: int | None
    update: int | None
    version_string: str | None


class Processor(Model):
    model: str | None
    cores: int | None
    clock_mhz: int | None


class Fan(Model):
    name: str
    status: State


class Package(Model):
    id: str
    name: str | None
    version: str | None
    status: Literal["running", "stopped", "unknown"]


class SystemOverview(Model):
    hostname: str | None
    model: str | None
    serial: str | None = None
    dsm: Version
    uptime_s: int | None
    timezone: str | None
    cpu: Processor
    memory_bytes: int | None
    temperature_c: int | None
    temperature_warning: bool | None
    thermal_status: State = "unknown"
    system_partition_status: State = "unknown"
    power_status: State = "unknown"
    fans: list[Fan] = Field(default_factory=list)
    packages: list[Package] | None = None
    update_available: bool | None = None


class CPU(Model):
    user_pct: float | None
    system_pct: float | None
    other_pct: float | None
    total_pct: float | None
    load_1: float | None
    load_5: float | None
    load_15: float | None


class Memory(Model):
    total_bytes: int | None
    available_bytes: int | None
    used_pct: float | None
    cached_bytes: int | None
    buffers_bytes: int | None


class Swap(Model):
    total_bytes: int | None
    free_bytes: int | None


class DiskIO(Model):
    device: str
    read_bytes_per_s: int | None
    write_bytes_per_s: int | None
    utilization_pct: float | None


class Traffic(Model):
    interface: str
    rx_bytes_per_s: int | None
    tx_bytes_per_s: int | None


class SystemResources(Model):
    cpu: CPU
    memory: Memory
    swap: Swap | None
    disks_io: list[DiskIO]
    network: list[Traffic]
    sample_window_s: int | None = None


class DiskQuery(Query):
    disk_id: str | None = Field(None, min_length=1, max_length=128)
    include_smart: bool = False


class SmartAttribute(Model):
    id: int
    name: str
    current: int | None
    worst: int | None
    threshold: int | None
    raw: str | None
    status: str | None


class DiskFlags(Model):
    exceeds_bad_sector_threshold: bool | None = None
    below_remaining_life_threshold: bool | None = None


DiskStatus = Literal[
    "normal", "initialized", "not_initialized", "system_partition_failed", "crashed", "unknown"
]
VolumeStatus = Literal["normal", "degraded", "crashed", "read_only", "repairing", "unknown"]


class Disk(Model):
    id: str
    slot: str | None
    enclosure: str | None = None
    model: str | None
    vendor: str | None
    serial: str | None = None
    firmware: str | None = None
    type: Literal["hdd", "ssd", "nvme", "unknown"]
    interface: Literal["sata", "sas", "nvme", "usb", "unknown"]
    size_bytes: int | None
    temperature_c: int | None
    role: Literal["data", "hotspare", "cache", "none", "unknown"] = "unknown"
    status: DiskStatus
    status_raw: str | None
    health: Literal["normal", "warning", "critical", "failing", "unknown"] = "unknown"
    smart_status: Literal["normal", "warning", "failing", "unknown"]
    bad_sector_count: int | None = None
    power_on_hours: int | None = None
    ssd_life_remaining_pct: int | None
    dsm_flags: DiskFlags = Field(default_factory=DiskFlags)
    pool_id: str | None = None
    smart_attributes: list[SmartAttribute] | None = None


class Disks(Model):
    disks: list[Disk]


class StoragePool(Model):
    id: str
    name: str | None
    raid_type: Literal[
        "shr1",
        "shr2",
        "raid0",
        "raid1",
        "raid5",
        "raid6",
        "raid10",
        "raidf1",
        "basic",
        "jbod",
        "unknown",
    ]
    raid_type_raw: str | None
    status: Literal[
        "normal",
        "degraded",
        "crashed",
        "repairing",
        "rebuilding",
        "expanding",
        "migrating",
        "syncing",
        "parity_checking",
        "scrubbing",
        "creating",
        "deleting",
        "read_only",
        "unknown",
    ]
    status_raw: str | None
    progress_pct: float | None
    disk_ids: list[str]
    hotspare_count: int | None
    size_bytes: int | None
    used_bytes: int | None
    is_cache: bool


class Volume(Model):
    id: str
    path: str | None
    pool_id: str | None = None
    filesystem: Literal["btrfs", "ext4", "unknown"] = "unknown"
    status: VolumeStatus
    status_raw: str | None
    size_bytes: int | None
    used_bytes: int | None
    free_bytes: int | None
    read_only: bool | None
    encrypted: bool | None = None
    locked: bool | None = None


class DiskSummary(Model):
    total: int
    by_type: dict[str, int]
    by_health: dict[str, int]


class StorageOverview(Model):
    pools: list[StoragePool]
    volumes: list[Volume]
    disks_summary: DiskSummary


class IPv4(Model):
    address: str
    prefix_len: int | None
    source: Literal["dhcp", "static", "unknown"] = "unknown"


class IPv6(Model):
    address: str
    prefix_len: int | None
    scope: Literal["global", "link", "unknown"] = "unknown"


class NetworkInterface(Model):
    name: str
    kind: Literal["physical", "bond", "vlan", "bridge", "ovs", "virtual", "pppoe", "vpn", "unknown"]
    parent: str | None = None
    members: list[str] = Field(default_factory=list)
    vlan_id: int | None = None
    mac: str | None
    state: Literal["up", "down", "unknown"]
    speed_mbps: int | None
    duplex: Literal["full", "half", "unknown"]
    mtu: int | None
    ipv4: list[IPv4]
    ipv6: list[IPv6] = Field(default_factory=list)
    gateway: str | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_bytes_per_s: int | None
    tx_bytes_per_s: int | None


class NetworkOverview(Model):
    hostname: str | None
    default_gateway_v4: str | None
    default_gateway_v6: str | None
    dns_servers: list[str]
    interfaces: list[NetworkInterface]
