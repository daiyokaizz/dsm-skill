"""Read-only Tier A-SNMP transport contract and official Synology MIB parsers (T81).

SNMP SET is excluded by type: ReadOnlySnmpClient exposes only get() and walk(), restricted
to allowlisted Synology enterprise OID subtrees (SYNOLOGY-SYSTEM/DISK/RAID/UPS-MIB).
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from synology_dsm.sources.webapi.errors import Failure

SYNO_SYSTEM_PREFIX = "1.3.6.1.4.1.6574.1."
SYNO_DISK_PREFIX = "1.3.6.1.4.1.6574.2."
SYNO_RAID_PREFIX = "1.3.6.1.4.1.6574.3."
SYNO_UPS_PREFIX = "1.3.6.1.4.1.6574.4."
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"

ALLOWED_OID_PREFIXES = (
    SYS_OBJECT_ID,
    SYNO_SYSTEM_PREFIX,
    SYNO_DISK_PREFIX,
    SYNO_RAID_PREFIX,
    SYNO_UPS_PREFIX,
)

# Official SYNOLOGY-SYSTEM-MIB (1.3.6.1.4.1.6574.1.*)
OID_SYSTEM_STATUS = "1.3.6.1.4.1.6574.1.1.0"
OID_TEMPERATURE = "1.3.6.1.4.1.6574.1.2.0"
OID_POWER_STATUS = "1.3.6.1.4.1.6574.1.3.0"
OID_SYSTEM_FAN_STATUS = "1.3.6.1.4.1.6574.1.4.1.0"
OID_CPU_FAN_STATUS = "1.3.6.1.4.1.6574.1.4.2.0"
OID_MODEL_NAME = "1.3.6.1.4.1.6574.1.5.1.0"
OID_DSM_VERSION = "1.3.6.1.4.1.6574.1.5.3.0"
OID_UPGRADE_AVAILABLE = "1.3.6.1.4.1.6574.1.5.4.0"

# Official SYNOLOGY-DISK-MIB (1.3.6.1.4.1.6574.2.1.1.*)
DISK_ID_COL = "1.3.6.1.4.1.6574.2.1.1.2."
DISK_MODEL_COL = "1.3.6.1.4.1.6574.2.1.1.3."
DISK_TYPE_COL = "1.3.6.1.4.1.6574.2.1.1.4."
DISK_STATUS_COL = "1.3.6.1.4.1.6574.2.1.1.5."
DISK_TEMP_COL = "1.3.6.1.4.1.6574.2.1.1.6."
DISK_ROLE_COL = "1.3.6.1.4.1.6574.2.1.1.7."
DISK_BAD_SECTOR_COL = "1.3.6.1.4.1.6574.2.1.1.11."
DISK_HEALTH_COL = "1.3.6.1.4.1.6574.2.1.1.13."
DISK_REMAIN_LIFE_COL = "1.3.6.1.4.1.6574.2.1.1.14."

# Official SYNOLOGY-RAID-MIB (1.3.6.1.4.1.6574.3.1.1.*)
RAID_NAME_COL = "1.3.6.1.4.1.6574.3.1.1.2."
RAID_STATUS_COL = "1.3.6.1.4.1.6574.3.1.1.3."

STATUS_NORMAL_FAILED = {1: "normal", 2: "failed"}
DISK_STATUS_MAP = {
    1: "normal",
    2: "initialized",
    3: "not_initialized",
    4: "system_partition_failed",
    5: "crashed",
}
DISK_HEALTH_MAP = {1: "normal", 2: "warning", 3: "critical", 4: "failing"}
RAID_STATUS_MAP = {
    1: "normal",
    2: "repairing",
    3: "migrating",
    4: "expanding",
    5: "deleting",
    6: "creating",
    7: "syncing",
    8: "parity_checking",
    9: "scrubbing",
    10: "unknown",
    11: "degraded",
    12: "crashed",
}


def allow_oid(oid: str) -> str:
    clean = oid.lstrip(".")
    if not clean or not any(
        clean == prefix or clean.startswith(prefix) for prefix in ALLOWED_OID_PREFIXES
    ):
        raise Failure("POLICY_DENIED", "oid_not_allowed")
    return clean


class SnmpReader(Protocol):
    """Read-only backend protocol (GET and WALK only; never SET)."""

    def get(self, oid: str) -> object | None: ...
    def walk(self, prefix: str) -> dict[str, object]: ...


@dataclass(frozen=True)
class ReadOnlySnmpClient:
    """Enforces read-only GET/WALK access against allowlisted Synology MIB prefixes."""

    reader: SnmpReader

    def get(self, oid: str) -> object | None:
        clean = allow_oid(oid)
        return self.reader.get(clean)

    def walk(self, prefix: str) -> dict[str, object]:
        clean = allow_oid(prefix)
        return {k.lstrip("."): v for k, v in self.reader.walk(clean).items()}


@dataclass(frozen=True)
class RecordedSnmpWalk:
    """In-memory recorded SNMP walk reader for contract tests and offline replay."""

    entries: dict[str, object]

    def get(self, oid: str) -> object | None:
        return self.entries.get(oid.lstrip("."))

    def walk(self, prefix: str) -> dict[str, object]:
        clean = prefix.lstrip(".")
        return {
            k.lstrip("."): v
            for k, v in self.entries.items()
            if k.lstrip(".") == clean or k.lstrip(".").startswith(clean)
        }


def _as_int(val: object) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val.strip())
        except ValueError:
            return None
    return None


def _as_str(val: object) -> str | None:
    if isinstance(val, str):
        s = val.strip()
        return s or None
    return None


def _map_enum(val: object, table: dict[int, str]) -> tuple[str, str | None]:
    num = _as_int(val)
    if num is None:
        raw = _as_str(val)
        return "unknown", raw
    return table.get(num, "unknown"), str(num)


def parse_system_mib(walk: dict[str, object]) -> dict:
    """Normalize SYNOLOGY-SYSTEM-MIB scalar entries without inventing missing fields."""
    norm = {k.lstrip("."): v for k, v in walk.items()}
    sys_status, _ = _map_enum(norm.get(OID_SYSTEM_STATUS), STATUS_NORMAL_FAILED)
    power_status, _ = _map_enum(norm.get(OID_POWER_STATUS), STATUS_NORMAL_FAILED)
    sys_fan, _ = _map_enum(norm.get(OID_SYSTEM_FAN_STATUS), STATUS_NORMAL_FAILED)
    cpu_fan, _ = _map_enum(norm.get(OID_CPU_FAN_STATUS), STATUS_NORMAL_FAILED)
    fans = []
    if OID_SYSTEM_FAN_STATUS in norm:
        fans.append({"name": "system", "status": sys_fan})
    if OID_CPU_FAN_STATUS in norm:
        fans.append({"name": "cpu", "status": cpu_fan})
    upgrade_raw = _as_int(norm.get(OID_UPGRADE_AVAILABLE))
    upgrade = True if upgrade_raw == 1 else False if upgrade_raw == 2 else None
    return {
        "model": _as_str(norm.get(OID_MODEL_NAME)),
        "dsm_version_string": _as_str(norm.get(OID_DSM_VERSION)),
        "temperature_c": _as_int(norm.get(OID_TEMPERATURE)),
        "thermal_status": sys_status,
        "power_status": power_status,
        "fans": fans,
        "update_available": upgrade,
    }


def parse_disk_mib(walk: dict[str, object]) -> list[dict]:
    """Normalize SYNOLOGY-DISK-MIB table rows keyed by SNMP table index."""
    norm = {k.lstrip("."): v for k, v in walk.items()}
    indices: set[str] = set()
    for col in (DISK_ID_COL, DISK_MODEL_COL, DISK_STATUS_COL, DISK_TEMP_COL, DISK_HEALTH_COL):
        for oid in norm:
            if oid.startswith(col):
                indices.add(oid[len(col) :])

    rows = []
    for idx in sorted(indices, key=lambda s: (len(s), s)):
        status, status_raw = _map_enum(norm.get(DISK_STATUS_COL + idx), DISK_STATUS_MAP)
        health, health_raw = _map_enum(norm.get(DISK_HEALTH_COL + idx), DISK_HEALTH_MAP)
        remain = _as_int(norm.get(DISK_REMAIN_LIFE_COL + idx))
        bad_sec = _as_int(norm.get(DISK_BAD_SECTOR_COL + idx))
        rows.append(
            {
                "index": idx,
                "id": _as_str(norm.get(DISK_ID_COL + idx)),
                "model": _as_str(norm.get(DISK_MODEL_COL + idx)),
                "interface_raw": _as_str(norm.get(DISK_TYPE_COL + idx)),
                "status": status,
                "status_raw": status_raw,
                "temperature_c": _as_int(norm.get(DISK_TEMP_COL + idx)),
                "role": _as_str(norm.get(DISK_ROLE_COL + idx)),
                "bad_sector_count": bad_sec if bad_sec is not None and bad_sec >= 0 else None,
                "health": health,
                "health_raw": health_raw,
                "ssd_life_remaining_pct": remain if remain is not None and 0 <= remain <= 100 else None,
            }
        )
    return rows


def parse_raid_mib(walk: dict[str, object]) -> list[dict]:
    """Normalize SYNOLOGY-RAID-MIB table rows."""
    norm = {k.lstrip("."): v for k, v in walk.items()}
    indices = {oid[len(RAID_NAME_COL) :] for oid in norm if oid.startswith(RAID_NAME_COL)}
    rows = []
    for idx in sorted(indices, key=lambda s: (len(s), s)):
        status, status_raw = _map_enum(norm.get(RAID_STATUS_COL + idx), RAID_STATUS_MAP)
        rows.append(
            {
                "index": idx,
                "name": _as_str(norm.get(RAID_NAME_COL + idx)),
                "status": status,
                "status_raw": status_raw,
            }
        )
    return rows


def collect_snmp_snapshot(client: ReadOnlySnmpClient, *, include_raid: bool = True) -> dict:
    """Read allowlisted Synology MIB subtrees via GET/WALK only."""
    sys_walk = client.walk(SYNO_SYSTEM_PREFIX)
    disk_walk = client.walk(SYNO_DISK_PREFIX)
    raid_walk = client.walk(SYNO_RAID_PREFIX) if include_raid else {}
    return {
        "system": parse_system_mib(sys_walk),
        "disks": parse_disk_mib(disk_walk),
        "raids": parse_raid_mib(raid_walk) if include_raid else [],
    }


def assert_read_only_client(client: object, *, forbidden: Callable[[str], bool] | None = None) -> None:
    """Verify at runtime that an SNMP client exposes no SET/write capability."""
    for attr in ("set", "write", "put", "delete", "snmp_set"):
        if hasattr(client, attr):
            raise Failure("POLICY_DENIED", "snmp_set_forbidden")
    if forbidden is not None and forbidden("set"):
        raise Failure("POLICY_DENIED", "snmp_set_forbidden")
