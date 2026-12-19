"""Tier A live read-only VMM adapter (official Synology S3 APIs only)."""

from synology_dsm.adapters.vms import STATES
from synology_dsm.core.contract.reads import NIC, VM, Disk, Named, VMs
from synology_dsm.sources.webapi.client import GUESTS
from synology_dsm.sources.webapi.errors import Failure

AUTORUN = {0: "off", 1: "last_state", 2: "on", "off": "off", "last_state": "last_state", "on": "on"}
CONTROLLERS = {1: "virtio", 2: "ide", 3: "sata", "virtio": "virtio", "ide": "ide", "sata": "sata"}
NIC_MODELS = {
    1: "virtio",
    2: "e1000",
    3: "rtl8139",
    "virtio": "virtio",
    "e1000": "e1000",
    "rtl8139": "rtl8139",
}


def _enum(mapping, value):
    if type(value) not in (str, int):
        return "unknown"
    return mapping.get(value.lower() if isinstance(value, str) else value, "unknown")


def _api(inventory):
    api = inventory.apis.get(GUESTS)
    if not api:
        raise Failure("CAPABILITY_UNAVAILABLE", "not_installed")
    if not api.selected_version:
        raise Failure("API_VERSION_UNSUPPORTED", "version_unsupported")
    return api


def _named(item_id, item_name):
    if isinstance(item_id, str) and item_id:
        return Named(id=item_id, name=item_name if isinstance(item_name, str) else None)
    return None


def _disk(row):
    if not isinstance(row, dict):
        return None
    disk_id = row.get("vdisk_id")
    if not isinstance(disk_id, str) or not disk_id:
        return None
    size_mb = row.get("vdisk_size")
    size_bytes = size_mb * 1024 * 1024 if type(size_mb) is int and size_mb >= 0 else None
    ctrl = row.get("controller")
    return Disk(
        id=disk_id,
        size_bytes=size_bytes,
        controller=_enum(CONTROLLERS, ctrl),
    )


def _nic(row):
    if not isinstance(row, dict):
        return None
    nic_id = row.get("vnic_id") or row.get("mac")
    if not isinstance(nic_id, str) or not nic_id:
        return None
    model = row.get("model")
    return NIC(
        id=nic_id,
        mac=row.get("mac") if isinstance(row.get("mac"), str) else None,
        model=_enum(NIC_MODELS, model),
        network_id=row.get("network_id") if isinstance(row.get("network_id"), str) else None,
        network_name=row.get("network_name") if isinstance(row.get("network_name"), str) else None,
    )


def _vm(row) -> VM:
    if not isinstance(row, dict):
        raise Failure("DSM_ERROR", "invalid_response")
    vm_id = row.get("guest_id")
    name = row.get("guest_name")
    if not isinstance(vm_id, str) or not vm_id or not isinstance(name, str):
        raise Failure("DSM_ERROR", "invalid_response")
    raw_state = row.get("status") if isinstance(row.get("status"), str) else None
    raw_auto = row.get("autorun")
    vcpu = row.get("vcpu_num")
    vram_mb = row.get("vram_size")
    vdisks = row.get("vdisks") if isinstance(row.get("vdisks"), list) else []
    vnics = row.get("vnics") if isinstance(row.get("vnics"), list) else []
    return VM(
        id=vm_id,
        name=name,
        description=row.get("description") if isinstance(row.get("description"), str) else None,
        state=STATES.get(raw_state, "unknown"),
        state_raw=raw_state,
        autorun=_enum(AUTORUN, raw_auto),
        vcpu_count=vcpu if type(vcpu) is int and vcpu >= 0 else None,
        memory_bytes=vram_mb * 1024 * 1024 if type(vram_mb) is int and vram_mb >= 0 else None,
        # Official SYNO.Virtualization.API.Guest has no utilization metrics (K6).
        cpu_usage_pct=None,
        memory_used_bytes=None,
        host=_named(row.get("host_id"), row.get("host_name")),
        storage=_named(row.get("storage_id"), row.get("storage_name")),
        disks=[d for item in vdisks if (d := _disk(item)) is not None],
        nics=[n for item in vnics if (n := _nic(item)) is not None],
    )


def list_vms(session, auth, inventory, query) -> VMs:
    api = _api(inventory)
    data = session.read(auth, api, "list", params={"additional": True})
    if not isinstance(data, dict) or not isinstance(data.get("guests"), list):
        raise Failure("DSM_ERROR", "invalid_response")
    return VMs(vms=[_vm(row) for row in data["guests"]])


def get_vm(session, auth, inventory, query) -> VM:
    api = _api(inventory)
    try:
        data = session.read(auth, api, "get", params={"guest_id": query.vm_id})
    except Failure as exc:
        if exc.error.upstream and exc.error.upstream.code == 404:
            raise Failure("NOT_FOUND", "vm_id_unknown", exc.error.upstream) from None
        raise
    if isinstance(data, dict) and isinstance(data.get("guest"), dict):
        row = data["guest"]
    elif isinstance(data, dict) and isinstance(data.get("guest_id"), str):
        row = data
    else:
        raise Failure("NOT_FOUND", "vm_id_unknown")
    if row.get("guest_id") != query.vm_id:
        raise Failure("DSM_ERROR", "unverified_target")
    return _vm(row)
