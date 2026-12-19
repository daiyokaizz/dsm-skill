"""Synthetic VM observations. Usage is optional and never inferred from allocation."""

from contextvars import ContextVar

from synology_dsm.core.contract.reads import NIC, VM, Disk, Named
from synology_dsm.sources.webapi.errors import Failure

runtime_states = ContextVar("runtime_states", default=None)

STATES = {
    "shutdown": "stopped",
    "running": "running",
    "booting": "starting",
    "preparing": "starting",
    "shutting_down": "stopping",
    "moving": "migrating",
    "stor_migrating": "migrating",
    "creating": "creating",
    "importing": "creating",
    "ha_standby": "standby",
    "crashed": "crashed",
    "inaccessible": "inaccessible",
}


def machines(target, usage=True):
    rows = [
        ("vm-101", "build-lab", "running", "on", 4, 8),
        ("vm-102", "test-lab", "shutdown", "off", 2, 4),
    ]
    if target == "stopped":
        rows[0] = ("vm-101", "build-lab", "crashed", "on", 4, 8)
    for vm_id, name, raw, autorun, cores, gib in rows:
        if target == "demo" and runtime_states.get():
            raw = runtime_states.get()[vm_id]
        active = usage and raw == "running"
        yield VM(
            id=vm_id,
            name=name,
            state_raw=raw,
            state=STATES.get(raw, "unknown"),
            autorun=autorun,
            vcpu_count=cores,
            memory_bytes=gib * 2**30,
            cpu_usage_pct=14.5 if active else None,
            memory_used_bytes=3 * 2**30 if active else None,
            host=Named(id="host-1", name="lab"),
            storage=Named(id="store-1", name="test-pool"),
            disks=[Disk(id=vm_id + "-disk", size_bytes=64 * 2**30, controller="virtio")],
            nics=[
                NIC(
                    id=vm_id + "-nic",
                    mac=None,
                    model="virtio",
                    network_id="net-1",
                    network_name="lab",
                )
            ],
        )


def get_vm(target, vm_id):
    for vm in machines(target):
        if vm.id == vm_id:
            return vm
    raise Failure("NOT_FOUND", "vm_id_unknown")
