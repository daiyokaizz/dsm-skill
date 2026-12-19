"""Plan changes against a private snapshot. No filesystem or DSM dispatch."""

import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256

from synology_dsm.actions.store import digest, identifier, physical
from synology_dsm.adapters import files
from synology_dsm.core.contract.reads import Resource
from synology_dsm.core.contract.writes import (
    ActionResult,
    ContainerAction,
    Delete,
    Deleted,
    EntryResult,
    Mkdir,
    Relocate,
    Upload,
    UploadResult,
    VMAction,
)
from synology_dsm.sources.webapi.errors import Failure

MAX_BYTES = 16 * 1024 * 1024


def path(value, write=False):
    key = files.validate_path(value)
    if write and not any(key.startswith(root + "/") for root in files.write_roots.get()):
        raise Failure("POLICY_DENIED", "outside_write_roots")
    if len(key.split("/")) > 64 or any(len(s.encode()) > 255 for s in key.split("/")):
        raise Failure("INVALID_ARGUMENT", "path_too_long")
    return key


def subtree(root, p):
    return p == root or p.startswith(root + "/")


def roots(q):
    if isinstance(q, Delete):
        return [path(p, True) for p in q.paths]
    if isinstance(q, Upload):
        if "/" in q.name:
            raise Failure("INVALID_ARGUMENT", "unsafe_name")
        return [path(q.dest_dir + "/" + q.name, True)]
    if isinstance(q, Mkdir):
        return [path(q.path, True)]
    if isinstance(q, Relocate):
        return [path(q.source), path(q.destination, True)]
    return []


def fingerprint(q, nodes, machines):
    if isinstance(q, (VMAction, ContainerAction)):
        key = q.vm_id if isinstance(q, VMAction) else q.name
        return digest(dict(machines[key]) if key in machines else None)
    scope = roots(q)
    return digest(
        {
            p: [
                row["revision"],
                row["mtime"],
                sha256(row["content"]).hexdigest() if row["content"] is not None else None,
            ]
            for p, row in nodes.items()
            if any(subtree(root, p) or subtree(p, root) for root in scope)
        }
    )


@dataclass
class Plan:
    permission: str
    summary: str
    count: int
    size: int | None
    changes: dict = field(default_factory=dict)
    removed: set = field(default_factory=set)
    machine: tuple | None = None
    result: object = None

    @property
    def approval(self):
        return self.permission in ("OPERATE", "DESTRUCTIVE")

    def apply(self, db, caller):
        if self.removed and any(
            row[0] in self.removed for row in db.execute("SELECT path FROM grants")
        ):
            raise Failure("POLICY_DENIED", "protected_grant_root")
        now = datetime.now(UTC)
        for name in self.removed:
            db.execute("DELETE FROM nodes WHERE path=?", (physical(caller, name),))
        for name, data in self.changes.items():
            db.execute(
                "INSERT OR REPLACE INTO nodes VALUES (?,?,?,?)",
                (physical(caller, name), data, identifier(), now.isoformat()),
            )
        if self.machine:
            name, state = self.machine
            db.execute(
                "UPDATE machines SET state=?,revision=? WHERE name=?", (state, identifier(), name)
            )
        return self.result


def machine_plan(q, machines, operate):
    if not operate:
        raise Failure("POLICY_DENIED", "operate_disabled")
    vm = isinstance(q, VMAction)
    key = q.vm_id if vm else q.name
    if key not in machines or vm != (key in ("vm-101", "vm-102")):
        raise Failure("NOT_FOUND", "unknown_resource")
    if vm and q.host_id not in (None, "host-1"):
        raise Failure("NOT_FOUND", "unknown_host")
    row = machines[key]
    before = "stopped" if row["state"] == "shutdown" else row["state"]
    after = "running" if q.action in ("power_on", "start", "restart") else "stopped"
    if before == after and q.action != "restart":
        raise Failure("CONFLICT", "already_in_state")
    kind = "vm" if vm else "container"
    resource = Resource(kind=kind, id=row["id"], name=key)
    result = ActionResult(
        resource=resource, action=q.action, state_before=before, state_after=after
    )
    return Plan(
        "DESTRUCTIVE" if q.action == "power_off" else "OPERATE",
        f"{kind} {key} ({row['id']}): {q.action}, {before} → {after}",
        1,
        None,
        machine=(key, "shutdown" if vm and after == "stopped" else after),
        result=result,
    )


def ensure_parent(tree, dest, create, changes):
    parent = dest.rpartition("/")[0]
    while parent not in tree:
        if not parent or not create:
            raise Failure("NOT_FOUND", "missing_parent")
        changes[parent] = None
        parent = parent.rpartition("/")[0]
    if tree[parent] is not None:
        raise Failure("CONFLICT", "not_directory")


def decode(source):
    try:
        data = (
            base64.b64decode(source.content, validate=True)
            if source.encoding == "base64"
            else source.content.encode()
        )
    except ValueError:
        raise Failure("INVALID_ARGUMENT", "bad_encoding") from None
    if len(data) > 1048576:
        raise Failure("INVALID_ARGUMENT", "inline_too_large")
    return data


def plan(tool, q, machines, operate):
    if isinstance(q, (VMAction, ContainerAction)):
        return machine_plan(q, machines, operate)
    tree = files.current_tree.get()
    targets = roots(q)
    if isinstance(q, Delete):
        if any(p not in tree for p in targets):
            raise Failure("NOT_FOUND", "missing_path")
        if any(
            subtree(a, b) for i, a in enumerate(targets) for j, b in enumerate(targets) if i != j
        ):
            raise Failure("INVALID_ARGUMENT", "overlapping_paths")
        removed = {p for p in tree if any(subtree(root, p) for root in targets)}
        if len(removed) > len(targets) and not q.recursive:
            raise Failure("CONFLICT", "directory_not_empty")
        return Plan(
            "DESTRUCTIVE",
            f"Delete {targets!r}, recursive={q.recursive}",
            len(removed),
            sum(len(tree[p] or b"") for p in removed),
            removed=removed,
            result=Deleted(deleted=targets),
        )

    dest = targets[-1]
    exists = dest in tree
    move = tool == "dsm.file.move"
    if isinstance(q, Relocate):
        src = path(q.source, move)
        if src not in tree:
            raise Failure("NOT_FOUND", "missing_source")
        if subtree(src, dest) or subtree(dest, src):
            raise Failure("INVALID_ARGUMENT", "overlapping_paths")
        if exists and (tree[src] is None) != (tree[dest] is None):
            raise Failure("CONFLICT", "type_clash")
    elif exists and isinstance(q, Mkdir) != (tree[dest] is None):
        raise Failure("CONFLICT", "type_clash")
    if exists and q.conflict_policy == "fail":
        raise Failure("ALREADY_EXISTS", "destination_exists")
    skip = exists and q.conflict_policy == "skip"
    replace = exists and not skip
    outcome = "skipped" if skip else "replaced" if replace else "created"
    change = Plan("DESTRUCTIVE" if replace else "WRITE", f"{tool} → {dest!r}", 1, 0)
    ensure_parent(
        tree,
        dest,
        getattr(q, "parents", False) or getattr(q, "create_parents", False),
        change.changes,
    )

    if isinstance(q, Upload):
        content = decode(q.source)
        data = b"" if skip else content
        if not skip:
            change.changes[dest] = content
        change.size = len(data)
        change.summary = f"Upload {len(data)} bytes → {dest!r}, SHA-256 {sha256(data).hexdigest()}"
        change.result = UploadResult(
            remote_path=dest,
            local_path=None,
            bytes=len(data),
            sha256=sha256(data).hexdigest(),
            md5_local=files.md5(data),
            md5_remote=files.md5(data) if not skip and q.verify == "md5" else None,
            verified="none" if skip else q.verify,
            outcome=outcome,
            duration_ms=0,
            throughput_bytes_per_s=0.0,
        )
    elif isinstance(q, Mkdir):
        if not skip:
            change.changes[dest] = None
    else:
        change.summary = f"{tool} {src!r} → {dest!r}"
        branch = [p for p in tree if subtree(src, p)]
        change.count = len(branch)
        change.size = sum(len(tree[p] or b"") for p in branch)
        if replace and tree[src] is None:
            raise Failure("POLICY_DENIED", "directory_overwrite_disabled")
        skipped = set()
        for item in sorted(branch, key=len):
            out = path(dest + item[len(src) :], True)
            if skip and out in tree:
                if (tree[item] is None) != (tree[out] is None):
                    raise Failure("CONFLICT", "type_clash")
                if tree[item] is not None:
                    skipped.add(item)
                continue
            change.changes[out] = tree[item]
        if move:
            change.removed = {
                p
                for p in branch
                if not any(subtree(p, s) for s in skipped)
                and (not skip or dest + p[len(src) :] not in tree)
            }
        if skip and change.changes:
            outcome = "partial" if skipped else "created"
    if replace:
        change.summary += " (replace existing file)"
    # Only this request sees the draft. Persist after the approval and audit checks.
    for item in change.removed:
        tree.pop(item)
    tree.update(change.changes)
    if len(tree) > 1024 or sum(len(data or b"") for data in tree.values()) > MAX_BYTES:
        raise Failure("QUOTA_EXCEEDED", "sandbox_capacity")
    if not change.result:
        files.updated_at.get().update(dict.fromkeys(change.changes, datetime.now(UTC)))
        change.result = EntryResult(
            entry=files.entry(dest),
            outcome=outcome,
            skipped_count=len(skipped) if isinstance(q, Relocate) else None,
        )
    return change
