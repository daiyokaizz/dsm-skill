"""Simulation-only controls, evaluated inside the serialized resource transaction."""

import base64
import json
from datetime import timedelta

from ulid import ULID

from synology_dsm.actions import store
from synology_dsm.actions.plan import MAX_BYTES, Plan, path
from synology_dsm.adapters import files
from synology_dsm.sources.webapi.errors import Failure

MIB = 1024 * 1024
BATCH_ITEMS = 20
BATCH_BYTES = 4 * MIB
DAILY = {"items": 100, "deleted": 40, "written": 16 * MIB, "downloaded": 16 * MIB}
MAX_TRASH = 32 * MIB
MAX_TTL = 86400


def expire(db, stamp):
    # Null expiry identifies grants from P1D, which were unlimited.
    rows = db.execute(
        "SELECT * FROM grants WHERE expires IS NULL OR expires<=?", (stamp.isoformat(),)
    ).fetchall()
    for row in rows:
        db.execute(
            "DELETE FROM grants WHERE principal=? AND path=?", (row["principal"], row["path"])
        )
        store.log(
            db,
            store.Caller("system", "scheduler"),
            str(ULID()),
            "grant",
            "admin.grant",
            grant={
                "principal": row["principal"],
                "path_digest": store.digest(row["path"]),
                "mode": "expire",
                "revision": row["revision"],
                "expires": row["expires"],
            },
        )


def require_open(db):
    if store.stopped(db):
        raise Failure("POLICY_DENIED", "writes_frozen")


def switch(db, operator, verb):
    if operator.transport not in ("cli", "console"):
        raise Failure("POLICY_DENIED", "local_operator_required")
    if verb in ("freeze", "resume"):
        key = str(ULID())
        db.executemany(
            "INSERT OR REPLACE INTO meta VALUES (?,?)",
            [("stop", "1" if verb == "freeze" else "0"), ("epoch", key)],
        )
        store.log(db, operator, key, verb, "admin." + verb)
    else:
        store.log(db, operator, str(ULID()), "read", "admin.status")
    return {
        "writes_frozen": store.stopped(db),
        "max_batch_items": BATCH_ITEMS,
        "max_batch_bytes": BATCH_BYTES,
        "daily_per_principal": DAILY,
    }


def expiry(stamp, ttl):
    if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
        raise Failure("INVALID_ARGUMENT", "grant_ttl")
    return (stamp + timedelta(seconds=ttl)).isoformat()


def check_usage(db, principal, stamp, change=None, download=0):
    # Derive daily totals from the verified journal. Shared across transports and restarts.
    debit = dict.fromkeys(DAILY, 0)
    debit["downloaded"] = download
    if change is not None:
        count = max(len(change.changes), len(change.removed), int(bool(change.machine)))
        if max(change.count, count) > BATCH_ITEMS or (change.size or 0) > BATCH_BYTES:
            raise Failure("QUOTA_EXCEEDED", "batch_limit")
        debit.update(
            items=count,
            deleted=len(change.removed)
            if change.permission == "DESTRUCTIVE" and not change.changes
            else 0,
            written=sum(len(data or b"") for data in change.changes.values()),
        )
    day = stamp.date().isoformat()
    totals = debit.copy()
    for row in db.execute(
        """SELECT json_extract(record,'$.usage') FROM events
              WHERE json_extract(record,'$.usage.principal')=? AND json_extract(record,'$.usage.day')=?""",
        (principal, day),
    ):
        used = json.loads(row[0])
        for field in totals:
            totals[field] += used[field]
    for field, limit in DAILY.items():
        if totals[field] > limit:
            raise Failure("QUOTA_EXCEEDED", "daily_" + field)
    return {"principal": principal, "day": day, **debit}


def archive(db, caller, key, change, nodes):
    # Moving a file retains the source as the destination. Save the replaced target only.
    if change.permission != "DESTRUCTIVE" or change.machine:
        return None
    removed = change.removed if not change.changes else change.changes.keys() & nodes.keys()
    if not removed:
        return None
    items = {}
    for name in sorted(removed):
        data = nodes[name]["content"]
        items[name] = base64.b64encode(data).decode() if data is not None else None
    value = {"principal": caller.principal, "id": key, "items": items}
    encoded = store.canonical(value)
    size = db.execute(
        "SELECT coalesce(sum(length(cast(manifest AS blob))),0) FROM trash WHERE principal=?",
        (caller.principal,),
    ).fetchone()[0]
    if size + len(encoded.encode()) > MAX_TRASH:
        raise Failure("QUOTA_EXCEEDED", "trash_capacity")
    db.execute("INSERT INTO trash VALUES (?,?,?)", (key, caller.principal, encoded))
    return store.digest(value)


def visible_trash(db, principal):
    entries = []
    for row in db.execute("SELECT id,manifest FROM trash WHERE principal=?", (principal,)):
        value = unpack(db, row["id"], principal, row["manifest"])
        try:
            for name in value["items"]:
                path(name)
        except Failure:
            continue
        entries.append({"id": row["id"], "paths": list(value["items"])})
    return entries


def trash(db, operator, principal, key, stamp):
    if operator.transport not in ("cli", "console"):
        raise Failure("POLICY_DENIED", "local_operator_required")
    with store.snapshot(db, store.Caller("cli", principal)) as (nodes, _):
        if key is None:
            entries = visible_trash(db, principal)
            store.log(
                db,
                operator,
                str(ULID()),
                "read",
                "admin.trash",
                params_digest=store.digest(principal),
            )
            return {"principal": principal, "entries": entries}
        require_open(db)
        row = db.execute(
            "SELECT manifest FROM trash WHERE id=? AND principal=?", (key, principal)
        ).fetchone()
        if not row:
            raise Failure("NOT_FOUND", "unknown_trash")
        value = unpack(db, key, principal, row[0])
        changes = {
            path(k, True): base64.b64decode(v, validate=True) if v is not None else None
            for k, v in value["items"].items()
        }
        for name in changes:
            if name in nodes:
                raise Failure("ALREADY_EXISTS", "restore_conflict")
            parent = name.rpartition("/")[0]
            if parent not in changes and (
                parent not in nodes or nodes[parent]["content"] is not None
            ):
                raise Failure("NOT_FOUND", "missing_parent")
        size = sum(len(data or b"") for data in changes.values())
        if (
            len(nodes) + len(changes) > 1024
            or size + sum(len(v or b"") for v in files.current_tree.get().values()) > MAX_BYTES
        ):
            raise Failure("QUOTA_EXCEEDED", "sandbox_capacity")
        change = Plan("WRITE", "Restore", len(changes), size, changes=changes)
        debit = check_usage(db, principal, stamp, change)
        change.apply(db, store.Caller("cli", principal))
        db.execute("DELETE FROM trash WHERE id=?", (key,))
        store.log(
            db,
            operator,
            str(ULID()),
            "restore",
            "admin.restore",
            action_id=key,
            usage=debit,
            resource_digests=[store.digest(p) for p in changes],
        )
        return {"principal": principal, "restored": len(changes), "id": key}


def unpack(db, key, principal, encoded):
    last = db.execute(
        """SELECT record FROM events WHERE json_extract(record,'$.action_id')=?
        AND json_extract(record,'$.event') IN ('execute','restore') ORDER BY seq DESC LIMIT 1""",
        (key,),
    ).fetchone()
    try:
        value = json.loads(encoded)
        if (
            not last
            or value["id"] != key
            or value["principal"] != principal
            or store.digest(value) != json.loads(last[0]).get("archive")
        ):
            raise ValueError
        return value
    except (ValueError, KeyError, TypeError, RecursionError):
        raise store.AuditFailure("Invalid recycle entry") from None
