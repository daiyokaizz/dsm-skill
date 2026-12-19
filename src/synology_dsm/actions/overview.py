"""Operator projections and an isolated, disposable simulation."""

import json
from datetime import timedelta

from ulid import ULID

from synology_dsm.actions import safety, store
from synology_dsm.actions.sandbox import Sandbox, load_action, now, summary
from synology_dsm.actions.store import Caller


def overview(box, operator):
    with store.transaction(box.root) as db:
        store.verify(db)
        safety.expire(db, now())
        grants = [dict(r) for r in db.execute("SELECT * FROM grants ORDER BY expires")]
        folders = [
            r[0]
            for r in db.execute(
                "SELECT path FROM nodes WHERE content IS NULL AND path GLOB '/*' ORDER BY path"
            )
        ]
        actions = []
        for row in db.execute("SELECT id FROM actions ORDER BY rowid DESC"):
            request, state = load_action(db, row[0])
            view = summary(request, state)
            if view["state"] in ("pending", "approved") and not box.policy_current(db, request):
                view["previous_state"] = state
                view["state"] = "invalidated"
            actions.append(view)
        trash = []
        for row in db.execute("SELECT DISTINCT principal FROM trash"):
            principal = row[0]
            with store.snapshot(db, Caller("console", principal)):
                trash.extend(
                    {"principal": principal, **item} for item in safety.visible_trash(db, principal)
                )
        store.log(db, operator, str(ULID()), "read", "admin.overview")
        events = [
            json.loads(r[0]) for r in db.execute("SELECT record FROM events ORDER BY seq DESC")
        ]
        return {
            "operator": operator.principal,
            "grants": grants,
            "folders": folders,
            "actions": actions,
            "trash": trash,
            "frozen": store.stopped(db),
            "epoch": store.epoch(db),
            "events": events,
            "head": db.execute("SELECT value FROM meta WHERE name='head'").fetchone()[0],
            "time": now().isoformat(),
        }


def demonstration(root):
    """Only called in a new temporary directory. Exercise normal mutations and approvals."""
    if root.exists() or store.audit_path(root).parent.exists():
        raise FileExistsError
    box = Sandbox(root, operate=True)
    owner = Caller.cli()
    agent = Caller("http", "api-" + "b8a24f" * 4)
    with store.transaction(root) as db:
        store.verify(db)
        hour = now().replace(minute=0, second=0, microsecond=0)
        # Historical read traffic for the chart, confined to this disposable sandbox.
        for age, count in enumerate(
            [13, 17, 23, 18, 10, 8, 12, 17, 14, 9, 5, 7, 11, 8, 4, 2, 5, 9, 7, 4, 3, 2, 4, 6]
        ):
            for i in range(count):
                denied = i % 8 == 5
                store.log(
                    db,
                    agent if i % 3 else owner,
                    str(ULID()),
                    "deny" if denied else "read",
                    ("dsm.file.list", "dsm.health.report", "dsm.vm.list")[i % 3],
                    code="POLICY_DENIED" if denied else None,
                    reason="outside_read_roots" if denied else None,
                    at=hour - timedelta(hours=24 - age) + timedelta(minutes=i * 2),
                )
    for who, path, mode, ttl in [
        (agent, "/AI/reports", "write", 3600),
        (owner, "/backup", "read", 7200),
        (owner, "/AI/reports", "read", 14400),
    ]:
        box.manage("grant", operator=owner, principal=who.principal, path=path, mode=mode, ttl=ttl)
    tools = box.catalog(agent)

    def run(tool, approval=False, **kwargs):
        result = tools["dsm." + tool].run(kwargs)
        if approval and result.error and result.error.code == "CONFIRMATION_REQUIRED":
            return result.error.details["action"]["action_id"]
        if approval or not result.ok:
            raise RuntimeError("Invalid demo fixture")

    for name in ("季度归档.csv", "旧版清单.txt", "周报草稿.md", "容量分析.csv"):
        run(
            "file.upload",
            dest_dir="/home",
            name=name,
            source={"kind": "inline", "content": "synthetic fixture"},
        )
    for name in ("季度归档.csv", "旧版清单.txt"):
        key = run("file.delete", True, paths=["/home/" + name])
        box.manage("approve", key, operator=owner)
        run("action.execute", action_id=key)
    run("vm.action", True, vm_id="vm-101", action="power_off")
    run(
        "file.upload",
        True,
        dest_dir="/home",
        name="容量分析.csv",
        conflict_policy="overwrite",
        source={"kind": "inline", "content": "synthetic update"},
    )
    run("file.delete", True, paths=["/home/周报草稿.md"])
    return box
