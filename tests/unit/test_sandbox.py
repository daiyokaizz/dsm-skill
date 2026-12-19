import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from synology_dsm.actions import sandbox, store
from synology_dsm.actions.sandbox import Sandbox
from synology_dsm.actions.store import Caller, transaction
from synology_dsm.core.registry import REGISTRY
from synology_dsm.sources.webapi.errors import Failure

OWNER = Caller.cli()
OTHER = Caller("http", "api-" + "0" * 24)
INLINE = {"kind": "inline"}
FILE = {
    "dest_dir": "/home",
    "name": "note",
    "source": {"kind": "inline", "content": "private-canary"},
}


@pytest.fixture
def box(tmp_path):
    return Sandbox(tmp_path / "box")


def run(box, tool, caller=OWNER, **kw):
    return box.catalog(caller)["dsm." + tool].run(kw)


def admin(box, verb, key=None, **opts):
    return box.manage(verb, key, operator=OWNER, **opts)


def grant(box, mode, path="/AI/reports", caller=OWNER):
    return admin(box, "grant", path=path, mode=mode, principal=caller.principal)


def prepare(box, tool="file.delete", caller=OWNER, **kw):
    result = run(box, tool, caller, **(kw or {"paths": ["/home/note"]}))
    assert result.error.code == "CONFIRMATION_REQUIRED"
    return result.error.details["action"]["action_id"]


def execute(box, key, caller=OWNER):
    return run(box, "action.execute", caller, action_id=key)


def test_isolation(box, tmp_path):
    assert len(REGISTRY) == 8 and len(box.catalog(OWNER)) == 17
    cap = run(box, "capabilities").data
    assert cap.policy.read_roots == cap.policy.write_roots == ["/home"]
    assert cap.policy.principal == OWNER.principal
    assert [t.id for t in cap.targets] == ["demo"]
    assert not box.catalog(OWNER)["dsm.capabilities"].run({}, config=tmp_path).ok
    assert run(box, "file.list", target="stopped").error.code == "POLICY_DENIED"
    assert run(box, "file.upload", **FILE).ok
    assert run(box, "file.list", OTHER, path="/home").data.total == 0
    assert run(box, "file.list", path="/home").data.total == 1
    assert not run(box, "file.download", OTHER, path="/home/note", destination=INLINE).ok
    assert (
        not box.catalog(OWNER)["dsm.file.download"]
        .run(
            {"path": "/home/note", "destination": {"kind": "local", "local_path": "test"}},
            local_root=tmp_path,
        )
        .ok
    )
    assert not (tmp_path / "test").exists()
    assert run(box, "file.list").data.entries[0].access.write
    assert not run(box, "file.delete", paths=["/home"]).ok
    assert not run(box, "file.mkdir", path="/home/x", agent=OTHER.principal).ok
    assert "private-canary" not in json.dumps(admin(box, "events"))


@pytest.mark.parametrize(
    "path",
    [
        "/AI",
        "/backup",
        "/home2",
        "/home/../AI",
        "/home//x",
        "/home/%2e%2e",
        "/home/#snapshot",
        "/home/\u202eevil",
        "/homes/sibling",
        "/home/./a",
    ],
)
def test_boundaries(box, path):
    assert not run(box, "file.list", path=path).ok
    assert not run(box, "file.mkdir", path=path + "/new", parents=True).ok


def test_grants(box):
    grant(box, "read")
    assert [x.path for x in run(box, "file.list").data.entries] == ["/home", "/AI/reports"]
    assert run(box, "file.search", root="/AI/reports").data.total_matched == 3
    for path in ("/AI", "/AI/reports2", "/backup"):
        assert run(box, "file.list", path=path).error.code == "POLICY_DENIED"
    assert not run(box, "file.list", OTHER, path="/AI/reports").ok
    assert not run(box, "file.mkdir", path="/AI/reports/new").ok
    args = {"source": "/AI/reports/容量.csv", "destination": "/home/file"}
    assert not run(box, "file.move", **args).ok
    assert run(box, "file.copy", **args).ok
    grant(box, "write")
    assert run(box, "file.mkdir", path="/AI/reports/new").ok
    assert not run(box, "file.move", source="/AI/reports", destination="/home/r").ok
    for path in ("/AI", "/home", "/AI/README.txt"):
        with pytest.raises(Failure):
            grant(box, "write", path)
    key = prepare(box, paths=["/AI/reports/new"])
    admin(box, "approve", key)
    grant(box, "revoke")
    assert not run(box, "file.list", path="/AI/reports").ok
    grant(box, "write")
    assert execute(box, key).error.reason == "policy_changed"
    assert len([e for e in admin(box, "events") if e["event"] == "grant"]) == 4


def test_conflicts_tasks_and_recursive(box):
    assert run(box, "file.upload", **FILE).ok
    assert run(box, "file.upload", **FILE).error.code == "ALREADY_EXISTS"
    assert run(box, "file.upload", **FILE, conflict_policy="skip").data.outcome == "skipped"
    replacement = {
        **FILE,
        "source": {**INLINE, "content": "changed-canary"},
        "conflict_policy": "overwrite",
    }
    key = prepare(box, "file.upload", **replacement)

    def read():
        return run(box, "file.download", path="/home/note", destination=INLINE).data.content

    assert read() == "private-canary"
    admin(box, "approve", key)
    assert execute(box, key).data.outcome == "replaced"
    assert read() == "changed-canary"
    assert "canary" not in json.dumps(admin(box, "events"))
    assert run(box, "file.mkdir", path="/home/d/sub", parents=True).ok
    task = run(
        box, "file.copy", source="/home/note", destination="/home/d/sub/note", wait_s=0
    ).data.task
    assert run(box, "task.get", task_id=task.task_id).data.result.outcome == "created"
    assert not run(box, "task.get", OTHER, task_id=task.task_id).ok
    assert run(box, "file.move", source="/home/d", destination="/home/e").ok
    assert not run(box, "file.delete", paths=["/home/e"]).ok
    key = prepare(box, paths=["/home/e"], recursive=True)
    assert admin(box, "show", key)["impact"]["items"] == 3
    admin(box, "approve", key)
    run(box, "file.mkdir", path="/home/e/added")
    assert execute(box, key).error.reason == "resource_changed"


def test_decisions_and_expiry(box, monkeypatch):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    assert execute(box, key).error.reason == "not_approved"
    with pytest.raises(Failure):
        box.manage("approve", key, operator=OTHER)
    admin(box, "reject", key)
    assert execute(box, key).error.reason == "already_used"
    with pytest.raises(Failure):
        admin(box, "approve", key)
    assert admin(box, "list")[0]["state"] == "cancelled"
    key = prepare(box)
    admin(box, "approve", key)
    assert execute(box, key, OTHER).error.reason == "caller_mismatch"
    future = sandbox.now() + timedelta(seconds=301)
    monkeypatch.setattr(sandbox, "now", lambda: future)
    assert execute(box, key).error.reason == "expired"
    assert run(box, "file.list", path="/home").data.total == 1
    events = admin(box, "events")
    assert {"approve", "reject", "prepare", "deny", "mutate", "read"} == {
        r["event"] for r in events
    }
    assert any(e["reason"] == "expired" for e in events)


def test_concurrent_execution(box):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: execute(box, key), range(4)))
    assert sum(r.ok for r in results) == 1
    assert all(r.ok or r.error.reason == "already_used" for r in results)
    assert run(box, "file.list", path="/home").data.total == 0
    assert sum(r["event"] == "execute" for r in admin(box, "events")) == 1


def test_binding(box):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)
    with transaction(box.root) as db:
        db.execute("UPDATE actions SET request=replace(request,'note','other')")
    assert execute(box, key).error.reason == "params_mismatch"


def test_audit_rollback(box, monkeypatch):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)

    def full(*args, **kwargs):
        raise sqlite3.OperationalError("disk full")

    with monkeypatch.context() as m:
        m.setattr(store, "log", full)
        assert execute(box, key).error.reason == "audit_unavailable"
        assert run(box, "file.mkdir", path="/home/unaudited").error.reason == "audit_unavailable"
    assert admin(box, "show", key)["state"] == "approved"
    assert [x.name for x in run(box, "file.list", path="/home").data.entries] == ["note"]
    assert execute(box, key).ok
    assert admin(box, "verify")["verified"] > 0
    with transaction(box.root) as db:
        db.execute("UPDATE events SET record='{}' WHERE seq=2")
    with pytest.raises(Failure) as exc:
        admin(box, "verify")
    assert exc.value.error.details["integrity"] == "Invalid record 2"
    assert run(box, "file.mkdir", path="/home/test").error.reason == "audit_unavailable"
    assert run(box, "file.list").error.reason == "audit_unavailable"


def test_operate(box):
    vm = {"vm_id": "vm-101", "action": "power_off"}
    assert run(box, "vm.action", **vm).error.reason == "operate_disabled"
    enabled = Sandbox(box.root, True)
    key = prepare(enabled, "vm.action", **vm)
    admin(enabled, "approve", key)
    assert execute(box, key).error.reason == "policy_changed"
    assert execute(enabled, key).data.state_after == "stopped"
    assert run(box, "vm.get", vm_id="vm-101").data.state == "stopped"
    assert REGISTRY["dsm.vm.get"].run({"vm_id": "vm-101"}).data.state == "running"
    key = prepare(enabled, "container.action", name="dsmskill-canary", action="restart")
    admin(enabled, "approve", key)
    assert execute(enabled, key).data.reached_target_state


def test_grant_integrity(box):
    grant(box, "read")
    with transaction(box.root) as db:
        db.execute("UPDATE grants SET mode='write'")
    assert run(box, "file.mkdir", path="/AI/reports/oops").error.reason == "audit_unavailable"


def test_timeout_never_retries(box, monkeypatch):
    from synology_dsm.actions.plan import Plan

    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)
    calls = []

    def timeout(*args):
        calls.append(1)
        raise TimeoutError

    monkeypatch.setattr(Plan, "apply", timeout)
    error = execute(box, key).error
    assert error.code == "TIMEOUT" and error.reason == "outcome_unknown" and not error.retryable
    assert admin(box, "show", key)["state"] == "unknown"
    assert execute(box, key).error.reason == "already_used"
    assert len(calls) == 1


def test_task_visibility_after_revocation(box):
    grant(box, "write")
    run(box, "file.upload", **FILE)
    task = run(
        box, "file.copy", source="/home/note", destination="/AI/reports/message", wait_s=0
    ).data.task
    assert run(box, "task.get", task_id=task.task_id).ok
    grant(box, "revoke")
    assert run(box, "task.get", task_id=task.task_id).error.reason == "unknown_task"


def test_protect_another_principals_shared_root(box):
    grant(box, "write", path="/AI")
    grant(box, "read", caller=OTHER)
    assert (
        run(box, "file.move", source="/AI/reports", destination="/home/moved").error.reason
        == "protected_grant_root"
    )
    assert run(box, "file.list", OTHER, path="/AI/reports").ok


def test_partial_move_and_transfer_audit(box):
    for folder in ("src", "dest"):
        run(box, "file.mkdir", path="/home/" + folder)
        run(box, "file.upload", **{**FILE, "dest_dir": "/home/" + folder})
    run(box, "file.upload", **{**FILE, "dest_dir": "/home/src", "name": "new"})
    result = run(
        box, "file.move", source="/home/src", destination="/home/dest", conflict_policy="skip"
    )
    assert result.data.outcome == "partial" and result.data.skipped_count == 1
    assert run(box, "file.list", path="/home/src").data.total == 1
    assert run(box, "file.list", path="/home/dest").data.total == 2
    run(box, "file.download", path="/home/dest/new", destination=INLINE)
    events = admin(box, "events")
    assert events[0]["transfer"]["bytes"] == len("private-canary")
    assert events[0]["resource_digests"] == [store.digest("/home/dest/new")]
    assert "/home/dest" not in json.dumps(events)


def test_expiring_roots(box, monkeypatch):
    start = sandbox.now()
    monkeypatch.setattr(sandbox, "now", lambda: start)
    for ttl in (0, -1, 86401, True):
        with pytest.raises(Failure):
            admin(box, "grant", path="/AI", mode="write", ttl=ttl)
    grant = admin(box, "grant", path="/AI", mode="write", ttl=15)
    assert grant["grants"][0]["expires_at"] == (start + timedelta(seconds=15)).isoformat()
    key = prepare(box, paths=["/AI/README.txt"])
    admin(box, "approve", key)
    monkeypatch.setattr(sandbox, "now", lambda: start + timedelta(seconds=15))
    assert execute(box, key).error.reason == "policy_changed"
    assert run(box, "file.list", path="/AI").error.code == "POLICY_DENIED"
    assert admin(box, "grants")["grants"] == []
    assert sum((e["grant"] or {}).get("mode") == "expire" for e in admin(box, "events")) == 1
    monkeypatch.setattr(sandbox, "now", lambda: start)
    assert not run(box, "file.mkdir", path="/AI/new").ok


def test_stop_and_resume(box):
    run(box, "file.upload", **FILE)
    grant(box, "write")
    key = prepare(box)
    admin(box, "approve", key)
    assert admin(box, "freeze")["writes_frozen"]
    reopened = Sandbox(box.root)
    assert admin(reopened, "status")["writes_frozen"]
    assert run(reopened, "file.download", path="/home/note", destination=INLINE).ok
    policy = run(box, "capabilities").data.policy
    assert (
        policy.writes_frozen and policy.write_roots == [] and "WRITE" not in policy.enabled_classes
    )
    for result in (
        execute(reopened, key),
        run(box, "file.mkdir", OTHER, path="/home/x"),
        run(Sandbox(box.root, True), "vm.action", vm_id="vm-101", action="power_off"),
        run(box, "file.delete", paths=["/home/note"]),
    ):
        assert result.error.reason == "writes_frozen"
    with pytest.raises(Failure):
        grant(box, "write")
    with pytest.raises(Failure):
        box.manage("resume", operator=Caller("http_admin", "operator"))
    assert not admin(box, "resume")["writes_frozen"]
    assert execute(box, key).error.reason == "policy_changed"
    assert run(box, "file.mkdir", path="/home/x").ok
    admin(box, "freeze")
    assert grant(box, "revoke")["grants"] == []
    with transaction(box.root) as db:
        db.execute("UPDATE meta SET value='0' WHERE name='stop'")
    assert run(box, "file.mkdir", path="/home/y").error.reason == "audit_unavailable"


def test_batch_subtrees(box):
    assert (
        run(box, "file.mkdir", path="/home/" + "/".join(["a"] * 21), parents=True).error.reason
        == "batch_limit"
    )
    run(box, "file.mkdir", path="/home/d")
    for n in range(20):
        assert run(box, "file.mkdir", path=f"/home/d/{n}").ok
    for name, kw in [
        ("delete", {"paths": ["/home/d"], "recursive": True}),
        ("move", {"source": "/home/d", "destination": "/home/other"}),
        ("copy", {"source": "/home/d", "destination": "/home/other"}),
    ]:
        assert run(box, "file." + name, **kw).error.reason == "batch_limit"
    assert admin(box, "list") == []
    assert run(box, "file.list", path="/home/d").data.total == 20


def test_quota_across_sessions_and_rollover(box, monkeypatch):
    from synology_dsm.actions import safety

    monkeypatch.setattr(
        safety, "DAILY", {"items": 5, "deleted": 1, "written": 14, "downloaded": 14}
    )
    assert run(box, "file.upload", **FILE).ok
    again = Caller("mcp", OWNER.principal, "session")
    assert run(box, "file.upload", again, **{**FILE, "name": "two"}).error.reason == "daily_written"
    assert run(box, "file.download", path="/home/note", destination=INLINE).ok
    result = run(Sandbox(box.root), "file.download", again, path="/home/note", destination=INLINE)
    assert not result.data and result.error.reason == "daily_downloaded"
    assert run(box, "file.upload", OTHER, **FILE).ok
    assert run(box, "file.mkdir", path="/home/a").ok
    first = prepare(box, paths=["/home/a"])
    second = prepare(box)
    for key in (first, second):
        admin(box, "approve", key)
    assert execute(box, first).ok
    assert execute(box, second).error.reason == "daily_deleted"
    tomorrow = sandbox.now() + timedelta(days=1)
    monkeypatch.setattr(sandbox, "now", lambda: tomorrow)
    assert run(box, "file.download", path="/home/note", destination=INLINE).ok


def test_trash_restore_and_tamper(box):
    run(box, "file.mkdir", path="/home/folder")
    run(box, "file.upload", **{**FILE, "dest_dir": "/home/folder"})
    key = prepare(box, paths=["/home/folder"], recursive=True)
    assert admin(box, "show", key)["impact"]["recoverable"]
    admin(box, "approve", key)
    assert execute(box, key).ok
    assert admin(box, "trash", principal=OTHER.principal)["entries"] == []
    assert admin(box, "trash")["entries"][0]["id"] == key
    admin(box, "freeze")
    with pytest.raises(Failure):
        admin(box, "restore", key)
    admin(box, "resume")
    assert admin(box, "restore", key)["restored"] == 2
    assert (
        run(box, "file.download", path="/home/folder/note", destination=INLINE).data.content
        == "private-canary"
    )
    with pytest.raises(Failure):
        admin(box, "restore", key)
    second = prepare(box, paths=["/home/folder"], recursive=True)
    admin(box, "approve", second)
    assert execute(box, second).ok
    with transaction(box.root) as db:
        db.execute("UPDATE trash SET manifest=replace(manifest,'folder','other')")
    with pytest.raises(Failure) as exc:
        admin(box, "restore", second)
    assert exc.value.error.reason == "audit_unavailable"


def test_overwrite_restore_scoped(box):
    grant(box, "write")
    entry = "/AI/reports/a,b.txt"
    key = prepare(
        box,
        "file.upload",
        **{**FILE, "dest_dir": "/AI/reports", "name": "a,b.txt"},
        conflict_policy="overwrite",
    )
    admin(box, "approve", key)
    assert execute(box, key).ok
    with pytest.raises(Failure) as exc:
        admin(box, "restore", key)
    assert exc.value.error.reason == "restore_conflict"
    grant(box, "revoke")
    assert admin(box, "trash")["entries"] == []
    with pytest.raises(Failure):
        admin(box, "restore", key)
    grant(box, "write")
    assert run(box, "file.move", source=entry, destination="/home/saved").ok
    assert admin(box, "restore", key)["restored"] == 1
    assert run(box, "file.download", path=entry, destination=INLINE).data.content == "alpha,beta\n"


def test_independent_ledger(box):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)
    assert execute(box, key).ok
    audit = store.audit_path(box.root)
    assert not audit.is_relative_to(box.root)
    assert b"private-canary" not in audit.read_bytes()
    before = admin(box, "verify")
    assert store.check_ledger(box.root)["head"] == before["head"]
    with sqlite3.connect(audit) as db, pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM records")
    db.close()
    with transaction(box.root) as db:
        db.execute("DELETE FROM events WHERE seq=?", (before["verified"],))
        db.execute(
            "UPDATE meta SET value=(SELECT hash FROM events ORDER BY seq DESC LIMIT 1) WHERE name='head'"
        )
    assert run(box, "file.mkdir", path="/home/a").error.reason == "audit_unavailable"
    (box.root / "dsm-sandbox.sqlite3").unlink()
    assert store.check_ledger(box.root)["head"] == before["head"]
    assert run(box, "file.list").error.reason == "audit_unavailable"


def test_independent_failure_rolls_back(box):
    run(box, "file.upload", **FILE)
    key = prepare(box)
    admin(box, "approve", key)
    with transaction(box.root) as db:
        db.execute("""CREATE TRIGGER ledger.fail BEFORE INSERT ON records BEGIN
                      SELECT RAISE(ABORT,'write failed'); END""")
    assert execute(box, key).error.reason == "audit_unavailable"
    with transaction(box.root) as db:
        db.execute("DROP TRIGGER ledger.fail")
    assert admin(box, "show", key)["state"] == "approved"
    assert admin(box, "trash")["entries"] == []
    assert execute(box, key).ok
    assert admin(box, "verify")["head"] == store.check_ledger(box.root)["head"]


def test_p1d_upgrade(box):
    # Reconstruct the P1D four-column grant and the original single audit chain.
    store.private_dir(box.root)
    primary = box.root / "dsm-sandbox.sqlite3"
    with store.locked(primary):
        pass
    with sqlite3.connect(primary) as db:
        db.executescript(store.SCHEMA)
        db.execute("INSERT INTO grants VALUES (?, '/AI','write','rev')", (OWNER.principal,))
        db.execute("INSERT INTO nodes VALUES (?,NULL,'rev','2026-12-17T00:00:00+00:00')", ("/AI",))
        record = {
            "seq": 1,
            "prev_hash": "0" * 64,
            "event": "grant",
            "grant": {
                "principal": OWNER.principal,
                "path_digest": store.digest("/AI"),
                "mode": "write",
                "revision": "rev",
            },
        }
        db.execute(
            "INSERT INTO events VALUES(1,?,?)", (store.canonical(record), store.digest(record))
        )
        db.execute("INSERT INTO meta VALUES('head',?)", (store.digest(record),))
    db.close()
    assert admin(box, "grants")["grants"] == []
    assert run(box, "file.list", path="/AI").error.code == "POLICY_DENIED"
    report = store.check_ledger(box.root, events=True)
    assert report["events"][-1] == record
    assert report["events"][-2]["grant"]["mode"] == "expire"
    assert report["head"] == admin(box, "verify")["head"]


def test_quota_bytes_trash_capacity_and_atomicity(box, monkeypatch):
    from synology_dsm.actions import safety

    monkeypatch.setattr(safety, "BATCH_BYTES", 4)
    assert run(box, "file.upload", **FILE).error.reason == "batch_limit"
    monkeypatch.setattr(safety, "BATCH_BYTES", 30)
    assert run(box, "file.upload", **FILE).ok
    key = prepare(box)
    admin(box, "approve", key)
    monkeypatch.setattr(safety, "MAX_TRASH", 1)
    assert execute(box, key).error.reason == "trash_capacity"
    assert admin(box, "trash")["entries"] == []
    assert run(box, "file.list", path="/home").data.total == 1


def test_reject_unsafe_state_and_ledger_links(tmp_path):
    for target in ("primary", "mirror"):
        root = store.private_dir(tmp_path / target)
        ledger = store.audit_path(root)
        store.private_dir(ledger.parent)
        original = tmp_path / (target + "-sensitive")
        original.write_bytes(b"private-canary")
        (root / "dsm-sandbox.sqlite3" if target == "primary" else ledger).hardlink_to(original)
        assert run(Sandbox(root), "file.list").error.reason == "audit_unavailable"
        assert original.read_bytes() == b"private-canary"
