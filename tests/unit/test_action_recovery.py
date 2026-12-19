"""Process crash and storage failures. All data lives in an isolated test directory."""

import json
import os
import sqlite3
import subprocess
import sys

import pytest

from synology_dsm.actions import live_approvals as actions
from synology_dsm.audit import Audit
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir


@pytest.fixture
def action(tmp_path):
    state = private_dir(tmp_path / "测试 state")
    pending = actions.prepare(
        state,
        target="fixture",
        tool="dsm.file.delete",
        principal="operator",
        params={"query": {"paths": ["/fixture/x"]}},
        policy_hash="fixture-policy",
        fingerprint={},
        summary="synthetic",
        impact={},
    )
    return state, pending["action_id"]


def claim(state, key):
    return actions.claim(
        state, key, principal="operator", policy_hashes={"fixture": "fixture-policy"}
    )


def events(state):
    return [
        json.loads(line)
        for path in (state / "audit").glob("*.jsonl")
        for line in path.read_bytes().splitlines()
    ]


@pytest.mark.parametrize("after_append", [False, True])
def test_kill_after_decision_commit(action, after_append):
    state, key = action
    # The child exits without any Python cleanup, including the actions lock.
    script = """
import os, sys
from pathlib import Path
from synology_dsm.actions import live_approvals as actions
from synology_dsm.audit import Audit
original = Audit.event
def crash(self, *args):
    if sys.argv[3] == 'True':
        original(self, *args)
    os._exit(71)
Audit.event = crash
actions.decide(Path(sys.argv[1]), sys.argv[2], 'approve')
"""
    child = subprocess.run(
        [sys.executable, "-c", script, str(state), key, str(after_append)], timeout=20, check=False
    )
    assert child.returncode == 71
    for _ in range(2):
        assert actions.show(state, key)["state"] == ("approved" if after_append else "pending")
    assert len(events(state)) == int(after_append)
    if after_append:
        claim(state, key)
    with pytest.raises(Failure):
        claim(state, key)


def test_commit_denied_never_emits_success(action, monkeypatch):
    state, key = action
    real = actions._db

    def faulty(state):
        conn = real(state)

        def deny_commit(op, arg, *_):
            if op == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        conn.set_authorizer(deny_commit)
        return conn

    with monkeypatch.context() as m:
        m.setattr(actions, "_db", faulty)
        with pytest.raises(sqlite3.DatabaseError):
            actions.decide(state, key, "approve")
    assert not events(state)
    assert actions.show(state, key)["state"] == "pending"
    with pytest.raises(Failure):
        claim(state, key)


def test_visible_but_unsynced_approval_cannot_execute(action, monkeypatch):
    state, key = action
    with monkeypatch.context() as m:

        def disk_full(fd):
            raise OSError("simulated full disk")

        m.setattr(os, "fsync", disk_full)
        with pytest.raises(Failure):
            actions.decide(state, key, "approve")
    assert actions.show(state, key)["state"] == "pending"
    with pytest.raises(Failure):
        claim(state, key)


def test_legacy_or_missing_receipt_never_authorizes_claim(action):
    state, key = action
    actions.decide(state, key, "approve")
    path = next((state / "audit").glob("*.jsonl"))
    path.write_bytes(b"")
    with pytest.raises(Failure) as exc:
        claim(state, key)
    assert exc.value.error.reason == "approval_receipt_missing"
    actions.decide(state, key, "reject")
    assert actions.show(state, key)["state"] == "cancelled"


@pytest.mark.parametrize("written", [False, True])
def test_terminal_receipt_recovers_without_replay(action, monkeypatch, written):
    state, key = action
    actions.decide(state, key, "approve")
    claim(state, key)
    original = Audit.event

    def interrupt(self, *args):
        if written:
            original(self, *args)
        self.failed = True

    with monkeypatch.context() as m:
        m.setattr(Audit, "event", interrupt)
        with pytest.raises(Failure):
            actions.finish(
                state, key, "executed", audit=Audit(state, "fixture", "receipt"), result="OK"
            )
    for _ in range(2):
        assert actions.show(state, key)["state"] == "executed"
        with pytest.raises(Failure):
            claim(state, key)
    rows = [r for r in events(state) if r["request_id"] == "receipt"]
    assert (
        len(rows) == 1 and rows[0]["event"] == "dsm.action.execute" and rows[0]["outcome"] == "OK"
    )


def test_failed_revocation_leaves_no_executable_grant(action, monkeypatch):
    state, key = action
    actions.decide(state, key, "approve")
    with monkeypatch.context() as m:

        def unavailable(self, *args):
            self.failed = True

        m.setattr(Audit, "event", unavailable)
        with pytest.raises(Failure):
            actions.decide(state, key, "reject", expected_state="approved")
    with pytest.raises(Failure):
        claim(state, key)
    assert actions.show(state, key)["state"] == "pending"


def test_approval_from_pre_receipt_database_requires_new_decision(action):
    state, key = action
    with sqlite3.connect(state / "live-actions" / "actions.sqlite3") as db:
        db.execute("DROP TABLE action_receipts")
        db.execute("UPDATE live_actions SET state='approved'")
    db.close()
    with pytest.raises(Failure) as exc:
        claim(state, key)
    assert exc.value.error.reason == "approval_receipt_missing"
    actions.decide(state, key, "reject")


def test_forwarder_failure_preserves_durable_receipt(action, monkeypatch):
    from synology_dsm import audit

    state, key = action

    def unavailable(*args):
        raise OSError("synthetic sink failure")

    monkeypatch.setattr(audit, "forward_record", unavailable)
    actions.decide(
        state, key, "approve", audit=Audit(state, "fixture", "synthetic", forward=object())
    )
    claim(state, key)
    assert len(events(state)) == 1
