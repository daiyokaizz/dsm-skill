"""SQLite is the commit boundary for simulated resources, decisions and audit entries."""

import base64
import json
import secrets
import sqlite3
from collections import deque
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import rfc8785

from synology_dsm.adapters import files, vms
from synology_dsm.state import local_id, locked, private_dir


def canonical(value):
    return rfc8785.dumps(value).decode()


def digest(value):
    return sha256(rfc8785.dumps(value)).hexdigest()


def identifier():
    return base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=")


@dataclass(frozen=True)
class Caller:
    transport: str
    principal: str
    session: str = ""

    @property
    def key(self):
        return digest(asdict(self))

    @classmethod
    def cli(cls):
        user = local_id()
        return cls("cli", f"uid-{user}" if isinstance(user, int) else "sid-" + digest(user)[:24])


SCHEMA = """
CREATE TABLE IF NOT EXISTS grants(principal TEXT,path TEXT,mode TEXT,revision TEXT,
    PRIMARY KEY(principal,path));
CREATE TABLE IF NOT EXISTS nodes(path TEXT PRIMARY KEY,content BLOB,revision TEXT,mtime TEXT);
CREATE TABLE IF NOT EXISTS machines(name TEXT PRIMARY KEY,id TEXT,state TEXT,revision TEXT);
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, request TEXT, binding TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, caller TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,record TEXT,hash TEXT);
CREATE TABLE IF NOT EXISTS trash(id TEXT PRIMARY KEY,principal TEXT,manifest TEXT);
CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY,value TEXT);
"""


def audit_path(root):
    root = root.resolve()
    if not root.name:
        raise AuditFailure("A dedicated sandbox directory is required")
    return root.with_name(root.name + ".audit") / "dsm-ledger.sqlite3"


def attach(db, path):
    db.execute("ATTACH DATABASE ? AS ledger", (str(path),))
    for name in ("main", "ledger"):
        if db.execute(f"PRAGMA {name}.journal_mode").fetchone()[0] != "delete":
            raise AuditFailure("Rollback journals required")
        db.execute(f"PRAGMA {name}.synchronous=FULL")


def bootstrap(db):
    # Bootstrap once. Never repair or replace a missing copy automatically.
    if db.execute("SELECT 1 FROM meta WHERE name='ledger'").fetchone():
        return
    if db.execute("SELECT 1 FROM ledger.sqlite_master WHERE type='table'").fetchone():
        raise AuditFailure("An existing ledger requires its original sandbox")
    if "expires" not in {r[1] for r in db.execute("PRAGMA table_info(grants)")}:
        db.execute("ALTER TABLE grants ADD COLUMN expires TEXT")
    db.execute("CREATE TABLE ledger.records(seq INTEGER PRIMARY KEY,record TEXT,hash TEXT)")
    db.execute("CREATE TABLE ledger.identity(id TEXT PRIMARY KEY)")
    for op in ("UPDATE", "DELETE"):
        db.execute(f"""CREATE TRIGGER ledger.prevent_{op} BEFORE {op} ON records
                    BEGIN SELECT RAISE(ABORT,'Append only'); END""")
    key = identifier()
    db.execute("INSERT INTO ledger.identity VALUES (?)", (key,))
    db.execute("INSERT INTO meta VALUES ('ledger',?)", (key,))
    db.execute("INSERT INTO ledger.records SELECT seq,record,hash FROM main.events")
    verify(db)


@contextmanager
def transaction(root: Path):
    path = private_dir(root) / "dsm-sandbox.sqlite3"
    with locked(path):
        pass
    mirror = audit_path(root)
    private_dir(mirror.parent)
    with locked(mirror):
        pass
    with closing(sqlite3.connect(path, timeout=10, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA secure_delete=ON")
        attach(db, mirror)
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM meta WHERE name='head'").fetchone():
            db.execute("INSERT INTO meta VALUES ('head',?)", ("0" * 64,))
            db.executemany(
                "INSERT INTO nodes VALUES (?,?,?,?)",
                [
                    (p, data, identifier(), files.MTIME.isoformat())
                    for p, data in files.TREE.items()
                ],
            )
            db.executemany(
                "INSERT INTO machines VALUES (?,?,?,?)",
                [
                    (name, uid, state, identifier())
                    for name, uid, state in (
                        ("vm-101", "vm-101", "running"),
                        ("vm-102", "vm-102", "shutdown"),
                        ("dsmskill-canary", "ctr-101", "running"),
                    )
                ],
            )
        bootstrap(db)
        yield db
        db.commit()


def physical(caller, path):
    if path == "/home" or path.startswith("/home/"):
        return "@" + digest(caller.principal) + path
    return path


def grants(db, principal):
    return [
        dict(r)
        for r in db.execute(
            "SELECT path,mode,revision,expires FROM grants WHERE principal=? ORDER BY path",
            (principal,),
        )
    ]


@contextmanager
def snapshot(db, caller):
    shared = grants(db, caller.principal)
    readable = ("/home", *(g["path"] for g in shared))
    writable = (
        () if stopped(db) else ("/home", *(g["path"] for g in shared if g["mode"] == "write"))
    )
    home = physical(caller, "/home")
    db.execute(
        "INSERT OR IGNORE INTO nodes VALUES (?,NULL,?,?)",
        (home, identifier(), files.MTIME.isoformat()),
    )
    nodes = {}
    for row in db.execute(
        "SELECT * FROM nodes WHERE path GLOB '/*' OR path=? OR path GLOB ?", (home, home + "/*")
    ):
        path = row["path"].removeprefix(home.removesuffix("/home"))
        if any(path == r or path.startswith(r + "/") for r in readable):
            nodes[path] = row
    machines = {row["name"]: row for row in db.execute("SELECT * FROM machines")}
    tree = {path: node["content"] for path, node in nodes.items()}
    times = {path: datetime.fromisoformat(node["mtime"]) for path, node in nodes.items()}
    bindings = [
        (files.current_tree, tree),
        (files.current_roots, readable),
        (files.write_roots, writable),
        (files.updated_at, times),
        (vms.runtime_states, {k: m["state"] for k, m in machines.items()}),
    ]
    tokens = [(var, var.set(value)) for var, value in bindings]
    try:
        yield nodes, machines
    finally:
        for var, token in reversed(tokens):
            var.reset(token)


class AuditFailure(Exception):
    pass


def stopped(db):
    return db.execute("SELECT 1 FROM meta WHERE name='stop' AND value='1'").fetchone() is not None


def epoch(db):
    row = db.execute("SELECT value FROM meta WHERE name='epoch'").fetchone()
    return row[0] if row else None


def scan(rows):
    previous = "0" * 64
    for seq, row in enumerate(rows, 1):
        try:
            record = json.loads(row["record"])
            if (
                row["seq"] != seq
                or not isinstance(record, dict)
                or record.get("seq") != seq
                or record.get("prev_hash") != previous
                or row["hash"] != digest(record)
            ):
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            raise AuditFailure(f"Invalid record {seq}") from None
        previous = row["hash"]
        yield seq, previous, record


def check_ledger(root, *, events=False, expected_head=None):
    path = audit_path(root)
    if not path.is_file() or path.is_symlink():
        raise AuditFailure("No independent ledger")
    private_dir(path.parent)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")

        recent = deque(maxlen=100)
        seq, head = 0, "0" * 64
        for seq, head, record in scan(db.execute("SELECT * FROM records ORDER BY seq")):
            if events:
                recent.appendleft(record)
        if expected_head is not None and head != expected_head:
            raise AuditFailure("Unexpected independent chain head")
        report = {"verified": seq, "head": head, "file": str(path)}
        if events:
            report["events"] = list(recent)
        return report


def verify(db):
    previous = "0" * 64
    seq = 0
    expected = {}
    freeze, revision = False, None
    for seq, previous, record in scan(db.execute("SELECT * FROM events ORDER BY seq")):
        if record.get("event") in ("freeze", "resume"):
            freeze = record["event"] == "freeze"
            revision = record["request_id"]
        if record.get("event") == "grant":
            try:
                grant = record["grant"]
                key = grant["principal"], grant["path_digest"]
                if grant["mode"] in ("revoke", "expire"):
                    del expected[key]
                else:
                    expected[key] = grant["mode"], grant["revision"], grant.get("expires")
            except (KeyError, TypeError):
                raise AuditFailure(f"Invalid grant at {seq}") from None
    if stopped(db) != freeze or epoch(db) != revision:
        raise AuditFailure("Emergency state does not match journal")
    if not db.execute(
        "SELECT 1 FROM ledger.identity JOIN meta ON name='ledger' AND value=id"
    ).fetchone():
        raise AuditFailure("Wrong independent ledger")
    if (
        db.execute("""SELECT 1 FROM events e LEFT JOIN ledger.records l ON l.seq=e.seq
                     WHERE l.hash IS NOT e.hash OR l.record IS NOT e.record LIMIT 1""").fetchone()
        or db.execute("SELECT COUNT(*) FROM ledger.records").fetchone()[0] != seq
    ):
        raise AuditFailure("Independent ledger mismatch")
    if db.execute("SELECT value FROM meta WHERE name='head'").fetchone()[0] != previous:
        raise AuditFailure("Invalid chain head")
    current = {
        (r["principal"], digest(r["path"])): (r["mode"], r["revision"], r["expires"])
        for r in db.execute("SELECT * FROM grants")
    }
    if expected != current:
        raise AuditFailure("Grant table does not match journal")
    return seq, previous


def log(
    db,
    caller,
    request_id,
    event,
    tool,
    *,
    code=None,
    action_id=None,
    params_digest=None,
    policy_class=None,
    transfer=None,
    grant=None,
    task_id=None,
    resource_digests=None,
    outcome=None,
    usage=None,
    archive=None,
    reason=None,
    at=None,
):
    # Callers verify the whole chain before the operation, under BEGIN IMMEDIATE.
    seq = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
    previous = db.execute("SELECT value FROM meta WHERE name='head'").fetchone()[0]
    record = {
        "seq": seq + 1,
        "time": (at or datetime.now(UTC)).isoformat(),
        "prev_hash": previous,
        "request_id": request_id,
        "event": event,
        "tool": tool,
        "target": "demo",
        "caller": {"transport": caller.transport, "principal": caller.principal},
        "action_id": action_id,
        "policy_class": policy_class,
        "params_digest": params_digest,
        "success": code is None,
        "error_code": code,
        "transfer": transfer,
        "grant": grant,
        "task_id": task_id,
        "resource_digests": resource_digests,
        "outcome": outcome,
        "usage": usage,
        "archive": archive,
        "reason": reason,
        "caller_digest": caller.key,
    }
    current = digest(record)
    values = (seq + 1, canonical(record), current)
    db.execute("INSERT INTO events VALUES(?,?,?)", values)
    db.execute("INSERT INTO ledger.records VALUES(?,?,?)", values)
    db.execute("UPDATE meta SET value=? WHERE name='head'", (current,))
