"""Sandbox only. One serialized SQLite transaction owns approval, effect and audit."""

import json
import re
import sqlite3
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

from pydantic import ValidationError
from ulid import ULID

from synology_dsm.actions import safety, store
from synology_dsm.actions.plan import fingerprint, plan, subtree
from synology_dsm.actions.store import (
    AuditFailure,
    canonical,
    digest,
    identifier,
    snapshot,
    transaction,
)
from synology_dsm.adapters import files
from synology_dsm.core.contract import ToolResult, Warning
from synology_dsm.core.contract.reads import Transfer
from synology_dsm.core.contract.writes import (
    WRITES,
    Execute,
    GetTask,
    Relocate,
    Task,
    TaskRef,
    TaskResult,
)
from synology_dsm.sources.webapi.errors import Failure

STORAGE_ERRORS = (OSError, sqlite3.Error, AuditFailure)


def now():
    return datetime.now(UTC)


def invalid(reason):
    return Failure("CONFIRMATION_INVALID", reason)


def audit_digest(value):
    try:
        return digest(value)
    except ValueError:
        # P1C read arguments may include integers outside the RFC 8785 safe range.
        return digest(json.dumps(value, sort_keys=True))


def resources(arguments):
    # Only documented resource identifiers, never search text, inline payloads or tokens.
    fields = ("path", "root", "vm_id", "name", "source", "destination", "dest_dir")
    values = [arguments[k] for k in fields if isinstance(arguments.get(k), str)]
    values.extend(arguments.get("paths", []))
    return [digest(v) for v in values]


def transfer_info(data):
    if isinstance(data, Transfer):
        return {"bytes": data.bytes, "sha256": data.sha256, "verified": data.verified}
    return None


def load_binding(db, key):
    return db.execute("SELECT binding FROM actions WHERE id=?", (key,)).fetchone()[0]


def load_action(db, key):
    row = db.execute("SELECT * FROM actions WHERE id=?", (key,)).fetchone()
    if row is None:
        raise invalid("not_found")
    try:
        request = json.loads(row["request"])
        if digest(request) != row["binding"] or request["action_id"] != key:
            raise invalid("params_mismatch")
        # A state change must also have a matching decision in the verified journal.
        last = db.execute(
            """SELECT record FROM events WHERE json_extract(record,'$.action_id')=?
            AND json_extract(record,'$.event') IN ('prepare','approve','reject','execute','timeout')
            ORDER BY seq DESC LIMIT 1""",
            (key,),
        ).fetchone()
        event = json.loads(last[0]) if last else {}
        if (
            event.get("params_digest") != row["binding"]
            or {
                "prepare": "pending",
                "approve": "approved",
                "reject": "cancelled",
                "execute": "executed",
                "timeout": "unknown",
            }.get(event.get("event"))
            != row["state"]
        ):
            raise invalid("params_mismatch")
        return request, row["state"]
    except (KeyError, ValueError, TypeError):
        raise invalid("params_mismatch") from None


def summary(request, state):
    if state in ("pending", "approved") and now() >= datetime.fromisoformat(request["expires_at"]):
        state = "expired"
    return {
        k: v
        for k, v in request.items()
        if k
        in (
            "action_id",
            "requested_by",
            "tool",
            "target",
            "summary",
            "impact",
            "permission_class",
            "created_at",
            "expires_at",
        )
    } | {
        "state": state,
        "approve_hint": "Review in dsm actions show, then approve separately via an operator terminal or admin endpoint.",
    }


def pending(db, caller, request_id, tool, q, change, resource, policy):
    key = identifier()
    stamp = now()
    request = {
        "action_id": key,
        "tool": tool,
        "target": "demo",
        "caller": caller.key,
        "requested_by": {"transport": caller.transport, "principal": caller.principal},
        "params": q.model_dump(mode="json"),
        "created_at": stamp.isoformat(),
        "expires_at": (stamp + timedelta(seconds=300)).isoformat(),
        "resource": resource,
        "policy": policy,
        "permission_class": change.permission,
        "summary": change.summary,
        "impact": {
            "items": change.count,
            "bytes": change.size,
            "recoverable": change.permission == "DESTRUCTIVE" and not change.machine,
        },
    }
    binding = digest(request)
    db.execute("INSERT INTO actions VALUES (?,?,?,'pending')", (key, canonical(request), binding))
    store.log(
        db,
        caller,
        request_id,
        "prepare",
        tool,
        action_id=key,
        params_digest=binding,
        resource_digests=resources(request["params"]),
        policy_class=change.permission,
    )
    error = Failure("CONFIRMATION_REQUIRED", "approval_required").error
    error.details = {"action": summary(request, "pending")}
    return error


@dataclass(frozen=True)
class Sandbox:
    root: Path
    operate: bool = False

    def policy(self, db, caller):
        return digest(
            {
                "version": 3,
                "epoch": store.epoch(db),
                "grants": store.grants(db, caller.principal),
                "operate": self.operate,
                "ttl": 300,
                "target": "demo",
            }
        )

    def denied(self, caller, tool, reason):
        """Record rejected transport requests without paths, headers or body fields."""
        try:
            with transaction(self.root) as db:
                store.verify(db)
                store.log(
                    db, caller, str(ULID()), "deny", tool, code="POLICY_DENIED", reason=reason
                )
        except STORAGE_ERRORS:
            return False
        return True

    def manage(
        self,
        verb,
        key=None,
        *,
        operator,
        principal=None,
        path=None,
        mode=None,
        ttl=3600,
        expected=None,
    ):
        """Operator commands are never registered as agent tools."""
        try:
            with transaction(self.root) as db:
                seq, head = store.verify(db)
                if verb not in ("verify", "events"):
                    safety.expire(db, now())
                if operator.transport not in ("cli", "http_admin", "console"):
                    store.log(
                        db,
                        operator,
                        str(ULID()),
                        "deny",
                        "admin",
                        code="POLICY_DENIED",
                        reason="operator_required",
                    )
                    failure = Failure("POLICY_DENIED", "operator_required")
                elif verb == "verify":
                    return {"verified": seq, "head": head}
                elif verb == "events":
                    return [
                        json.loads(r[0])
                        for r in db.execute("SELECT record FROM events ORDER BY seq DESC LIMIT 100")
                    ]
                else:
                    try:
                        db.execute("SAVEPOINT management")
                        return self._manage(
                            db, verb, key, operator, principal, path, mode, ttl, expected
                        )
                    except Failure as exc:
                        db.execute("ROLLBACK TO management")
                        failure = exc
                        store.log(
                            db,
                            operator,
                            str(ULID()),
                            "deny",
                            "admin." + verb,
                            code=exc.error.code,
                            reason=exc.error.reason,
                            action_id=key if key and re.fullmatch("[A-Z2-7]{26}", key) else None,
                        )
        except AuditFailure as exc:
            failure = Failure("INTERNAL_ERROR", "audit_unavailable")
            if verb == "verify":
                failure.error.details = {"integrity": str(exc)}
        except (sqlite3.Error, OSError):
            failure = Failure("INTERNAL_ERROR", "audit_unavailable")
        raise failure

    def _manage(self, db, verb, key, operator, principal, path, mode, ttl, expected):
        # Compare the operator's preview with committed state under the same lock.
        console = operator.transport == "console"
        if console and verb == "resume" and (not store.stopped(db) or expected != store.epoch(db)):
            raise Failure("CONFLICT", "stale_preview")
        if verb in ("freeze", "resume", "status"):
            return safety.switch(db, operator, verb)
        if verb in ("trash", "restore", "grants", "grant"):
            if operator.transport not in ("cli", "console"):
                raise Failure("POLICY_DENIED", "local_operator_required")
            principal = principal or operator.principal
            if not re.fullmatch(r"uid-[0-9]+|(?:sid|api)-[a-f0-9]{24}", principal):
                raise Failure("INVALID_ARGUMENT", "unknown_principal")
        if verb in ("trash", "restore"):
            if verb == "restore" and not key:
                raise Failure("INVALID_ARGUMENT", "missing_id")
            return safety.trash(
                db,
                operator,
                principal or operator.principal,
                key if verb == "restore" else None,
                now(),
            )
        if verb in ("grants", "grant"):
            current = store.grants(db, principal)
            if verb == "grant":
                if mode not in ("read", "write", "revoke") or not path:
                    raise Failure("INVALID_ARGUMENT", "invalid_grant")
                # Outside any sandbox snapshot the built-in shared roots alone are valid.
                path = files.validate_path(path)
                if console and expected != next(
                    (g["revision"] for g in current if g["path"] == path), None
                ):
                    raise Failure("CONFLICT", "stale_preview")
                if mode == "revoke":
                    if not db.execute(
                        "DELETE FROM grants WHERE principal=? AND path=?", (principal, path)
                    ).rowcount:
                        raise Failure("NOT_FOUND", "unknown_grant")
                    revision = expires = None
                else:
                    if not db.execute(
                        "SELECT 1 FROM nodes WHERE path=? AND content IS NULL", (path,)
                    ).fetchone():
                        raise Failure("NOT_FOUND", "missing_directory")
                    if any(
                        g["path"] != path and (subtree(g["path"], path) or subtree(path, g["path"]))
                        for g in current
                    ):
                        raise Failure("CONFLICT", "overlapping_grants")
                    safety.require_open(db)
                    expires = safety.expiry(now(), ttl)
                    revision = identifier()
                    db.execute(
                        "INSERT OR REPLACE INTO grants VALUES (?,?,?,?,?)",
                        (principal, path, mode, revision, expires),
                    )
                store.log(
                    db,
                    operator,
                    str(ULID()),
                    "grant",
                    "admin.grant",
                    grant={
                        "principal": principal,
                        "path_digest": digest(path),
                        "mode": mode,
                        "revision": revision,
                        "expires": expires,
                    },
                )
            else:
                store.log(
                    db,
                    operator,
                    str(ULID()),
                    "read",
                    "admin.grants",
                    params_digest=digest(principal),
                )
            return {
                "principal": principal,
                "grants": [
                    {"path": g["path"], "mode": g["mode"], "expires_at": g["expires"]}
                    for g in store.grants(db, principal)
                ],
            }
        if verb == "list":
            result = [
                summary(*load_action(db, r[0]))
                for r in db.execute("SELECT id FROM actions ORDER BY rowid DESC LIMIT 100")
            ]
            store.log(db, operator, str(ULID()), "read", "admin.list")
            return result
        request, state = load_action(db, key)
        view = summary(request, state)
        if verb == "show":
            store.log(db, operator, str(ULID()), "read", "admin.show", action_id=key)
            return view
        if verb not in ("approve", "reject"):
            raise Failure("INVALID_ARGUMENT", "unknown_decision")
        if console and expected != state:
            raise Failure("CONFLICT", "stale_preview")
        if verb == "approve":
            safety.require_open(db)
            if console and not self.policy_current(db, request):
                raise invalid("policy_changed")
        if view["state"] == "expired":
            raise invalid("expired")
        if state != "pending" and not (state == "approved" and verb == "reject"):
            raise invalid("already_used")
        state = "approved" if verb == "approve" else "cancelled"
        db.execute("UPDATE actions SET state=? WHERE id=?", (state, key))
        store.log(
            db,
            operator,
            str(ULID()),
            verb,
            request["tool"],
            action_id=key,
            params_digest=digest(request),
            policy_class=request["permission_class"],
        )
        return summary(request, state)

    def policy_current(self, db, request):
        # The requester may use --operate independently of the reviewing process.
        caller = store.Caller(**request["requested_by"])
        return any(
            request["policy"] == replace(self, operate=op).policy(db, caller)
            for op in (False, True)
        )

    def task_owner(self, db, caller):
        return digest([caller.key, store.grants(db, caller.principal)])

    def mutate(self, db, caller, request_id, tool, q, nodes, machines):
        key = None
        if isinstance(q, GetTask):
            row = db.execute(
                "SELECT result FROM tasks WHERE id=? AND caller=?",
                (q.task_id, self.task_owner(db, caller)),
            ).fetchone()
            if not row:
                raise Failure("NOT_FOUND", "unknown_task")
            store.log(db, caller, request_id, "read", tool, task_id=q.task_id)
            return Task.model_validate_json(row[0]), None
        safety.require_open(db)
        if isinstance(q, Execute):
            key = q.action_id
            request, state = load_action(db, key)
            if request["caller"] != caller.key:
                raise invalid("caller_mismatch")
            if state in ("executed", "cancelled", "unknown"):
                raise invalid("already_used")
            if summary(request, state)["state"] == "expired":
                raise invalid("expired")
            if state != "approved":
                raise invalid("not_approved")
            if request["policy"] != self.policy(db, caller):
                raise invalid("policy_changed")
            tool = request["tool"]
            q = WRITES[tool][0].model_validate(request["params"])
            if request["resource"] != fingerprint(q, nodes, machines):
                raise invalid("resource_changed")
            db.execute("UPDATE actions SET state='executing' WHERE id=?", (key,))
        change = plan(tool, q, machines, self.operate)
        debit = safety.check_usage(db, caller.principal, now(), change)
        if change.approval and not key:
            return None, pending(
                db,
                caller,
                request_id,
                tool,
                q,
                change,
                fingerprint(q, nodes, machines),
                self.policy(db, caller),
            )
        archive = safety.archive(db, caller, key, change, nodes)
        try:
            result = change.apply(db, caller)
        except TimeoutError:
            failure = Failure("TIMEOUT", "outcome_unknown")
            failure.error.retryable = False
            raise failure from None
        task_id = None
        outcome = getattr(result, "outcome", None)
        if isinstance(q, Relocate) and q.wait_s == 0:
            task_id = identifier()
            kind = tool.removeprefix("dsm.")
            stamp = now()
            task = Task(id=task_id, kind=kind, started_at=stamp, finished_at=stamp, result=result)
            db.execute(
                "INSERT INTO tasks VALUES (?,?,?)",
                (task_id, self.task_owner(db, caller), task.model_dump_json()),
            )
            result = TaskResult(task=TaskRef(task_id=task_id, kind=kind))
        if key:
            db.execute("UPDATE actions SET state='executed' WHERE id=?", (key,))
        store.log(
            db,
            caller,
            request_id,
            "execute" if key else "mutate",
            tool,
            action_id=key,
            params_digest=digest(request) if key else digest(q.model_dump(mode="json")),
            policy_class=change.permission,
            transfer=transfer_info(result),
            resource_digests=resources(q.model_dump()),
            task_id=task_id,
            outcome=outcome,
            usage=debit,
            archive=archive,
        )
        return result, None

    def run(self, caller, tool, arguments):
        stamp = now()
        request_id = str(ULID())
        data = error = None
        try:
            with transaction(self.root) as db:
                store.verify(db)
                safety.expire(db, now())
                db.execute("SAVEPOINT operation")
                try:
                    q = WRITES[tool][0].model_validate(arguments)
                    if getattr(q, "target", None) not in ("demo", None):
                        raise Failure("POLICY_DENIED", "sandbox_target_only")
                    with snapshot(db, caller) as (nodes, machines):
                        data, error = self.mutate(db, caller, request_id, tool, q, nodes, machines)
                except (ValidationError, ValueError, Failure) as exc:
                    db.execute("ROLLBACK TO operation")
                    data = None
                    error = (
                        exc.error
                        if isinstance(exc, Failure)
                        else Failure("INVALID_ARGUMENT", "invalid_input").error
                    )
                    if error.reason == "outcome_unknown" and tool == "dsm.action.execute":
                        db.execute("UPDATE actions SET state='unknown' WHERE id=?", (q.action_id,))
                    store.log(
                        db,
                        caller,
                        request_id,
                        "timeout" if error.reason == "outcome_unknown" else "deny",
                        tool,
                        params_digest=load_binding(db, q.action_id)
                        if error.reason == "outcome_unknown" and tool == "dsm.action.execute"
                        else None,
                        code=error.code,
                        reason=error.reason,
                        action_id=arguments.get("action_id")
                        if isinstance(arguments, dict)
                        and tool == "dsm.action.execute"
                        and isinstance(exc, Failure)
                        else None,
                    )
        except STORAGE_ERRORS:
            data = None
            error = Failure("INTERNAL_ERROR", "audit_unavailable").error
        return ToolResult[WRITES[tool][1]](
            ok=error is None,
            tool=tool,
            target="demo",
            request_id=request_id,
            observed_at=stamp if data else None,
            duration_ms=int((now() - stamp).total_seconds() * 1000),
            data=data,
            error=error,
            provenance=[],
            warnings=[
                Warning(code="SYNTHETIC_DATA", message="Local SQLite simulation. No NAS contacted.")
            ],
        )

    def read(self, caller, tool, spec, arguments, **options):
        def denied(reason, code="POLICY_DENIED"):
            return spec.output_model(
                ok=False,
                target="demo",
                tool=tool,
                request_id=str(ULID()),
                observed_at=None,
                duration_ms=0,
                data=None,
                provenance=[],
                warnings=[],
                error=Failure(code, reason).error,
            )

        try:
            with transaction(self.root) as db:
                store.verify(db)
                safety.expire(db, now())
                if not isinstance(arguments, dict):
                    result = denied("invalid_input", "INVALID_ARGUMENT")
                elif arguments.get("target") not in (None, "demo") or any(
                    options.get(k) is not None for k in ("fixture", "config", "local_root")
                ):
                    result = denied("sandbox_target_only")
                else:
                    with snapshot(db, caller):
                        result = spec.run(arguments, **options)
                        if tool == "dsm.capabilities" and result.ok:
                            result.data.targets = [t for t in result.data.targets if t.id == "demo"]
                            policy = result.data.policy
                            policy.principal = caller.principal
                            policy.read_roots = list(files.current_roots.get())
                            policy.write_roots = list(files.write_roots.get())
                            policy.writes_frozen = store.stopped(db)
                            if not policy.writes_frozen:
                                policy.enabled_classes.extend(["WRITE", "DESTRUCTIVE"])
                                if self.operate:
                                    policy.enabled_classes.append("OPERATE")
                debit = None
                if result.ok and isinstance(result.data, Transfer):
                    try:
                        debit = safety.check_usage(
                            db, caller.principal, now(), download=result.data.bytes
                        )
                    except Failure as exc:
                        result = denied(exc.error.reason, exc.error.code)
                params = (
                    spec.input_model.model_validate(arguments).model_dump(mode="json")
                    if result.ok
                    else None
                )
                store.log(
                    db,
                    caller,
                    result.request_id,
                    "read" if result.ok else "deny",
                    tool,
                    code=result.error.code if result.error else None,
                    reason=result.error.reason if result.error else None,
                    params_digest=audit_digest(params) if params is not None else None,
                    resource_digests=resources(params) if params is not None else None,
                    transfer=transfer_info(result.data),
                    usage=debit,
                    outcome="partial"
                    if any(w.code == "PARTIAL_DATA" for w in result.warnings)
                    else None,
                )
                return result
        except STORAGE_ERRORS:
            return denied("audit_unavailable", "INTERNAL_ERROR")

    def catalog(self, caller):
        from synology_dsm.core.registry import REGISTRY, Tool

        catalog = {
            name: replace(
                spec,
                run=partial(self.read, caller, name, spec),
                description={
                    "dsm.file.list": "List authorized roots or files within a sandbox directory.",
                    "dsm.file.download": "Read a permitted synthetic file inline only.",
                }.get(name, spec.description),
            )
            for name, spec in REGISTRY.items()
        }
        for name, (inputs, output, description) in WRITES.items():
            catalog[name] = Tool(
                inputs, ToolResult[output], partial(self.run, caller, name), description
            )
        return catalog
