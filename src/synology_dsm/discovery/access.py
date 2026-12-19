"""Local operator only. Compare two independent protected logins without data exports."""

from pathlib import Path

from ulid import ULID

from synology_dsm.audit import Audit
from synology_dsm.auth.session import ProbeSession
from synology_dsm.discovery.inventory import ApiInfo, discover
from synology_dsm.sources.webapi.client import AUTH, FILES, GUESTS, INFO, UTILIZATION, Client
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir

PROFILES = ("files", "observe")
TEST_SHARE = "demo-share"
READS = {
    "shares": (FILES, "list_share", 2),
    "monitor": (UTILIZATION, "get", 1),
    "guests": (GUESTS, "list", 1),
}


def record(audit, event, outcome, profile=None):
    audit.event(event, outcome, profile)
    if audit.failed:
        raise Failure("INTERNAL_ERROR", "audit_unavailable")


def read_inventory(client):
    query = ",".join([AUTH, *(r[0] for r in READS.values())])
    raw = client.post(INFO, "query", 1, "entry.cgi", fields={"query": query})
    if not isinstance(raw, dict):
        raise Failure("DSM_ERROR", "invalid_inventory")
    inventory = {}
    for name in (AUTH, *(r[0] for r in READS.values())):
        info = raw.get(name)
        if not isinstance(info, dict):
            continue
        try:
            api = ApiInfo.model_validate(
                {
                    k: info[k]
                    for k in ("path", "minVersion", "maxVersion", "requestFormat")
                    if k in info
                }
            )
        except ValueError:
            continue
        if api.path == "entry.cgi":
            inventory[name] = api
    if AUTH not in inventory:
        raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
    auth = discover({AUTH: inventory[AUTH]}).apis[AUTH]
    if auth.selected_version != 6:
        raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
    return auth, inventory


def summary(name, data):
    partial = {"status": "unknown_shape"}
    if not isinstance(data, dict):
        return partial
    if name == "monitor":
        return (
            {"status": "ok"}
            if any(isinstance(data.get(k), dict) and data[k] for k in ("cpu", "memory"))
            else partial
        )
    rows = data.get(name)
    if not isinstance(rows, list):
        return partial
    if name == "guests":
        return {"status": "ok", "visible": len(rows)}
    if not all(
        isinstance(row, dict) and isinstance(row.get("name"), str) and row["name"] for row in rows
    ):
        return partial
    result = {"status": "ok", "visible": len(rows), "other": 0}
    for row in rows:
        key = {"home": "home", "homes": "all_homes", TEST_SHARE: "test"}.get(row["name"])
        if not key:
            result["other"] += 1
            continue
        if key in result:
            return partial
        result[key] = rights(row.get("additional"))
    if data.get("total", len(rows)) != len(rows):
        result["status"] = "partial"
    return result


def rights(extra):
    """Effective flags from File Station perm.acl, else share_right. Anything else stays null."""
    perm = extra.get("perm") if isinstance(extra, dict) else None
    if not isinstance(perm, dict):
        return {"read": None, "write": None}
    acl = perm.get("acl")
    flags = {
        flag: acl[flag] if isinstance(acl, dict) and type(acl.get(flag)) is bool else None
        for flag in ("read", "write")
    }
    raw = perm.get("share_right")
    share = {"RW": (True, True), "RO": (True, False)}.get(raw) if isinstance(raw, str) else None
    if share:
        for flag, value in zip(("read", "write"), share, strict=True):
            if flags[flag] is None:
                flags[flag] = value
            elif flags[flag] != value:
                flags[flag] = None  # Conflicting sources are reported as unknown.
    return flags


def query_access(session, inventory, audit, result):
    for name, (api, method, version) in READS.items():
        info = inventory.get(api)
        if not info or not info.minimum <= version <= info.maximum:
            check = {"status": "unsupported"}
        else:
            try:
                # send() uses the exact ticket supplied. No automatic renewal or retries.
                check = summary(name, session.send(session.ticket, api, method, version, info.path))
            except Failure as exc:
                if exc.error.code == "TLS_ERROR":
                    raise
                check = {"status": exc.error.code}
                if exc.error.upstream:
                    check["code"] = exc.error.upstream.code
        result[name] = check
        record(audit, "access." + name, check["status"].upper(), session.profile)
        if check["status"].startswith("AUTH_"):
            break


def compare_access(settings, target):
    conn = settings.targets[target]
    refs = conn.credentials
    if (
        set(refs) != set(PROFILES)
        or any(not v.protected for v in refs.values())
        or refs["files"].account.casefold() == refs["observe"].account.casefold()
        or refs["files"].ref.casefold() == refs["observe"].ref.casefold()
        or conn.tls.insecure_skip_verify
    ):
        raise Failure("POLICY_DENIED", "separate_keyring_profiles_required")
    state = private_dir(Path(settings.state_dir).expanduser())
    audit = Audit(state, target, str(ULID()))
    record(audit, "access.start", "OK")
    report = {
        "profiles": {p: {} for p in PROFILES},
        "distinct_credentials": None,
        "distinct_sessions": None,
    }
    sessions = {}
    try:
        client = Client(conn, access_probe=True)
        auth, inventory = read_inventory(client)
        record(audit, "access.inventory", "OK")
        for profile in PROFILES:
            session = ProbeSession(client, conn, target, profile, state, audit)
            sessions[profile] = session
            try:
                session.prepare()
                status = "ok"
            except Failure:
                status = "unavailable"
            source = refs[profile].source
            report["profiles"][profile][source] = status
            record(audit, f"access.{source}", status.upper(), profile)
        left, right = sessions.values()
        if left.ready and right.ready:
            report["distinct_credentials"] = not left.same_password(right)
            if not report["distinct_credentials"]:
                raise Failure("POLICY_DENIED", "shared_password")
        for profile, session in sessions.items():
            result = report["profiles"][profile]
            if not session.ready:
                continue
            try:
                session.acquire(auth)
                result["login"] = "ok"
            except Failure as exc:
                if exc.error.code == "TLS_ERROR":
                    raise
                result["login"] = exc.error.code
                result["login_reason"] = exc.error.reason
                if exc.error.upstream:
                    result["login_code"] = exc.error.upstream.code
            if audit.failed:
                raise Failure("INTERNAL_ERROR", "audit_unavailable")
        if left.ticket and right.ticket:
            report["distinct_sessions"] = not left.same_session(right)
            if not report["distinct_sessions"]:
                raise Failure("POLICY_DENIED", "shared_session")
        for profile, session in sessions.items():
            if session.ticket:
                query_access(session, inventory, audit, report["profiles"][profile])
    except Failure as exc:
        record(audit, "access.error", exc.error.code)
        raise
    finally:
        for profile, session in sessions.items():
            session.forget()
            if session.ticket:
                report["profiles"][profile]["logout"] = "ok" if session.close() else "failed"
    complete = report["distinct_sessions"] and all(
        p.get("logout") == "ok" for p in report["profiles"].values()
    )
    record(audit, "access.finish", "OK" if complete else "INCOMPLETE")
    report["audit_verified"] = audit.verify()
    return report
