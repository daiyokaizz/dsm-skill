"""Separate loopback-only browser surface. No agent tools or DSM credentials."""

import secrets
import socket
import threading
import time
import webbrowser
from contextlib import nullcontext
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from synology_dsm.actions import store
from synology_dsm.actions.overview import demonstration, overview
from synology_dsm.actions.sandbox import STORAGE_ERRORS
from synology_dsm.sources.webapi.errors import Failure

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Grant(Empty):
    principal: str = Field(min_length=1, max_length=64)
    path: str = Field(max_length=4096)
    mode: Literal["read", "write", "revoke"]
    ttl: int = Field(ge=1, le=86400)
    expected: str | None


class Decision(Empty):
    key: str = Field(pattern="^[A-Z2-7]{26}$")
    expected: Literal["pending", "approved"]


class Restore(Empty):
    key: str = Field(pattern="^[A-Z2-7]{26}$")
    principal: str = Field(min_length=1, max_length=64)


class Resume(Empty):
    expected: str = Field(min_length=1, max_length=32)


class LiveDecision(Empty):
    key: str = Field(pattern="^[A-Z2-7]{26}$")
    expected: Literal["pending", "approved"]
    expected_expires_at: str = Field(min_length=1, max_length=64)
    confirm: Literal[True]


COMMANDS = {
    "session": Empty,
    "logout": Empty,
    "overview": Empty,
    "ledger": Empty,
    "grant": Grant,
    "approve": Decision,
    "reject": Decision,
    "restore": Restore,
    "freeze": Empty,
    "resume": Resume,
}


def failure(status, reason):
    return JSONResponse({"error": reason}, status_code=status)


LIVE_COMMANDS = dict.fromkeys(
    ("session", "logout", "snapshot", "audit", "history", "policy", "actions"), Empty
)
LIVE_APPROVAL_COMMANDS = LIVE_COMMANDS | {
    "approve": LiveDecision,
    "reject": LiveDecision,
}


def create_console(box, host, ticket, *, demo=False, dashboard=None):
    live = dashboard is not None
    if live and (box is not None or demo):
        raise ValueError("Conflicting modes")
    allow_approvals = bool(live and getattr(dashboard, "allow_approvals", False))
    commands = (
        (LIVE_APPROVAL_COMMANDS if allow_approvals else LIVE_COMMANDS) if live else COMMANDS
    )
    assets = "monitor" if live else "console"
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    operator = store.Caller("console", store.Caller.cli().principal, store.identifier())
    lock = threading.Lock()
    session = None
    csrf = None
    deadline = time.monotonic() + 300
    ui = files("synology_dsm.transports").joinpath("console_ui")

    @app.middleware("http")
    async def boundary(request, call_next):
        if request.headers.getlist("host") != [host] or request.url.query:
            response = failure(403, "local_only")
        elif request.method == "POST" and request.headers.getlist("origin") != ["http://" + host]:
            response = failure(403, "origin")
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.get("/")
    def page():
        return Response(
            ui.joinpath("monitor.html" if live else "index.html").read_bytes(),
            media_type="text/html",
        )

    @app.get("/console.css")
    def css():
        return Response(ui.joinpath(assets + ".css").read_bytes(), media_type="text/css")

    @app.get("/console.js")
    def script():
        return Response(ui.joinpath(assets + ".js").read_bytes(), media_type="text/javascript")

    def dispatch(verb, auth, body, csrf_headers):
        nonlocal ticket, session, csrf, deadline
        with lock:
            expected = ticket if verb == "session" else session
            if (
                not expected
                or time.monotonic() >= deadline
                or not auth.isascii()
                or not secrets.compare_digest(auth, "Bearer " + expected)
            ):
                return failure(401, "unauthorized")
            if verb not in commands:
                return failure(404, "unknown_command")
            if (
                live
                and verb in ("approve", "reject")
                and (
                    not csrf
                    or len(csrf_headers) != 1
                    or not csrf_headers[0].isascii()
                    or not secrets.compare_digest(csrf_headers[0], csrf)
                )
            ):
                return failure(403, "csrf")
            try:
                args = commands[verb].model_validate_json(body).model_dump()
            except ValidationError:
                if not live:
                    box.denied(operator, "admin." + verb, "invalid_input")
                return failure(400, "invalid_input")
            if verb == "session":
                if live:
                    audit = dashboard.audit()
                    audit.event("console.session", "OK")
                    if audit.failed:
                        return failure(503, "AUDIT_UNAVAILABLE")
                ticket = None
                deadline = time.monotonic() + 1800
                session = secrets.token_urlsafe(32)
                if live:
                    csrf = secrets.token_urlsafe(24) if allow_approvals else None
                    payload = {
                        "session": session,
                        "remaining": 1800,
                        "approvals_enabled": allow_approvals,
                    }
                    if csrf is not None:
                        payload["csrf"] = csrf
                    return payload
                return {"session": session}
            if verb == "logout":
                session = None
                csrf = None
                if live:
                    dashboard.last = None
                    dashboard.audit().event("console.logout", "OK")
                return {"ok": True}
            if live:
                try:
                    if verb in ("approve", "reject"):
                        result = dashboard.decide(verb, **args)
                    elif verb == "audit":
                        result = dashboard.events()
                    elif verb == "history":
                        result = dashboard.history()
                    elif verb == "policy":
                        result = dashboard.policy()
                    elif verb == "actions":
                        result = dashboard.actions()
                    else:
                        result = dashboard.snapshot()
                except Failure as exc:
                    code = exc.error.code
                    if exc.error.reason == "audit_unavailable":
                        return failure(503, "AUDIT_UNAVAILABLE")
                    if verb in ("approve", "reject"):
                        if code == "POLICY_DENIED":
                            return failure(403, exc.error.reason or code)
                        if code == "INTERNAL_ERROR":
                            return failure(503, exc.error.reason or code)
                        return failure(409, exc.error.reason or code)
                    return failure(503, code)
                except (OSError, ValueError, TypeError, RecursionError):
                    return failure(503, "UNAVAILABLE")
                if time.monotonic() >= deadline:
                    return failure(401, "unauthorized")
                return result
            try:
                if verb == "overview":
                    return overview(box, operator) | {
                        "demo": demo,
                        "remaining": max(0, deadline - time.monotonic()),
                    }
                if verb == "ledger":
                    report = store.check_ledger(box.root, events=True)
                    del report["file"]
                    return report
                return box.manage(verb, operator=operator, **args)
            except Failure as exc:
                return failure(409, exc.error.reason or exc.error.code)
            except STORAGE_ERRORS:
                return failure(503, "audit_unavailable")

    @app.post("/api/{verb}")
    async def api(verb: str, request: Request):
        if request.headers.getlist("content-type") != ["application/json"]:
            return failure(415, "json_required")
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 8192:
                return failure(413, "too_large")
            body.extend(part)
        return await run_in_threadpool(
            dispatch,
            verb,
            request.headers.get("authorization", ""),
            body,
            request.headers.getlist("x-dsm-csrf"),
        )

    return app


def launch(box, port, no_browser, *, dashboard=None):
    demo = box is None and dashboard is None
    with TemporaryDirectory() if demo else nullcontext() as tmp, socket.socket() as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", port))
        host = f"127.0.0.1:{sock.getsockname()[1]}"
        if demo:
            box = demonstration(Path(tmp) / "sample")
        ticket = secrets.token_urlsafe(24)
        app = create_console(box, host, ticket, demo=demo, dashboard=dashboard)
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            log_level="warning",
            access_log=False,
            proxy_headers=False,
            ws="none",
        )
        url = "http://" + host + "/"
        if dashboard is not None:
            mode = (
                "Monitoring + controlled approvals (no execution)"
                if getattr(dashboard, "allow_approvals", False)
                else "Read-only monitoring"
            )
        else:
            mode = "Local simulation"
        print(f"DSM Skill | {mode} | {url} | Ctrl+C to stop", flush=True)
        # Only an isolated disposable demo can pass its ticket to a browser launcher.
        if no_browser or not demo:
            print("Local one-time code (5 min):", ticket, flush=True)

        def launch_browser():
            if not webbrowser.open(url + ("#" + ticket if demo else "")) and demo:
                print("Local one-time code (5 min):", ticket, flush=True)

        sock.listen()
        if not no_browser:
            threading.Thread(target=launch_browser, daemon=True).start()
        uvicorn.Server(config).run(sockets=[sock])
