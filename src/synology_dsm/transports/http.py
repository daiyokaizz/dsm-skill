"""Local bearer-protected REST, OpenAPI and Streamable HTTP MCP."""

import asyncio
import re
from contextlib import asynccontextmanager
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.datastructures import Headers
from ulid import ULID

from synology_dsm.actions.store import Caller
from synology_dsm.core import live_reads
from synology_dsm.core.contract import Error
from synology_dsm.core.registry import REGISTRY
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.transports.mcp import create_server

LIMIT = 512 * 1024
STATUS = {
    "CONFIRMATION_REQUIRED": 409,
    "CONFIRMATION_INVALID": 409,
    "CONFLICT": 409,
    "READ_ONLY": 409,
    "QUOTA_EXCEEDED": 507,
    "NO_SPACE": 507,
    "TARGET_UNKNOWN": 404,
    "NOT_FOUND": 404,
    "INVALID_ARGUMENT": 400,
    "POLICY_DENIED": 403,
    "PERMISSION_DENIED": 403,
    "AUTH_ACCOUNT_BLOCKED": 403,
    "AUTH_PASSWORD_EXPIRED": 403,
    "PARTIAL_FAILURE": 207,
    "TIMEOUT": 504,
    "AUTH_FAILED": 401,
    "AUTH_OTP_REQUIRED": 401,
    "AUTH_EXPIRED": 401,
    "CAPABILITY_UNAVAILABLE": 501,
    "API_VERSION_UNSUPPORTED": 501,
    "ALREADY_EXISTS": 409,
    "BUSY": 503,
    "IO_ERROR": 502,
    "CONNECTION_FAILED": 502,
    "TLS_ERROR": 502,
    "INTEGRITY_ERROR": 502,
    "TRANSFER_INTERRUPTED": 502,
    "DSM_ERROR": 502,
    "INTERNAL_ERROR": 500,
}


class Guard:
    def __init__(self, app, digest, manager, admin_digest, limit, sandbox):
        self.sandbox = sandbox
        self.admin_digest = admin_digest
        self.limit = limit
        self.app = app
        self.digest = digest
        self.manager = manager

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        def denied(reason):
            if self.sandbox:
                surface = "admin" if scope["path"].startswith("/v1/admin/") else "api"
                self.sandbox.denied(Caller("http", "unverified"), surface, reason)

        headers = Headers(scope=scope)
        if (
            not re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?", headers.get("host", ""))
            or "origin" in headers
        ):
            denied("host_or_origin")
            return await JSONResponse({"detail": "Local non-browser requests only"}, 403)(
                scope, receive, send
            )
        values = headers.getlist("authorization")
        required = self.admin_digest if scope["path"].startswith("/v1/admin/") else self.digest
        if (
            not required
            or len(values) != 1
            or not compare_digest(sha256(values[0].encode()).digest(), required)
        ):
            denied("invalid_bearer")
            return await JSONResponse(
                {"detail": "Bearer token required"}, 401, headers={"WWW-Authenticate": "Bearer"}
            )(scope, receive, send)
        if scope["path"] in ("/mcp", "/mcp/"):
            return await self.manager.handle_request(scope, receive, send)
        if scope["method"] == "POST":
            body = bytearray()
            while True:
                event = await receive()
                if event["type"] == "http.disconnect":
                    return
                body.extend(event.get("body", b""))
                if len(body) > self.limit:
                    denied("request_too_large")
                    return await JSONResponse({"detail": "Request too large"}, 413)(
                        scope, receive, send
                    )
                if not event.get("more_body"):
                    break

            async def replay():
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            return await self.app(scope, replay, send)
        return await self.app(scope, receive, send)


def endpoint(spec, *, threaded: bool = False):
    async def invoke(payload: spec.input_model):
        args = payload.model_dump()
        result = await asyncio.to_thread(spec.run, args) if threaded else spec.run(args)
        return JSONResponse(
            result.model_dump(mode="json"),
            status_code=200 if result.ok else STATUS.get(result.error.code, 500),
        )

    return invoke


def create_app(token: str, *, sandbox=None, admin_token=None, config: Path | None = None):
    if sandbox is not None and config is not None:
        raise ValueError("Cannot combine sandbox and live DSM configuration")
    if config is not None and admin_token is not None:
        raise ValueError("Admin routes are unavailable in read-only live mode")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{32,256}", token):
        raise ValueError("Expected a random URL-safe bearer token of at least 32 characters")
    admin_digest = None
    if admin_token is not None:
        if (
            not sandbox
            or admin_token == token
            or not re.fullmatch(r"[A-Za-z0-9._~-]{32,256}", admin_token)
        ):
            raise ValueError("A separate sandbox operator token is required")
        admin_digest = sha256(("Bearer " + admin_token).encode()).digest()
    principal = "api-" + sha256(token.encode()).hexdigest()[:24]
    live = live_reads.live_catalog(config) if config is not None else None
    catalog = live if live is not None else (sandbox.catalog(Caller("http", principal)) if sandbox else REGISTRY)
    limit = 2 * 1024 * 1024 if sandbox else LIMIT
    manager = StreamableHTTPSessionManager(
        create_server(sandbox, principal, live=live),
        stateless=sandbox is None,
        json_response=True,
        max_request_body_size=limit,
        security_settings=TransportSecuritySettings(
            allowed_hosts=[
                "127.0.0.1:*",
                "localhost:*",
                "[::1]:*",
                "127.0.0.1",
                "localhost",
                "[::1]",
            ]
        ),
    )

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    app = FastAPI(
        title="DSM Skill · Read-only NAS"
        if live is not None
        else ("DSM Skill · Synthetic sandbox" if sandbox else "DSM Skill · Synthetic reads"),
        version="0.1.0b1",
        docs_url=None,
        redoc_url=None,
        openapi_url="/v1/openapi.json",
        lifespan=lifespan,
    )
    app.add_middleware(
        Guard,
        digest=sha256(("Bearer " + token).encode()).digest(),
        manager=manager,
        admin_digest=admin_digest,
        limit=limit,
        sandbox=sandbox,
    )

    @app.exception_handler(Failure)
    async def failed(request: Request, exc):
        return JSONResponse(
            {"error": exc.error.model_dump(mode="json")}, STATUS.get(exc.error.code, 500)
        )

    if admin_digest:
        operator = Caller("http_admin", "operator-" + admin_digest.hex()[:24])

        @app.get("/v1/admin/actions", openapi_extra={"security": [{"Operator": []}]})
        def actions():
            return sandbox.manage("list", operator=operator)

        @app.get("/v1/admin/actions/{action_id}", openapi_extra={"security": [{"Operator": []}]})
        def show(action_id: str):
            return sandbox.manage("show", action_id, operator=operator)

        @app.post(
            "/v1/admin/actions/{action_id}/{decision}",
            openapi_extra={"security": [{"Operator": []}]},
        )
        def decide(action_id: str, decision: str):
            if decision not in ("approve", "reject"):
                sandbox.denied(operator, "admin", "unknown_decision")
                raise Failure("INVALID_ARGUMENT", "unknown_decision")
            return sandbox.manage(decision, action_id, operator=operator)

    for name, spec in catalog.items():
        app.add_api_route(
            "/v1/tools/" + name,
            endpoint(spec, threaded=live is not None),
            methods=["POST"],
            operation_id=name,
            response_model=spec.output_model,
            responses={
                status: {"model": spec.output_model} for status in sorted(set(STATUS.values()))
            },
            description=spec.description,
            openapi_extra={"security": [{"Bearer": []}]},
        )

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc):
        # Match the registry envelope without returning FastAPI's raw input fields.
        name = request.url.path.rsplit("/", 1)[-1]
        if name not in catalog:
            return JSONResponse({"detail": "Invalid request"}, 400)
        if sandbox:
            result = catalog[name].run({"__invalid__": True})
            return JSONResponse(result.model_dump(mode="json"), 400)
        result = catalog[name].output_model(
            ok=False,
            target="",
            tool=name,
            request_id=str(ULID()),
            observed_at=None,
            duration_ms=0,
            data=None,
            warnings=[],
            provenance=[],
            error=Error(
                code="INVALID_ARGUMENT", reason="invalid_input", message="Invalid tool arguments."
            ),
        )
        return JSONResponse(result.model_dump(mode="json"), status_code=400)

    app.openapi()["components"]["securitySchemes"] = {
        "Bearer": {"type": "http", "scheme": "bearer"}
    }
    if admin_digest:
        app.openapi()["components"]["securitySchemes"]["Operator"] = {
            "type": "http",
            "scheme": "bearer",
        }
    return app
