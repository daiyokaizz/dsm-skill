"""Synthetic and fail-closed live runners for system events and Container Manager reads.

Live Tier B parsers for Container Manager and SyslogClient are intentionally omitted until
sanitized real-NAS fixtures confirm permitted account shapes (API-MATRIX §3). Configured
live calls fail closed with CAPABILITY_UNAVAILABLE without inventing unverified fields.
"""

import re
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic_ns

from ulid import ULID

from synology_dsm.audit import Audit
from synology_dsm.config import Settings
from synology_dsm.core.contract import Error, Provenance, ToolResult, Warning
from synology_dsm.core.contract.extras import (
    SPECS,
    Container,
    ContainerLogs,
    ContainerPort,
    Containers,
    ContainerStats,
    LogLine,
    SystemEvent,
    SystemEvents,
)
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir

LEVEL_RANK = {"info": 1, "warning": 2, "error": 3, "unknown": 0}
SECRET_PATTERN = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:token|secret|password|passwd|api[_-]?key|sid)\s*[=:]\s*[^\s,;\"']+)"
)

SYNTHETIC_NOW = datetime(2026, 9, 29, 8, 0, 0, tzinfo=UTC)
SYNTHETIC_EVENTS = [
    SystemEvent(
        time=datetime(2026, 9, 29, 7, 50, 0, tzinfo=UTC),
        level="info",
        category="system",
        source="System",
        message="Scheduled data scrub completed on volume_1.",
        user="system",
    ),
    SystemEvent(
        time=datetime(2026, 9, 29, 7, 55, 0, tzinfo=UTC),
        level="warning",
        category="storage",
        source="StorageManager",
        message="Drive 2 temperature reached 52 C.",
        user="system",
    ),
    SystemEvent(
        time=datetime(2026, 9, 29, 7, 58, 0, tzinfo=UTC),
        level="error",
        category="container",
        source="ContainerManager",
        message="Container redis exited with code 137.",
        user="system",
    ),
]
SYNTHETIC_CONTAINERS = [
    Container(
        id="ctr-web-01",
        name="web",
        image="nginx:1.27-alpine",
        state="running",
        state_raw="running",
        health="healthy",
        exit_code=0,
        started_at=datetime(2026, 9, 28, 12, 0, 0, tzinfo=UTC),
        created_at=datetime(2026, 9, 20, 9, 0, 0, tzinfo=UTC),
        restart_policy="unless-stopped",
        project="demo-stack",
        ports=[ContainerPort(host_ip="127.0.0.1", host_port=8080, container_port=80, protocol="tcp")],
        networks=["bridge"],
        stats=ContainerStats(
            cpu_pct=1.4,
            memory_bytes=67_108_864,
            memory_pct=3.1,
            memory_limit_bytes=2_147_483_648,
            net_rx_bytes=1_048_576,
            net_tx_bytes=2_097_152,
            block_read_bytes=409_600,
            block_write_bytes=81_920,
            observed_at=SYNTHETIC_NOW,
        ),
    ),
    Container(
        id="ctr-redis-01",
        name="redis",
        image="redis:7-alpine",
        state="stopped",
        state_raw="exited",
        health="none",
        exit_code=137,
        started_at=None,
        created_at=datetime(2026, 9, 20, 9, 5, 0, tzinfo=UTC),
        restart_policy="unless-stopped",
        project="demo-stack",
        ports=[],
        networks=["bridge"],
        stats=None,
    ),
]
SYNTHETIC_LOGS = {
    "web": [
        LogLine(
            time=datetime(2026, 9, 29, 7, 58, 0, tzinfo=UTC),
            stream="stdout",
            text="127.0.0.1 GET /health 200 ok",
        ),
        LogLine(
            time=datetime(2026, 9, 29, 7, 59, 0, tzinfo=UTC),
            stream="stderr",
            text="upstream warning token=supersecret123456 rejected",
        ),
    ],
    "redis": [
        LogLine(
            time=datetime(2026, 9, 29, 7, 57, 55, tzinfo=UTC),
            stream="stderr",
            text="Out of memory: killed process",
        ),
    ],
}


def redact_log_text(text: str) -> str:
    """Default token-like redaction for container logs (TOOL-CONTRACT §4.14, SECURITY §6)."""
    return SECRET_PATTERN.sub("[REDACTED]", text)


def _run_synthetic(name: str, query):
    if name == "dsm.system.events":
        min_rank = LEVEL_RANK[query.min_level]
        items = [
            ev
            for ev in SYNTHETIC_EVENTS
            if LEVEL_RANK[ev.level] >= min_rank and (query.since is None or ev.time >= query.since)
        ]
        truncated = len(items) > query.limit
        return SystemEvents(events=items[: query.limit], truncated=truncated)

    if name == "dsm.container.list":
        rows = []
        for c in SYNTHETIC_CONTAINERS:
            if query.state is not None and c.state != query.state:
                continue
            rows.append(c if query.include_stats else c.model_copy(update={"stats": None}))
        return Containers(containers=rows)

    if name == "dsm.container.get":
        match = next((c for c in SYNTHETIC_CONTAINERS if c.name == query.name), None)
        if match is None:
            raise Failure("NOT_FOUND", "unknown_container")
        return match if query.include_stats else match.model_copy(update={"stats": None})

    if name == "dsm.container.logs":
        if query.name not in SYNTHETIC_LOGS:
            raise Failure("NOT_FOUND", "unknown_container")
        lines = []
        total_bytes = 0
        truncated = False
        for line in SYNTHETIC_LOGS[query.name]:
            if query.since is not None and (line.time is None or line.time < query.since):
                continue
            if query.until is not None and (line.time is None or line.time > query.until):
                continue
            redacted = redact_log_text(line.text)
            if query.keyword is not None and query.keyword not in redacted:
                continue
            if len(lines) >= query.limit:
                truncated = True
                break
            encoded_len = len(redacted.encode("utf-8"))
            if total_bytes + encoded_len > query.max_bytes:
                truncated = True
                break
            total_bytes += encoded_len
            lines.append(line.model_copy(update={"text": redacted}))
        return ContainerLogs(lines=lines, truncated=truncated)

    raise ValueError(f"Unsupported extra tool: {name}")


def run(name: str, arguments: dict, *, config: Path | None = None):
    if name not in SPECS:
        raise ValueError(f"Unsupported extra tool: {name}")
    start = monotonic_ns()
    request_id = str(ULID())
    inputs, output = SPECS[name]
    data = error = observed = None
    target = "demo" if config is None else ""
    warnings: list[Warning] = []
    provenance: list[Provenance] = []
    audit = None
    outcome = "FAILED"
    query = None

    try:
        query = inputs.model_validate(arguments)
        if config is None:
            target = query.target or "demo"
            if target != "demo":
                raise Failure("TARGET_UNKNOWN", "unknown_target")
            data = _run_synthetic(name, query)
            observed = SYNTHETIC_NOW
            provenance.append(
                Provenance(domain=name.removeprefix("dsm."), tier="B", observed_at=observed)
            )
            outcome = "OK"
        else:
            settings = Settings.load(config)
            target = query.target or settings.default or ""
            if not target:
                raise Failure("INVALID_ARGUMENT", "target_required")
            if target not in settings.targets:
                raise Failure("TARGET_UNKNOWN", "unknown_target")
            state = private_dir(Path(settings.state_dir).expanduser())
            audit = Audit(state, target, request_id, forward=settings.audit.forward)
            reason = (
                "log_api_unrecognized"
                if name == "dsm.system.events"
                else "permission_denied"
            )
            raise Failure(
                "CAPABILITY_UNAVAILABLE",
                reason,
            )
    except Failure as exc:
        outcome = exc.error.code
        error = exc.error
    except (ValueError, TypeError, OSError):
        outcome = "INVALID_ARGUMENT"
        error = Error(
            code="INVALID_ARGUMENT",
            reason="invalid_input" if query is None else "invalid_config",
            message="Invalid tool arguments."
            if query is None
            else "Cannot use local configuration or private state.",
        )
    finally:
        if audit is not None:
            audit.event(name, outcome, "observe")
            if audit.failed:
                warnings.append(
                    Warning(code="AUDIT_UNAVAILABLE", message="Read-only audit unavailable.")
                )

    return ToolResult[output](
        ok=error is None,
        target=target,
        tool=name,
        request_id=request_id,
        observed_at=observed if data is not None else None,
        duration_ms=(monotonic_ns() - start) // 1_000_000,
        data=data,
        error=error,
        warnings=warnings,
        provenance=provenance,
    )
