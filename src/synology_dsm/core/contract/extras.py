"""Canonical contracts for system events and Container Manager reads (TOOL-CONTRACT §§4.5, 4.12–4.14, 6.4, 6.10)."""

from typing import Literal

from pydantic import AwareDatetime, Field

from synology_dsm.core.contract import Model
from synology_dsm.core.contract.reads import Query

EventLevel = Literal["info", "warning", "error", "unknown"]
ContainerState = Literal[
    "running", "stopped", "restarting", "paused", "created", "dead", "unknown"
]
ContainerHealth = Literal["healthy", "unhealthy", "starting", "none", "unknown"]


class SystemEventsInput(Query):
    since: AwareDatetime | None = None
    limit: int = Field(50, ge=1, le=500)
    min_level: Literal["info", "warning", "error"] = "warning"


class SystemEvent(Model):
    time: AwareDatetime
    level: EventLevel
    category: str | None = None
    source: str | None = None
    message: str
    user: str | None = None


class SystemEvents(Model):
    events: list[SystemEvent]
    truncated: bool = False


class ListContainers(Query):
    include_stats: bool = False
    state: ContainerState | None = None


class GetContainer(Query):
    name: str = Field(min_length=1, max_length=128)
    include_stats: bool = True


class ContainerLogsInput(Query):
    name: str = Field(min_length=1, max_length=128)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    limit: int = Field(200, ge=1, le=2000)
    max_bytes: int = Field(262144, ge=1, le=1048576)
    keyword: str | None = Field(default=None, max_length=256)


class ContainerPort(Model):
    host_ip: str | None = None
    host_port: int | None = None
    container_port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"


class ContainerStats(Model):
    cpu_pct: float | None = None
    memory_bytes: int | None = None
    memory_pct: float | None = None
    memory_limit_bytes: int | None = None
    net_rx_bytes: int | None = None
    net_tx_bytes: int | None = None
    block_read_bytes: int | None = None
    block_write_bytes: int | None = None
    observed_at: AwareDatetime


class Container(Model):
    id: str | None = None
    name: str
    image: str | None = None
    state: ContainerState = "unknown"
    state_raw: str | None = None
    health: ContainerHealth = "unknown"
    exit_code: int | None = None
    started_at: AwareDatetime | None = None
    created_at: AwareDatetime | None = None
    restart_policy: str | None = None
    project: str | None = None
    ports: list[ContainerPort] = Field(default_factory=list)
    networks: list[str] = Field(default_factory=list)
    stats: ContainerStats | None = None


class Containers(Model):
    containers: list[Container]


class LogLine(Model):
    time: AwareDatetime | None = None
    stream: Literal["stdout", "stderr", "unknown"] = "unknown"
    text: str


class ContainerLogs(Model):
    lines: list[LogLine]
    truncated: bool = False


SPECS = {
    "dsm.system.events": (SystemEventsInput, SystemEvents),
    "dsm.container.list": (ListContainers, Containers),
    "dsm.container.get": (GetContainer, Container),
    "dsm.container.logs": (ContainerLogsInput, ContainerLogs),
}
