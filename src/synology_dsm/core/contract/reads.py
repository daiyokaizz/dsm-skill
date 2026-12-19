"""Portable schemas for read-only tools. The same models drive all three transports."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, field_validator, model_validator

from synology_dsm.core.contract import Error, Model, TargetId

Remote = Annotated[str, Field(min_length=1, max_length=4096)]
Limit = Annotated[int, Field(ge=1, le=1000)]
Kind = Literal["all", "file", "dir"]
Domain = Literal["system", "storage", "network", "virtualization", "containers"]
Status = Literal["healthy", "unknown", "warning", "critical"]


class Query(Model):
    target: TargetId | None = None


class ListFiles(Query):
    path: Remote | None = None
    offset: int = Field(0, ge=0)
    limit: Limit = 200
    pattern: str | None = Field(None, max_length=256)
    type: Kind = "all"
    sort_by: Literal["name", "size", "mtime"] = "name"
    sort_dir: Literal["asc", "desc"] = "asc"


class StatFiles(Query):
    paths: list[Remote] = Field(min_length=1, max_length=50)
    checksum: Literal["md5"] | None = None
    dir_size: bool = False
    timeout_s: int = Field(60, gt=0, le=300)


class SearchFiles(Query):
    root: Remote
    name_pattern: str | None = Field(None, max_length=256)
    extension: str | None = Field(None, max_length=64)
    type: Kind = "all"
    size_min_bytes: int | None = Field(None, ge=0)
    size_max_bytes: int | None = Field(None, ge=0)
    modified_after: AwareDatetime | None = None
    modified_before: AwareDatetime | None = None
    recursive: bool = True
    limit: Limit = 200
    timeout_s: int = Field(30, gt=0, le=120)

    @field_validator("modified_before", "modified_after", mode="before")
    @classmethod
    def parse_time(cls, value):
        from datetime import datetime

        return datetime.fromisoformat(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def bounds(self):
        for lower, upper in (
            (self.size_min_bytes, self.size_max_bytes),
            (self.modified_after, self.modified_before),
        ):
            if lower is not None and upper is not None and lower > upper:
                raise ValueError("Inverted range")
        return self


class Inline(Model):
    kind: Literal["inline"]
    max_bytes: int = Field(65536, gt=0, le=1048576)
    encoding: Literal["text", "base64"] = "text"


class Local(Model):
    kind: Literal["local"]
    local_path: Remote
    conflict_policy: Literal["fail", "skip", "overwrite"] = "fail"


class Download(Query):
    path: Remote
    destination: Inline | Local = Field(discriminator="kind")
    verify: Literal["md5", "size", "none"] = "md5"


class DirectorySize(Model):
    bytes: int
    files: int
    dirs: int


class Access(Model):
    read: bool = True
    write: bool = False
    delete: bool = False
    append: bool = False
    exec: bool = False


class Owner(Model):
    user: str | None
    group: str | None
    uid: int | None
    gid: int | None


class FileEntry(Model):
    path: str
    name: str
    type: Literal["file", "dir", "unknown"]
    size_bytes: int | None
    mtime: AwareDatetime | None
    ctime: AwareDatetime | None = None
    atime: AwareDatetime | None = None
    crtime: AwareDatetime | None = None
    owner: Owner | None = None
    posix_mode: str | None = None
    acl_mode: bool | None = None
    access: Access | None = Field(default_factory=Access)
    md5: str | None = None
    dir_size: DirectorySize | None = None


class FilePage(Model):
    path: str | None
    entries: list[FileEntry]
    total: int
    offset: int
    truncated: bool


class ItemError(Model):
    path: str
    error: Error


class FileStats(Model):
    entries: list[FileEntry]
    errors: list[ItemError]


class Matches(Model):
    entries: list[FileEntry]
    complete: bool
    total_matched: int | None
    truncated: bool


class Transfer(Model):
    direction: Literal["download"] = "download"
    remote_path: str
    local_path: str | None
    bytes: int
    sha256: str
    md5_local: str
    md5_remote: str | None
    verified: Literal["md5", "size", "none"]
    outcome: Literal["created", "skipped"]
    duration_ms: int
    throughput_bytes_per_s: float
    content: str | None = Field(None, exclude_if=lambda v: v is None)


class ListVMs(Query):
    include_usage: bool = True


class GetVM(Query):
    vm_id: str = Field(min_length=1, max_length=128)


class Named(Model):
    id: str
    name: str | None


class Disk(Model):
    id: str
    size_bytes: int | None
    controller: Literal["virtio", "ide", "sata", "unknown"]


class NIC(Model):
    id: str
    mac: str | None
    model: Literal["virtio", "e1000", "rtl8139", "unknown"]
    network_id: str | None
    network_name: str | None


class VM(Named):
    name: str
    description: str | None = None
    state: Literal[
        "running",
        "stopped",
        "starting",
        "stopping",
        "migrating",
        "creating",
        "standby",
        "crashed",
        "inaccessible",
        "unknown",
    ]
    state_raw: str | None
    autorun: Literal["off", "last_state", "on", "unknown"]
    vcpu_count: int | None
    memory_bytes: int | None
    cpu_usage_pct: float | None
    memory_used_bytes: int | None
    host: Named | None
    storage: Named | None
    disks: list[Disk]
    nics: list[NIC]


class VMs(Model):
    vms: list[VM]


class HealthQuery(Query):
    domains: list[Domain] | None = Field(None, min_length=1, max_length=5)
    max_age_s: int = Field(30, ge=0)


class DomainHealth(Model):
    status: Status
    applicable: bool
    coverage: Literal["full", "partial", "none"]
    observed_at: AwareDatetime | None
    unavailable_reason: str | None
    issue_ids: list[str]
    summary: dict


class Resource(Named):
    kind: Literal["vm", "container", "disk", "pool", "volume", "interface"]


class Evidence(Model):
    fact: str
    value: str | float | int | bool
    threshold: str | float | int | bool | None
    unit: str | None


class Notice(Model):
    code: str
    domain: Domain
    summary: str
    resource: Resource | None


class Issue(Notice):
    id: str
    severity: Literal["warning", "critical"]
    evidence: list[Evidence]
    policy_rule: str
    observed_at: AwareDatetime


class Coverage(Model):
    observed: list[Domain]
    unknown: list[Domain]
    not_applicable: list[Domain]


class HealthPolicy(Model):
    id: str
    version: str


class HealthReport(Model):
    overall: Status
    overall_reason: str
    generated_at: AwareDatetime
    system: DomainHealth
    storage: DomainHealth
    network: DomainHealth
    virtualization: DomainHealth
    containers: DomainHealth
    issues: list[Issue]
    notices: list[Notice]
    coverage: Coverage
    policy: HealthPolicy
