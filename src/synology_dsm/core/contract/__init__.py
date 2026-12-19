"""Public input and response models. Keep transport and DSM wire types out of here."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, NonNegativeInt, PositiveInt

TargetId = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")]
Permission = Literal["OBSERVE", "READ", "WRITE", "OPERATE", "DESTRUCTIVE", "ADMINISTRATIVE"]
Tier = Literal["A-webapi", "A-snmp", "B"]
Reason = Literal[
    "not_installed",
    "package_stopped",
    "permission_denied",
    "version_unsupported",
    "disabled_by_policy",
    "not_configured",
    "auth_failed",
    "probe_failed",
    "license_required",
]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, serialize_by_alias=True)


class CapabilitiesInput(Model):
    target: TargetId | None = None
    refresh: bool = False


class DiscoveredApi(Model):
    name: str
    path: str
    min_version: PositiveInt
    max_version: PositiveInt
    request_format: Literal["JSON"] | None
    selected_version: PositiveInt | None


class Privilege(Model):
    status: Literal["UNKNOWN_PENDING_PROBE", "DEMONSTRATED"]
    satisfied_by: list[
        Literal[
            "share_acl",
            "file_station_app",
            "delegate_system_monitoring",
            "package_permission",
            "admin",
            "snmp",
        ]
    ]


class Operation(Model):
    name: str
    permission: Permission = Field(alias="class")
    allowed_by_policy: bool
    needs_confirmation: bool


class Capability(Model):
    name: str
    state: Literal["available", "degraded", "unavailable", "unknown"]
    reason: Reason | None
    tiers: list[Tier]
    evidence: Literal[
        "VERIFIED_LIVE",
        "VERIFIED_OFFICIAL_ONLY",
        "COMMUNITY_EVIDENCE",
        "UNAVAILABLE_ON_TARGET",
        "PERMISSION_BLOCKED",
        "UNKNOWN",
    ]
    privilege: Privilege
    apis: list[DiscoveredApi] = Field(default_factory=list, exclude_if=lambda v: not v)
    operations: list[Operation]
    checked_at: AwareDatetime


class Target(Model):
    id: TargetId
    hostname: str | None = None
    model: str | None = None
    dsm_version: str | None = None
    dsm_build: int | None = None


class TargetRef(Model):
    id: TargetId
    is_default: bool


class Policy(Model):
    writes_frozen: bool | None = Field(default=None, exclude_if=lambda v: v is None)
    principal: str | None = Field(default=None, exclude_if=lambda v: v is None)
    read_roots: list[str] | None = Field(default=None, exclude_if=lambda v: v is None)
    write_roots: list[str] | None = Field(default=None, exclude_if=lambda v: v is None)
    enabled_classes: list[Permission]
    confirmation: Literal["elicitation", "out_of_band", "agent_relay"]


class CapabilityReport(Model):
    target: Target
    targets: list[TargetRef]
    capabilities: list[Capability]
    policy: Policy
    discovered_at: AwareDatetime


class Warning(Model):
    code: str
    message: str
    domain: str | None = Field(default=None, exclude_if=lambda v: v is None)


class Provenance(Model):
    domain: str
    tier: Tier
    observed_at: AwareDatetime
    api: str | None = Field(default=None, exclude_if=lambda v: v is None)
    version: int | None = Field(default=None, exclude_if=lambda v: v is None)


class UpstreamItem(Model):
    code: int
    path: str | None


class Upstream(Model):
    family: Literal[
        "common",
        "info",
        "auth",
        "file_station",
        "vmm",
        "docker",
        "core",
        "storage",
        "dsm",
        "other",
        "snmp",
        "http",
    ]
    api: str | None
    method: str | None
    code: int | None
    http_status: int | None
    items: list[UpstreamItem]


class Error(Model):
    code: Literal[
        "INVALID_ARGUMENT",
        "TARGET_UNKNOWN",
        "CONNECTION_FAILED",
        "TIMEOUT",
        "AUTH_FAILED",
        "AUTH_ACCOUNT_BLOCKED",
        "AUTH_OTP_REQUIRED",
        "AUTH_PASSWORD_EXPIRED",
        "AUTH_EXPIRED",
        "TLS_ERROR",
        "PERMISSION_DENIED",
        "POLICY_DENIED",
        "CONFIRMATION_REQUIRED",
        "CONFIRMATION_INVALID",
        "CAPABILITY_UNAVAILABLE",
        "BUSY",
        "ALREADY_EXISTS",
        "NOT_FOUND",
        "CONFLICT",
        "READ_ONLY",
        "QUOTA_EXCEEDED",
        "IO_ERROR",
        "NO_SPACE",
        "API_VERSION_UNSUPPORTED",
        "DSM_ERROR",
        "PARTIAL_FAILURE",
        "INTEGRITY_ERROR",
        "TRANSFER_INTERRUPTED",
        "INTERNAL_ERROR",
    ]
    message: str
    retryable: bool = False
    reason: str | None = None
    upstream: Upstream | None = None
    details: dict | None = None


class Cache(Model):
    hit: bool
    age_ms: NonNegativeInt


class ToolResult[T](Model):
    ok: bool
    target: str
    tool: str
    request_id: Annotated[str, Field(pattern="^[0-7][0-9A-HJKMNP-TV-Z]{25}$")]
    observed_at: AwareDatetime | None
    duration_ms: NonNegativeInt
    data: T | None
    error: Error | None
    warnings: list[Warning]
    provenance: list[Provenance]
    cache: Cache | None = None
