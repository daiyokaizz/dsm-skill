"""Operator configuration. Tool inputs never supply the endpoint or credentials."""

import base64
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import Field, model_validator

from synology_dsm.core.contract import Model, TargetId
from synology_dsm.state import read_fd

Profile = Literal["files", "observe"]


def private_text(path: Path, limit: int = 65536) -> str:
    fd = read_fd(path)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or (
                os.name != "nt"
                and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600)
            )
            or info.st_nlink != 1
        ):
            raise ValueError("Private file required")
        raw = stream.read(limit + 1)
        if not raw or len(raw) > limit:
            raise ValueError("Invalid private file size")
        return raw.decode()


class Credential(Model):
    account: str = Field(min_length=1, max_length=128, repr=False)
    ref: TargetId
    source: Literal["keyring", "encrypted", "env", "file"] = "keyring"
    password_file: str | None = None
    device_file: str | None = None

    @property
    def protected(self):
        return self.source in ("keyring", "encrypted")

    @model_validator(mode="after")
    def check_files(self):
        if self.source == "file":
            if not self.password_file or any(
                not Path(p).is_absolute() for p in (self.password_file, self.device_file) if p
            ):
                raise ValueError("Absolute credential file path required")
        elif self.password_file or self.device_file:
            raise ValueError("Unexpected file reference")
        return self


class TLS(Model):
    ca_file: str | None = None
    pin_sha256: list[str] = Field(default_factory=list, max_length=4)
    pin_only: bool = False
    insecure_skip_verify: bool = False

    @model_validator(mode="after")
    def verify_options(self):
        if self.pin_only and (not self.pin_sha256 or self.ca_file):
            raise ValueError("Pin-only mode requires pins and no CA file")
        if self.insecure_skip_verify and (self.pin_sha256 or self.ca_file):
            raise ValueError("Conflicting TLS options")
        if self.ca_file is not None and not Path(self.ca_file).is_absolute():
            raise ValueError("Absolute CA file required")
        if any(len(base64.b64decode(pin, validate=True)) != 32 for pin in self.pin_sha256):
            raise ValueError("Invalid SPKI pin")
        return self


UNSAFE_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|%[a-fA-F0-9]{2}")


class FilePolicy(Model):
    read_roots: list[str] = Field(default_factory=list, max_length=64)
    write_roots: list[str] = Field(default_factory=list, max_length=64)
    reserved_segments: list[str] = Field(
        default_factory=lambda: ["#recycle", "#snapshot", "@eaDir", "@tmp"], max_length=32
    )
    allow_admin_file_account: bool = False
    fs_path_encoding_verified: bool = False

    @model_validator(mode="after")
    def validate_roots(self):
        blocked = {seg.casefold() for seg in self.reserved_segments}
        if any(not seg or "/" in seg or UNSAFE_PATH_RE.search(seg) for seg in self.reserved_segments):
            raise ValueError("Invalid reserved segment")
        for root in (*self.read_roots, *self.write_roots):
            if not root.startswith("/") or len(root.encode()) > 4096 or UNSAFE_PATH_RE.search(root):
                raise ValueError("Invalid file root")
            parts = unicodedata.normalize("NFC", root).split("/")[1:]
            if not parts or any(part in ("", ".", "..") or part.casefold() in blocked for part in parts):
                raise ValueError("Invalid file root segment")
        return self


class Connection(Model):
    endpoint: str
    tls: TLS = Field(default_factory=TLS)
    credentials: dict[Profile, Credential]
    carriage: Literal["header", "body"] = "header"
    # P1G observed Auth 402 with random session names on the test NAS.
    session_name: str = Field("webui", pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    file_policy: FilePolicy = Field(default_factory=FilePolicy)
    test_target: bool = False

    @model_validator(mode="after")
    def direct_https(self):
        url = urlsplit(self.endpoint)
        if (
            not re.fullmatch(
                r"https://(?:[a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?/?", self.endpoint
            )
            or not url.hostname
            or url.port == 0
            or url.hostname.rstrip(".").endswith("quickconnect.to")
        ):
            raise ValueError("Direct HTTPS endpoint required")
        if self.tls.insecure_skip_verify and url.hostname not in ("127.0.0.1", "::1"):
            raise ValueError("Development TLS restricted to loopback")
        return self


class AuditForward(Model):
    syslog: str | None = None
    webhook: str | None = None

    @model_validator(mode="after")
    def validate_endpoints(self):
        if self.syslog is not None:
            m = re.fullmatch(r"([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})", self.syslog)
            if not m or not 1 <= int(m[2]) <= 65535:
                raise ValueError("Syslog forwarder must be host:port")
        if self.webhook is not None:
            url = urlsplit(self.webhook)
            if (
                url.scheme not in ("https", "http")
                or not url.hostname
                or url.username
                or url.password
                or url.port == 0
            ):
                raise ValueError("Invalid webhook URL")
            if url.scheme == "http" and url.hostname not in ("127.0.0.1", "::1"):
                raise ValueError("HTTP webhook restricted to loopback")
        return self


class AuditConfig(Model):
    observe: Literal["all", "none"] = "all"
    forward: AuditForward = Field(default_factory=AuditForward)


class Settings(Model):
    environment: Literal["production", "development"] = "production"
    state_dir: str
    default_target: TargetId | None = None
    targets: dict[TargetId, Connection] = Field(min_length=1, max_length=64)
    audit: AuditConfig = Field(default_factory=AuditConfig)

    @model_validator(mode="after")
    def validate_settings(self):
        if not Path(self.state_dir).expanduser().is_absolute():
            raise ValueError("Absolute state directory required")
        if self.default_target is not None and self.default_target not in self.targets:
            raise ValueError("Unknown default")
        if self.environment == "production" and any(
            t.tls.insecure_skip_verify for t in self.targets.values()
        ):
            raise ValueError("TLS required")
        if (
            self.environment == "production"
            and self.audit.forward.webhook
            and self.audit.forward.webhook.startswith("http://")
        ):
            raise ValueError("HTTPS webhook required in production")
        return self

    @property
    def default(self):
        return self.default_target or (next(iter(self.targets)) if len(self.targets) == 1 else None)

    @classmethod
    def load(cls, path: Path):
        try:
            return cls.model_validate(yaml.safe_load(private_text(path)))
        except (ValueError, OSError, yaml.YAMLError, RecursionError):
            raise ValueError("Invalid local configuration") from None
