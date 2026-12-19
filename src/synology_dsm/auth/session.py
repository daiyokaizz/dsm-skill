"""Per-profile in-memory session with a shared, durable login breaker."""

import json
import re
import time
from dataclasses import dataclass
from hashlib import sha256
from secrets import compare_digest
from threading import Lock

from pydantic import SecretStr

from synology_dsm.auth import credentials
from synology_dsm.config import private_text
from synology_dsm.discovery.inventory import encode_params
from synology_dsm.sources.webapi.client import AUTH, allow
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import locked, save

BLOCKING = {
    "AUTH_FAILED",
    "AUTH_ACCOUNT_BLOCKED",
    "AUTH_PASSWORD_EXPIRED",
    "AUTH_OTP_REQUIRED",
    "PERMISSION_DENIED",
}


@dataclass(frozen=True, repr=False)
class Ticket:
    sid: SecretStr
    token: SecretStr | None


class Session:
    def __init__(self, client, connection, target, profile, state, audit):
        self.client = client
        self.profile = profile
        self.scope = (target, connection.endpoint, profile)
        self.credential = connection.credentials[profile]
        self.carriage = connection.carriage
        self.audit = audit
        self.ticket = None
        self.lock = Lock()
        # Profiles may share the name. Isolation relies on distinct accounts and SIDs.
        self.name = connection.session_name
        # Coordinate competing CLI invocations even when one account serves both profiles.
        key = sha256(json.dumps([target, self.credential.account]).encode()).hexdigest()
        self.path = state / (key + ".json")
        self.guard = state / (key + ".lock")
        self.device_name = "dsm-skill-" + key[:12]

    def reset(self):
        with self.lock, locked(self.guard):
            self.path.unlink(missing_ok=True)
            self.audit.event("breaker.reset", "OK", self.profile)

    def _read_secret(self, kind):
        if self.credential.source == "encrypted":
            return credentials.read(self.credential, kind, self.scope)
        return credentials.read(self.credential, kind)

    def _secret(self, kind):
        return self._read_secret(kind)

    def _login(self, auth, otp=None):
        allow(AUTH, "login", auth.selected_version, auth.path)
        if otp is not None and self.credential.source != "keyring":
            raise Failure("POLICY_DENIED", "enrollment_requires_keyring")
        password = self._secret("password")
        fields = {
            "account": self.credential.account,
            "passwd": password.get_secret_value(),
            "session": self.name,
            "format": "sid",
            "enable_syno_token": "yes",
        }
        if otp is not None:
            fields.update(
                device_name=self.device_name,
                enable_device_token="yes",
                otp_code=otp.get_secret_value(),
            )
        else:
            device = self._secret("device_id")
            if device:
                fields.update(device_name=self.device_name, device_id=device.get_secret_value())
        data = self.client.post(AUTH, "login", 6, auth.path, fields=fields)
        if not isinstance(data, dict):
            raise Failure("AUTH_FAILED", "invalid_session_response")
        sid, token = data.get("sid"), data.get("synotoken")
        for item in [sid] + ([token] if token is not None else []):
            if not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,2048}", item):
                raise Failure("AUTH_FAILED", "invalid_session_response")
        if otp is not None:
            did = data.get("did") or data.get("device_id")
            if not isinstance(did, str) or not did:
                raise Failure("AUTH_FAILED", "device_not_issued")
            credentials.store_device(self.credential, did)
            self.audit.event("auth.enroll", "OK", self.profile)
        self.ticket = Ticket(SecretStr(sid), SecretStr(token) if token else None)
        self.auth = auth

    def acquire(self, auth, expired=None, otp=None):
        with self.lock:
            if self.ticket and self.ticket is not expired:
                return self.ticket
            self.ticket = None
            with locked(self.guard):
                try:
                    record = json.loads(private_text(self.path))
                except FileNotFoundError:
                    record = {}
                if (
                    not isinstance(record, dict)
                    or not isinstance(record.get("failures", []), list)
                    or any(type(t) not in (int, float) for t in record.get("failures", []))
                ):
                    raise ValueError("Invalid breaker state")
                block = record.get("block")
                if block is not None and not isinstance(block, str):
                    raise ValueError("Invalid breaker state")
                if block and not (otp is not None and block == "AUTH_OTP_REQUIRED"):
                    self.audit.event("breaker.open", "DENIED", self.profile)
                    raise Failure(block if block in BLOCKING else "AUTH_FAILED", "breaker_open")
                now = time.time()
                attempts = [t for t in record.get("failures", []) if now - t < 900]
                if len(attempts) >= 3 or (
                    attempts and now - attempts[-1] < 2 ** (len(attempts) - 1)
                ):
                    raise Failure("CONNECTION_FAILED", "login_backoff")
                try:
                    self._login(auth, otp)
                except Failure as exc:
                    code = exc.error.code
                    self.audit.event("auth.login", code, self.profile)
                    if code in BLOCKING:
                        save(self.path, {"block": code})
                        self.audit.event("breaker.open", code, self.profile)
                    else:
                        save(self.path, {"failures": [*attempts, now]})
                    raise
                self.path.unlink(missing_ok=True)
                self.audit.event("auth.login", "OK", self.profile)
                return self.ticket

    def _carry(self, ticket, extra=None):
        fields, headers = dict(extra or {}), {}
        sid = ticket.sid.get_secret_value()
        token = ticket.token.get_secret_value() if ticket.token else None
        if self.carriage == "header":
            headers["Cookie"] = "id=" + sid
            if token:
                headers["X-SYNO-TOKEN"] = token
        else:
            fields["_sid"] = sid
            if token:
                fields["SynoToken"] = token
        return fields, headers

    def send(self, ticket, api, method, version, path, *, params=None, timeout=None):
        fields, headers = self._carry(ticket, params)
        kwargs = {"fields": fields, "headers": headers}
        if timeout is not None:
            kwargs["timeout"] = timeout
        return self.client.post(api, method, version, path, **kwargs)

    def read(self, auth, api, method, *, params=None, timeout=None):
        if api.name == AUTH:
            raise Failure("POLICY_DENIED", "method_not_allowed")
        allow(api.name, method, api.selected_version, api.path)
        encoded = encode_params(api, params) if params else None
        ticket = self.acquire(auth)
        renewed = retried = False
        while True:
            try:
                if encoded is None and timeout is None:
                    return self.send(ticket, api.name, method, api.selected_version, api.path)
                return self.send(
                    ticket,
                    api.name,
                    method,
                    api.selected_version,
                    api.path,
                    params=encoded,
                    timeout=timeout,
                )
            except Failure as exc:
                if exc.error.code == "AUTH_EXPIRED" and not renewed:
                    renewed = True
                    try:
                        ticket = self.acquire(auth, expired=ticket)
                    except Failure as login_error:
                        if login_error.error.code == "TLS_ERROR":
                            raise
                        raise Failure("AUTH_EXPIRED", "renewal_failed") from None
                elif exc.error.code == "TIMEOUT" and method != "start" and not retried:
                    retried = True
                else:
                    raise

    def download(self, auth, api, *, params, on_chunk, max_bytes=None, timeout=60):
        allow(api.name, "download", api.selected_version, api.path)
        encoded = encode_params(api, params)
        ticket = self.acquire(auth)
        renewed = False
        while True:
            delivered = False

            def sink(chunk):
                nonlocal delivered
                delivered = True
                on_chunk(chunk)

            fields, headers = self._carry(ticket, encoded)
            try:
                return self.client.download_stream(
                    api.name,
                    "download",
                    api.selected_version,
                    api.path,
                    fields=fields,
                    headers=headers,
                    on_chunk=sink,
                    max_bytes=max_bytes,
                    timeout=timeout,
                )
            except Failure as exc:
                if exc.error.code == "AUTH_EXPIRED" and not renewed and not delivered:
                    renewed = True
                    try:
                        ticket = self.acquire(auth, expired=ticket)
                    except Failure as login_error:
                        if login_error.error.code == "TLS_ERROR":
                            raise
                        raise Failure("AUTH_EXPIRED", "renewal_failed") from None
                else:
                    raise

    def write_read(self, auth, api, method, *, params=None, timeout=None):
        """Non-mutating write-family helper (CheckPermission.write / CopyMove.status / Delete.status)."""
        from synology_dsm.sources.webapi.writes import (
            FS_CHECK_PERM,
            FS_COPY_MOVE,
            FS_DELETE,
            WriteClient,
            allow_write,
        )

        if not isinstance(self.client, WriteClient) or (api.name, method) not in {
            (FS_CHECK_PERM, "write"),
            (FS_COPY_MOVE, "status"),
            (FS_DELETE, "status"),
        }:
            raise Failure("POLICY_DENIED", "method_not_allowed")
        allow_write(api.name, method, api.selected_version, api.path)
        encoded = encode_params(api, params) if params else None
        ticket = self.acquire(auth)
        renewed = retried = False
        while True:
            try:
                return self.send(
                    ticket,
                    api.name,
                    method,
                    api.selected_version,
                    api.path,
                    params=encoded,
                    timeout=timeout,
                )
            except Failure as exc:
                if exc.error.code == "AUTH_EXPIRED" and not renewed:
                    renewed = True
                    try:
                        ticket = self.acquire(auth, expired=ticket)
                    except Failure as login_error:
                        if login_error.error.code == "TLS_ERROR":
                            raise
                        raise Failure("AUTH_EXPIRED", "renewal_failed") from None
                elif exc.error.code == "TIMEOUT" and not retried:
                    retried = True
                else:
                    raise

    def mutate(self, auth, api, method, *, params=None, timeout=None):
        """Send an allowlisted File Station mutation. Never retries after a timeout."""
        from synology_dsm.sources.webapi.writes import WriteClient, allow_write

        if not isinstance(self.client, WriteClient) or api.name == AUTH:
            raise Failure("POLICY_DENIED", "method_not_allowed")
        allow_write(api.name, method, api.selected_version, api.path)
        encoded = encode_params(api, params) if params else None
        ticket = self.acquire(auth)
        renewed = False
        while True:
            try:
                return self.send(
                    ticket,
                    api.name,
                    method,
                    api.selected_version,
                    api.path,
                    params=encoded,
                    timeout=timeout,
                )
            except Failure as exc:
                if exc.error.code == "AUTH_EXPIRED" and not renewed:
                    renewed = True
                    try:
                        ticket = self.acquire(auth, expired=ticket)
                    except Failure as login_error:
                        if login_error.error.code == "TLS_ERROR":
                            raise
                        raise Failure("AUTH_EXPIRED", "renewal_failed") from None
                elif exc.error.code == "TIMEOUT":
                    raise Failure("TIMEOUT", "outcome_unknown", exc.error.upstream) from None
                else:
                    raise

    def upload(self, auth, api, *, params, filename: str, size: int, chunks, timeout: int = 300):
        """Stream an allowlisted multipart upload with exact Content-Length. Never retries timeout."""
        from synology_dsm.sources.webapi.writes import WriteClient, allow_write

        if not isinstance(self.client, WriteClient):
            raise Failure("POLICY_DENIED", "method_not_allowed")
        allow_write(api.name, "upload", api.selected_version, api.path)
        # Upload v2 multipart form fields use raw form strings (never JSON-quoted strings).
        raw_params = {
            k: ("true" if v else "false") if isinstance(v, bool) else str(v)
            for k, v in params.items()
        }
        ticket = self.acquire(auth)
        fields, headers = self._carry(ticket, raw_params)
        return self.client.upload_stream(
            api.name,
            "upload",
            api.selected_version,
            api.path,
            fields=fields,
            headers=headers,
            filename=filename,
            size=size,
            chunks=chunks,
            timeout=timeout,
        )

    def close(self):
        with self.lock:
            if self.ticket:
                try:
                    self.send(self.ticket, AUTH, "logout", 6, self.auth.path)
                except Failure:
                    self.audit.event("auth.logout", "FAILED", self.profile)
                    return False
                else:
                    self.audit.event("auth.logout", "OK", self.profile)
                    return True
                finally:
                    self.ticket = None


class ProbeSession(Session):
    """Consume the preflight secret once. No enrollment or stored device tokens."""

    _password: SecretStr | None = None

    def prepare(self):
        if not self.credential.protected:
            raise Failure("POLICY_DENIED", "keyring_required")
        self._password = self._read_secret("password")

    @property
    def ready(self):
        return bool(self._password)

    def forget(self):
        self._password = None

    def same_password(self, other):
        return _same(self._password, other._password)

    def same_session(self, other):
        return _same(self.ticket.sid, other.ticket.sid)

    def _secret(self, kind):
        if kind == "device_id":
            return None
        password, self._password = self._password, None
        if kind != "password" or not password:
            raise Failure("AUTH_FAILED", "credential_unavailable")
        return password


def _same(left: SecretStr, right: SecretStr):
    return compare_digest(left.get_secret_value().encode(), right.get_secret_value().encode())
