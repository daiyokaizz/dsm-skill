"""Direct, one-connection-per-request HTTPS. Check the peer before sending any bytes of HTTP."""

import base64
import hashlib
import json
import ssl
from http.client import HTTPException, HTTPSConnection
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pydantic import TypeAdapter

from synology_dsm.config import Connection
from synology_dsm.discovery.inventory import ApiMap, discover
from synology_dsm.sources.webapi.errors import Failure, normalize

INFO = "SYNO.API.Info"
AUTH = "SYNO.API.Auth"
FS_INFO = "SYNO.FileStation.Info"
FILES = "SYNO.FileStation.List"
FS_MD5 = "SYNO.FileStation.MD5"
FS_DIRSIZE = "SYNO.FileStation.DirSize"
FS_SEARCH = "SYNO.FileStation.Search"
FS_DOWNLOAD = "SYNO.FileStation.Download"
GUESTS = "SYNO.Virtualization.API.Guest"
UTILIZATION = "SYNO.Core.System.Utilization"
# Only the explicit access comparison can request the Tier B monitoring check.
ALLOWED = {
    (INFO, "query"): (1, {"entry.cgi", "query.cgi"}),
    (AUTH, "login"): (6, {"entry.cgi", "auth.cgi"}),
    (AUTH, "logout"): (6, {"entry.cgi", "auth.cgi"}),
    (FS_INFO, "get"): (2, {"entry.cgi"}),
    (FILES, "list_share"): (2, {"entry.cgi", "FileStation.cgi", "FileStation/file_share.cgi"}),
    (FILES, "list"): (2, {"entry.cgi"}),
    (FILES, "getinfo"): (2, {"entry.cgi"}),
    (FS_MD5, "start"): (2, {"entry.cgi"}),
    (FS_MD5, "status"): (2, {"entry.cgi"}),
    (FS_MD5, "stop"): (2, {"entry.cgi"}),
    (FS_DIRSIZE, "start"): (2, {"entry.cgi"}),
    (FS_DIRSIZE, "status"): (2, {"entry.cgi"}),
    (FS_DIRSIZE, "stop"): (2, {"entry.cgi"}),
    (FS_SEARCH, "start"): (2, {"entry.cgi"}),
    (FS_SEARCH, "list"): (2, {"entry.cgi"}),
    (FS_SEARCH, "stop"): (2, {"entry.cgi"}),
    (FS_SEARCH, "clean"): (2, {"entry.cgi"}),
    (FS_DOWNLOAD, "download"): (2, {"entry.cgi"}),
    (GUESTS, "list"): (1, {"entry.cgi"}),
    (GUESTS, "get"): (1, {"entry.cgi"}),
}
PROBE_METHODS = {
    (INFO, "query"),
    (AUTH, "login"),
    (AUTH, "logout"),
    (FILES, "list_share"),
    (GUESTS, "list"),
    (UTILIZATION, "get"),
}
SESSION_FIELDS = {"_sid", "SynoToken"}
ALLOWED_FIELDS = {
    (INFO, "query"): {"query"},
    (AUTH, "login"): {
        "account",
        "passwd",
        "format",
        "session",
        "enable_syno_token",
        "device_name",
        "device_id",
        "enable_device_token",
        "otp_code",
    },
    (AUTH, "logout"): SESSION_FIELDS,
    (FS_INFO, "get"): SESSION_FIELDS,
    (FILES, "list_share"): SESSION_FIELDS
    | {"offset", "limit", "sort_by", "sort_direction", "onlywritable", "additional"},
    (FILES, "list"): SESSION_FIELDS
    | {
        "folder_path",
        "offset",
        "limit",
        "sort_by",
        "sort_direction",
        "pattern",
        "filetype",
        "goto_path",
        "additional",
    },
    (FILES, "getinfo"): SESSION_FIELDS | {"path", "additional"},
    (FS_MD5, "start"): SESSION_FIELDS | {"file_path"},
    (FS_MD5, "status"): SESSION_FIELDS | {"taskid"},
    (FS_MD5, "stop"): SESSION_FIELDS | {"taskid"},
    (FS_DIRSIZE, "start"): SESSION_FIELDS | {"path"},
    (FS_DIRSIZE, "status"): SESSION_FIELDS | {"taskid"},
    (FS_DIRSIZE, "stop"): SESSION_FIELDS | {"taskid"},
    (FS_SEARCH, "start"): SESSION_FIELDS
    | {
        "folder_path",
        "recursive",
        "pattern",
        "extension",
        "filetype",
        "size_from",
        "size_to",
        "mtime_from",
        "mtime_to",
    },
    (FS_SEARCH, "list"): SESSION_FIELDS
    | {"taskid", "offset", "limit", "sort_by", "sort_direction", "pattern", "filetype", "additional"},
    (FS_SEARCH, "stop"): SESSION_FIELDS | {"taskid"},
    (FS_SEARCH, "clean"): SESSION_FIELDS | {"taskid"},
    (FS_DOWNLOAD, "download"): SESSION_FIELDS | {"path", "mode"},
    (GUESTS, "list"): SESSION_FIELDS | {"additional"},
    (GUESTS, "get"): SESSION_FIELDS | {"guest_id"},
    (UTILIZATION, "get"): SESSION_FIELDS,
}
KNOWN_APIS = (AUTH, FS_INFO, FILES, FS_MD5, FS_DIRSIZE, FS_SEARCH, FS_DOWNLOAD, GUESTS)
LIMIT = 2 * 1024 * 1024
CHUNK_SIZE = 65536


def allow(api, method, version, path):
    rule = ALLOWED.get((api, method))
    if not rule or version != rule[0] or path not in rule[1]:
        raise Failure("POLICY_DENIED", "method_not_allowed")


def spki_pin(der):
    key = x509.load_der_x509_certificate(der).public_key()
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


class Client:
    def __init__(self, connection: Connection, *, access_probe=False):
        self.access_probe = access_probe
        self.url = urlsplit(connection.endpoint)
        self.tls = connection.tls
        self.peer_spki: str | None = None
        try:
            # Avoid implicit TLS key logging via SSLKEYLOGFILE in a parent process.
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if self.tls.ca_file:
                self.context.load_verify_locations(cafile=self.tls.ca_file)
            else:
                self.context.load_default_certs()
        except (ValueError, OSError):
            raise Failure("TLS_ERROR", "invalid_ca") from None
        if self.tls.pin_only or self.tls.insecure_skip_verify:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE

    def _open(self, timeout):
        conn = HTTPSConnection(
            self.url.hostname,
            self.url.port,
            timeout=timeout,
            context=self.context,
        )
        conn.set_debuglevel(0)
        conn.connect()
        peer_spki = spki_pin(conn.sock.getpeercert(binary_form=True))
        if self.tls.pin_sha256 and peer_spki not in self.tls.pin_sha256:
            conn.close()
            raise Failure("TLS_ERROR", "pin_mismatch")
        self.peer_spki = peer_spki
        # Never permit http.client to reconnect without the pin check.
        conn.auto_open = False
        return conn

    def _check_fields(self, api, method, fields, headers):
        valid_fields = (
            SESSION_FIELDS
            if self.access_probe and method not in ("query", "login")
            else ALLOWED_FIELDS.get((api, method), SESSION_FIELDS)
        )
        if fields.keys() - valid_fields or (headers or {}).keys() - {"Cookie", "X-SYNO-TOKEN"}:
            raise Failure("POLICY_DENIED", "reserved_field")

    def _check_request(self, api, method, version, path, fields, headers):
        if self.access_probe and (api, method) not in PROBE_METHODS:
            raise Failure("POLICY_DENIED", "method_not_allowed")
        if not (
            self.access_probe
            and (api, method, version, path) == (UTILIZATION, "get", 1, "entry.cgi")
        ):
            allow(api, method, version, path)
        self._check_fields(api, method, fields, headers)

    def post(self, api, method, version, path, *, fields=None, headers=None, timeout=None):
        fields = fields or {}
        self._check_request(api, method, version, path, fields, headers)
        if self.access_probe and (api, method) == (FILES, "list_share"):
            fields = {**fields, "additional": '["perm"]'}
        conn = None
        try:
            conn = self._open(timeout or (2 if method == "logout" else 5))
            body = urlencode(dict(fields, api=api, method=method, version=version))
            conn.request(
                "POST",
                "/webapi/" + path,
                body,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept-Encoding": "identity",
                    **(headers or {}),
                },
            )
            response = conn.getresponse()
            if response.status == 404 and api == INFO and path == "entry.cgi":
                return "404"
            if response.status in (401, 403):
                if api == AUTH:
                    raise Failure("AUTH_FAILED", "http_denied")
                if api != INFO:
                    raise Failure("AUTH_EXPIRED", "http_unauthorized")
            if response.status != 200:
                raise Failure("DSM_ERROR", "unexpected_http_status")
            raw = response.read(LIMIT + 1)
            if len(raw) > LIMIT:
                raise Failure("DSM_ERROR", "response_too_large")
            try:
                obj = json.loads(raw)
            except (ValueError, RecursionError):
                if api == INFO and path == "entry.cgi":
                    return "non_json"
                raise Failure("DSM_ERROR", "invalid_response") from None
            if not isinstance(obj, dict):
                raise Failure("DSM_ERROR", "invalid_response")
            if obj.get("success") is not True:
                raise normalize(api, method, obj.get("error"), status=response.status)
            return obj.get("data")
        except ssl.SSLError:
            raise Failure("TLS_ERROR", "verification_failed") from None
        except TimeoutError:
            raise Failure("TIMEOUT", "transport_timeout") from None
        except (HTTPException, OSError, ValueError):
            raise Failure("CONNECTION_FAILED", "transport_failed") from None
        finally:
            if conn is not None:
                conn.close()

    def download_stream(
        self,
        api,
        method,
        version,
        path,
        *,
        fields=None,
        headers=None,
        on_chunk,
        max_bytes=None,
        timeout=60,
    ):
        if self.access_probe or (api, method) != (FS_DOWNLOAD, "download"):
            raise Failure("POLICY_DENIED", "method_not_allowed")
        allow(api, method, version, path)
        fields = fields or {}
        self._check_fields(api, method, fields, headers)
        conn = None
        received = 0
        try:
            conn = self._open(timeout)
            body = urlencode(dict(fields, api=api, method=method, version=version))
            conn.request(
                "POST",
                "/webapi/" + path,
                body,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept-Encoding": "identity",
                    **(headers or {}),
                },
            )
            response = conn.getresponse()
            if response.status in (401, 403):
                raise Failure("AUTH_EXPIRED", "http_unauthorized")
            if response.status != 200:
                raise Failure("DSM_ERROR", "unexpected_http_status")
            ctype = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype in ("application/json", "text/json"):
                raw = response.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise Failure("DSM_ERROR", "response_too_large")
                try:
                    obj = json.loads(raw)
                except (ValueError, RecursionError):
                    raise Failure("DSM_ERROR", "invalid_response") from None
                if not isinstance(obj, dict):
                    raise Failure("DSM_ERROR", "invalid_response")
                raise normalize(api, method, obj.get("error"), status=response.status)
            length_header = response.getheader("Content-Length")
            expected = None
            if length_header is not None:
                try:
                    expected = int(length_header)
                except ValueError:
                    raise Failure("DSM_ERROR", "invalid_response") from None
                if expected < 0:
                    raise Failure("DSM_ERROR", "invalid_response")
                if max_bytes is not None and expected > max_bytes:
                    raise Failure("POLICY_DENIED", "inline_too_large")
            while True:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                received += len(chunk)
                if max_bytes is not None and received > max_bytes:
                    raise Failure("POLICY_DENIED", "inline_too_large")
                on_chunk(chunk)
            if expected is not None and received != expected:
                raise Failure("TRANSFER_INTERRUPTED", "truncated_stream")
            return received
        except ssl.SSLError:
            raise Failure("TLS_ERROR", "verification_failed") from None
        except TimeoutError:
            if received:
                raise Failure("TRANSFER_INTERRUPTED", "stream_timeout") from None
            raise Failure("TIMEOUT", "transport_timeout") from None
        except (HTTPException, OSError, ValueError):
            if received:
                raise Failure("TRANSFER_INTERRUPTED", "stream_failed") from None
            raise Failure("CONNECTION_FAILED", "transport_failed") from None
        finally:
            if conn is not None:
                conn.close()

    def inventory(self):
        for attempt in range(2):
            try:
                entry = self.post(INFO, "query", 1, "entry.cgi", fields={"query": "all"})
                legacy = entry in ("404", "non_json")
                raw = (
                    self.post(INFO, "query", 1, "query.cgi", fields={"query": "all"})
                    if legacy
                    else entry
                )
                if not isinstance(raw, dict) or not raw or len(raw) > 4096:
                    raise Failure("DSM_ERROR", "invalid_inventory")
                # Ignore unrelated API families. Do not retain unknown upstream fields.
                known = {
                    k: {
                        f: v[f]
                        for f in ("path", "minVersion", "maxVersion", "requestFormat")
                        if f in v
                    }
                    for k, v in raw.items()
                    if k in KNOWN_APIS and isinstance(v, dict)
                }
                parsed = TypeAdapter(ApiMap).validate_python(known, strict=True)
                for name, info in parsed.items():
                    paths = {
                        path
                        for (family, _), (_, paths) in ALLOWED.items()
                        if family == name
                        for path in paths
                    }
                    if info.path not in paths:
                        raise Failure("POLICY_DENIED", "unapproved_api_path")
                return discover(entry, parsed) if legacy else discover(parsed)
            except ValueError:
                raise Failure("DSM_ERROR", "invalid_inventory") from None
            except Failure as exc:
                if attempt or exc.error.code != "TIMEOUT":
                    raise
