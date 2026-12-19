"""Dedicated Tier A File Station write firewall and streaming multipart upload transport.

The default read-only Client in sources/webapi/client.py never allows write or delete methods.
"""

import json
import secrets
import ssl
from http.client import HTTPException

from pydantic import TypeAdapter

from synology_dsm.discovery.inventory import ApiMap, discover
from synology_dsm.sources.webapi.client import (
    ALLOWED as READ_ALLOWED,
)
from synology_dsm.sources.webapi.client import (
    ALLOWED_FIELDS as READ_ALLOWED_FIELDS,
)
from synology_dsm.sources.webapi.client import (
    AUTH,
    FILES,
    FS_INFO,
    FS_MD5,
    INFO,
    LIMIT,
    SESSION_FIELDS,
    Client,
)
from synology_dsm.sources.webapi.errors import Failure, normalize

FS_CHECK_PERM = "SYNO.FileStation.CheckPermission"
FS_CREATE_FOLDER = "SYNO.FileStation.CreateFolder"
FS_UPLOAD = "SYNO.FileStation.Upload"
FS_RENAME = "SYNO.FileStation.Rename"
FS_COPY_MOVE = "SYNO.FileStation.CopyMove"
FS_DELETE = "SYNO.FileStation.Delete"

WRITE_ALLOWED = {
    (FS_CHECK_PERM, "write"): (3, {"entry.cgi"}),
    (FS_CREATE_FOLDER, "create"): (2, {"entry.cgi"}),
    (FS_UPLOAD, "upload"): (2, {"entry.cgi"}),
    (FS_RENAME, "rename"): (2, {"entry.cgi"}),
    (FS_COPY_MOVE, "start"): (3, {"entry.cgi"}),
    (FS_COPY_MOVE, "status"): (3, {"entry.cgi"}),
    (FS_COPY_MOVE, "stop"): (3, {"entry.cgi"}),
    (FS_DELETE, "start"): (2, {"entry.cgi"}),
    (FS_DELETE, "status"): (2, {"entry.cgi"}),
    (FS_DELETE, "stop"): (2, {"entry.cgi"}),
    (FS_DELETE, "delete"): (2, {"entry.cgi"}),
}
WRITE_ALLOWED_FIELDS = {
    (FS_CHECK_PERM, "write"): SESSION_FIELDS | {"path", "filename", "overwrite", "create_only"},
    (FS_CREATE_FOLDER, "create"): SESSION_FIELDS | {"folder_path", "name", "force_parent", "additional"},
    (FS_UPLOAD, "upload"): SESSION_FIELDS
    | {"path", "create_parents", "overwrite", "mtime", "crtime", "atime"},
    (FS_RENAME, "rename"): SESSION_FIELDS | {"path", "name", "additional"},
    (FS_COPY_MOVE, "start"): SESSION_FIELDS
    | {"path", "dest_folder_path", "overwrite", "remove_src", "accurate_progress"},
    (FS_COPY_MOVE, "status"): SESSION_FIELDS | {"taskid"},
    (FS_COPY_MOVE, "stop"): SESSION_FIELDS | {"taskid"},
    (FS_DELETE, "start"): SESSION_FIELDS | {"path", "recursive", "accurate_progress"},
    (FS_DELETE, "status"): SESSION_FIELDS | {"taskid"},
    (FS_DELETE, "stop"): SESSION_FIELDS | {"taskid"},
    (FS_DELETE, "delete"): SESSION_FIELDS | {"path", "recursive"},
}
WRITE_APIS = (
    AUTH,
    FS_INFO,
    FILES,
    FS_MD5,
    FS_CHECK_PERM,
    FS_CREATE_FOLDER,
    FS_UPLOAD,
    FS_RENAME,
    FS_COPY_MOVE,
    FS_DELETE,
)


def allow_write(api, method, version, path):
    rule = WRITE_ALLOWED.get((api, method)) or READ_ALLOWED.get((api, method))
    if not rule or version != rule[0] or path not in rule[1]:
        raise Failure("POLICY_DENIED", "method_not_allowed")


def _safe_multipart_filename(name: str) -> str:
    if any(ch in name for ch in ('"', "\r", "\n", "\x00", "/", "\\")):
        raise Failure("INVALID_ARGUMENT", "unsafe_filename")
    return name


class WriteClient(Client):
    """Dedicated Tier A File Station write transport with exact Content-Length multipart upload."""

    def _check_request(self, api, method, version, path, fields, headers):
        allow_write(api, method, version, path)
        valid_fields = WRITE_ALLOWED_FIELDS.get(
            (api, method), READ_ALLOWED_FIELDS.get((api, method), SESSION_FIELDS)
        )
        if fields.keys() - valid_fields or (headers or {}).keys() - {"Cookie", "X-SYNO-TOKEN"}:
            raise Failure("POLICY_DENIED", "reserved_field")

    def write_inventory(self):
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
                known = {
                    k: {
                        f: v[f]
                        for f in ("path", "minVersion", "maxVersion", "requestFormat")
                        if f in v
                    }
                    for k, v in raw.items()
                    if k in WRITE_APIS and isinstance(v, dict)
                }
                parsed = TypeAdapter(ApiMap).validate_python(known, strict=True)
                for name, info in parsed.items():
                    paths = {
                        p
                        for (family, _), (_, ps) in (*READ_ALLOWED.items(), *WRITE_ALLOWED.items())
                        if family == name
                        for p in ps
                    }
                    if info.path not in paths:
                        raise Failure("POLICY_DENIED", "unapproved_api_path")
                return discover(entry, parsed) if legacy else discover(parsed)
            except ValueError:
                raise Failure("DSM_ERROR", "invalid_inventory") from None
            except Failure as exc:
                if attempt or exc.error.code != "TIMEOUT":
                    raise

    def upload_stream(
        self,
        api,
        method,
        version,
        path,
        *,
        fields,
        headers=None,
        filename: str,
        size: int,
        chunks,
        timeout: int = 300,
    ):
        """Stream a hand-built multipart/form-data upload with exact precomputed Content-Length.

        File part is always placed last per Synology File Station API Guide (S2).
        Never retries after bytes are transmitted (SECURITY.md §3.3 & §7.5).
        """
        if (api, method) != (FS_UPLOAD, "upload"):
            raise Failure("POLICY_DENIED", "method_not_allowed")
        self._check_request(api, method, version, path, fields, headers)
        safe_name = _safe_multipart_filename(filename)
        if type(size) is not int or size < 0:
            raise Failure("INVALID_ARGUMENT", "invalid_size")

        boundary = "----dsmskill-" + secrets.token_hex(16)
        b = boundary.encode("ascii")
        parts = []
        # S2: api, version, method and form parameters precede the file part.
        ordered = [
            ("api", api),
            ("version", str(version)),
            ("method", method),
            *((k, str(v)) for k, v in fields.items()),
        ]
        for key, value in ordered:
            parts.append(
                b"--"
                + b
                + b'\r\nContent-Disposition: form-data; name="'
                + key.encode("utf-8")
                + b'"\r\n\r\n'
                + value.encode("utf-8")
                + b"\r\n"
            )
        parts.append(
            b"--"
            + b
            + b'\r\nContent-Disposition: form-data; name="file"; filename="'
            + safe_name.encode("utf-8")
            + b'"\r\nContent-Type: application/octet-stream\r\n\r\n'
        )
        preamble = b"".join(parts)
        epilogue = b"\r\n--" + b + b"--\r\n"
        content_length = len(preamble) + size + len(epilogue)

        conn = None
        sent = 0
        transmitted = False
        try:
            conn = self._open(timeout)
            conn.putrequest("POST", "/webapi/" + path)
            conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            conn.putheader("Content-Length", str(content_length))
            conn.putheader("Accept-Encoding", "identity")
            for hkey, hval in (headers or {}).items():
                conn.putheader(hkey, hval)
            conn.endheaders()
            transmitted = True
            conn.send(preamble)
            for chunk in chunks:
                if not chunk:
                    continue
                sent += len(chunk)
                if sent > size:
                    raise Failure("TRANSFER_INTERRUPTED", "source_size_exceeded")
                conn.send(chunk)
            if sent != size:
                raise Failure("TRANSFER_INTERRUPTED", "source_size_mismatch")
            conn.send(epilogue)

            response = conn.getresponse()
            if response.status in (401, 403):
                raise Failure("AUTH_EXPIRED", "http_unauthorized")
            if response.status != 200:
                raise Failure("DSM_ERROR", "unexpected_http_status")
            raw = response.read(LIMIT + 1)
            if len(raw) > LIMIT:
                raise Failure("DSM_ERROR", "response_too_large")
            try:
                obj = json.loads(raw)
            except (ValueError, RecursionError):
                raise Failure("DSM_ERROR", "invalid_response") from None
            if not isinstance(obj, dict):
                raise Failure("DSM_ERROR", "invalid_response")
            if obj.get("success") is not True:
                raise normalize(api, method, obj.get("error"), status=response.status)
            return obj.get("data")
        except ssl.SSLError:
            raise Failure("TLS_ERROR", "verification_failed") from None
        except TimeoutError:
            raise Failure(
                "TIMEOUT", "outcome_unknown" if transmitted else "transport_timeout"
            ) from None
        except (HTTPException, OSError, ValueError):
            if transmitted:
                raise Failure("TRANSFER_INTERRUPTED", "upload_interrupted") from None
            raise Failure("CONNECTION_FAILED", "transport_failed") from None
        finally:
            if conn is not None:
                conn.close()
