"""Loopback HTTPS contract and security tests for P3B Tier A File Station writes."""

import base64
import hashlib
import json
import os
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from synology_dsm.actions import live_approvals
from synology_dsm.audit import Audit
from synology_dsm.auth.session import Session
from synology_dsm.config import Settings
from synology_dsm.core import live_reads, live_writes
from synology_dsm.core.registry import capabilities
from synology_dsm.sources.webapi.client import (
    AUTH,
    CHUNK_SIZE,
    FILES,
    FS_INFO,
    FS_MD5,
    INFO,
    Client,
)
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.sources.webapi.writes import (
    FS_CHECK_PERM,
    FS_COPY_MOVE,
    FS_CREATE_FOLDER,
    FS_DELETE,
    FS_RENAME,
    FS_UPLOAD,
    WriteClient,
)
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app as cli_app
from tests.contract.test_readonly import SECRET, certificate

WRITE_INVENTORY = {
    AUTH: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 7},
    FS_INFO: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FILES: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_MD5: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_CHECK_PERM: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 3, "requestFormat": "JSON"},
    FS_CREATE_FOLDER: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_UPLOAD: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_RENAME: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_COPY_MOVE: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 3, "requestFormat": "JSON"},
    FS_DELETE: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
}


def _parse_multipart(content_type: str, body: bytes):
    """Parse multipart/form-data preserving exact part order and raw field names."""
    boundary = None
    for part in content_type.split(";"):
        part = part.strip()
        if part.startswith("boundary="):
            boundary = part.split("=", 1)[1].strip('"').encode("ascii")
            break
    assert boundary is not None
    delim = b"--" + boundary
    raw_parts = body.split(delim)
    assert raw_parts[0] == b""
    assert raw_parts[-1].startswith(b"--")
    fields = {}
    order = []
    file_part = None
    for chunk in raw_parts[1:-1]:
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        header_blob, payload = chunk.split(b"\r\n\r\n", 1)
        headers = {}
        for line in header_blob.decode("utf-8").split("\r\n"):
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        disp = headers["content-disposition"]
        name = disp.split('name="', 1)[1].split('"', 1)[0]
        order.append(name)
        if 'filename="' in disp:
            filename = disp.split('filename="', 1)[1].split('"', 1)[0]
            file_part = (filename, payload)
        else:
            fields[name] = payload.decode("utf-8")
    return fields, order, file_part


@pytest.fixture
def write_nas(tmp_path, monkeypatch):
    root = private_dir(tmp_path / "private")
    ctx, ca, _ = certificate(root, "ok")
    state = private_dir(root / "state")

    # Virtual filesystem keyed by DSM path.
    # Value: {"isdir": bool, "data": bytes, "mtime": int, "real_path": str | None}
    fs = {
        "/demo-share": {"isdir": True, "data": b"", "mtime": 1700000000, "real_path": "/volume1/demo-share"},
        "/readonly": {"isdir": True, "data": b"", "mtime": 1700000000, "real_path": "/volume1/readonly"},
        "/readonly/src.txt": {
            "isdir": False,
            "data": b"from-readonly-share",
            "mtime": 1700000001,
            "real_path": "/volume1/readonly/src.txt",
        },
        "/demo-share/existing.txt": {
            "isdir": False,
            "data": b"original-content",
            "mtime": 1700000010,
            "real_path": "/volume1/demo-share/existing.txt",
        },
        "/demo-share/escape.txt": {
            "isdir": False,
            "data": b"escaped",
            "mtime": 1700000011,
            "real_path": "/etc/passwd",
        },
    }

    mock = SimpleNamespace(
        count=Counter(),
        calls=[],
        uploads=[],
        fs=fs,
        is_manager=False,
        hostname="nas-alpha",
        corrupt_md5=False,
        fail_rename_to=None,
        timeout_api=None,
        state=state,
        root=root,
        ca=ca,
        url=None,
    )
    tasks = {}
    md5_tasks = {}

    def _default_real(path: str) -> str:
        return "/volume1" + path

    def _entry_row(path: str) -> dict:
        node = fs[path]
        return {
            "path": path,
            "name": path.rsplit("/", 1)[1],
            "isdir": node["isdir"],
            "additional": {
                "real_path": node["real_path"] or _default_real(path),
                "size": 0 if node["isdir"] else len(node["data"]),
                "time": {"mtime": node["mtime"], "crtime": node["mtime"]},
                "perm": {"posix": 755 if node["isdir"] else 644},
            },
        }

    def _decode_list(raw: str) -> list[str]:
        val = json.loads(raw)
        return val if isinstance(val, list) else [val]

    def _decode_str(raw: str) -> str:
        val = json.loads(raw)
        return val if isinstance(val, str) else str(val)

    def _decode_bool(raw: str) -> bool:
        return json.loads(raw) is True

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, obj, status=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            content_type = self.headers.get("Content-Type", "")
            length = int(self.headers["Content-Length"])
            raw_body = self.rfile.read(length)
            assert len(raw_body) == length

            if content_type.startswith("multipart/form-data"):
                fields, order, file_part = _parse_multipart(content_type, raw_body)
                api, method = fields["api"], fields["method"]
                mock.count[(api, method)] += 1
                mock.uploads.append(
                    {
                        "fields": fields,
                        "order": order,
                        "filename": file_part[0],
                        "size": len(file_part[1]),
                        "content_length": length,
                    }
                )
                if mock.timeout_api == (api, method):
                    time.sleep(0.4)
                    return
                cookie = self.headers.get("Cookie", "")
                if not cookie.startswith(f"id={SECRET}SID"):
                    self._json({"success": False, "error": {"code": 119}})
                    return
                dest_dir = fields["path"]
                create_parents = fields.get("create_parents") == "true"
                if dest_dir not in fs:
                    if not create_parents:
                        self._json({"success": False, "error": {"code": 408}})
                        return
                    # Create missing parents
                    cur = ""
                    for seg in dest_dir.strip("/").split("/"):
                        cur += "/" + seg
                        fs.setdefault(
                            cur,
                            {"isdir": True, "data": b"", "mtime": 1700000100, "real_path": _default_real(cur)},
                        )
                filename, payload = file_part
                full = dest_dir.rstrip("/") + "/" + filename
                if full in fs and fields.get("overwrite") != "true":
                    self._json({"success": False, "error": {"code": 1805}})
                    return
                fs[full] = {
                    "isdir": False,
                    "data": payload,
                    "mtime": int(time.time()),
                    "real_path": _default_real(full),
                }
                self._json({"success": True, "data": {"blSkip": False, "file": filename}})
                return

            fields = {k: v[0] for k, v in parse_qs(raw_body.decode("utf-8")).items()}
            api, method = fields["api"], fields["method"]
            mock.count[(api, method)] += 1
            mock.calls.append((api, method, dict(fields), dict(self.headers)))

            if mock.timeout_api == (api, method):
                time.sleep(0.4)
                return

            if api == INFO and method == "query":
                self._json({"success": True, "data": WRITE_INVENTORY})
                return
            if api == AUTH and method == "login":
                self._json(
                    {
                        "success": True,
                        "data": {"sid": f"{SECRET}SIDF", "synotoken": f"{SECRET}TOKF"},
                    }
                )
                return
            if api == AUTH and method == "logout":
                self._json({"success": True, "data": {}})
                return

            cookie = self.headers.get("Cookie", "")
            if not cookie.startswith(f"id={SECRET}SID"):
                self._json({"success": False, "error": {"code": 119}})
                return

            if api == FS_INFO and method == "get":
                self._json(
                    {
                        "success": True,
                        "data": {"is_manager": mock.is_manager, "hostname": mock.hostname},
                    }
                )
                return

            if api == FILES and method == "list_share":
                self._json(
                    {
                        "success": True,
                        "data": {
                            "shares": [
                                {
                                    "name": "demo-share",
                                    "path": "/demo-share",
                                    "isdir": True,
                                    "additional": {
                                        "real_path": "/volume1/demo-share",
                                        "perm": {"share_right": "RW", "acl": {"read": True, "write": True}},
                                    },
                                },
                                {
                                    "name": "readonly",
                                    "path": "/readonly",
                                    "isdir": True,
                                    "additional": {
                                        "real_path": "/volume1/readonly",
                                        "perm": {"share_right": "RO", "acl": {"read": True, "write": False}},
                                    },
                                },
                            ],
                            "total": 2,
                        },
                    }
                )
                return

            if api == FILES and method == "getinfo":
                paths = _decode_list(fields["path"])
                out = []
                for p in paths:
                    if p in fs:
                        out.append(_entry_row(p))
                    else:
                        out.append({"path": p, "code": 408})
                self._json({"success": True, "data": {"files": out}})
                return

            if api == FS_CHECK_PERM and method == "write":
                self._json({"success": True, "data": {}})
                return

            if api == FS_MD5 and method == "start":
                path = _decode_str(fields["file_path"])
                tid = f"md5-{len(md5_tasks) + 1}"
                md5_tasks[tid] = path
                self._json({"success": True, "data": {"taskid": tid}})
                return

            if api == FS_MD5 and method == "status":
                tid = _decode_str(fields["taskid"])
                path = md5_tasks[tid]
                digest = (
                    "0" * 32
                    if mock.corrupt_md5
                    else hashlib.md5(fs[path]["data"], usedforsecurity=False).hexdigest()
                )
                self._json({"success": True, "data": {"finished": True, "md5": digest}})
                return

            if api == FS_CREATE_FOLDER and method == "create":
                parents = _decode_list(fields["folder_path"])
                names = _decode_list(fields["name"])
                force = _decode_bool(fields.get("force_parent", "false"))
                created = []
                for parent, name in zip(parents, names, strict=True):
                    if parent not in fs:
                        if not force:
                            self._json({"success": False, "error": {"code": 408}})
                            return
                        cur = ""
                        for seg in parent.strip("/").split("/"):
                            cur += "/" + seg
                            fs.setdefault(
                                cur,
                                {
                                    "isdir": True,
                                    "data": b"",
                                    "mtime": 1700000100,
                                    "real_path": _default_real(cur),
                                },
                            )
                    full = parent.rstrip("/") + "/" + name
                    fs[full] = {
                        "isdir": True,
                        "data": b"",
                        "mtime": int(time.time()),
                        "real_path": _default_real(full),
                    }
                    created.append(_entry_row(full))
                self._json({"success": True, "data": {"folders": created}})
                return

            if api == FS_RENAME and method == "rename":
                paths = _decode_list(fields["path"])
                names = _decode_list(fields["name"])
                out = []
                for src, new_name in zip(paths, names, strict=True):
                    if mock.fail_rename_to and new_name == mock.fail_rename_to:
                        self._json({"success": False, "error": {"code": 1200}})
                        return
                    if src not in fs:
                        self._json({"success": False, "error": {"code": 408}})
                        return
                    dst = src.rsplit("/", 1)[0].rstrip("/") + "/" + new_name
                    if dst in fs:
                        self._json({"success": False, "error": {"code": 1200}})
                        return
                    node = fs.pop(src)
                    node["real_path"] = _default_real(dst)
                    fs[dst] = node
                    out.append(_entry_row(dst))
                self._json({"success": True, "data": {"files": out}})
                return

            if api == FS_COPY_MOVE and method == "start":
                paths = _decode_list(fields["path"])
                dest_dir = _decode_str(fields["dest_folder_path"])
                remove_src = _decode_bool(fields["remove_src"])
                overwrite = _decode_bool(fields["overwrite"]) if "overwrite" in fields else False
                for src in paths:
                    if src not in fs:
                        self._json({"success": False, "error": {"code": 408}})
                        return
                    dst = dest_dir.rstrip("/") + "/" + src.rsplit("/", 1)[1]
                    if dst in fs and not overwrite:
                        self._json({"success": False, "error": {"code": 1003}})
                        return
                    node = dict(fs[src])
                    node["real_path"] = _default_real(dst)
                    fs[dst] = node
                    if remove_src:
                        fs.pop(src, None)
                tid = f"cm-{len(tasks) + 1}"
                tasks[tid] = True
                self._json({"success": True, "data": {"taskid": tid}})
                return

            if api == FS_COPY_MOVE and method == "status":
                self._json({"success": True, "data": {"finished": True, "progress": 1.0}})
                return

            if api == FS_DELETE and method == "start":
                paths = _decode_list(fields["path"])
                recursive = _decode_bool(fields["recursive"])
                for p in paths:
                    if p not in fs:
                        self._json({"success": False, "error": {"code": 408}})
                        return
                    children = [k for k in list(fs) if k.startswith(p + "/")]
                    if children and not recursive:
                        self._json({"success": False, "error": {"code": 900}})
                        return
                    fs.pop(p, None)
                    for child in children:
                        fs.pop(child, None)
                tid = f"del-{len(tasks) + 1}"
                tasks[tid] = True
                self._json({"success": True, "data": {"taskid": tid}})
                return

            if api == FS_DELETE and method == "status":
                self._json({"success": True, "data": {"finished": True, "progress": 1.0}})
                return

            if api == FS_DELETE and method == "delete":
                paths = _decode_list(fields["path"])
                for p in paths:
                    fs.pop(p, None)
                self._json({"success": True, "data": {}})
                return

            self._json({"success": False, "error": {"code": 103}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    mock.url = f"https://127.0.0.1:{port}"
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    monkeypatch.setattr(
        "synology_dsm.auth.credentials.read",
        lambda ref, kind: SecretStr(f"{SECRET}PASS") if kind == "password" else None,
    )

    def write_config(
        *,
        read_roots=None,
        write_roots=None,
        encoding_verified=False,
        endpoint=None,
        account="demo-role-files",
        pin_sha256=None,
        name="config.yaml",
    ) -> Path:
        cfg = root / name
        rr = read_roots if read_roots is not None else ["/demo-share", "/readonly"]
        wr = write_roots if write_roots is not None else ["/demo-share"]
        tls_cfg: dict = {"ca_file": str(ca)}
        if pin_sha256 is not None:
            tls_cfg["pin_sha256"] = pin_sha256
        cfg.write_text(
            json.dumps(
                {
                    "default_target": "nas",
                    "state_dir": str(state),
                    "targets": {
                        "nas": {
                            "endpoint": endpoint or mock.url,
                            "tls": tls_cfg,
                            "credentials": {
                                "files": {
                                    "source": "keyring",
                                    "ref": "nas_files",
                                    "account": account,
                                }
                            },
                            "file_policy": {
                                "read_roots": rr,
                                "write_roots": wr,
                                "fs_path_encoding_verified": encoding_verified,
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(cfg, 0o600)
        return cfg

    mock.write_config = write_config
    mock.config = write_config()
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()


def test_fail_closed_empty_write_roots_zero_logins(write_nas):
    cfg = write_nas.write_config(write_roots=[], name="readonly.yaml")
    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/newdir"}, config=cfg)
    assert not res.ok
    assert res.error.code == "POLICY_DENIED"
    assert res.error.reason == "outside_write_roots"
    assert write_nas.count[(AUTH, "login")] == 0


def test_policy_guards_admin_share_root_reserved_and_symlink_escape(write_nas):
    # Share root cannot be deleted or created.
    res = live_writes.run("dsm.file.delete", {"paths": ["/demo-share"]}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "POLICY_DENIED"
    assert res.error.reason == "share_root_protected"
    assert write_nas.count[(AUTH, "login")] == 0

    # Reserved segment blocked before login.
    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/#recycle/x"}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "POLICY_DENIED"
    assert write_nas.count[(AUTH, "login")] == 0

    # Symlink escape via real_path rejected on delete.
    res = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/escape.txt"]}, config=write_nas.config
    )
    assert not res.ok
    assert res.error.code == "POLICY_DENIED"
    assert res.error.reason == "symlink_escape"

    # Admin file account rejected by default (is_manager=True).
    write_nas.is_manager = True
    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/sub"}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "POLICY_DENIED"
    assert res.error.reason == "admin_file_account_forbidden"


def test_k10_multipath_encoding_gate(write_nas):
    write_nas.fs["/demo-share/a,b.txt"] = {
        "isdir": False,
        "data": b"x",
        "mtime": 1700000020,
        "real_path": "/volume1/demo-share/a,b.txt",
    }
    res = live_writes.run(
        "dsm.file.delete",
        {"paths": ["/demo-share/existing.txt", "/demo-share/a,b.txt"]},
        config=write_nas.config,
    )
    assert not res.ok
    assert res.error.code == "INVALID_ARGUMENT"
    assert res.error.reason == "encoding_unverified"
    assert write_nas.count[(AUTH, "login")] == 0

    verified_cfg = write_nas.write_config(encoding_verified=True, name="verified.yaml")
    res_ok = live_writes.run(
        "dsm.file.delete",
        {"paths": ["/demo-share/existing.txt", "/demo-share/a,b.txt"]},
        config=verified_cfg,
    )
    assert not res_ok.ok
    assert res_ok.error.code == "CONFIRMATION_REQUIRED"


def test_mkdir_lifecycle_and_conflicts(write_nas):
    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/a/b", "parents": False}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "NOT_FOUND"

    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/a/b", "parents": True}, config=write_nas.config)
    assert res.ok
    assert res.data.outcome == "created"
    assert res.data.entry.path == "/demo-share/a/b"

    # Existing dir + fail -> ALREADY_EXISTS
    res_fail = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/a/b"}, config=write_nas.config)
    assert not res_fail.ok
    assert res_fail.error.code == "ALREADY_EXISTS"

    # Existing dir + skip -> skipped
    res_skip = live_writes.run(
        "dsm.file.mkdir", {"path": "/demo-share/a/b", "conflict_policy": "skip"}, config=write_nas.config
    )
    assert res_skip.ok
    assert res_skip.data.outcome == "skipped"

    # Existing file -> CONFLICT
    res_file = live_writes.run(
        "dsm.file.mkdir", {"path": "/demo-share/existing.txt"}, config=write_nas.config
    )
    assert not res_file.ok
    assert res_file.error.code == "CONFLICT"


def test_upload_streaming_k1_md5_cleanup_and_bak_rollback(write_nas, tmp_path):
    # 1) Multi-chunk local_file streaming upload with exact Content-Length and file part LAST.
    payload = b"stream-chunk-" * (CHUNK_SIZE // 4)
    src_file = tmp_path / "big.bin"
    src_file.write_bytes(payload)
    res = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "big.bin",
            "source": {"kind": "inline", "encoding": "text", "content": ""},
            "conflict_policy": "fail",
            "verify": "md5",
        },
        config=write_nas.config,
        local_file=src_file,
    )
    assert res.ok
    assert res.data.outcome == "created"
    assert res.data.bytes == len(payload)
    assert res.data.md5_remote == hashlib.md5(payload, usedforsecurity=False).hexdigest()
    assert write_nas.fs["/demo-share/big.bin"]["data"] == payload
    # Verify K1: overwrite field OMITTED, file part LAST, uploaded to .dsmskill-*.part first.
    rec = write_nas.uploads[-1]
    assert "overwrite" not in rec["fields"]
    assert rec["order"][-1] == "file"
    assert rec["filename"].startswith(".dsmskill-") and rec["filename"].endswith(".part")
    assert not any(p.endswith(".part") for p in write_nas.fs)

    # 2) Existing + fail -> ALREADY_EXISTS, no upload sent.
    before = len(write_nas.uploads)
    res_fail = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "big.bin",
            "source": {"kind": "inline", "encoding": "text", "content": "x"},
            "conflict_policy": "fail",
        },
        config=write_nas.config,
    )
    assert not res_fail.ok
    assert res_fail.error.code == "ALREADY_EXISTS"
    assert len(write_nas.uploads) == before

    # 3) Existing + skip -> skipped, 0 bytes uploaded.
    res_skip = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "big.bin",
            "source": {"kind": "inline", "encoding": "text", "content": "x"},
            "conflict_policy": "skip",
        },
        config=write_nas.config,
    )
    assert res_skip.ok
    assert res_skip.data.outcome == "skipped"
    assert res_skip.data.bytes == 0
    assert len(write_nas.uploads) == before

    # 4) MD5 mismatch cleans up temp .part file and fails with INTEGRITY_ERROR.
    write_nas.corrupt_md5 = True
    res_bad = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "corrupt.txt",
            "source": {"kind": "inline", "encoding": "text", "content": "hello"},
            "verify": "md5",
        },
        config=write_nas.config,
    )
    write_nas.corrupt_md5 = False
    assert not res_bad.ok
    assert res_bad.error.code == "INTEGRITY_ERROR"
    assert res_bad.error.reason == "md5_mismatch"
    assert "/demo-share/corrupt.txt" not in write_nas.fs
    assert not any(p.endswith(".part") for p in write_nas.fs)

    # 5) Overwrite on existing file requires approval -> execute replaces & deletes .bak.
    secret_body = "upload-body-canary-98765"
    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {
                "kind": "inline",
                "encoding": "base64",
                "content": base64.b64encode(secret_body.encode()).decode(),
            },
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    assert not req.ok
    assert req.error.code == "CONFIRMATION_REQUIRED"
    action_id = req.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", action_id)
    done = live_writes.run("dsm.action.execute", {"action_id": action_id}, config=write_nas.config)
    assert done.ok
    assert done.data.outcome == "replaced"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == secret_body.encode()
    assert not any(p.endswith((".bak", ".part")) for p in write_nas.fs)

    # 6) Swap Rename failure rolls back .bak -> original file!
    req2 = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "text", "content": "new-version"},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    aid2 = req2.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid2)
    # Fail only the FIRST rename to "existing.txt" (temp -> existing), then allow rollback (.bak -> existing).
    rename_attempts = {"n": 0}
    orig_fail = write_nas.fail_rename_to

    # Inject single-shot failure by setting fail_rename_to and clearing it on first hit?
    # Simpler: test with a monkeypatch on WriteClient.post to fail only the swap Rename!
    orig_post = WriteClient.post

    def fail_swap(self, api, method, version, path, **kwargs):
        if api == FS_RENAME and method == "rename":
            fields = kwargs.get("fields", {})
            if fields.get("name") == '["existing.txt"]' and rename_attempts["n"] == 0:
                rename_attempts["n"] += 1
                raise Failure("DSM_ERROR", "simulated_swap_failure")
        return orig_post(self, api, method, version, path, **kwargs)

    try:
        WriteClient.post = fail_swap
        failed = live_writes.run("dsm.action.execute", {"action_id": aid2}, config=write_nas.config)
    finally:
        WriteClient.post = orig_post
        write_nas.fail_rename_to = orig_fail

    assert not failed.ok
    assert rename_attempts["n"] == 1
    # Original content restored from .bak and temp .part cleaned up!
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == secret_body.encode()
    assert not any(p.endswith((".bak", ".part")) for p in write_nas.fs)


def test_copy_and_move_semantics_and_k1_overwrite_omission(write_nas):
    # Copy from read_roots into write_roots is allowed.
    res = live_writes.run(
        "dsm.file.copy",
        {"source": "/readonly/src.txt", "destination": "/demo-share/copied.txt"},
        config=write_nas.config,
    )
    assert res.ok
    assert res.data.outcome == "created"
    assert write_nas.fs["/demo-share/copied.txt"]["data"] == b"from-readonly-share"
    # K1: CopyMove.start MUST omit overwrite on conflict_policy=fail.
    cm_calls = [f for api, m, f, _ in write_nas.calls if api == FS_COPY_MOVE and m == "start"]
    assert cm_calls and "overwrite" not in cm_calls[-1]

    # Move from read_roots (not in write_roots) is denied before login.
    logins = write_nas.count[(AUTH, "login")]
    denied = live_writes.run(
        "dsm.file.move",
        {"source": "/readonly/src.txt", "destination": "/demo-share/moved.txt"},
        config=write_nas.config,
    )
    assert not denied.ok
    assert denied.error.code == "POLICY_DENIED"
    assert write_nas.count[(AUTH, "login")] == logins

    # Same-parent move uses Rename directly.
    rename_before = write_nas.count[(FS_RENAME, "rename")]
    cm_before = write_nas.count[(FS_COPY_MOVE, "start")]
    renamed = live_writes.run(
        "dsm.file.move",
        {"source": "/demo-share/copied.txt", "destination": "/demo-share/renamed.txt"},
        config=write_nas.config,
    )
    assert renamed.ok
    assert write_nas.count[(FS_RENAME, "rename")] == rename_before + 1
    assert write_nas.count[(FS_COPY_MOVE, "start")] == cm_before

    # Skip on existing destination.
    skipped = live_writes.run(
        "dsm.file.move",
        {
            "source": "/demo-share/renamed.txt",
            "destination": "/demo-share/existing.txt",
            "conflict_policy": "skip",
        },
        config=write_nas.config,
    )
    assert skipped.ok
    assert skipped.data.outcome == "skipped"

    # Same-parent move with overwrite requires confirmation, then swaps via .bak.
    req = live_writes.run(
        "dsm.file.move",
        {
            "source": "/demo-share/renamed.txt",
            "destination": "/demo-share/existing.txt",
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    assert not req.ok
    assert req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid)
    done = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert done.ok
    assert done.data.outcome == "replaced"
    assert "/demo-share/renamed.txt" not in write_nas.fs
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == b"from-readonly-share"


def test_delete_confirmation_k15_replay_expiry_drift_and_policy_change(write_nas):
    # 1) Delete always requires confirmation.
    req = live_writes.run(
        "dsm.file.delete",
        {"paths": ["/demo-share/existing.txt"], "recursive": False},
        config=write_nas.config,
    )
    assert not req.ok
    assert req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]

    # Executing before approval fails with not_approved.
    unapproved = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not unapproved.ok
    assert unapproved.error.code == "CONFIRMATION_INVALID"
    assert unapproved.error.reason == "not_approved"

    # Approve and execute.
    live_writes.manage_actions(write_nas.config, "approve", aid)
    done = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert done.ok
    assert done.data.deleted == ["/demo-share/existing.txt"]
    assert "/demo-share/existing.txt" not in write_nas.fs

    # K15: Delete.start MUST explicitly send recursive=false!
    del_calls = [f for api, m, f, _ in write_nas.calls if api == FS_DELETE and m == "start"]
    assert del_calls and del_calls[-1].get("recursive") == "false"

    # Replay fails with already_used.
    replay = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not replay.ok
    assert replay.error.code == "CONFIRMATION_INVALID"
    assert replay.error.reason == "already_used"

    # 2) Fingerprint drift between prepare and execute -> resource_changed.
    write_nas.fs["/demo-share/drift.txt"] = {
        "isdir": False,
        "data": b"v1",
        "mtime": 1700000050,
        "real_path": "/volume1/demo-share/drift.txt",
    }
    req_d = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/drift.txt"]}, config=write_nas.config
    )
    aid_d = req_d.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_d)
    write_nas.fs["/demo-share/drift.txt"]["mtime"] = 1700009999
    drift = live_writes.run("dsm.action.execute", {"action_id": aid_d}, config=write_nas.config)
    assert not drift.ok
    assert drift.error.code == "CONFIRMATION_INVALID"
    assert drift.error.reason == "resource_changed"
    assert "/demo-share/drift.txt" in write_nas.fs

    # 3) Policy change (write_roots edited) invalidates approved action.
    req_p = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/drift.txt"]}, config=write_nas.config
    )
    aid_p = req_p.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_p)
    changed_cfg = write_nas.write_config(
        write_roots=["/demo-share", "/readonly"], name="changed.yaml"
    )
    pol_err = live_writes.run("dsm.action.execute", {"action_id": aid_p}, config=changed_cfg)
    assert not pol_err.ok
    assert pol_err.error.code == "CONFIRMATION_INVALID"
    assert pol_err.error.reason == "policy_changed"

    # 4) Expiry rejects claim.
    future = datetime.now(UTC) + timedelta(seconds=live_approvals.APPROVAL_TTL_S + 10)
    with pytest.raises(Failure) as exc:
        live_approvals.claim(
            write_nas.state,
            aid_p,
            principal="cli:test",
            policy_hashes={},
            now=future,
        )
    assert exc.value.error.reason == "expired"

    # 5) Rejecting a pending action cancels it and blocks execution.
    req_r = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/drift.txt"]}, config=write_nas.config
    )
    aid_r = req_r.error.details["action"]["action_id"]
    cancelled = live_writes.manage_actions(write_nas.config, "reject", aid_r)
    assert cancelled["state"] == "cancelled"
    exec_cancelled = live_writes.run(
        "dsm.action.execute", {"action_id": aid_r}, config=write_nas.config
    )
    assert not exec_cancelled.ok
    assert exec_cancelled.error.code == "CONFIRMATION_INVALID"
    assert exec_cancelled.error.reason == "already_used"


def test_local_file_source_change_invalidates_overwrite_approval(write_nas, tmp_path):
    src = tmp_path / "mutable.txt"
    src.write_bytes(b"version-1")
    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "text", "content": ""},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
        local_file=src,
    )
    assert not req.ok
    assert req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid)
    src.write_bytes(b"version-2-tampered")
    res = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "CONFIRMATION_INVALID"
    assert res.error.reason == "source_changed"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == b"original-content"


def test_audit_fail_closed_blocks_all_mutations(write_nas, monkeypatch):
    # Tamper with audit chain so audit.event sets audit.failed = True.
    audit = Audit(write_nas.state, "nas", "seed")
    audit.event("seed.ok", "OK", "files")
    log_file = next((write_nas.state / "audit").glob("audit-*.jsonl"))
    log_file.write_text('{"seq":1,"prev_hash":"bad","hash":"bad"}\n', encoding="utf-8")

    before_writes = write_nas.count[(FS_CREATE_FOLDER, "create")]
    res = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/blocked"}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "INTERNAL_ERROR"
    assert res.error.reason == "audit_unavailable"
    assert write_nas.count[(FS_CREATE_FOLDER, "create")] == before_writes
    assert "/demo-share/blocked" not in write_nas.fs


def test_readonly_firewall_and_no_live_writes_in_mcp_catalog(write_nas):
    settings = Settings.load(write_nas.config)
    conn = settings.targets["nas"]
    # Plain Client still forbids every write/delete API.
    ro = Client(conn)
    with pytest.raises(Failure) as exc:
        ro.post(FS_DELETE, "start", 2, "entry.cgi", fields={})
    assert exc.value.error.code == "POLICY_DENIED"

    # Session.mutate refuses a plain read-only Client.
    audit = Audit(write_nas.state, "nas", "fw")
    sess = Session(ro, conn, "nas", "files", write_nas.state, audit)
    inv = WriteClient(conn).write_inventory()
    with pytest.raises(Failure) as exc2:
        sess.mutate(inv.apis[AUTH], inv.apis[FS_CREATE_FOLDER], "create", params={})
    assert exc2.value.error.code == "POLICY_DENIED"

    # WriteClient rejects arbitrary unapproved APIs (e.g., System.shutdown).
    wc = WriteClient(conn)
    with pytest.raises(Failure) as exc3:
        wc.post("SYNO.Core.System", "shutdown", 1, "entry.cgi", fields={})
    assert exc3.value.error.code == "POLICY_DENIED"

    # Live MCP/HTTP catalog remains strictly read-only!
    cat = live_reads.live_catalog(write_nas.config)
    assert "dsm.file.mkdir" not in cat
    assert "dsm.file.upload" not in cat
    assert "dsm.file.delete" not in cat
    assert "dsm.action.execute" not in cat

    # Capabilities report reflects write_roots when configured.
    cap = capabilities({"target": "nas", "refresh": True}, config=write_nas.config)
    assert cap.ok
    assert cap.data.policy.write_roots == ["/demo-share"]
    assert "WRITE" in cap.data.policy.enabled_classes


def test_timeout_never_retries_mutate_or_upload(write_nas, monkeypatch):
    # Force short timeout and make mock stall on CreateFolder.create & Upload.upload.
    settings = Settings.load(write_nas.config)
    conn = settings.targets["nas"]
    wc = WriteClient(conn)
    inv = wc.write_inventory()
    audit = Audit(write_nas.state, "nas", "tmo")
    sess = Session(wc, conn, "nas", "files", write_nas.state, audit)

    write_nas.timeout_api = (FS_CREATE_FOLDER, "create")
    before = write_nas.count[(FS_CREATE_FOLDER, "create")]
    with pytest.raises(Failure) as exc:
        sess.mutate(
            inv.apis[AUTH],
            inv.apis[FS_CREATE_FOLDER],
            "create",
            params={"folder_path": ["/demo-share"], "name": ["slow"]},
            timeout=0.1,
        )
    assert exc.value.error.code == "TIMEOUT"
    assert exc.value.error.reason == "outcome_unknown"
    assert write_nas.count[(FS_CREATE_FOLDER, "create")] == before + 1

    write_nas.timeout_api = (FS_UPLOAD, "upload")
    before_up = write_nas.count[(FS_UPLOAD, "upload")]
    with pytest.raises(Failure) as exc2:
        sess.upload(
            inv.apis[AUTH],
            inv.apis[FS_UPLOAD],
            params={"path": "/demo-share"},
            filename="slow.part",
            size=4,
            chunks=[b"data"],
            timeout=0.1,
        )
    assert exc2.value.error.code == "TIMEOUT"
    assert exc2.value.error.reason == "outcome_unknown"
    assert write_nas.count[(FS_UPLOAD, "upload")] == before_up + 1
    write_nas.timeout_api = None
    sess.close()


def test_cli_live_write_flow_and_secret_canary(write_nas, tmp_path):
    runner = CliRunner()
    res = runner.invoke(
        cli_app, ["file", "mkdir", "/demo-share/cli_dir", "--config", str(write_nas.config)]
    )
    assert res.exit_code == 0, res.output
    body = json.loads(res.output)
    assert body["ok"] is True
    assert body["data"]["entry"]["path"] == "/demo-share/cli_dir"

    local_src = tmp_path / "cli.txt"
    local_src.write_bytes(b"cli-stream-canary-body")
    res_up = runner.invoke(
        cli_app,
        [
            "file",
            "upload",
            "/demo-share/cli_dir",
            "cli.txt",
            "--local-file",
            str(local_src),
            "--config",
            str(write_nas.config),
        ],
    )
    assert res_up.exit_code == 0, res_up.output
    assert write_nas.fs["/demo-share/cli_dir/cli.txt"]["data"] == b"cli-stream-canary-body"

    # Delete returns CONFIRMATION_REQUIRED (exit 1) and creates a pending action.
    res_del = runner.invoke(
        cli_app,
        ["file", "delete", "/demo-share/cli_dir/cli.txt", "--config", str(write_nas.config)],
    )
    assert res_del.exit_code == 1
    aid = json.loads(res_del.output)["error"]["details"]["action"]["action_id"]

    # Non-TTY approve is rejected!
    res_approve = runner.invoke(
        cli_app, ["actions", "approve", aid, "--config", str(write_nas.config)]
    )
    assert res_approve.exit_code != 0

    # List & show work over CLI.
    res_list = runner.invoke(cli_app, ["actions", "list", "--config", str(write_nas.config)])
    assert res_list.exit_code == 0
    assert any(a["action_id"] == aid for a in json.loads(res_list.output)["actions"])

    # Secret canary: no password, SID, SynoToken, or file payload anywhere in audit logs.
    audit_text = "".join(
        p.read_text(encoding="utf-8") for p in (write_nas.state / "audit").glob("audit-*.jsonl")
    )
    assert SECRET not in audit_text
    assert "cli-stream-canary-body" not in audit_text
    assert Audit(write_nas.state, "", "").verify() > 0


def test_p3d_device_identity_and_endpoint_tls_account_binding(write_nas):
    from synology_dsm.discovery.identity import reset_identity

    # 1) Changing endpoint, TLS pin, or files account invalidates approved action (policy_changed).
    req = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/existing.txt"]}, config=write_nas.config
    )
    aid = req.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid)

    alt_endpoint = write_nas.write_config(
        endpoint=write_nas.url.replace("127.0.0.1", "localhost"), name="alt_ep.yaml"
    )
    res_ep = live_writes.run("dsm.action.execute", {"action_id": aid}, config=alt_endpoint)
    assert not res_ep.ok and res_ep.error.reason == "policy_changed"

    alt_account = write_nas.write_config(account="demo-role-other", name="alt_acc.yaml")
    res_acc = live_writes.run("dsm.action.execute", {"action_id": aid}, config=alt_account)
    assert not res_acc.ok and res_acc.error.reason == "policy_changed"

    alt_pin = write_nas.write_config(
        pin_sha256=[base64.b64encode(b"0" * 32).decode()], name="alt_pin.yaml"
    )
    res_pin = live_writes.run("dsm.action.execute", {"action_id": aid}, config=alt_pin)
    assert not res_pin.ok and res_pin.error.reason == "policy_changed"

    # 2) Changing live File Station hostname between prepare and execute triggers target_identity_changed!
    write_nas.hostname = "nas-impostor"
    before_del = write_nas.count[(FS_DELETE, "start")]
    res_id = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not res_id.ok
    assert res_id.error.code == "TLS_ERROR"
    assert res_id.error.reason == "target_identity_changed"
    assert write_nas.count[(FS_DELETE, "start")] == before_del

    # 3) Direct write (mkdir) also refuses when write-path device identity changed!
    res_mk = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/impostor"}, config=write_nas.config)
    assert not res_mk.ok
    assert res_mk.error.code == "TLS_ERROR"
    assert res_mk.error.reason == "target_identity_changed"

    # Resetting identity clears the pin and allows fresh pinning on the new host.
    assert reset_identity(write_nas.state, "nas") is True
    write_nas.hostname = "nas-alpha"
    res_ok = live_writes.run("dsm.file.mkdir", {"path": "/demo-share/retrusted"}, config=write_nas.config)
    assert res_ok.ok


def test_p3d_no_plaintext_in_sqlite_and_ephemeral_blob_scrubbing(write_nas):
    canary = "INLINE-SQLITE-CANARY-DO-NOT-PERSIST-998877"
    canary_b64 = base64.b64encode(canary.encode()).decode()
    db_path = write_nas.state / "live-actions" / "actions.sqlite3"
    blobs_dir = write_nas.state / "live-actions" / "blobs"

    # 1) Pending inline overwrite stages bytes in 0600 blob and NEVER writes plaintext to SQLite.
    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "base64", "content": canary_b64},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    assert not req.ok and req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]
    blob = blobs_dir / f"{aid}.bin"
    assert blob.is_file()
    if os.name == "nt":
        from synology_dsm.windows import check_acl

        check_acl(blob)
    else:
        assert (blob.stat().st_mode & 0o777) == 0o600
    # P3E: staged blob on disk MUST be encrypted ciphertext (AES-256-GCM), never plaintext!
    blob_bytes = blob.read_bytes()
    assert blob_bytes.startswith(b"DSM1")
    assert canary.encode() not in blob_bytes
    assert canary_b64.encode() not in blob_bytes

    db_bytes = db_path.read_bytes()
    assert canary.encode() not in db_bytes
    assert canary_b64.encode() not in db_bytes

    # 2) Execute consumes blob, uploads exact payload, and immediately deletes blob + scrubs SQLite.
    live_writes.manage_actions(write_nas.config, "approve", aid)
    done = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert done.ok and done.data.outcome == "replaced"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == canary.encode()
    assert not blob.exists()
    db_bytes_after = db_path.read_bytes()
    assert canary.encode() not in db_bytes_after
    assert canary_b64.encode() not in db_bytes_after

    # 3) Rejecting a pending upload immediately scrubs and deletes its staged blob.
    req2 = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "text", "content": "REJECT-BLOB-CANARY"},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    aid2 = req2.error.details["action"]["action_id"]
    blob2 = blobs_dir / f"{aid2}.bin"
    assert blob2.is_file()
    live_writes.manage_actions(write_nas.config, "reject", aid2)
    assert not blob2.exists()

    # 4) Tampering with staged blob before execute fails with source_changed and scrubs blob.
    req3 = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "text", "content": "TAMPER-TEST"},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    aid3 = req3.error.details["action"]["action_id"]
    blob3 = blobs_dir / f"{aid3}.bin"
    live_writes.manage_actions(write_nas.config, "approve", aid3)
    blob3.write_bytes(b"TAMPER-XXXX")
    res_tamper = live_writes.run("dsm.action.execute", {"action_id": aid3}, config=write_nas.config)
    assert not res_tamper.ok
    assert res_tamper.error.code == "CONFIRMATION_INVALID"
    assert res_tamper.error.reason == "source_changed"
    assert not blob3.exists()


def test_p3d_overwrite_verifies_source_change_and_target_disappearance(write_nas):
    # 1) Copy overwrite: modifying SOURCE between prepare and execute -> resource_changed!
    req_cp = live_writes.run(
        "dsm.file.copy",
        {
            "source": "/readonly/src.txt",
            "destination": "/demo-share/existing.txt",
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    assert not req_cp.ok and req_cp.error.code == "CONFIRMATION_REQUIRED"
    aid_cp = req_cp.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_cp)
    write_nas.fs["/readonly/src.txt"]["data"] = b"source-mutated-after-approval"
    write_nas.fs["/readonly/src.txt"]["mtime"] = 1700099999
    res_cp = live_writes.run("dsm.action.execute", {"action_id": aid_cp}, config=write_nas.config)
    assert not res_cp.ok
    assert res_cp.error.code == "CONFIRMATION_INVALID"
    assert res_cp.error.reason == "resource_changed"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == b"original-content"

    # 2) Move overwrite: DESTINATION disappears between prepare and execute -> resource_changed!
    write_nas.fs["/demo-share/src_mv.txt"] = {
        "isdir": False,
        "data": b"mv-src",
        "mtime": 1700000080,
        "real_path": "/volume1/demo-share/src_mv.txt",
    }
    req_mv = live_writes.run(
        "dsm.file.move",
        {
            "source": "/demo-share/src_mv.txt",
            "destination": "/demo-share/existing.txt",
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    aid_mv = req_mv.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_mv)
    write_nas.fs.pop("/demo-share/existing.txt")
    res_mv = live_writes.run("dsm.action.execute", {"action_id": aid_mv}, config=write_nas.config)
    assert not res_mv.ok
    assert res_mv.error.code == "CONFIRMATION_INVALID"
    assert res_mv.error.reason == "resource_changed"
    assert "/demo-share/src_mv.txt" in write_nas.fs
    assert "/demo-share/existing.txt" not in write_nas.fs

    # 3) Upload overwrite: DESTINATION disappears between prepare and execute -> resource_changed!
    write_nas.fs["/demo-share/vanish.txt"] = {
        "isdir": False,
        "data": b"old",
        "mtime": 1700000090,
        "real_path": "/volume1/demo-share/vanish.txt",
    }
    req_up = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "vanish.txt",
            "source": {"kind": "inline", "encoding": "text", "content": "new"},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
    )
    aid_up = req_up.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_up)
    write_nas.fs.pop("/demo-share/vanish.txt")
    res_up = live_writes.run("dsm.action.execute", {"action_id": aid_up}, config=write_nas.config)
    assert not res_up.ok
    assert res_up.error.code == "CONFIRMATION_INVALID"
    assert res_up.error.reason == "resource_changed"
    assert "/demo-share/vanish.txt" not in write_nas.fs

    # 4) Delete: target disappears between prepare and execute -> resource_changed!
    req_del = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/src_mv.txt"]}, config=write_nas.config
    )
    aid_del = req_del.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid_del)
    write_nas.fs.pop("/demo-share/src_mv.txt")
    res_del = live_writes.run("dsm.action.execute", {"action_id": aid_del}, config=write_nas.config)
    assert not res_del.ok
    assert res_del.error.code == "CONFIRMATION_INVALID"
    assert res_del.error.reason == "resource_changed"


def test_p3e_local_file_same_size_and_preserved_mtime_caught_by_sha256(write_nas, tmp_path):
    src = tmp_path / "stealth.bin"
    src.write_bytes(b"AAAAAAAA12345678")
    fixed_ns = 1_700_000_000_000_000_000
    os.utime(src, ns=(fixed_ns, fixed_ns))
    st0 = src.stat()

    req = live_writes.run(
        "dsm.file.upload",
        {
            "dest_dir": "/demo-share",
            "name": "existing.txt",
            "source": {"kind": "inline", "encoding": "text", "content": ""},
            "conflict_policy": "overwrite",
        },
        config=write_nas.config,
        local_file=src,
    )
    assert not req.ok and req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]
    live_writes.manage_actions(write_nas.config, "approve", aid)

    # Tamper content with IDENTICAL byte length AND restore the exact original mtime_ns!
    src.write_bytes(b"BBBBBBBB12345678")
    os.utime(src, ns=(st0.st_atime_ns, st0.st_mtime_ns))
    st1 = src.stat()
    assert st1.st_size == st0.st_size and st1.st_mtime_ns == st0.st_mtime_ns

    res = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not res.ok
    assert res.error.code == "CONFIRMATION_INVALID"
    assert res.error.reason == "source_changed"
    assert write_nas.fs["/demo-share/existing.txt"]["data"] == b"original-content"


def test_p3e_crash_orphan_abandoned_executing_and_concurrent_staging_purge(write_nas):
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    state = write_nas.state
    blobs_dir = private_dir(private_dir(state / "live-actions") / "blobs")

    # 1) Orphan blob left behind by an abnormal crash before DB commit is reclaimed on next access.
    orphan = blobs_dir / "ORPHANCRASHACTION0000000000.bin"
    orphan.write_bytes(b"DSM1-orphaned-ciphertext")
    live_approvals.list_actions(state)
    assert not orphan.exists()

    # 2) Abandoned 'executing' action past expiry (simulated SIGKILL mid-execute) is reclaimed.
    prep = live_approvals.prepare(
        state,
        target="nas",
        tool="dsm.file.upload",
        principal="cli:test",
        params={"query": {"dest_dir": "/demo-share", "name": "x", "source": {"kind": "inline", "encoding": "text", "content": ""}}},
        policy_hash="p",
        fingerprint={},
        summary="crash test",
        impact={},
        inline_payload=b"ABANDONED-SECRET-BYTES",
    )
    aid = prep["action_id"]
    blob = blobs_dir / f"{aid}.bin"
    assert blob.is_file()
    live_approvals.decide(state, aid, "approve")
    live_approvals.claim(state, aid, principal="cli:test", policy_hashes={"nas": "p"})
    # Simulate process crash: never call finish(); advance clock past TTL.
    future = datetime.now(UTC) + timedelta(seconds=live_approvals.APPROVAL_TTL_S + 5)
    live_approvals.list_actions(state, now=future)
    assert not blob.exists()
    conn = sqlite3.connect(state / "live-actions" / "actions.sqlite3")
    row = conn.execute("SELECT state, params_json, blob_key FROM live_actions WHERE id=?", (aid,)).fetchone()
    conn.close()
    assert row == ("failed", "{}", None)

    # 3) Concurrency test: parallel prepare() staging encrypted blobs while readers sweep purge.
    n_workers = 12
    barrier = Barrier(n_workers * 2)

    def stage_worker(idx: int):
        payload = f"concurrent-payload-{idx:03d}".encode()
        barrier.wait()
        rec = live_approvals.prepare(
            state,
            target="nas",
            tool="dsm.file.upload",
            principal="cli:test",
            params={"query": {"dest_dir": "/demo-share", "name": f"f{idx}.txt", "source": {"kind": "inline", "encoding": "text", "content": ""}}},
            policy_hash="p",
            fingerprint={},
            summary=f"concurrent {idx}",
            impact={},
            inline_payload=payload,
        )
        return rec["action_id"], payload

    def purge_worker(_idx: int):
        barrier.wait()
        for _ in range(5):
            live_approvals.list_actions(state)

    with ThreadPoolExecutor(max_workers=n_workers * 2) as pool:
        stage_futs = [pool.submit(stage_worker, i) for i in range(n_workers)]
        purge_futs = [pool.submit(purge_worker, i) for i in range(n_workers)]
        for f in purge_futs:
            f.result()
        staged = [f.result() for f in stage_futs]

    # Every single concurrently staged blob survived purge, decrypts cleanly, and scrubs on finish.
    for aid_i, expected_payload in staged:
        live_approvals.decide(state, aid_i, "approve")
        claimed = live_approvals.claim(state, aid_i, principal="cli:test", policy_hashes={"nas": "p"})
        meta = claimed["params"]["inline_blob"]
        got = live_approvals.read_blob(
            state,
            aid_i,
            target="nas",
            tool="dsm.file.upload",
            blob_key=claimed["blob_key"],
            expected_sha256=meta["sha256"],
            expected_bytes=meta["bytes"],
        )
        assert got == expected_payload
        live_approvals.finish(state, aid_i, "executed")
        assert not (blobs_dir / f"{aid_i}.bin").exists()
    assert list(blobs_dir.glob("*.bin")) == []


def test_p4b_cli_approval_audit_fault_rollback_and_concurrent_approve_claim(write_nas, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    req = live_writes.run(
        "dsm.file.delete", {"paths": ["/demo-share/existing.txt"]}, config=write_nas.config
    )
    assert not req.ok and req.error.code == "CONFIRMATION_REQUIRED"
    aid = req.error.details["action"]["action_id"]

    # 1) Fault-inject final "OK" audit failure on CLI manage_actions("approve"):
    #    ATTEMPT succeeds, OK fails -> DB rolls back to pending -> execute MUST fail!
    orig_event = Audit.event
    fail_ok = True

    def fail_final_ok(self, event: str, outcome: str, profile: str | None = None):
        if fail_ok and event == "action.approve" and outcome == "OK":
            self.failed = True
            return
        orig_event(self, event, outcome, profile)

    monkeypatch.setattr(Audit, "event", fail_final_ok)
    with pytest.raises(Failure) as exc:
        live_writes.manage_actions(write_nas.config, "approve", aid)
    assert exc.value.error.reason == "audit_unavailable"
    assert live_approvals.show(write_nas.state, aid)["state"] == "pending"

    # Once audit recovers, the failed approval is still NOT executable.
    fail_ok = False
    before_del = write_nas.count[(FS_DELETE, "start")]
    denied = live_writes.run("dsm.action.execute", {"action_id": aid}, config=write_nas.config)
    assert not denied.ok
    assert denied.error.code == "CONFIRMATION_INVALID"
    assert denied.error.reason == "not_approved"
    assert write_nas.count[(FS_DELETE, "start")] == before_del

    # 2) Concurrent stampede: 4 approve workers + 4 claim workers synchronized at a Barrier.
    policy_hash = live_approvals.policy_digest(
        Settings.load(write_nas.config).targets["nas"], state=write_nas.state, target="nas"
    )
    barrier = Barrier(8)

    def approve_worker():
        barrier.wait()
        try:
            live_writes.manage_actions(write_nas.config, "approve", aid)
            return "approved"
        except Failure as err:
            return err.error.reason

    def claim_worker():
        barrier.wait()
        try:
            live_approvals.claim(
                write_nas.state,
                aid,
                principal=live_writes.Caller.cli().principal,
                policy_hashes={"nas": policy_hash},
            )
            # If claim succeeded, the approval "OK" audit record MUST already be durable on disk!
            recent = Audit(write_nas.state, "nas", "").recent()["events"]
            assert any(e["event"] == "action.approve" and e["outcome"] == "OK" for e in recent)
            return "claimed"
        except Failure as err:
            return err.error.reason

    with ThreadPoolExecutor(max_workers=8) as pool:
        app_futs = [pool.submit(approve_worker) for _ in range(4)]
        clm_futs = [pool.submit(claim_worker) for _ in range(4)]
        app_results = [f.result() for f in app_futs]
        clm_results = [f.result() for f in clm_futs]

    assert app_results.count("approved") == 1
    assert clm_results.count("claimed") <= 1
    assert Audit(write_nas.state, "", "").verify() > 0
