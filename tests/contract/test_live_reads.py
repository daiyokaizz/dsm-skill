"""Loopback-HTTPS contract tests for Tier A live read-only File Station and VMM adapters."""

import base64
import hashlib
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
from typer.testing import CliRunner

from synology_dsm.audit import Audit
from synology_dsm.config import Settings
from synology_dsm.core import live_reads
from synology_dsm.sources.webapi.client import (
    AUTH,
    FILES,
    FS_DIRSIZE,
    FS_DOWNLOAD,
    FS_INFO,
    FS_MD5,
    FS_SEARCH,
    GUESTS,
    INFO,
    Client,
)
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app
from tests.contract.test_readonly import SECRET, certificate

LIVE_INVENTORY = {
    AUTH: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 7},
    FS_INFO: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FILES: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_MD5: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_DIRSIZE: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_SEARCH: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    FS_DOWNLOAD: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2, "requestFormat": "JSON"},
    GUESTS: {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1, "requestFormat": "JSON"},
}


def _split_escaped(value: str) -> list[str]:
    items, cur, i = [], "", 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value):
            cur += value[i + 1]
            i += 2
            continue
        if value[i] == ",":
            items.append(cur)
            cur = ""
        else:
            cur += value[i]
        i += 1
    items.append(cur)
    return items


def _decode(raw: str, is_json: bool):
    if is_json:
        return json.loads(raw)
    return raw


@pytest.fixture
def live_nas(tmp_path, monkeypatch):
    root = private_dir(tmp_path / "private")
    ctx, ca, _ = certificate(root, "ok")
    payload = b"hello from live nas\n" + (b"0123456789abcdef" * 8192)
    text_body = b"line1\nline2\n"
    mock = SimpleNamespace(
        calls=[],
        count=Counter(),
        inventory={k: dict(v) for k, v in LIVE_INVENTORY.items()},
        is_manager=False,
        shares=[
            {
                "name": "demo-share",
                "path": "/demo-share",
                "isdir": True,
                "additional": {
                    "real_path": "/volume1/demo-share",
                    "perm": {"share_right": "RO", "acl": {"read": True, "write": False}},
                    "time": {"mtime": 1760000000},
                },
            },
            {
                "name": "secret",
                "path": "/secret",
                "isdir": True,
                "additional": {"real_path": "/volume1/secret"},
            },
        ],
        files={
            "/demo-share/note.txt": {
                "path": "/demo-share/note.txt",
                "name": "note.txt",
                "isdir": False,
                "body": text_body,
                "additional": {
                    "real_path": "/volume1/demo-share/note.txt",
                    "size": len(text_body),
                    "time": {"mtime": 1760000100},
                    "owner": {"user": "files", "group": "users", "uid": 1026, "gid": 100},
                    "perm": {
                        "posix": 644,
                        "is_acl_mode": True,
                        "acl": {"read": True, "write": False, "del": False, "append": False, "exec": False},
                    },
                },
            },
            "/demo-share/a,b.txt": {
                "path": "/demo-share/a,b.txt",
                "name": "a,b.txt",
                "isdir": False,
                "body": b"comma-file",
                "additional": {
                    "real_path": "/volume1/demo-share/a,b.txt",
                    "size": 10,
                    "time": {"mtime": 1760000200},
                },
            },
            "/demo-share/big.bin": {
                "path": "/demo-share/big.bin",
                "name": "big.bin",
                "isdir": False,
                "body": payload,
                "additional": {
                    "real_path": "/volume1/demo-share/big.bin",
                    "size": len(payload),
                    "time": {"mtime": 1760000300},
                },
            },
            "/demo-share/sub": {
                "path": "/demo-share/sub",
                "name": "sub",
                "isdir": True,
                "additional": {
                    "real_path": "/volume1/demo-share/sub",
                    "time": {"mtime": 1760000400},
                },
            },
            "/demo-share/#recycle": {
                "path": "/demo-share/#recycle",
                "name": "#recycle",
                "isdir": True,
                "additional": {"real_path": "/volume1/demo-share/#recycle"},
            },
        },
        md5_override={},
        download_error=None,
        truncate_download=False,
        omit_size=False,
        search_fail_on_list=False,
        search_extra_rows=[],
        vmm_error=None,
        guests=[
            {
                "guest_id": "vm-01",
                "guest_name": "app-vm",
                "description": "Linux VM",
                "status": "running",
                "autorun": 2,
                "vcpu_num": 4,
                "vram_size": 4096,
                "host_id": "h-1",
                "host_name": "nas-host",
                "storage_id": "s-1",
                "storage_name": "pool1",
                "vdisks": [{"vdisk_id": "d-1", "vdisk_size": 32768, "controller": 1}],
                "vnics": [
                    {
                        "vnic_id": "n-1",
                        "mac": "02:00:00:00:00:01",
                        "model": 1,
                        "network_id": "net-1",
                        "network_name": "default",
                    }
                ],
            },
            {
                "guest_id": "vm-02",
                "guest_name": "mystery",
                "status": "future_state",
                "autorun": 99,
                "vcpu_num": 2,
                "vram_size": 2048,
            },
        ],
        path=root / "config.yaml",
        state=root / "state",
        md5_tasks={},
        search_tasks={},
        dirsize_tasks={},
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            fields = {
                k: v[0]
                for k, v in parse_qs(
                    self.rfile.read(int(self.headers["Content-Length"])).decode()
                ).items()
            }
            api, method = fields["api"], fields["method"]
            mock.count[(api, method)] += 1
            mock.count[method] += 1
            mock.calls.append((self.path, fields, self.headers))
            is_json = mock.inventory.get(api, {}).get("requestFormat") == "JSON"

            if api == INFO and method == "query":
                self._json({"success": True, "data": mock.inventory})
                return
            if api == AUTH and method == "login":
                self._json(
                    {
                        "success": True,
                        "data": {"sid": SECRET + "SID", "synotoken": SECRET + "Token"},
                    }
                )
                return
            if api == AUTH and method == "logout":
                self._json({"success": True, "data": {}})
                return

            # Require valid session carriage on all authenticated calls.
            cookie = self.headers.get("Cookie", "")
            token = self.headers.get("X-SYNO-TOKEN")
            if cookie != "id=" + SECRET + "SID" or token != SECRET + "Token":
                self._json({"success": False, "error": {"code": 119}})
                return

            if api == FS_INFO and method == "get":
                self._json({"success": True, "data": {"is_manager": mock.is_manager}})
                return
            if api == FILES and method == "list_share":
                self._json({"success": True, "data": {"shares": mock.shares, "total": len(mock.shares)}})
                return
            if api == FILES and method == "list":
                folder = _decode(fields["folder_path"], is_json)
                rows = [
                    {k: v for k, v in row.items() if k != "body"}
                    for p, row in mock.files.items()
                    if p.startswith(folder + "/") and "/" not in p[len(folder) + 1 :]
                ]
                self._json({"success": True, "data": {"files": rows, "total": len(rows), "offset": 0}})
                return
            if api == FILES and method == "getinfo":
                raw = fields["path"]
                paths = json.loads(raw) if is_json else _split_escaped(raw)
                share_map = {s["path"]: s for s in mock.shares}
                rows = []
                for p in paths:
                    row = mock.files.get(p) or share_map.get(p)
                    if not row:
                        rows.append({"path": p, "code": 408})
                    else:
                        item = {k: v for k, v in row.items() if k != "body"}
                        if mock.omit_size and "additional" in item:
                            item["additional"] = {
                                k: v for k, v in item["additional"].items() if k != "size"
                            }
                        rows.append(item)
                self._json({"success": True, "data": {"files": rows}})
                return
            if api == FS_MD5 and method == "start":
                fp = _decode(fields["file_path"], is_json)
                tid = f"md5-{len(mock.md5_tasks) + 1}"
                mock.md5_tasks[tid] = fp
                self._json({"success": True, "data": {"taskid": tid}})
                return
            if api == FS_MD5 and method == "status":
                tid = _decode(fields["taskid"], is_json)
                fp = mock.md5_tasks[tid]
                digest = mock.md5_override.get(
                    fp, hashlib.md5(mock.files[fp]["body"], usedforsecurity=False).hexdigest()
                )
                self._json({"success": True, "data": {"finished": True, "md5": digest}})
                return
            if api == FS_MD5 and method == "stop":
                self._json({"success": True, "data": {}})
                return
            if api == FS_DIRSIZE and method == "start":
                tid = "ds-1"
                mock.dirsize_tasks[tid] = _decode(fields["path"], is_json)
                self._json({"success": True, "data": {"taskid": tid}})
                return
            if api == FS_DIRSIZE and method == "status":
                self._json(
                    {"success": True, "data": {"finished": True, "total_size": 1234, "num_file": 3, "num_dir": 1}}
                )
                return
            if api == FS_DIRSIZE and method == "stop":
                self._json({"success": True, "data": {}})
                return
            if api == FS_SEARCH and method == "start":
                tid = f"srch-{len(mock.search_tasks) + 1}"
                mock.search_tasks[tid] = fields
                self._json({"success": True, "data": {"taskid": tid}})
                return
            if api == FS_SEARCH and method == "list":
                if mock.search_fail_on_list:
                    self._json({"success": False, "error": {"code": 402}})
                    return
                rows = [
                    {k: v for k, v in row.items() if k != "body"}
                    for row in mock.files.values()
                ] + list(mock.search_extra_rows)
                self._json({"success": True, "data": {"files": rows, "total": len(rows), "finished": True}})
                return
            if api == FS_SEARCH and method in ("stop", "clean"):
                self._json({"success": True, "data": {}})
                return
            if api == FS_DOWNLOAD and method == "download":
                if mock.download_error is not None:
                    self._json({"success": False, "error": {"code": mock.download_error}})
                    return
                raw = fields["path"]
                paths = json.loads(raw) if is_json else [raw]
                body = mock.files[paths[0]]["body"]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                if mock.truncate_download:
                    self.send_header("Content-Length", str(len(body) + 100))
                elif not mock.omit_size:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if api == GUESTS:
                if mock.vmm_error is not None:
                    self._json({"success": False, "error": {"code": mock.vmm_error}})
                    return
                if method == "list":
                    self._json({"success": True, "data": {"guests": mock.guests}})
                    return
                if method == "get":
                    gid = _decode(fields["guest_id"], is_json)
                    found = next((g for g in mock.guests if g["guest_id"] == gid), None)
                    if not found:
                        self._json({"success": False, "error": {"code": 404}})
                        return
                    self._json({"success": True, "data": getattr(mock, "guest_reply", found)})
                    return
            self._json({"success": False, "error": {"code": 103}})

        def _json(self, obj):
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()

    mock.target = {
        "endpoint": f"https://127.0.0.1:{server.server_port}",
        "tls": {"ca_file": ca},
        "file_policy": {"read_roots": ["/demo-share"]},
        "credentials": {
            "files": {"ref": "live-files", "account": SECRET + "Files", "source": "env"},
            "observe": {"ref": "live-observe", "account": SECRET + "Observe", "source": "env"},
        },
    }
    mock.config = {"targets": {"home": mock.target}, "state_dir": str(mock.state)}

    def write():
        mock.path.write_text(json.dumps(mock.config))
        mock.path.chmod(0o600)
        return mock.path

    mock.write = write
    monkeypatch.setenv("DSM_SKILL_CRED_LIVE_FILES_PASSWORD", SECRET + "Password")
    monkeypatch.setenv("DSM_SKILL_CRED_LIVE_OBSERVE_PASSWORD", SECRET + "ObservePw")
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_fail_closed_when_read_roots_empty_and_rejects_bad_roots(live_nas):
    live_nas.target["file_policy"] = {}
    res = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert not res.ok and res.error.code == "POLICY_DENIED" and res.error.reason == "outside_read_roots"
    assert live_nas.count["login"] == 0

    for bad in (["/"], ["/demo-share/.."], ["/demo-share/#recycle"], ["demo-share"], ["/demo-share/%2e%2e"]):
        live_nas.target["file_policy"] = {"read_roots": bad}
        err = live_reads.run("dsm.file.list", {}, config=live_nas.write())
        assert not err.ok and err.error.reason == "invalid_config"


def test_admin_file_account_refused_unless_explicitly_allowed(live_nas):
    live_nas.is_manager = True
    denied = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert not denied.ok
    assert denied.error.code == "POLICY_DENIED" and denied.error.reason == "admin_file_account_forbidden"
    assert live_nas.count[(FILES, "list_share")] == 0

    live_nas.target["file_policy"]["allow_admin_file_account"] = True
    allowed = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert allowed.ok and any(w.code == "ELEVATED_ACCOUNT" for w in allowed.warnings)


def test_file_list_roots_filtering_and_symlink_escape_guard(live_nas):
    shares = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert shares.ok
    assert [e.path for e in shares.data.entries] == ["/demo-share"]
    assert shares.provenance[0].api is None  # K8: hidden without diagnostics

    listing = live_reads.run("dsm.file.list", {"path": "/demo-share"}, config=live_nas.write(), diagnostics=True)
    assert listing.ok
    names = {e.name for e in listing.data.entries}
    assert {"note.txt", "a,b.txt", "big.bin", "sub"} == names
    assert "#recycle" not in names
    assert listing.provenance[0].api == FILES

    sibling = live_reads.run("dsm.file.list", {"path": "/demo-share2"}, config=live_nas.write())
    assert not sibling.ok and sibling.error.code == "POLICY_DENIED"

    # Symlink escape via real_path outside /volume1/demo-share must be rejected.
    live_nas.files["/demo-share/note.txt"]["additional"]["real_path"] = "/volume1/secret/note.txt"
    escaped = live_reads.run("dsm.file.list", {"path": "/demo-share"}, config=live_nas.write())
    assert not escaped.ok
    assert escaped.error.code == "POLICY_DENIED" and escaped.error.reason == "symlink_escape"


def test_file_stat_partial_checksum_dirsize_and_comma_name(live_nas):
    res = live_reads.run(
        "dsm.file.stat",
        {
            "paths": ["/demo-share/note.txt", "/demo-share/a,b.txt", "/demo-share/sub", "/demo-share/missing", "/secret/x"],
            "checksum": "md5",
            "dir_size": True,
        },
        config=live_nas.write(),
    )
    assert res.ok
    assert any(w.code == "PARTIAL_DATA" for w in res.warnings)
    by_path = {e.path: e for e in res.data.entries}
    assert by_path["/demo-share/note.txt"].md5 == hashlib.md5(b"line1\nline2\n", usedforsecurity=False).hexdigest()
    assert by_path["/demo-share/note.txt"].posix_mode == "644"
    assert by_path["/demo-share/note.txt"].access.read is True
    assert by_path["/demo-share/note.txt"].access.write is False
    assert by_path["/demo-share/a,b.txt"].size_bytes == 10
    assert by_path["/demo-share/sub"].dir_size.bytes == 1234
    err_codes = {e.path: e.error.code for e in res.data.errors}
    assert err_codes == {"/demo-share/missing": "NOT_FOUND", "/secret/x": "POLICY_DENIED"}

    all_bad = live_reads.run("dsm.file.stat", {"paths": ["/demo-share/missing"]}, config=live_nas.write())
    assert not all_bad.ok and all_bad.error.code == "PARTIAL_FAILURE"

    # Non-JSON requestFormat must use escaped comma list instead of raw comma splitting.
    live_nas.inventory[FILES].pop("requestFormat", None)
    escaped = live_reads.run("dsm.file.stat", {"paths": ["/demo-share/a,b.txt"]}, config=live_nas.write())
    assert escaped.ok and escaped.data.entries[0].path == "/demo-share/a,b.txt"
    raw_path = next(
        f["path"] for _, f, _ in reversed(live_nas.calls) if f.get("method") == "getinfo"
    )
    assert raw_path == r"/demo-share/a\,b.txt"


def test_file_search_always_stops_and_cleans_and_filters_results(live_nas):
    live_nas.search_extra_rows = [
        {"path": "/secret/private.txt", "name": "private.txt", "isdir": False},
        {
            "path": "/demo-share/escape.txt",
            "name": "escape.txt",
            "isdir": False,
            "additional": {"real_path": "/volume1/other/escape.txt"},
        },
    ]
    ok = live_reads.run("dsm.file.search", {"root": "/demo-share"}, config=live_nas.write())
    assert ok.ok and ok.data.complete
    assert ok.data.total_matched is None and ok.data.truncated
    returned = {e.path for e in ok.data.entries}
    assert "/demo-share/note.txt" in returned
    assert "/secret/private.txt" not in returned
    assert "/demo-share/#recycle" not in returned
    assert "/demo-share/escape.txt" not in returned
    assert live_nas.count[(FS_SEARCH, "stop")] == 1 and live_nas.count[(FS_SEARCH, "clean")] == 1

    # Even when Search.list fails, stop + clean must run in finally.
    live_nas.search_fail_on_list = True
    failed = live_reads.run("dsm.file.search", {"root": "/demo-share"}, config=live_nas.write())
    assert not failed.ok and failed.error.code == "BUSY"
    assert live_nas.count[(FS_SEARCH, "stop")] == 2 and live_nas.count[(FS_SEARCH, "clean")] == 2


def test_file_download_inline_local_streaming_and_integrity(live_nas, tmp_path):
    inline = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/note.txt", "destination": {"kind": "inline", "encoding": "text"}},
        config=live_nas.write(),
    )
    assert inline.ok and inline.data.content == "line1\nline2\n"
    assert inline.data.verified == "md5" and inline.data.md5_local == inline.data.md5_remote

    b64 = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/note.txt", "destination": {"kind": "inline", "encoding": "base64"}, "verify": "size"},
        config=live_nas.write(),
    )
    assert b64.ok and base64.b64decode(b64.data.content) == b"line1\nline2\n"

    # Reject directory and oversized inline before transferring.
    is_dir = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/sub", "destination": {"kind": "inline"}},
        config=live_nas.write(),
    )
    assert not is_dir.ok and is_dir.error.code == "INVALID_ARGUMENT" and is_dir.error.reason == "is_directory"

    too_big = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/big.bin", "destination": {"kind": "inline", "max_bytes": 100}},
        config=live_nas.write(),
    )
    assert not too_big.ok and too_big.error.code == "POLICY_DENIED" and too_big.error.reason == "inline_too_large"
    before_dl = live_nas.count[(FS_DOWNLOAD, "download")]

    # Streaming inline cap enforced even when DSM omits size in getinfo/Content-Length.
    live_nas.omit_size = True
    stream_cap = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/big.bin", "destination": {"kind": "inline", "max_bytes": 100}},
        config=live_nas.write(),
    )
    assert not stream_cap.ok and stream_cap.error.reason == "inline_too_large"
    assert live_nas.count[(FS_DOWNLOAD, "download")] == before_dl + 1
    live_nas.omit_size = False

    # Local multi-chunk streaming download with MD5 verification and conflict policies.
    out_dir = private_dir(tmp_path / "exports")
    saved = live_reads.run(
        "dsm.file.download",
        {
            "path": "/demo-share/big.bin",
            "destination": {"kind": "local", "local_path": "big.bin"},
            "verify": "md5",
        },
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert saved.ok and saved.data.outcome == "created"
    assert (out_dir / "big.bin").read_bytes() == live_nas.files["/demo-share/big.bin"]["body"]
    assert list(out_dir.glob(".part-*")) == []

    # Fail and skip on existing local file (skip transfers 0 bytes).
    exists = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/big.bin", "destination": {"kind": "local", "local_path": "big.bin"}},
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert not exists.ok and exists.error.code == "ALREADY_EXISTS"
    dl_before_skip = live_nas.count[(FS_DOWNLOAD, "download")]
    skipped = live_reads.run(
        "dsm.file.download",
        {
            "path": "/demo-share/big.bin",
            "destination": {"kind": "local", "local_path": "big.bin", "conflict_policy": "skip"},
        },
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert skipped.ok and skipped.data.outcome == "skipped" and skipped.data.bytes == 0
    assert live_nas.count[(FS_DOWNLOAD, "download")] == dl_before_skip

    # MD5 mismatch fails with INTEGRITY_ERROR and leaves no file or .part behind.
    live_nas.md5_override["/demo-share/note.txt"] = "0" * 32
    bad_md5 = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/note.txt", "destination": {"kind": "local", "local_path": "bad.txt"}},
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert not bad_md5.ok and bad_md5.error.code == "INTEGRITY_ERROR" and bad_md5.error.reason == "md5_mismatch"
    assert not (out_dir / "bad.txt").exists() and list(out_dir.glob(".part-*")) == []
    live_nas.md5_override.clear()

    # Truncated stream fails with TRANSFER_INTERRUPTED and cleans up .part.
    live_nas.truncate_download = True
    trunc = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/note.txt", "destination": {"kind": "local", "local_path": "trunc.txt"}},
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert not trunc.ok and trunc.error.code == "TRANSFER_INTERRUPTED"
    assert not (out_dir / "trunc.txt").exists() and list(out_dir.glob(".part-*")) == []
    live_nas.truncate_download = False

    # JSON error body from Download is normalized and never written to disk.
    live_nas.download_error = 408
    json_err = live_reads.run(
        "dsm.file.download",
        {"path": "/demo-share/note.txt", "destination": {"kind": "local", "local_path": "err.txt"}},
        config=live_nas.write(),
        local_root=out_dir,
    )
    assert not json_err.ok and json_err.error.code == "NOT_FOUND"
    assert not (out_dir / "err.txt").exists()


def test_live_vm_list_and_get_never_invent_usage(live_nas):
    listed = live_reads.run("dsm.vm.list", {}, config=live_nas.write())
    assert listed.ok and len(listed.data.vms) == 2
    first, second = listed.data.vms
    assert first.id == "vm-01" and first.state == "running" and first.autorun == "on"
    assert first.memory_bytes == 4096 * 1024 * 1024
    assert first.cpu_usage_pct is None and first.memory_used_bytes is None
    assert first.disks[0].controller == "virtio" and first.nics[0].model == "virtio"
    assert second.state == "unknown" and second.state_raw == "future_state" and second.autorun == "unknown"

    got = live_reads.run("dsm.vm.get", {"vm_id": "vm-01"}, config=live_nas.write())
    assert got.ok and got.data.name == "app-vm"
    assert all("additional" not in f for _, f, _ in live_nas.calls if f["method"] == "get")
    live_nas.guest_reply = live_nas.guests[1]
    wrong = live_reads.run("dsm.vm.get", {"vm_id": "vm-01"}, config=live_nas.write())
    assert not wrong.ok and wrong.error.reason == "unverified_target"

    missing = live_reads.run("dsm.vm.get", {"vm_id": "vm-999"}, config=live_nas.write())
    assert not missing.ok and missing.error.code == "NOT_FOUND"

    live_nas.vmm_error = 105
    denied = live_reads.run("dsm.vm.list", {}, config=live_nas.write())
    assert not denied.ok and denied.error.code == "PERMISSION_DENIED"


def test_cli_live_reads_audit_and_secret_canary(live_nas, tmp_path):
    cfg = str(live_nas.write())
    runner = CliRunner()
    cap = runner.invoke(app, ["capabilities", "--config", cfg])
    assert cap.exit_code == 0, cap.output
    assert json.loads(cap.stdout)["data"]["policy"]["read_roots"] == ["/demo-share"]

    fl = runner.invoke(app, ["file", "list", "--path", "/demo-share", "--config", cfg])
    assert fl.exit_code == 0, fl.output
    assert "note.txt" in fl.stdout and "SYNO." not in fl.stdout and SECRET not in fl.output

    vm = runner.invoke(app, ["vm", "get", "vm-01", "--config", cfg])
    assert vm.exit_code == 0, vm.output
    assert json.loads(vm.stdout)["data"]["id"] == "vm-01"

    # Sandbox + --config must be rejected.
    bad = runner.invoke(app, ["--sandbox", str(tmp_path / "sim"), "file", "list", "--config", cfg])
    assert bad.exit_code != 0

    # All sessions logged out cleanly, audit hash chain valid, zero secrets/contents in audit.
    assert live_nas.count["login"] == live_nas.count["logout"] > 0
    assert Audit(live_nas.state, "home", "").verify() > 0
    audit_text = "".join(p.read_text() for p in (live_nas.state / "audit").glob("*.jsonl"))
    assert SECRET not in audit_text and "line1" not in audit_text
    assert all("?" not in path for path, _, _ in live_nas.calls)


def test_denied_requests_never_connect(live_nas):
    config = live_nas.write()
    dest = {"kind": "local", "local_path": "new.txt", "conflict_policy": "overwrite"}
    for tool, args in [
        ("list", {"path": "/demo-share2"}),
        ("search", {"root": "/demo-share/#recycle"}),
        ("stat", {"paths": ["/secret/missing"]}),
        ("download", {"path": "/demo-share/note.txt", "destination": dest}),
    ]:
        result = live_reads.run("dsm.file." + tool, args, config=config)
        assert not result.ok and result.error.code == "POLICY_DENIED"
    assert not live_nas.calls


def test_access_probe_cannot_use_new_read_methods(live_nas):
    client = Client(Settings.load(live_nas.write()).targets["home"], access_probe=True)
    for api, method in [(FILES, "list"), (FS_SEARCH, "start"), (FS_DOWNLOAD, "download")]:
        with pytest.raises(Failure) as failure:
            client.post(api, method, 2, "entry.cgi")
        assert failure.value.error.reason == "method_not_allowed"
    with pytest.raises(Failure):
        client.download_stream(FS_DOWNLOAD, "download", 2, "entry.cgi", on_chunk=lambda _: None)
    assert not live_nas.calls


def test_file_account_status_requires_boolean(live_nas):
    for value in (None, "false", 0):
        live_nas.is_manager = value
        result = live_reads.run("dsm.file.list", {}, config=live_nas.write())
        assert not result.ok and result.error.reason == "unverified_file_account"
    assert live_nas.count[(FILES, "list_share")] == 0


def test_share_rights_do_not_imply_unrelated_permissions(live_nas):
    perm = {"share_right": "RW"}
    live_nas.shares[0]["additional"]["perm"] = perm
    result = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert result.ok and any(w.code == "WRITABLE_SHARE" for w in result.warnings)
    access = result.data.entries[0].access
    assert access.read and access.write
    assert not (access.delete or access.append or access.exec)
    perm["acl"] = {"write": False}
    conflict = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert conflict.ok and conflict.data.entries[0].access is None
    perm["share_right"] = []
    malformed = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert malformed.ok and malformed.data.entries[0].access is None


def test_real_path_required_and_bound_to_matching_share(live_nas):
    live_nas.target["file_policy"]["read_roots"].append("/secret")
    path = "/demo-share/sub"
    for invalid in (
        None,
        "/volume1/demo-share/../secret",
        "/volume1/demo-share/#recycle",
        "/volume1/secret",
    ):
        live_nas.files[path]["additional"]["real_path"] = invalid
        result = live_reads.run("dsm.file.list", {"path": path}, config=live_nas.write())
        assert not result.ok and result.error.code == "POLICY_DENIED"
    search = live_reads.run("dsm.file.search", {"root": path}, config=live_nas.write())
    assert not search.ok and search.error.reason == "symlink_escape"
    assert live_nas.count[(FILES, "list")] == live_nas.count[(FS_SEARCH, "start")] == 0
    del live_nas.shares[0]["additional"]["real_path"]
    result = live_reads.run("dsm.file.list", {}, config=live_nas.write())
    assert not result.ok and result.error.reason == "unverified_real_path"


def test_unrequested_target_cannot_trigger_followup(live_nas):
    path = "/demo-share/note.txt"
    live_nas.files[path]["path"] = "/secret/hidden"
    result = live_reads.run(
        "dsm.file.stat", {"paths": [path], "checksum": "md5"}, config=live_nas.write()
    )
    assert not result.ok and result.error.code == "PARTIAL_FAILURE"
    assert "/secret/hidden" not in result.model_dump_json()
    args = {"path": path, "destination": {"kind": "inline"}, "verify": "size"}
    wrong = live_reads.run("dsm.file.download", args, config=live_nas.write())
    assert not wrong.ok and wrong.error.reason == "unverified_target"
    live_nas.files[path]["path"] = path
    live_nas.omit_size = True
    missing = live_reads.run("dsm.file.download", args, config=live_nas.write())
    assert not missing.ok and missing.error.reason == "size_unavailable"
    assert live_nas.count["download"] == live_nas.count[(FS_MD5, "start")] == 0


def test_stat_diagnostics_are_opt_in_for_nested_errors(live_nas):
    for paths in (["/demo-share/missing"], ["/demo-share/note.txt", "/demo-share/missing"]):
        args = {"paths": paths}
        hidden = live_reads.run("dsm.file.stat", args, config=live_nas.write())
        assert "SYNO." not in hidden.model_dump_json()
        debug = live_reads.run("dsm.file.stat", args, config=live_nas.write(), diagnostics=True)
        assert FILES in debug.model_dump_json()


def test_search_binds_results_to_requested_subtree(live_nas):
    args = {"root": "/demo-share/sub"}
    result = live_reads.run("dsm.file.search", args, config=live_nas.write())
    assert result.ok and not result.data.entries and result.data.total_matched is None


def test_search_timeout_never_replays_start(live_nas, monkeypatch):
    post = Client.post
    starts = []

    def timeout(self, api, method, *args, **kwargs):
        if method == "start":
            starts.append(api)
            raise Failure("TIMEOUT", "transport_timeout")
        return post(self, api, method, *args, **kwargs)

    monkeypatch.setattr(Client, "post", timeout)
    result = live_reads.run("dsm.file.search", {"root": "/demo-share"}, config=live_nas.write())
    assert not result.ok and result.error.code == "TIMEOUT"
    assert starts == [FS_SEARCH]


def test_empty_writable_share_and_search_cleanup(live_nas):
    live_nas.files.clear()
    live_nas.shares[0]["additional"]["perm"] = {
        "share_right": "RW",
        "acl": {"read": True, "write": True},
    }
    config = live_nas.write()
    page = live_reads.run("dsm.file.list", {"path": "/demo-share"}, config=config)
    assert page.ok and page.data.entries == [] and page.data.total == 0
    assert not page.data.truncated
    assert any(w.code == "WRITABLE_SHARE" for w in page.warnings)
    result = live_reads.run(
        "dsm.file.search",
        {"root": "/demo-share", "name_pattern": "p1h-test.txt"},
        config=config,
    )
    assert result.ok and result.data.complete and not result.data.truncated
    assert result.data.total_matched == 0 and result.data.entries == []
    for method in ("start", "list", "stop", "clean"):
        assert live_nas.count[(FS_SEARCH, method)] == 1
    assert live_nas.count["download"] == 0


def test_mixed_stat_only_transmits_permitted_root(live_nas):
    blocked = ["/home", "/demo-share2", "/demo-share/#recycle"]
    result = live_reads.run(
        "dsm.file.stat", {"paths": ["/demo-share", *blocked]}, config=live_nas.write()
    )
    assert result.ok and [e.path for e in result.data.entries] == ["/demo-share"]
    assert result.data.entries[0].type == "dir"
    assert any(w.code == "PARTIAL_DATA" for w in result.warnings)
    assert [e.path for e in result.data.errors] == blocked
    assert all(e.error.code == "POLICY_DENIED" for e in result.data.errors)
    sent = [json.loads(f["path"]) for _, f, _ in live_nas.calls if f["method"] == "getinfo"]
    assert sent == [["/demo-share"]]
