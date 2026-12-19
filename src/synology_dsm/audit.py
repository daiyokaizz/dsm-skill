"""Allowlisted event metadata only. No network payloads or exception strings."""

import json
import os
import re
import socket
import ssl
from collections import deque
from datetime import UTC, datetime
from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from synology_dsm.state import local_id, locked, private_dir


def format_rfc5424(row: dict) -> bytes:
    """Format an allowlisted, redacted audit record as an RFC 5424 syslog message."""
    payload = json.dumps(row, sort_keys=True, separators=(",", ":"))
    # PRI 134 = local0 (16) * 8 + informational (6).
    line = f"<134>1 {row['at']} dsm-skill synology-dsm - {row['event']} - {payload}"
    return line.encode("utf-8")


def forward_record(row: dict, forward) -> None:
    """Best-effort delivery of redacted audit metadata to optional syslog / webhook sinks."""
    if forward is None:
        return
    # Forward only explicitly selected fields. The hash references the local original.
    row = {k: row[k] for k in ("seq", "at", "event", "outcome", "profile", "hash", "prev_hash")}
    if getattr(forward, "syslog", None):
        host_part, port_str = forward.syslog.rsplit(":", 1)
        host = host_part.strip("[]")
        port = int(port_str)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1.0)
                sock.sendto(format_rfc5424(row), (host, port))
        except OSError:
            pass
    if getattr(forward, "webhook", None):
        url = urlsplit(forward.webhook)
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        body = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        conn = None
        try:
            if url.scheme == "https":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_default_certs()
                conn = HTTPSConnection(url.hostname, url.port or 443, timeout=1.0, context=ctx)
            else:
                conn = HTTPConnection(url.hostname, url.port or 80, timeout=1.0)
            conn.request("POST", path, body, {"Content-Type": "application/json"})
            conn.getresponse().read(1024)
        except (OSError, HTTPException, ssl.SSLError):
            pass
        finally:
            if conn is not None:
                conn.close()


def digest(record):
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return sha256((canonical + record["prev_hash"]).encode()).hexdigest()


def scan(directory, visit=None, *, sync_matches=False):
    seq, previous = 0, "0" * 64
    for path in sorted(directory.glob("audit-*.jsonl")):
        with locked(path) as log:
            log.seek(0)
            for line in log:
                row = json.loads(line)
                seq += 1
                if (
                    not isinstance(row, dict)
                    or row.get("seq") != seq
                    or row.get("prev_hash") != previous
                    or row.pop("hash", None) != digest(row)
                ):
                    raise ValueError(f"Invalid audit record {seq}")
                previous = digest(row)
                if visit is not None:
                    matched = visit(row)
                    if sync_matches and matched:
                        # Recovery can encounter a complete line from a writer killed before fsync.
                        os.fsync(log.fileno())
    return seq, previous


class Audit:
    def __init__(self, state: Path, target: str, request_id: str, *, forward=None):
        self.directory = state / "audit"
        self.target = target
        self.request_id = request_id
        self.forward = forward
        self.failed = False

    def event(self, event: str, outcome: str, profile: str | None = None):
        try:
            if not re.fullmatch(r"[a-z_.]{1,48}", event) or not re.fullmatch(
                "[A-Z_]{1,48}", outcome
            ):
                raise ValueError("Invalid event")
            private_dir(self.directory)
            with locked(self.directory / ".lock"):
                seq, previous = scan(self.directory)
                now = datetime.now(UTC)
                user = local_id()
                row = {
                    "seq": seq + 1,
                    "prev_hash": previous,
                    "at": now.isoformat(),
                    "uid": user
                    if isinstance(user, int)
                    else "sid-" + sha256(json.dumps(user).encode()).hexdigest()[:24],
                    "target": self.target,
                    "request_id": self.request_id,
                    "profile": profile,
                    "event": event,
                    "outcome": outcome,
                }
                row["hash"] = digest(row)
                with locked(self.directory / f"audit-{now:%Y%m%d}.jsonl") as log:
                    log.write(json.dumps(row, sort_keys=True).encode() + b"\n")
                    log.flush()
                    os.fsync(log.fileno())
            if self.forward is not None:
                # An optional sink cannot change the outcome of a durable local append.
                try:
                    forward_record(row, self.forward)
                except (OSError, ValueError, HTTPException, UnicodeError):
                    pass
        except (ValueError, OSError, RecursionError):
            self.failed = True

    def contains(self, event: str, outcome: str) -> bool:
        """Validate the chain before accepting a transaction receipt, including after restart."""
        found = False

        def visit(row):
            nonlocal found
            if (row.get("target"), row.get("request_id"), row.get("event"), row.get("outcome")) == (
                self.target,
                self.request_id,
                event,
                outcome,
            ):
                found = True
                return True
            return False

        with locked(private_dir(self.directory) / ".lock"):
            scan(self.directory, visit, sync_matches=True)
        return found

    def verify(self):
        if not self.directory.exists():
            raise ValueError("Missing audit")
        with locked(private_dir(self.directory) / ".lock"):
            return scan(self.directory)[0]

    def recent(self, limit=200):
        """Return only this target's safe metadata after verifying the entire chain."""
        events = deque(maxlen=limit)
        latest = {}
        count = 0

        def visit(row):
            nonlocal count
            if row["target"] != self.target:
                return
            count += 1
            event = row["event"]
            outcome = row["outcome"]
            if not re.fullmatch(r"[a-z_.]{1,48}", event) or not re.fullmatch(
                "[A-Z_]{1,48}", outcome
            ):
                raise ValueError("Invalid event")
            at = datetime.fromisoformat(row["at"]).isoformat()
            profile = row.get("profile")
            events.append(
                {
                    "seq": row["seq"],
                    "at": at,
                    "event": event,
                    "outcome": outcome,
                    "profile": profile if profile in ("files", "observe") else None,
                }
            )
            if profile == "observe" and event.startswith("tierb."):
                latest[event] = {"at": at, "outcome": outcome}

        with locked(private_dir(self.directory) / ".lock"):
            scan(self.directory, visit)
        return {"count": count, "events": list(reversed(events)), "latest": latest}
