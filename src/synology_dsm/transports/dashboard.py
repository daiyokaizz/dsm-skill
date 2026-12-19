"""Operator-only, target-pinned projection. No general tool dispatcher or filesystem API."""

import json
import math
import re
import sqlite3
import time
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from ulid import ULID

from synology_dsm.actions import live_approvals
from synology_dsm.actions.store import Caller
from synology_dsm.audit import Audit
from synology_dsm.config import Settings, private_text
from synology_dsm.core import monitor
from synology_dsm.discovery.access import record
from synology_dsm.discovery.identity import read_identity_pin, read_write_identity_pin
from synology_dsm.projection.health import DOMAINS
from synology_dsm.projection.monitor import POLICY
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import locked, private_dir, save

COOLDOWN = 30
MAX_HISTORY_SAMPLES = 120
VALID_HEALTH = frozenset({"healthy", "warning", "critical", "unknown"})
ALLOWED_IMPACT_KEYS = (
    "paths",
    "count",
    "bytes",
    "existing_bytes",
    "source",
    "destination",
    "source_bytes",
    "recursive",
    "recoverable",
)
GAPS = {
    "health": "系统健康判定",
    "status": "系统状态",
    "storage_cgi": "存储管理详情",
    "pool": "存储池与 RAID",
    "disk": "硬盘管理详情",
    "volume": "卷管理详情",
    "smart": "SMART 详细属性",
    "smart_health": "SMART 健康详情",
    "dsm_network": "网络管理列表",
    "core_network": "网络配置详情",
    "ethernet": "以太网配置",
    "bond": "链路聚合配置",
    "interface": "接口配置",
    "gateway": "网关路由详情",
    "bridge": "网桥接口",
}


def display(snapshot, warnings):
    """Project explicit fields only. Discard addresses, credentials, IDs and arbitrary labels."""
    report = snapshot.report(set(DOMAINS))
    system = snapshot.overview
    cpu = snapshot.resources.cpu
    memory = snapshot.resources.memory
    aliases = {}

    def alias(kind, key, number):
        title = {"volume": "存储卷", "disk": "硬盘", "interface": "接口"}[kind]
        aliases[kind, key] = f"{title} {number:02}"
        return aliases[kind, key]

    volumes = [
        {
            "label": alias("volume", v.id, i),
            "size": v.size_bytes,
            "used": v.used_bytes,
            "status": v.status,
        }
        for i, v in enumerate(snapshot.storage.volumes, 1)
    ]
    drives = [
        {
            "label": alias("disk", d.id, i),
            "type": d.type,
            "temperature": d.temperature_c,
            "status": d.status,
            "smart": d.smart_status,
            "life": d.ssd_life_remaining_pct,
            "thresholds": POLICY["disk_celsius"].get(d.type),
        }
        for i, d in enumerate(snapshot.disks.disks, 1)
    ]
    interfaces = [
        {
            "label": alias("interface", n.name, i),
            "state": n.state,
            "speed": n.speed_mbps,
            "kind": n.kind,
            "rx": n.rx_bytes_per_s,
            "tx": n.tx_bytes_per_s,
        }
        for i, n in enumerate(snapshot.network.interfaces, 1)
    ]
    health = []
    for entry in [*report.issues, *report.notices]:
        resource = entry.resource
        health.append(
            {
                "level": getattr(entry, "severity", "notice"),
                "domain": entry.domain,
                "message": entry.summary,
                "code": entry.code,
                "resource": aliases.get((resource.kind, resource.id)) if resource else None,
            }
        )
    model = system.model or ""
    version = system.dsm.version or ""
    return {
        "at": snapshot.at.isoformat(),
        "model": model
        if re.fullmatch(
            r"(?:DS|RS|FS|SA|UC|DVA|HD|XS|DP|BC|PAS)\d{2,6}[a-zA-Z+]{0,9}(?:-RP)?", model
        )
        else None,
        "version": version if re.fullmatch(r"\d{1,2}\.\d{1,2}(?:\.\d{1,2})?", version) else None,
        "uptime": system.uptime_s,
        "temperature": system.temperature_c,
        "cpu": {
            "total": cpu.total_pct,
            "user": cpu.user_pct,
            "system": cpu.system_pct,
            "load": cpu.load_1,
            "cores": system.cpu.cores,
        },
        "memory": {
            "total": memory.total_bytes,
            "used": memory.used_pct,
            "cache": memory.cached_bytes,
            "installed": system.memory_bytes,
        },
        "volumes": volumes,
        "disks": drives,
        "interfaces": interfaces,
        "health": {
            "status": report.overall,
            "items": health,
            "domains": {
                d: {
                    "coverage": getattr(report, d).coverage,
                    "status": getattr(report, d).status,
                    "reason": getattr(report, d).unavailable_reason,
                }
                for d in DOMAINS
            },
        },
        "sources": {
            label: (
                "ok" if label in snapshot.sources else monitor.reason(snapshot.failed.get(label))
            )
            for label in monitor.READS
        },
        "warnings": [w.code for w in warnings],
    }


def _num(value) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value):
        return None
    return value


def _aggregate_volume_pct(volumes: list[dict]) -> float | None:
    if not volumes:
        return None
    total = 0.0
    used = 0.0
    for vol in volumes:
        v_size = _num(vol.get("size"))
        v_used = _num(vol.get("used"))
        if v_size is None or v_used is None or v_size <= 0 or v_used < 0:
            return None
        total += v_size
        used += v_used
    return round(100.0 * used / total, 2) if total > 0 else None


def _aggregate_rate(interfaces: list[dict], key: str) -> float | None:
    if not interfaces:
        return None
    total = 0.0
    for iface in interfaces:
        val = _num(iface.get(key))
        if val is None or val < 0:
            return None
        total += val
    return total


def _sample_from_view(view: dict) -> dict:
    return {
        "at": view["at"],
        "cpu": _num(view["cpu"]["total"]),
        "memory": _num(view["memory"]["used"]),
        "storage": _aggregate_volume_pct(view["volumes"]),
        "load": _num(view["cpu"]["load"]),
        "temperature": _num(view["temperature"]),
        "rx": _aggregate_rate(view["interfaces"], "rx"),
        "tx": _aggregate_rate(view["interfaces"], "tx"),
        "health": view["health"]["status"]
        if view["health"]["status"] in VALID_HEALTH
        else "unknown",
    }


def _sanitize_sample(item) -> dict | None:
    if not isinstance(item, dict) or not isinstance(item.get("at"), str):
        return None
    try:
        at = datetime.fromisoformat(item["at"]).isoformat()
    except ValueError:
        return None
    health = item.get("health")
    if health not in VALID_HEALTH:
        health = "unknown"
    return {
        "at": at,
        "cpu": _num(item.get("cpu")),
        "memory": _num(item.get("memory")),
        "storage": _num(item.get("storage")),
        "load": _num(item.get("load")),
        "temperature": _num(item.get("temperature")),
        "rx": _num(item.get("rx")),
        "tx": _num(item.get("tx")),
        "health": health,
    }


class Dashboard:
    """Owned by one console. Access is serialized by the console session lock."""

    def __init__(
        self, config: Path, target: str | None = None, *, allow_approvals: bool = False
    ):
        settings = Settings.load(config)
        self.target = target or settings.default
        if not self.target or self.target not in settings.targets:
            raise ValueError("Unknown target")
        self.connection = settings.targets[self.target]
        cred = self.connection.credentials.get("observe")
        if not cred or not cred.protected or self.connection.tls.insecure_skip_verify:
            raise ValueError("Secure observation profile required")
        self.environment = settings.environment
        self.audit_forward = settings.audit.forward
        self.state = private_dir(Path(settings.state_dir).expanduser())
        self.allow_approvals = bool(allow_approvals)
        self._cli_principal = Caller.cli().principal
        self.next_read = 0.0
        self.last = None

    def audit(self):
        return Audit(self.state, self.target, str(ULID()), forward=self.audit_forward)

    def _verify_audit(self):
        try:
            self.audit().verify()
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            self.last = None
            raise Failure("INTERNAL_ERROR", "audit_unavailable") from None

    def _history_paths(self) -> tuple[Path, Path]:
        directory = private_dir(self.state / "monitor-history")
        key = sha256(self.target.encode()).hexdigest()
        return directory / f"{key}.json", directory / f"{key}.lock"

    def _read_history_locked(self, path: Path) -> list[dict]:
        if path.is_symlink():
            raise Failure("INTERNAL_ERROR", "history_unavailable")
        if not path.exists():
            return []
        try:
            text = private_text(path, limit=262144)
        except (OSError, ValueError):
            raise Failure("INTERNAL_ERROR", "history_unavailable") from None
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            return []
        if not isinstance(raw, dict) or not isinstance(raw.get("samples"), list):
            return []
        samples = []
        for entry in raw["samples"]:
            cleaned = _sanitize_sample(entry)
            if cleaned is not None:
                samples.append(cleaned)
        return samples[-MAX_HISTORY_SAMPLES:]

    def _load_history(self) -> list[dict]:
        hist_dir = self.state / "monitor-history"
        if not hist_dir.exists() and not hist_dir.is_symlink():
            return []
        try:
            path, guard = self._history_paths()
        except (OSError, ValueError):
            raise Failure("INTERNAL_ERROR", "history_unavailable") from None
        if not path.exists() and not path.is_symlink():
            return []
        with locked(guard):
            return self._read_history_locked(path)

    def _append_history(self, sample: dict) -> list[dict]:
        path, guard = self._history_paths()
        with locked(guard):
            samples = self._read_history_locked(path)
            if samples and samples[-1]["at"] == sample["at"]:
                samples[-1] = sample
            else:
                samples.append(sample)
                samples = samples[-MAX_HISTORY_SAMPLES:]
            save(path, {"version": 1, "samples": samples})
            return samples

    def history(self):
        self._verify_audit()
        return {"samples": self._load_history()}

    def _pin_raw(self, reader) -> tuple[str, str | None]:
        try:
            digest = reader(self.state, self.target)
        except (Failure, OSError, ValueError):
            return "invalid", None
        if digest is None:
            return "unpinned", None
        return "pinned", digest

    def _pin_status(self, reader) -> dict:
        status, digest = self._pin_raw(reader)
        return {"status": status, "prefix": digest[:12] if digest else None}

    def _breaker_status(self, cred) -> str | None:
        if cred is None:
            return None
        key = sha256(json.dumps([self.target, cred.account]).encode()).hexdigest()
        path = self.state / f"{key}.json"
        if not path.exists() and not path.is_symlink():
            return None
        guard = self.state / f"{key}.lock"
        try:
            with locked(guard):
                record_data = json.loads(private_text(path))
        except (FileNotFoundError, OSError, ValueError):
            return "unavailable"
        if isinstance(record_data, dict) and isinstance(record_data.get("block"), str):
            return record_data["block"]
        return None

    def policy(self):
        self._verify_audit()
        conn = self.connection
        fp = conn.file_policy
        observe_cred = conn.credentials.get("observe")
        files_cred = conn.credentials.get("files")
        if observe_cred and files_cred:
            isolated = (
                files_cred.account.casefold() != observe_cred.account.casefold()
                and files_cred.ref.casefold() != observe_cred.ref.casefold()
            )
        else:
            isolated = True

        observe_pin = self._pin_status(read_identity_pin)
        write_pin = self._pin_status(read_write_identity_pin)
        observe_breaker = self._breaker_status(observe_cred)
        files_breaker = self._breaker_status(files_cred)

        hints = []
        if not fp.write_roots:
            hints.append(
                {
                    "level": "good",
                    "code": "writes_disabled",
                    "message": "写根目录为空（write_roots: []），默认写入已关闭。",
                }
            )
        else:
            hints.append(
                {
                    "level": "warn",
                    "code": "writes_enabled",
                    "message": "已在配置中显式开放 write_roots；本控制台仅只读展示，无法修改写配置。",
                }
            )
        if files_cred and not isolated:
            hints.append(
                {
                    "level": "bad",
                    "code": "account_not_isolated",
                    "message": "observe 与 files 账号或凭据引用未隔离，只读监控将被策略拒绝。",
                }
            )
        elif files_cred and observe_cred:
            hints.append(
                {
                    "level": "good",
                    "code": "accounts_isolated",
                    "message": "observe 与 files 使用独立凭据与会话隔离。",
                }
            )
        else:
            hints.append(
                {
                    "level": "info",
                    "code": "files_not_configured",
                    "message": "未配置 files 凭据，File Station 读写能力未接入。",
                }
            )
        if fp.allow_admin_file_account:
            hints.append(
                {
                    "level": "warn",
                    "code": "admin_file_account_allowed",
                    "message": "配置允许管理员文件账号（建议保持关闭以坚持最小权限）。",
                }
            )
        if files_cred and not files_cred.protected:
            hints.append(
                {
                    "level": "warn",
                    "code": "files_not_keyring",
                    "message": "files 凭据需使用系统凭据库或加密文件。",
                }
            )
        if observe_pin["status"] == "invalid" or write_pin["status"] == "invalid":
            hints.append(
                {
                    "level": "bad",
                    "code": "identity_pin_invalid",
                    "message": "设备身份固定文件异常，请核查并按需执行 dsm trust --reset-identity。",
                }
            )
        elif observe_pin["status"] != "pinned":
            hints.append(
                {
                    "level": "info",
                    "code": "observe_identity_unpinned",
                    "message": "设备身份尚未固定，将在首次成功读取设备信息后自动固定。",
                }
            )
        if conn.tls.pin_sha256:
            hints.append(
                {
                    "level": "good",
                    "code": "tls_spki_pinned",
                    "message": f"已配置 {len(conn.tls.pin_sha256)} 组 TLS SPKI 指纹固定。",
                }
            )
        if not self.allow_approvals:
            hints.append(
                {
                    "level": "info",
                    "code": "approvals_readonly",
                    "message": "审批页当前处于只读展示模式；如需控制台审批，需显式附加 --allow-approvals 启动。",
                }
            )

        return {
            "target": self.target,
            "environment": self.environment,
            "test_target": conn.test_target,
            "approvals_enabled": self.allow_approvals,
            "file_policy": {
                "read_roots": list(fp.read_roots),
                "write_roots": list(fp.write_roots),
                "write_enabled": bool(fp.write_roots),
                "reserved_segments": list(fp.reserved_segments),
                "allow_admin_file_account": fp.allow_admin_file_account,
                "fs_path_encoding_verified": fp.fs_path_encoding_verified,
                "readonly_in_console": True,
            },
            "tls": {
                "ca_configured": bool(conn.tls.ca_file),
                "pin_count": len(conn.tls.pin_sha256),
                "pin_only": conn.tls.pin_only,
                "insecure_skip_verify": conn.tls.insecure_skip_verify,
            },
            "identity": {
                "observe_pin": observe_pin,
                "write_pin": write_pin,
            },
            "accounts": {
                "isolated": isolated,
                "observe": {
                    "configured": observe_cred is not None,
                    "source": observe_cred.source if observe_cred else None,
                    "breaker_blocked": observe_breaker,
                },
                "files": {
                    "configured": files_cred is not None,
                    "source": files_cred.source if files_cred else None,
                    "breaker_blocked": files_breaker,
                },
            },
            "hints": hints,
        }

    def _actions_db_exists(self) -> bool:
        actions_dir = self.state / "live-actions"
        if not actions_dir.exists() and not actions_dir.is_symlink():
            return False
        private_dir(actions_dir)
        db_path = actions_dir / "actions.sqlite3"
        if db_path.is_symlink():
            raise Failure("INTERNAL_ERROR", "actions_unavailable")
        return db_path.exists()

    def _project_action(
        self, row: dict, *, id_pin_now: str | None, write_pin_now: str | None
    ) -> dict:
        fp = row.get("fingerprint") if isinstance(row.get("fingerprint"), dict) else {}
        dev = fp.get("_device") if isinstance(fp.get("_device"), dict) else None
        device_bound = bool(dev and dev.get("write_identity_pin"))
        device_current = bool(
            device_bound
            and write_pin_now is not None
            and dev.get("write_identity_pin") == write_pin_now
            and dev.get("identity_pin") == id_pin_now
        )
        resources = []
        for path_key, meta in fp.items():
            if path_key == "_device" or not isinstance(meta, dict):
                continue
            resources.append(
                {
                    "path": path_key,
                    "size": meta.get("size"),
                    "mtime": meta.get("mtime"),
                    "isdir": meta.get("isdir"),
                }
            )
        impact_raw = row.get("impact") if isinstance(row.get("impact"), dict) else {}
        impact = {k: impact_raw[k] for k in ALLOWED_IMPACT_KEYS if k in impact_raw}
        principal = row.get("principal") if isinstance(row.get("principal"), str) else ""
        same_operator = bool(principal and principal == self._cli_principal)
        caller = (
            "当前本机操作员"
            if same_operator
            else f"其他本机身份 ({sha256(principal.encode()).hexdigest()[:8]})"
        )
        return {
            "action_id": row["action_id"],
            "tool": row["tool"],
            "state": row["state"],
            "summary": row["summary"],
            "impact": impact,
            "resources": resources,
            "caller": caller,
            "same_operator": same_operator,
            "device_bound": device_bound,
            "device_current": device_current,
            "policy_current": bool(row.get("policy_current", True)),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
        }

    def actions(self):
        self._verify_audit()
        try:
            if not self._actions_db_exists():
                return {
                    "actions": [],
                    "approvals_enabled": self.allow_approvals,
                    "store_initialized": False,
                }
            expected_policy = live_approvals.policy_digest(
                self.connection, state=self.state, target=self.target
            )
            rows = live_approvals.list_actions(
                self.state,
                target=self.target,
                expected_policy_hash=expected_policy,
            )
        except Failure:
            raise
        except (OSError, ValueError, sqlite3.Error):
            raise Failure("INTERNAL_ERROR", "actions_unavailable") from None
        id_status, id_pin_now = self._pin_raw(read_identity_pin)
        write_status, write_pin_now = self._pin_raw(read_write_identity_pin)
        id_pin = id_pin_now if id_status != "invalid" else "__invalid__"
        write_pin = write_pin_now if write_status == "pinned" else None
        return {
            "actions": [
                self._project_action(row, id_pin_now=id_pin, write_pin_now=write_pin)
                for row in rows
            ],
            "approvals_enabled": self.allow_approvals,
            "store_initialized": True,
        }

    def decide(
        self,
        verb: str,
        *,
        key: str,
        expected: str,
        expected_expires_at: str,
        confirm: bool,
    ):
        if not self.allow_approvals:
            raise Failure("POLICY_DENIED", "approvals_disabled")
        if verb not in ("approve", "reject"):
            raise Failure("INVALID_ARGUMENT", "unknown_decision")
        if confirm is not True:
            raise Failure("INVALID_ARGUMENT", "confirmation_required")
        if verb == "approve" and expected != "pending":
            raise Failure("CONFIRMATION_INVALID", "not_pending")
        if verb == "reject" and expected not in ("pending", "approved"):
            raise Failure("CONFIRMATION_INVALID", "already_finished")

        self._verify_audit()
        try:
            if not self._actions_db_exists():
                raise Failure("CONFIRMATION_INVALID", "not_found")
            expected_policy = live_approvals.policy_digest(
                self.connection, state=self.state, target=self.target
            )
        except Failure:
            raise
        except (OSError, ValueError, sqlite3.Error):
            raise Failure("INTERNAL_ERROR", "actions_unavailable") from None

        audit = self.audit()
        audit.event(f"console.action.{verb}", "ATTEMPT")
        if audit.failed:
            raise Failure("INTERNAL_ERROR", "audit_unavailable")

        try:
            updated = live_approvals.decide(
                self.state,
                key,
                verb,
                expected_target=self.target,
                expected_state=expected,
                expected_expires_at=expected_expires_at,
                expected_policy_hash=expected_policy,
                audit=audit,
                console=True,
            )
        except Failure as exc:
            if exc.error.reason != "audit_unavailable":
                audit.event(f"console.action.{verb}", exc.error.code)
            raise
        except (OSError, ValueError, sqlite3.Error):
            audit.event(f"console.action.{verb}", "INTERNAL_ERROR")
            raise Failure("INTERNAL_ERROR", "actions_unavailable") from None

        id_status, id_pin_now = self._pin_raw(read_identity_pin)
        write_status, write_pin_now = self._pin_raw(read_write_identity_pin)
        id_pin = id_pin_now if id_status != "invalid" else "__invalid__"
        write_pin = write_pin_now if write_status == "pinned" else None
        payload = self.actions()
        payload["updated"] = self._project_action(
            updated,
            id_pin_now=id_pin,
            write_pin_now=write_pin,
        )
        return payload

    def events(self):
        audit = self.audit()
        try:
            result = audit.recent()
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise Failure("INTERNAL_ERROR", "audit_unavailable") from None
        latest = result.pop("latest")
        result["gaps"] = [
            {"label": label, **latest[event]}
            for key, label in GAPS.items()
            if (event := "tierb." + key) in latest
            and latest[event]["outcome"] in ("PERMISSION_DENIED", "ABSENT")
        ]
        return result

    def snapshot(self):
        now = time.monotonic()
        if now < self.next_read:
            if self.last is None:
                raise Failure("BUSY", "cooldown")
            self._verify_audit()
            return self.last | {
                "cached": True,
                "wait": self.next_read - now,
                "history": self._load_history(),
            }
        self.last = None
        audit = self.audit()
        warnings = []
        try:
            data, failed = monitor.collect(
                tuple(monitor.READS),
                self.connection,
                self.target,
                self.state,
                audit,
                warnings,
                [],
                False,
            )
            if not data and failed:
                raise next(iter(failed.values()))
            view = display(monitor.normalize(data, failed), warnings)
            record(audit, "console.snapshot", "PARTIAL" if failed or warnings else "OK", "observe")
            samples = self._append_history(_sample_from_view(view))
        except Failure as exc:
            audit.event("console.snapshot", exc.error.code, "observe")
            raise
        finally:
            self.next_read = time.monotonic() + COOLDOWN
        self.last = view
        return view | {"cached": False, "wait": COOLDOWN, "history": samples}
