"""Read-side error normalization. Discard upstream text and arbitrary response data."""

from synology_dsm.core.contract import Error, Upstream, UpstreamItem

COMMON = {
    101: ("INVALID_ARGUMENT", "missing_parameter"),
    114: ("INVALID_ARGUMENT", "missing_parameter"),
    102: ("CAPABILITY_UNAVAILABLE", "api_not_found"),
    103: ("CAPABILITY_UNAVAILABLE", "method_not_found"),
    104: ("API_VERSION_UNSUPPORTED", "version_unsupported"),
    105: ("PERMISSION_DENIED", "dsm_privilege"),
    106: ("AUTH_EXPIRED", "session_timeout"),
    107: ("AUTH_EXPIRED", "duplicate_login"),
    119: ("AUTH_EXPIRED", "invalid_session"),
    150: ("AUTH_EXPIRED", "source_ip_mismatch"),
    116: ("PERMISSION_DENIED", "demo_site"),
    **dict.fromkeys((109, 110, 111, 117, 118), ("BUSY", None)),
}
FAMILIES = {
    "auth": {
        400: ("AUTH_FAILED", "bad_credentials"),
        401: ("AUTH_ACCOUNT_BLOCKED", "account_disabled"),
        402: ("PERMISSION_DENIED", "login_denied"),
        403: ("AUTH_OTP_REQUIRED", None),
        404: ("AUTH_FAILED", "bad_otp"),
        406: ("AUTH_OTP_REQUIRED", "otp_enforced"),
        407: ("AUTH_ACCOUNT_BLOCKED", "ip_blocked"),
        **dict.fromkeys((408, 409, 410), ("AUTH_PASSWORD_EXPIRED", None)),
    },
    "file_station": {
        400: ("INVALID_ARGUMENT", None),
        401: ("DSM_ERROR", "file_op_unknown"),
        402: ("BUSY", None),
        421: ("BUSY", None),
        **dict.fromkeys((403, 404, 405, 407), ("PERMISSION_DENIED", None)),
        406: ("DSM_ERROR", "account_server_unreachable"),
        408: ("NOT_FOUND", None),
        409: ("INVALID_ARGUMENT", "unsupported_filesystem"),
        410: ("CONNECTION_FAILED", "remote_fs_unreachable"),
        411: ("READ_ONLY", None),
        415: ("QUOTA_EXCEEDED", None),
        416: ("NO_SPACE", None),
        417: ("IO_ERROR", None),
        1003: ("ALREADY_EXISTS", "destination_exists"),
        1004: ("CONFLICT", "file_folder_conflict"),
        1101: ("INVALID_ARGUMENT", "too_many_entries"),
        1800: ("TRANSFER_INTERRUPTED", "content_length_mismatch"),
        1801: ("TIMEOUT", "upload_timeout"),
        1802: ("INVALID_ARGUMENT", "missing_filename"),
        1803: ("TRANSFER_INTERRUPTED", "upload_cancelled"),
        1804: ("INVALID_ARGUMENT", "file_too_large"),
        1805: ("ALREADY_EXISTS", "destination_exists"),
    },
    "vmm": {
        401: ("INVALID_ARGUMENT", None),
        402: ("DSM_ERROR", "operation_failed"),
        403: ("ALREADY_EXISTS", "name_conflict"),
        1000: ("NOT_FOUND", "task_not_found"),
        1001: ("CAPABILITY_UNAVAILABLE", "license_required"),
        904: ("CONFLICT", "vm_running"),
        907: ("CONFLICT", "vm_stopped"),
    },
}
PREFIXES = {
    "SYNO.API.Auth": "auth",
    "SYNO.API.Info": "info",
    "SYNO.FileStation.": "file_station",
    "SYNO.Virtualization.": "vmm",
    "SYNO.Docker.": "docker",
    "SYNO.Core.": "core",
    "SYNO.Storage.": "storage",
    "SYNO.DSM.": "dsm",
}


class Failure(Exception):
    def __init__(self, code, reason=None, upstream=None):
        super().__init__(code)
        self.error = Error(
            code=code,
            reason=reason,
            message=code.replace("_", " ").capitalize() + ".",
            retryable=code in ("TIMEOUT", "CONNECTION_FAILED", "BUSY", "AUTH_EXPIRED"),
            upstream=upstream,
        )


def normalize(api, method, raw, status=200):
    family = next((v for k, v in PREFIXES.items() if api.startswith(k)), "other")
    raw = raw if isinstance(raw, dict) else {}
    code = raw.get("code") if type(raw.get("code")) is int else None
    items = []
    if isinstance(raw.get("errors"), list):
        items = [
            UpstreamItem(code=item["code"], path=None)
            for item in raw["errors"][:32]
            if isinstance(item, dict) and type(item.get("code")) is int
        ]
    key = (
        items[0].code
        if family == "file_station" and code in (900, 1000, 1001, 1002, 1100, 1200) and items
        else code
    )
    canonical, reason = FAMILIES.get(family, {}).get(key, COMMON.get(key, ("DSM_ERROR", None)))
    return Failure(
        canonical,
        reason,
        Upstream(family=family, api=api, method=method, code=code, http_status=status, items=items),
    )
