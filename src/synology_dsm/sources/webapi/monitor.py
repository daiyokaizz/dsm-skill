"""Restricted transport for the successful subset of Run C. No API passthrough."""

import json

from synology_dsm.discovery.inventory import ApiInfo, discover, encode_params
from synology_dsm.sources.webapi.client import AUTH, INFO, SESSION_FIELDS, UTILIZATION, Client
from synology_dsm.sources.webapi.errors import Failure

IDENTITY = "SYNO.DSM.Info"
SYSTEM = "SYNO.Core.System"
PACKAGE = "SYNO.Core.Package"
ENTRY = "entry.cgi"
# Only versions observed on the target, in preference order.
READS = {
    "identity": (IDENTITY, "getinfo", (2,), {}),
    "system": (SYSTEM, "info", (3, 1), {}),
    "resources": (UTILIZATION, "get", (1,), {}),
    "storage": (SYSTEM, "info", (3, 1), {"type": "storage_v2"}),
    "network": (SYSTEM, "info", (3, 1), {"type": "network"}),
    "packages": (PACKAGE, "list", (2,), {}),
}
QUERY = f"{AUTH},{IDENTITY},{SYSTEM},{UTILIZATION},{PACKAGE}"


class MonitorClient(Client):
    def __init__(self, connection):
        if connection.tls.insecure_skip_verify:
            raise Failure("POLICY_DENIED", "tls_required")
        super().__init__(connection, access_probe=True)

    def _check_request(self, api, method, version, path, fields, headers):
        if path != ENTRY or type(version) is not int:
            raise Failure("POLICY_DENIED", "unapproved_route")
        if api == AUTH and method in ("login", "logout"):
            if fields.keys() & {"device_id", "otp_code", "device_name", "enable_device_token"}:
                raise Failure("POLICY_DENIED", "device_not_allowed")
            return super()._check_request(api, method, version, path, fields, headers)
        if api == INFO and fields == {"query": QUERY}:
            return super()._check_request(api, method, version, path, fields, headers)
        args = {k: v for k, v in fields.items() if k not in SESSION_FIELDS}
        if (headers or {}).keys() - {"Cookie", "X-SYNO-TOKEN"}:
            raise Failure("POLICY_DENIED", "reserved_field")
        for name, verb, versions, params in READS.values():
            if (
                (api, method) == (name, verb)
                and version in versions
                and args == {k: json.dumps(v) for k, v in params.items()}
            ):
                return
        raise Failure("POLICY_DENIED", "method_not_allowed")

    def monitor_inventory(self):
        raw = self.post(INFO, "query", 1, ENTRY, fields={"query": QUERY})
        if not isinstance(raw, dict):
            raise Failure("DSM_ERROR", "invalid_inventory")
        apis = {}
        for key in QUERY.split(","):
            item = raw.get(key)
            if not isinstance(item, dict) or item.get("path") != ENTRY:
                continue
            try:
                apis[key] = ApiInfo.model_validate(
                    {
                        k: item[k]
                        for k in ("path", "minVersion", "maxVersion", "requestFormat")
                        if k in item
                    }
                )
            except ValueError:
                continue
        if AUTH not in apis or not apis[AUTH].minimum <= 6 <= apis[AUTH].maximum:
            raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_auth")
        return discover({AUTH: apis[AUTH]}).apis[AUTH], apis


def fetch(session, apis, label, timeout):
    api, method, versions, params = READS[label]
    meta = apis.get(api)
    if not meta or meta.request_format != "JSON":
        raise Failure("CAPABILITY_UNAVAILABLE", "unsupported_source")
    version = next((v for v in versions if meta.minimum <= v <= meta.maximum), None)
    if version is None:
        raise Failure("API_VERSION_UNSUPPORTED", "version_unsupported")
    data = session.send(
        session.ticket,
        api,
        method,
        version,
        ENTRY,
        params=encode_params(meta, params),
        timeout=timeout,
    )
    if not isinstance(data, dict) or not data:
        raise Failure("DSM_ERROR", "invalid_response")
    return data, version
