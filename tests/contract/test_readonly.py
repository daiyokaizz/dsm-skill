"""P1B integration tests. The only network peer is an ephemeral loopback TLS server."""

import json
import os
import ssl
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import SecretStr
from typer.testing import CliRunner

from synology_dsm.audit import Audit
from synology_dsm.auth import credentials
from synology_dsm.auth.session import Session
from synology_dsm.config import Settings
from synology_dsm.core.registry import capabilities
from synology_dsm.sources.webapi.client import AUTH, FILES, GUESTS, UTILIZATION, Client, spki_pin
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app

SECRET = "canaryPRIVATE"
INVENTORY = {
    name: {"path": "entry.cgi", "minVersion": 1, "maxVersion": version}
    for name, version in ((AUTH, 7), (FILES, 2), (GUESTS, 1))
}


def certificate(directory, kind):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(days=3))
        .not_valid_after(now + timedelta(days=-1 if kind == "expired" else 1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ip_address("127.0.0.2" if kind == "mismatch" else "127.0.0.1"))]
            ),
            False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = directory / "cert.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = directory / "key.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, private)
    return ctx, str(pem), spki_pin(cert.public_bytes(serialization.Encoding.DER))


@pytest.fixture
def nas(tmp_path, monkeypatch, request):
    tmp_path = private_dir(tmp_path / "private")
    ctx, ca, pin = certificate(tmp_path, getattr(request, "param", "ok"))
    mock = SimpleNamespace(
        calls=[],
        count=Counter(),
        errors={},
        pin=pin,
        inventory=INVENTORY.copy(),
        path=tmp_path / "config.yaml",
        state=tmp_path / "state",
        data={"shares": [SECRET]},
        distinct_sessions=False,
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
            method = fields["method"]
            mock.count[method] += 1
            mock.calls.append((self.path, fields, self.headers))
            error = mock.errors.get(method, [])
            code = error.pop(0) if error else None
            status = 200
            if isinstance(code, str):
                status = int(code)
                obj = {}
            elif code:
                obj = {"success": False, "error": {"code": code, "message": SECRET}}
            elif (
                hasattr(mock, "monitor")
                and (fields["api"], json.loads(fields.get("type", "null"))) in mock.monitor
            ):
                key = (fields["api"], json.loads(fields.get("type", "null")))
                obj = {"success": True, "data": mock.monitor[key]}
            else:
                data = {
                    "query": mock.inventory,
                    "login": {
                        "sid": SECRET
                        + "SID"
                        + (str(mock.count["login"]) if mock.distinct_sessions else ""),
                        "synotoken": SECRET + "Token",
                        "did": SECRET + "Device",
                    },
                    "list_share": mock.data,
                    "list": {"guests": []},
                    "get": {"cpu": {"user": 1}},
                    "logout": {},
                }[method]
                obj = {"success": True, "data": data}
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(obj).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    mock.target = {
        "endpoint": f"https://127.0.0.1:{server.server_port}",
        "tls": {"ca_file": ca},
        "credentials": {
            "files": {"ref": "test-files", "account": SECRET + "User", "source": "env"}
        },
    }
    mock.config = {"targets": {"local": mock.target}, "state_dir": str(mock.state)}

    def write():
        mock.path.write_text(json.dumps(mock.config))
        mock.path.chmod(0o600)
        return mock.path

    mock.write = write
    mock.run = lambda: capabilities({}, config=write())
    monkeypatch.setenv("DSM_SKILL_CRED_TEST_FILES_PASSWORD", SECRET + "Password")
    monkeypatch.setenv("DSM_SKILL_CRED_TEST_FILES_DEVICE_ID", SECRET + "Device")
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_inventory_availability_does_not_grant_file_access(nas):
    report = nas.run().data
    files = report.capabilities[0]
    assert files.state == "available" and files.name == "file.list"
    assert report.policy.read_roots == []
    assert files.operations[0].allowed_by_policy is False
    nas.target["file_policy"] = {"read_roots": ["/demo-share"]}
    enabled = nas.run().data
    assert enabled.policy.read_roots == ["/demo-share"]
    assert enabled.capabilities[0].operations[0].allowed_by_policy is True


@pytest.mark.parametrize("carriage", ["header", "body"])
def test_cli_tls_and_no_secrets(nas, carriage, caplog):
    nas.target["carriage"] = carriage
    nas.target["credentials"]["observe"] = {
        "ref": "test-files",
        "account": SECRET + "Observer",
        "source": "env",
    }
    result = CliRunner().invoke(app, ["capabilities", "--config", str(nas.write())])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert [c["state"] for c in report["data"]["capabilities"]] == ["available", "available"]
    assert nas.count == {"query": 1, "login": 2, "logout": 2, "list_share": 1, "list": 1}
    assert all("?" not in path for path, _, _ in nas.calls)
    login = nas.calls[1][1]
    assert login["version"] == "6" and login["passwd"] == SECRET + "Password"
    assert login["device_id"] == SECRET + "Device"
    _, fields, headers = nas.calls[2]
    if carriage == "header":
        assert (
            headers["Cookie"] == "id=" + SECRET + "SID"
            and headers["X-SYNO-TOKEN"] == SECRET + "Token"
        )
        assert "_sid" not in fields
    else:
        assert fields["_sid"] == SECRET + "SID" and fields["SynoToken"] == SECRET + "Token"
        assert not headers.get("Cookie")
    assert SECRET not in caplog.text + result.output
    assert "SYNO." not in result.output
    for path in nas.state.rglob("*"):
        if path.is_file():
            if os.name == "nt":
                from synology_dsm.windows import check_acl

                check_acl(path)
            else:
                assert path.stat().st_mode & 0o777 == 0o600
            assert SECRET not in path.read_text()


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (400, "AUTH_FAILED"),
        (401, "AUTH_ACCOUNT_BLOCKED"),
        (403, "AUTH_OTP_REQUIRED"),
        (406, "AUTH_OTP_REQUIRED"),
        (408, "AUTH_PASSWORD_EXPIRED"),
    ],
)
def test_durable_breaker_and_local_reset(nas, code, expected):
    nas.errors["login"] = [code]
    for _ in range(2):
        result = nas.run()
        assert result.ok and result.data.capabilities[0].reason == "auth_failed"
        assert expected in [w.code for w in result.warnings]
        assert SECRET not in result.model_dump_json()
    assert nas.count["login"] == 1 and not nas.count["list_share"]
    reset = CliRunner().invoke(
        app, ["auth", "reset", "--config", str(nas.path), "--target", "local", "--profile", "files"]
    )
    assert reset.exit_code == 0 and nas.count["login"] == 1
    assert nas.run().data.capabilities[0].state == "available"


@pytest.mark.parametrize("error", [106, 107, 119, 150, "401", "403"])
def test_one_renewal(nas, error):
    nas.errors["list_share"] = [error]
    assert nas.run().data.capabilities[0].state == "available"
    assert nas.count["login"] == 2 and nas.count["list_share"] == 2


def test_duplicate_login_storm(nas):
    nas.errors["list_share"] = [107] * 4
    assert nas.run().data.capabilities[0].reason == "auth_failed"
    assert nas.count["login"] == 2


def test_legacy_and_permissions(nas):
    nas.errors = {"query": ["404"], "list_share": [105]}
    report = nas.run()
    assert nas.calls[1][0] == "/webapi/query.cgi"
    assert report.data.capabilities[0].reason == "permission_denied"
    assert report.data.capabilities[1].reason == "not_configured"


@pytest.mark.parametrize("nas", ["expired", "mismatch"], indirect=True)
def test_tls_rejected_before_http(nas):
    assert nas.run().error.code == "TLS_ERROR"
    assert not nas.calls


def test_pin_checked_before_http(nas):
    nas.target["tls"] = {}
    assert nas.run().error.code == "TLS_ERROR"
    nas.target["tls"] = {"pin_only": True, "pin_sha256": ["A" * 43 + "="]}
    assert nas.run().error.reason == "pin_mismatch" and not nas.calls
    nas.target["tls"]["pin_sha256"] = [nas.pin]
    assert nas.run().data.capabilities[0].state == "available"
    assert nas.count["login"] == 1


def test_insecure_dev_loopback_only(nas):
    nas.target["tls"] = {"insecure_skip_verify": True}
    assert nas.run().error.reason == "invalid_config" and not nas.calls
    nas.config["environment"] = "development"
    assert "TLS_INSECURE" in {w.code for w in nas.run().warnings}


def test_rejects_redirects_and_unsafe_config(nas):
    nas.errors["query"] = ["302"]
    assert nas.run().error.code == "DSM_ERROR"
    assert len(nas.calls) == 1
    for endpoint in (
        "http://127.0.0.1",
        "https://" + "demo:dummy" + "@host.invalid",
        "https://host/api",
        "https://host?foo",
    ):
        nas.target["endpoint"] = endpoint
        assert nas.run().error.reason == "invalid_config"
    assert len(nas.calls) == 1


def test_wrong_mode_and_conflicting_sources(nas, tmp_path):
    unsafe = nas.write()
    if os.name == "nt":
        # An extra hard link violates the private-state rule on Windows.
        alias = tmp_path / "alias"
        alias.hardlink_to(unsafe)
    else:
        unsafe.chmod(0o644)
    assert capabilities({}, config=nas.path).error.reason == "invalid_config"
    if os.name == "nt":
        alias.unlink()
    assert (
        capabilities({}, config=nas.write(), fixture=tmp_path).error.reason == "conflicting_sources"
    )
    assert not nas.calls


def session_for(nas):
    conn = Settings.load(nas.write()).targets["local"]
    client = Client(conn)
    state = private_dir(nas.state)
    return Session(
        client, conn, "local", "files", state, Audit(state, "local", "test")
    ), client.inventory().apis


@pytest.mark.parametrize("name", [None, "FileStation"])
def test_login_session_name(nas, name):
    if name:
        nas.target["session_name"] = name
    session, apis = session_for(nas)
    session.acquire(apis[AUTH])
    session.close()
    login = next(fields for _, fields, _ in nas.calls if fields["method"] == "login")
    assert login["session"] == (name or "webui")


@pytest.mark.parametrize("name", ["", "dsm skill", "-webui", "x" * 65, "webui&otp_code=1"])
def test_rejects_invalid_session_name(nas, name):
    nas.target["session_name"] = name
    assert nas.run().error.reason == "invalid_config"
    assert not nas.calls


def test_single_flight_and_allowlist(nas):
    session, apis = session_for(nas)
    with ThreadPoolExecutor(24) as pool:
        tickets = list(pool.map(lambda i: session.acquire(apis[AUTH]), range(100)))
    assert nas.count["login"] == 1 and len({id(t) for t in tickets}) == 1
    for api, method in [
        ("SYNO.Core.System", "shutdown"),
        ("SYNO.Storage.CGI.Smart", "secure_erase"),
        (FILES, "delete"),
    ]:
        with pytest.raises(Failure, match="POLICY_DENIED"):
            session.client.post(api, method, 1, "entry.cgi")
    with pytest.raises(Failure, match="POLICY_DENIED"):
        session.client.post(FILES, "list_share", 2, "entry.cgi", fields={"method": "delete"})
    assert len(nas.calls) == 2
    session.close()


def test_audit_tampering_is_reported(nas):
    assert nas.run().ok
    audit = Audit(nas.state, "local", "test")
    assert audit.verify() >= 4
    path = next(nas.state.rglob("*.jsonl"))
    path.write_text(path.read_text().replace("auth.login", "auth.rogue"))
    with pytest.raises(ValueError, match="record 1"):
        audit.verify()
    result = nas.run()
    assert result.ok and "AUDIT_UNAVAILABLE" in [w.code for w in result.warnings]


def test_enrollment_stores_only_device_in_keyring(nas, monkeypatch):
    nas.target["credentials"]["files"]["source"] = "keyring"
    saved = {}
    from types import SimpleNamespace

    backend = SimpleNamespace(
        get_password=lambda *args: SECRET + "Password",
        set_password=lambda service, key, value: saved.update({key: value}),
    )
    monkeypatch.setattr("synology_dsm.auth.credentials.secret_backend", lambda: backend)
    session, apis = session_for(nas)
    session.acquire(apis[AUTH], otp=SecretStr(SECRET + "OTP"))
    session.close()
    assert saved == {"test-files:device_id": SECRET + "Device"}
    assert nas.calls[1][1]["otp_code"] == SECRET + "OTP"
    assert SECRET not in next(nas.state.rglob("*.jsonl")).read_text()


@pytest.mark.parametrize("code", [102, 103, 104])
def test_refresh_inventory_once(nas, code):
    nas.errors["list_share"] = [code] * 3
    result = nas.run()
    assert result.data.capabilities[0].reason == (
        "version_unsupported" if code == 104 else "not_installed"
    )
    assert nas.count["query"] == 2 and nas.count["list_share"] == 2


def test_reject_malicious_inventory_before_login(nas):
    nas.inventory[AUTH] = {"path": "rogue.cgi", "minVersion": 1, "maxVersion": 6}
    assert nas.run().error.code == "POLICY_DENIED"
    assert nas.count["login"] == 0


def test_bad_pin_does_not_fall_back_to_trusted_ca(nas):
    nas.target["tls"]["pin_sha256"] = ["A" * 43 + "="]
    assert nas.run().error.reason == "pin_mismatch"
    assert not nas.calls


def test_secret_file_permissions(nas, tmp_path):
    secret = nas.path.parent / "secret"
    secret.write_text(SECRET + "Password")
    secret.chmod(0o644)
    if os.name == "nt":
        (tmp_path / "link").hardlink_to(secret)
    nas.target["credentials"]["files"].update(source="file", password_file=str(secret))
    result = nas.run()
    assert result.data.capabilities[0].reason == "auth_failed"
    assert not nas.count["login"]
    session, _ = session_for(nas)
    session.reset()
    if os.name == "nt":
        (tmp_path / "link").unlink()
    secret.chmod(0o600)
    assert nas.run().data.capabilities[0].state == "available"
    assert nas.calls[-3][1]["passwd"] == SECRET + "Password"


def test_backoff_across_sessions(nas, monkeypatch):
    session, apis = session_for(nas)
    now = [1000]
    monkeypatch.setattr("synology_dsm.auth.session.time.time", lambda: now[0])
    attempts = []

    def timeout(*args, **kwargs):
        attempts.append(now[0])
        raise Failure("TIMEOUT")

    monkeypatch.setattr(session.client, "post", timeout)
    for timestamp in [1000, 1000.5, 1001, 1002, 1003, 1010, 1899, 1901]:
        now[0] = timestamp
        with pytest.raises(Failure):
            session.acquire(apis[AUTH])
    assert attempts == [1000, 1001, 1003, 1901]


def test_read_timeout_retries_once(nas, monkeypatch):
    session, apis = session_for(nas)
    session.acquire(apis[AUTH])
    calls = []

    def timeout(*args):
        calls.append(1)
        raise Failure("TIMEOUT")

    monkeypatch.setattr(session, "send", timeout)
    with pytest.raises(Failure, match="TIMEOUT"):
        session.read(apis[AUTH], apis[FILES], "list_share")
    assert len(calls) == 2


def test_reset_is_process_independent(nas):
    import subprocess
    import sys

    nas.errors["login"] = [400]
    nas.run()
    script = "from pathlib import Path;import sys;from synology_dsm.core.registry import capabilities;print(capabilities({},config=Path(sys.argv[1])).data.capabilities[0].reason)"
    assert (
        subprocess.check_output([sys.executable, "-c", script, str(nas.path)], text=True).strip()
        == "auth_failed"
    )
    assert nas.count["login"] == 1


def access_fixture(nas, monkeypatch):
    nas.target["credentials"] = {
        role: {"account": SECRET + role, "ref": "test-" + role, "source": "keyring"}
        for role in ("files", "observe")
    }
    nas.inventory[UTILIZATION] = {
        "minVersion": 1,
        "maxVersion": 1,
        "path": "entry.cgi",
        "requestFormat": "JSON",
    }
    nas.data = {
        "shares": [
            {
                "name": "home",
                "additional": {
                    "perm": {"share_right": "RO", "acl": {"read": True, "write": False}}
                },
            },
            {"name": SECRET, "path": "/" + SECRET},
        ]
    }
    nas.distinct_sessions = True

    def read(ref, kind):
        assert kind == "password"
        return SecretStr(SECRET + ref.ref)

    monkeypatch.setattr(credentials, "read", read)
    return lambda: CliRunner().invoke(
        app, ["auth", "verify-access", "--config", str(nas.write()), "--target", "local"]
    )


def test_keyring_comparison(nas, monkeypatch, caplog):
    run = access_fixture(nas, monkeypatch)
    nas.errors = {"list_share": [None, 105], "get": [105, 105], "list": [105, 105]}
    r = run()
    assert r.exit_code == 0, r.output
    doc = json.loads(r.stdout)
    assert doc["distinct_credentials"] and doc["distinct_sessions"]
    files, observer = doc["profiles"].values()
    assert files["shares"] == {
        "status": "ok",
        "home": {"read": True, "write": False},
        "other": 1,
        "visible": 2,
    }
    assert observer["shares"] == {"status": "PERMISSION_DENIED", "code": 105}
    assert files["monitor"]["status"] == observer["monitor"]["status"] == "PERMISSION_DENIED"
    assert files["guests"]["status"] == observer["guests"]["status"] == "PERMISSION_DENIED"
    assert files["logout"] == observer["logout"] == "ok"
    assert doc["audit_verified"] == Audit(nas.state, "local", "").verify()
    assert SECRET not in r.output + caplog.text
    for path in nas.state.rglob("*"):
        if path.is_file():
            assert SECRET not in path.read_text()
    assert nas.count == {"query": 1, "login": 2, "list_share": 2, "get": 2, "list": 2, "logout": 2}
    cookies = []
    for path, fields, headers in nas.calls:
        assert path == "/webapi/entry.cgi"
        assert not fields.keys() & {"device_id", "device_name", "enable_device_token", "otp_code"}
        if fields["method"] == "list_share":
            assert fields["additional"] == '["perm"]'
            cookies.append(headers["Cookie"])
    assert len(set(cookies)) == 2


@pytest.mark.parametrize("shared", ["account", "ref", "password", "session"])
def test_access_rejects_shared_identity(nas, monkeypatch, shared):
    run = access_fixture(nas, monkeypatch)
    if shared in ("account", "ref"):
        profiles = nas.target["credentials"]
        profiles["observe"][shared] = profiles["files"][shared]
    elif shared == "password":
        monkeypatch.setattr(credentials, "read", lambda *args: SecretStr(SECRET))
    else:
        nas.distinct_sessions = False
    result = run()
    assert result.exit_code == 1 and "POLICY_DENIED" in result.output
    assert nas.count["list_share"] == nas.count["get"] == nas.count["list"] == 0
    assert nas.count["login"] == nas.count["logout"] == (2 if shared == "session" else 0)


def test_access_no_relogin_or_escalation(nas, monkeypatch):
    run = access_fixture(nas, monkeypatch)
    nas.errors = {"login": [400, None], "list_share": [107]}
    result = run()
    assert result.exit_code == 1
    data = json.loads(result.stdout)["profiles"]
    assert data["files"]["login"] == "AUTH_FAILED"
    assert data["observe"]["shares"]["status"] == "AUTH_EXPIRED"
    assert nas.count == {"query": 1, "login": 2, "list_share": 1, "logout": 1}


def test_keyring_unavailable_and_missing_monitor(nas, monkeypatch):
    run = access_fixture(nas, monkeypatch)
    del nas.inventory[UTILIZATION]

    def reader(ref, kind):
        if ref.ref == "test-observe":
            raise Failure("AUTH_FAILED", "credential_unavailable")
        return SecretStr(SECRET)

    monkeypatch.setattr(credentials, "read", reader)
    outcome = run()
    assert outcome.exit_code == 1
    report = json.loads(outcome.stdout)
    assert report["profiles"]["observe"] == {"keyring": "unavailable"}
    assert report["profiles"]["files"]["monitor"] == {"status": "unsupported"}
    assert report["distinct_credentials"] is report["distinct_sessions"] is None
    assert nas.count["login"] == nas.count["logout"] == 1 and not nas.count["get"]


def test_access_probe_method_scope(nas):
    session, _ = session_for(nas)
    with pytest.raises(Failure, match="POLICY_DENIED"):
        session.client.post(UTILIZATION, "get", 1, "entry.cgi")
    client = Client(Settings.load(nas.path).targets["local"], access_probe=True)
    for api, method, version, fields in [
        (UTILIZATION, "set", 1, {}),
        (FILES, "list_share", 2, {"additional": "anything"}),
        (FILES, "delete", 2, {}),
    ]:
        with pytest.raises(Failure, match="POLICY_DENIED"):
            client.post(api, method, version, "entry.cgi", fields=fields)
    assert nas.count == {"query": 1}






@pytest.mark.parametrize(
    "perm, expected",
    [
        ({"acl": {"read": True, "write": False}}, {"read": True, "write": False}),
        ({"share_right": "RO"}, {"read": True, "write": False}),
        ({"share_right": "RW", "acl": {"read": True}}, {"read": True, "write": True}),
        ({"share_right": "RO", "acl": {"read": True, "write": True}}, {"read": True, "write": None}),
        ({"share_right": "NA", "acl": {"read": "yes"}}, {"read": None, "write": None}),
    ],
)
def test_access_share_rights(nas, monkeypatch, perm, expected):
    run = access_fixture(nas, monkeypatch)
    nas.data = {
        "shares": [
            {"name": "demo-share", "additional": {"perm": perm}},
            {"name": "demo-share-test", "additional": {"perm": perm}},
        ],
    }
    result = run()
    assert result.exit_code == 0, result.output
    shares = json.loads(result.stdout)["profiles"]["files"]["shares"]
    assert shares["test"] == expected
    assert shares["other"] == 1 and shares["visible"] == 2




def test_access_incomplete_inventory_and_malformed_grants(nas, monkeypatch):
    run = access_fixture(nas, monkeypatch)
    nas.inventory[UTILIZATION]["path"] = "untrusted.cgi"
    nas.data = {
        "shares": [{"name": "home", "additional": {"perm": {"read": "true", "write": 1}}}],
        "total": 2,
    }
    result = run()
    assert result.exit_code == 0
    profile = json.loads(result.stdout)["profiles"]["files"]
    assert profile["shares"]["home"] == {"read": None, "write": None}
    assert profile["shares"]["status"] == "partial"
    assert profile["monitor"] == {"status": "unsupported"}
    assert nas.count["get"] == 0
