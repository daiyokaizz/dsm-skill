"""Contract tests for target identity pinning, TOFU dsm trust, and redacted audit forwarders."""

import json
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest
import yaml
from typer.testing import CliRunner

from synology_dsm.audit import Audit
from synology_dsm.config import AuditForward, Settings
from synology_dsm.discovery.identity import reset_identity
from synology_dsm.discovery.trust import inspect_peer_cert, pin_config
from synology_dsm.sources.webapi.monitor import IDENTITY
from synology_dsm.state import private_dir
from synology_dsm.transports.cli import app
from tests.contract.test_live_monitor import peer  # noqa: F401
from tests.contract.test_readonly import SECRET, nas  # noqa: F401


def test_target_identity_pinning_detects_nas_swap_and_supports_reset(peer):  # noqa: F811
    first = peer.invoke("system.overview")
    assert first.ok and first.data.model == "DemoNAS" and first.data.serial is None
    id_files = list(peer.state.glob("identity-*.json"))
    assert len(id_files) == 1
    assert SECRET not in id_files[0].read_text()
    if os.name != "nt":
        assert id_files[0].stat().st_mode & 0o777 == 0o600

    # Same model + serial succeeds.
    assert peer.invoke("system.overview").ok

    # Swapped NAS serial must fail with TLS_ERROR / target_identity_changed.
    peer.monitor[(IDENTITY, None)]["serial"] = "DIFFERENT-SERIAL-999"
    swapped = peer.invoke("system.overview")
    assert not swapped.ok
    assert swapped.error.code == "TLS_ERROR" and swapped.error.reason == "target_identity_changed"

    # Explicit operator identity reset allows trusting the replacement hardware.
    assert reset_identity(peer.state, "local") is True
    assert reset_identity(peer.state, "local") is False
    assert peer.invoke("system.overview").ok


def test_tofu_trust_inspect_and_pin_config(nas, tmp_path):  # noqa: F811
    cfg = nas.write()
    info = inspect_peer_cert(nas.target["endpoint"])
    assert info["spki_sha256"] == nas.pin
    assert len(info["cert_sha256"]) == 64
    assert not nas.calls  # TLS handshake only; zero HTTP requests sent.

    runner = CliRunner()
    shown = runner.invoke(app, ["trust", "--config", str(cfg), "--show-only"])
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.stdout)["spki_sha256"] == nas.pin
    assert not nas.calls

    # Interactive confirmation required when modifying config or resetting identity.
    assert runner.invoke(app, ["trust", "--config", str(cfg)]).exit_code != 0
    assert runner.invoke(app, ["trust", "--config", str(cfg), "--reset-identity"]).exit_code != 0
    assert (
        runner.invoke(
            app, ["--sandbox", str(tmp_path / "sim"), "trust", "--config", str(cfg), "--show-only"]
        ).exit_code
        != 0
    )

    # pin_config writes SPKI pin atomically, preserves 0600 mode, and is idempotent.
    assert pin_config(cfg, "local", nas.pin) is True
    assert pin_config(cfg, "local", nas.pin) is False
    if os.name != "nt":
        assert cfg.stat().st_mode & 0o777 == 0o600
    reloaded = Settings.load(cfg)
    assert reloaded.targets["local"].tls.pin_sha256 == [nas.pin]


def test_audit_forwarders_syslog_rfc5424_and_webhook(tmp_path):
    received_webhook = []

    class Hook(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            received_webhook.append(json.loads(raw))
            self.send_response(204)
            self.end_headers()

    hook_server = HTTPServer(("127.0.0.1", 0), Hook)
    hook_port = hook_server.server_address[1]
    hook_thread = Thread(target=hook_server.handle_request, daemon=True)
    hook_thread.start()

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(2.0)
    udp_port = udp.getsockname()[1]

    try:
        state = private_dir(tmp_path / "state")
        forward = AuditForward(
            syslog=f"127.0.0.1:{udp_port}",
            webhook=f"http://127.0.0.1:{hook_port}/audit",
        )
        audit = Audit(state, "home", "01J00000000000000000000000", forward=forward)
        audit.event("dsm.system.overview", "OK", "observe")
        assert not audit.failed and audit.verify() == 1

        datagram, _ = udp.recvfrom(4096)
        text = datagram.decode("utf-8")
        assert text.startswith("<134>1 ") and " dsm-skill synology-dsm - dsm.system.overview - " in text
        syslog_row = json.loads(text.split(" - ", 2)[2])
        assert syslog_row["event"] == "dsm.system.overview" and syslog_row["outcome"] == "OK"

        hook_thread.join(timeout=2.0)
        assert len(received_webhook) == 1
        assert received_webhook[0] == syslog_row
        assert not {"target", "uid", "request_id"} & syslog_row.keys()
        assert SECRET not in text
    finally:
        udp.close()
        hook_server.server_close()

    # Production config rejects plaintext http:// webhook.
    cfg = tmp_path / "prod.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "environment": "production",
                "state_dir": str(tmp_path / "st2"),
                "audit": {"forward": {"webhook": f"http://127.0.0.1:{hook_port}/audit"}},
                "targets": {
                    "home": {
                        "endpoint": "https://nas.example.invalid:5001",
                        "credentials": {
                            "files": {"account": "u", "ref": "r1", "source": "keyring"}
                        },
                    }
                },
            }
        )
    )
    cfg.chmod(0o600)
    with pytest.raises(ValueError):
        Settings.load(cfg)
