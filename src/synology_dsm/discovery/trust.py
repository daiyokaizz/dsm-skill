"""TOFU certificate inspection and SPKI pin persistence (SECURITY.md §4)."""

import hashlib
import socket
import ssl
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from cryptography import x509

from synology_dsm.config import Settings, private_text
from synology_dsm.sources.webapi.client import spki_pin
from synology_dsm.sources.webapi.errors import Failure
from synology_dsm.state import save_bytes


def inspect_peer_cert(endpoint: str, *, timeout: float = 5.0) -> dict:
    """Connect over TLS without sending HTTP bytes and return leaf certificate metadata."""
    url = urlsplit(endpoint)
    if url.scheme != "https" or not url.hostname:
        raise Failure("INVALID_ARGUMENT", "direct_https_required")
    port = url.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((url.hostname, port), timeout=timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=url.hostname) as sock,
        ):
            der = sock.getpeercert(binary_form=True)
    except ssl.SSLError:
        raise Failure("TLS_ERROR", "verification_failed") from None
    except TimeoutError:
        raise Failure("TIMEOUT", "transport_timeout") from None
    except OSError:
        raise Failure("CONNECTION_FAILED", "transport_failed") from None
    if not der:
        raise Failure("TLS_ERROR", "missing_certificate")
    cert = x509.load_der_x509_certificate(der)
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans.extend(ext.get_values_for_type(x509.DNSName))
        sans.extend(str(ip) for ip in ext.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        pass
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": sans,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "cert_sha256": hashlib.sha256(der).hexdigest(),
        "spki_sha256": spki_pin(der),
    }


def pin_config(config_path: Path, target: str, pin: str) -> bool:
    """Atomically append an SPKI pin to targets[target].tls.pin_sha256 on a 0600 YAML config."""
    raw = yaml.safe_load(private_text(config_path))
    Settings.model_validate(raw)
    target_cfg = raw["targets"][target]
    tls_cfg = target_cfg.setdefault("tls", {})
    pins = list(tls_cfg.get("pin_sha256") or [])
    if pin in pins:
        return False
    pins.append(pin)
    tls_cfg["pin_sha256"] = pins
    Settings.model_validate(raw)
    rendered = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True).encode()
    save_bytes(config_path, rendered)
    return True
