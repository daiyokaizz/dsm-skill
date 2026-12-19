"""Static checks only. Never serialize settings or dereference paths from the YAML."""

from pathlib import Path

from synology_dsm.config import Settings


def diagnose(config: Path, target: str | None, *, launcher_ok: bool) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    report = {
        "mode": "offline",
        "errors": errors,
        "warnings": warnings,
        "not_checked": [
            "credentials",
            "tls_handshake",
            "dsm_login",
            "remote_permissions",
            "audit_chain",
        ],
    }
    if not launcher_ok:
        errors.append("launcher_missing_or_unsafe")
    try:
        settings = Settings.load(config.expanduser())
    except (ValueError, RuntimeError, OSError):
        errors.append("private_config_invalid_or_unreadable")
        return report

    selected = settings.default if target is None else target
    if selected is None:
        errors.append("target_required")
        return report
    if selected not in settings.targets:
        errors.append("unknown_target")
        return report

    conn = settings.targets[selected]
    if conn.tls.insecure_skip_verify:
        errors.append("tls_verification_disabled")
    if conn.tls.ca_file:
        report["not_checked"].append("ca_file")
    if conn.tls.pin_only:
        warnings.append("pin_only_trust")
    observe = conn.credentials.get("observe")
    files = conn.credentials.get("files")
    if not observe and not files:
        errors.append("no_profiles")
    elif not observe:
        warnings.append("monitoring_unconfigured")
    elif not observe.protected:
        errors.append("monitoring_requires_protected_source")
    if (
        observe
        and files
        and (
            files.account.casefold() == observe.account.casefold()
            or files.ref.casefold() == observe.ref.casefold()
        )
    ):
        errors.append("profiles_not_isolated")
    if files and not files.protected:
        warnings.append("unmanaged_files_source")
    if not conn.file_policy.read_roots:
        warnings.append("file_reads_disabled")
    elif not files:
        errors.append("read_roots_without_files_profile")
    if conn.file_policy.write_roots:
        warnings.append("write_roots_configured_outside_mcp")
    return report
