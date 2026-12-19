"""Fact model and multi-source precedence merger (ARCHITECTURE §5, API-MATRIX §5, T27).

Pure projection module: never imports sources/ or auth/.
"""

from dataclasses import dataclass
from datetime import datetime

from synology_dsm.core.contract import Tier, Warning


@dataclass(frozen=True)
class SourceRef:
    tier: Tier
    source: str
    version: int | None = None


@dataclass(frozen=True)
class Fact[T]:
    value: T | None
    observed_at: datetime
    source: SourceRef


def merge_fact[T](
    field: str,
    primary: Fact[T] | None,
    secondary: Fact[T] | None,
    *,
    domain: str,
    subject: str,
    warnings: list[Warning],
) -> Fact[T] | None:
    """Merge primary (WebAPI) and optional independent secondary (SNMP) facts.

    Rules (API-MATRIX §5):
    - Primary wins when observed (not None and not 'unknown').
    - Secondary fills missing/unknown primary values and records FALLBACK_SOURCE_USED.
    - When both sources observe conflicting non-empty values, primary is kept and a
      FIELD_CONFLICT warning showing both values is emitted.
    """
    p_missing = primary is None or primary.value is None or primary.value == "unknown"
    s_missing = secondary is None or secondary.value is None or secondary.value == "unknown"

    if p_missing and s_missing:
        return primary or secondary
    if p_missing:
        warnings.append(
            Warning(
                code="FALLBACK_SOURCE_USED",
                domain=domain,
                message=f"{subject}.{field} filled from secondary source {secondary.source.source}.",
            )
        )
        return secondary
    if s_missing:
        return primary
    if primary.value != secondary.value:
        warnings.append(
            Warning(
                code="FIELD_CONFLICT",
                domain=domain,
                message=(
                    f"{subject}.{field} conflict: primary={primary.value!r} "
                    f"({primary.source.source}) vs secondary={secondary.value!r} "
                    f"({secondary.source.source})."
                ),
            )
        )
    return primary


DISK_PRECEDENCE_FIELDS = (
    "model",
    "firmware",
    "size_bytes",
    "temperature_c",
    "health",
    "bad_sector_count",
    "ssd_life_remaining_pct",
    "power_on_hours",
    "role",
)


def merge_disk_facts(
    disk_id: str,
    primary: dict[str, Fact],
    secondary: dict[str, Fact] | None,
    warnings: list[Warning],
) -> dict[str, Fact]:
    """Apply API-MATRIX §5 field-source precedence for one disk."""
    sec = secondary or {}
    merged: dict[str, Fact] = {}
    for field in DISK_PRECEDENCE_FIELDS:
        chosen = merge_fact(
            field,
            primary.get(field),
            sec.get(field),
            domain="storage",
            subject=f"disk:{disk_id}",
            warnings=warnings,
        )
        if chosen is not None:
            merged[field] = chosen
    # Serial is never populated from SNMP (API-MATRIX §5: Enterprise-only -> primary or null).
    if "serial" in primary:
        merged["serial"] = primary["serial"]
    return merged
