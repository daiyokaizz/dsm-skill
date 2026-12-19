"""Registered tools and their typed entry points, independent of CLI frameworks."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from time import monotonic_ns

from ulid import ULID

from synology_dsm.config import Settings
from synology_dsm.core import reads
from synology_dsm.core.contract import CapabilitiesInput, CapabilityReport, Error, Model, ToolResult
from synology_dsm.discovery.capabilities import synthetic_report
from synology_dsm.discovery.inventory import discover
from synology_dsm.discovery.readonly import connected_report
from synology_dsm.sources.synthetic import load_fixture
from synology_dsm.sources.webapi.errors import Failure

CapabilitiesResult = ToolResult[CapabilityReport]


def capabilities(
    arguments: dict,
    *,
    fixture: Path | None = None,
    config: Path | None = None,
    diagnostics: bool = False,
) -> CapabilitiesResult:
    start = monotonic_ns()
    target = ""
    request_id = str(ULID())
    request = None
    data, error, observed, cache_info = None, None, None, None
    warnings, provenance = [], []
    try:
        request = CapabilitiesInput.model_validate(arguments)
        target = request.target or ""
        if fixture is not None and config is not None:
            raise Failure("INVALID_ARGUMENT", "conflicting_sources")
        dataset = Settings.load(config) if config is not None else load_fixture(fixture)
        target = request.target or dataset.default or ""
        if not target:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="target_required",
                message="Select a target. This dataset has no default.",
            )
        elif target not in dataset.targets:
            error = Error(
                code="TARGET_UNKNOWN",
                reason="unknown_target",
                message="Target is not in this dataset.",
            )
        elif isinstance(dataset, Settings):
            data, provenance, cache_info = connected_report(
                dataset, target, request_id, diagnostics, warnings, refresh=request.refresh
            )
            observed = data.discovered_at
        else:
            snapshot = dataset.inventories[dataset.targets[target].inventory]
            inventory = discover(snapshot.entry, snapshot.query)
            observed = datetime.now(UTC)
            data, warnings, provenance = synthetic_report(
                dataset, target, inventory, observed, diagnostics
            )
    except Failure as exc:
        error = exc.error
        if error.upstream and not diagnostics:
            error.upstream.api = None
            error.upstream.method = None
    except TimeoutError:
        error = Error(
            code="TIMEOUT",
            reason="inventory_timeout",
            retryable=True,
            message="Simulated inventory request timed out.",
        )
    except (OSError, ValueError):
        # Never echo file contents, paths or arbitrary validation inputs.
        if config is not None and request is not None:
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_config",
                message="Cannot use local configuration or private state.",
            )
        else:
            invalid_input = request is None
            error = Error(
                code="INVALID_ARGUMENT",
                reason="invalid_input" if invalid_input else "invalid_fixture",
                message="Invalid tool arguments."
                if invalid_input
                else "Cannot read synthetic fixture.",
            )
    return CapabilitiesResult(
        ok=error is None,
        target=target,
        tool="dsm.capabilities",
        request_id=request_id,
        observed_at=observed if data else None,
        duration_ms=(monotonic_ns() - start) // 1_000_000,
        data=data,
        error=error,
        warnings=warnings,
        provenance=provenance,
        cache=cache_info,
    )


@dataclass(frozen=True)
class Tool:
    input_model: type[Model]
    output_model: type[ToolResult]
    run: Callable[..., ToolResult]
    description: str


REGISTRY = {
    "dsm.capabilities": Tool(
        CapabilitiesInput,
        CapabilitiesResult,
        capabilities,
        "Describe simulated NAS capabilities and permission limitations.",
    )
}
for name, (inputs, output, description) in reads.SPECS.items():
    REGISTRY[name] = Tool(inputs, ToolResult[output], partial(reads.run, name), description)
