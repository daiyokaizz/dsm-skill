"""Render the public contract deterministically from the tool registry."""

import argparse
import json
from pathlib import Path

from synology_dsm.actions.sandbox import Sandbox
from synology_dsm.actions.store import Caller
from synology_dsm.core.contract import ToolResult
from synology_dsm.core.contract.extras import SPECS as EXTRA_SPECS
from synology_dsm.core.monitor import SPECS

OUTPUT = Path(__file__).resolve().parents[1] / "schemas" / "tools"


def schemas():
    models = {
        name: (spec.input_model, spec.output_model)
        for name, spec in Sandbox(OUTPUT).catalog(Caller.cli()).items()
    }
    # Configured CLI observations and Tier B extra contracts share deterministic schemas.
    for name, (query, output) in (*SPECS.items(), *EXTRA_SPECS.items()):
        models.setdefault(name, (query, ToolResult[output]))
    for name, (query, output) in models.items():
        for kind, model, mode in (
            ("input", query, "validation"),
            ("output", output, "serialization"),
        ):
            schema = model.model_json_schema(by_alias=True, mode=mode)
            yield (
                OUTPUT / f"{name}.{kind}.json",
                json.dumps(schema, indent=2, sort_keys=True) + "\n",
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = dict(schemas())
    if args.check:
        changed = {p for p, text in expected.items() if not p.exists() or p.read_text() != text}
        changed.update(set(OUTPUT.glob("*.json")) - expected.keys())
        if changed:
            raise SystemExit("Schema drift: " + ", ".join(sorted(p.name for p in changed)))
    else:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        for path, text in expected.items():
            path.write_text(text)


if __name__ == "__main__":
    main()
