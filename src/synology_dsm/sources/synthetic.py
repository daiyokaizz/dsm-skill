"""Strict local scenarios. No endpoint, credential or live-evidence fields."""

from importlib.resources import files
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from synology_dsm.core.contract import Model, TargetId
from synology_dsm.discovery.inventory import Entry

Canary = Literal["ok", "denied", "timeout", "stopped", "incomplete", "not_configured"]
Domain = Literal["file.list", "vm.list", "container.list"]


class Snapshot(Model):
    entry: Entry
    query: Entry | None = None


class Scenario(Model):
    inventory: str
    auth: Literal["ok", "failed"]
    enabled: list[Literal["OBSERVE", "READ"]] = Field(default_factory=lambda: ["OBSERVE", "READ"])
    checks: dict[Domain, Canary]


class Dataset(Model):
    kind: Literal["synthetic"]
    default_target: TargetId | None = None
    inventories: dict[str, Snapshot]
    targets: dict[TargetId, Scenario] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_references(self):
        if self.default_target is not None and self.default_target not in self.targets:
            raise ValueError("Unknown default target")
        if any(s.inventory not in self.inventories for s in self.targets.values()):
            raise ValueError("Unknown inventory")
        return self

    @property
    def default(self):
        return self.default_target or (next(iter(self.targets)) if len(self.targets) == 1 else None)


def load_fixture(path: Path | None) -> Dataset:
    resource = path if path is not None else files(__package__).joinpath("synthetic.json")
    if not resource.is_file():
        raise ValueError("Expected a regular file")
    with resource.open("rb") as stream:
        content = stream.read(2_000_001)
    if len(content) > 2_000_000:
        raise ValueError("Fixture too large")
    return Dataset.model_validate_json(content)
