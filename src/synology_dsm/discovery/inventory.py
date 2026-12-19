"""Pure API.Info parsing and version negotiation. No transport I/O."""

import json
from dataclasses import dataclass
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import Field, PositiveInt, model_validator

from synology_dsm.core.contract import DiscoveredApi, Model

# In P1A the Docker v1 entry is only a simulated negotiation, never a live mapping.
VERSIONS = {
    "SYNO.API.Auth": (6,),
    "SYNO.FileStation.Info": (2,),
    "SYNO.FileStation.CheckPermission": (3,),
    "SYNO.FileStation.CreateFolder": (2,),
    "SYNO.FileStation.Upload": (2,),
    "SYNO.FileStation.Rename": (2,),
    "SYNO.FileStation.CopyMove": (3,),
    "SYNO.FileStation.Delete": (2,),
    "SYNO.FileStation.List": (2,),
    "SYNO.FileStation.MD5": (2,),
    "SYNO.FileStation.DirSize": (2,),
    "SYNO.FileStation.Search": (2,),
    "SYNO.FileStation.Download": (2,),
    "SYNO.Virtualization.API.Guest": (1,),
    "SYNO.Docker.Container": (1,),
}


class ApiInfo(Model):
    path: str = Field(pattern=r"^[A-Za-z0-9_-]+\.cgi$")
    minimum: PositiveInt = Field(alias="minVersion")
    maximum: PositiveInt = Field(alias="maxVersion")
    request_format: Literal["JSON"] | None = Field(None, alias="requestFormat")

    @model_validator(mode="after")
    def ordered_range(self):
        if self.minimum > self.maximum:
            raise ValueError("Inverted API version range")
        return self


ApiMap = Annotated[dict[str, ApiInfo], Field(max_length=4096)]
Entry = ApiMap | Literal["404", "non_json", "timeout"]


@dataclass(frozen=True)
class Inventory:
    path: str
    apis: dict[str, DiscoveredApi]
    inventory_hash: str


def select_version(info: ApiInfo, tested: tuple[int, ...]) -> int | None:
    return max((v for v in tested if info.minimum <= v <= info.maximum), default=None)


def discover(entry: Entry, query: Entry | None = None) -> Inventory:
    legacy = entry in ("404", "non_json")
    raw = query if legacy else entry
    if raw == "timeout":
        raise TimeoutError
    if not isinstance(raw, dict) or not raw:
        raise ValueError("Missing inventory")
    apis = {
        name: DiscoveredApi(
            name=name,
            path=info.path,
            min_version=info.minimum,
            max_version=info.maximum,
            request_format=info.request_format,
            selected_version=select_version(info, VERSIONS.get(name, ())),
        )
        for name, info in raw.items()
    }
    wire = {name: info.model_dump() for name, info in raw.items()}
    canonical = json.dumps(wire, sort_keys=True, separators=(",", ":")).encode()
    return Inventory("query.cgi" if legacy else "entry.cgi", apis, sha256(canonical).hexdigest())


def encode_params(api: DiscoveredApi, params: dict) -> dict[str, str]:
    """Encode non-auth method parameters, before form or multipart serialization."""

    def encode(value):
        if api.request_format == "JSON" or isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if isinstance(value, list):
            return ",".join(str(x).replace("\\", "\\\\").replace(",", "\\,") for x in value)
        return str(value).lower() if isinstance(value, bool) else str(value)

    return {key: encode(value) for key, value in params.items()}
