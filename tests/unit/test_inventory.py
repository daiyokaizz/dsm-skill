from copy import deepcopy

import pytest
from pydantic import ValidationError

from synology_dsm.discovery.inventory import ApiInfo, discover, encode_params, select_version


def info(low=1, high=7, fmt=None):
    return ApiInfo(path="entry.cgi", minVersion=low, maxVersion=high, requestFormat=fmt)


@pytest.mark.parametrize("entry", ["404", "non_json"])
def test_legacy_fallback(entry):
    query = {"SYNO.API.Auth": info()}
    legacy = discover(entry, query)
    assert legacy.path == "query.cgi"
    assert legacy.apis == discover(query).apis
    assert discover(query, "timeout").path == "entry.cgi"
    with pytest.raises(TimeoutError):
        discover("timeout", query)


def test_versions():
    assert select_version(info(2, 5), (3, 1, 4, 7)) == 4
    assert select_version(info(4, 5), (3, 6)) is None
    result = discover(
        {name: info() for name in ("SYNO.API.Auth", "SYNO.FileStation.Upload", "other")}
    )
    assert [api.selected_version for api in result.apis.values()] == [6, 2, None]
    assert discover({"SYNO.API.Auth": info(7)}).apis["SYNO.API.Auth"].selected_version is None
    with pytest.raises(ValidationError):
        info(5, 4)


def test_hash_and_format_aware_encoding():
    raw = {"A": info(), "B": info()}
    first = discover(raw)
    assert first.inventory_hash == discover(dict(reversed(list(raw.items())))).inventory_hash
    changed = deepcopy(raw)
    changed["A"] = info(fmt="JSON")
    second = discover(changed)
    assert first.inventory_hash != second.inventory_hash
    params = {"names": ["a,b", r"c\d"], "path": "/AI", "flag": False}
    assert encode_params(first.apis["A"], params) == {
        "names": r"a\,b,c\\d",
        "path": "/AI",
        "flag": "false",
    }
    assert encode_params(second.apis["A"], params) == {
        "names": r'["a,b","c\\d"]',
        "path": '"/AI"',
        "flag": "false",
    }
