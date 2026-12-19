"""T80. Exercise all declared routes directly, without constructing a connection."""

import json

import pytest

from synology_dsm.sources.webapi import client, monitor, writes
from synology_dsm.sources.webapi.errors import Failure


def check_route(transport, api, method, version, path, fields):
    transport._check_request(api, method, version, path, fields, {})
    for bad in (
        (api, method, version, "other.cgi", fields, {}),
        (api, method, version + 100, path, fields, {}),
        (api, "unlisted", version, path, fields, {}),
        (api, method, version, path, {**fields, "unknown": "x"}, {}),
        (api, method, version, path, fields, {"Other": "x"}),
    ):
        with pytest.raises(Failure) as exc:
            transport._check_request(*bad)
        assert exc.value.error.code == "POLICY_DENIED"


@pytest.mark.parametrize("key", sorted(client.ALLOWED))
def test_read_routes(key):
    reader = object.__new__(client.Client)
    reader.access_probe = False
    version, paths = client.ALLOWED[key]
    for path in paths:
        check_route(reader, *key, version, path, {})
        check_route(object.__new__(writes.WriteClient), *key, version, path, {})


@pytest.mark.parametrize("key", sorted(writes.WRITE_ALLOWED))
def test_write_routes_are_exclusive(key):
    reader = object.__new__(client.Client)
    reader.access_probe = False
    observer = object.__new__(monitor.MonitorClient)
    observer.access_probe = True
    version, paths = writes.WRITE_ALLOWED[key]
    for path in paths:
        check_route(object.__new__(writes.WriteClient), *key, version, path, {})
        for readonly in (reader, observer):
            with pytest.raises(Failure):
                readonly._check_request(*key, version, path, {}, {})


@pytest.mark.parametrize("label", sorted(monitor.READS))
def test_monitor_routes(label):
    observer = object.__new__(monitor.MonitorClient)
    observer.access_probe = True
    api, method, versions, params = monitor.READS[label]
    for version in versions:
        check_route(
            observer,
            api,
            method,
            version,
            monitor.ENTRY,
            {k: json.dumps(v) for k, v in params.items()},
        )


@pytest.mark.parametrize("key", sorted(client.PROBE_METHODS))
def test_probe_routes(key):
    probe = object.__new__(client.Client)
    probe.access_probe = True
    version, paths = client.ALLOWED.get(key, (1, {"entry.cgi"}))
    for path in paths:
        check_route(probe, *key, version, path, {})
