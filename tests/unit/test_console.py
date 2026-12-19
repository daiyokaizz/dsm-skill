"""The local console shares policy, never agent or DSM credentials."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from synology_dsm.actions import sandbox, store
from synology_dsm.actions.sandbox import Sandbox
from synology_dsm.actions.store import Caller
from synology_dsm.transports import console
from synology_dsm.transports.cli import app

HOST = "127.0.0.1:7348"
ORIGIN = "http://" + HOST
TICKET = "fixture-only"
OWNER = Caller.cli()
OTHER = Caller("mcp", "api-" + "a" * 24)
GRANT = {
    "principal": OTHER.principal,
    "path": "/AI/reports",
    "mode": "write",
    "ttl": 900,
    "expected": None,
}


def browser(box):
    return TestClient(
        console.create_console(box, HOST, TICKET),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN, "Authorization": "Bearer " + TICKET},
    )


def sign_in(client):
    session = client.post("/api/session", json={}).json()["session"]
    client.headers["authorization"] = "Bearer " + session


@pytest.fixture
def box(tmp_path):
    return Sandbox(tmp_path / "mock")


@pytest.fixture
def post(box):
    with browser(box) as client:
        sign_in(client)

        def request(verb, data=None, code=200):
            r = client.post("/api/" + verb, json=data or {})
            assert r.status_code == code, r.text
            return r.json()

        yield request


def test_console_transport(box):
    with browser(box) as client:
        for path, media in [
            ("/", "text/html"),
            ("/console.js", "text/javascript"),
            ("/console.css", "text/css"),
        ]:
            r = client.get(path)
            assert r.status_code == 200 and media in r.headers["content-type"]
            assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
            assert r.headers["cache-control"] == "no-store"
            assert TICKET not in r.text
        for url in ("/openapi.json", "/mcp", "/docs", "/console.py", "/tools", "/api/overview"):
            assert client.get(url).status_code in (404, 405)
        for headers in (
            {"host": "localhost:7348"},
            {"origin": "null"},
            {"origin": "https://other.test"},
        ):
            r = client.post("/api/session", headers=headers, json={})
            assert r.status_code == 403 and "access-control-allow-origin" not in r.headers
        del client.headers["origin"]
        assert client.post("/api/session", json={}).status_code == 403
        client.headers["origin"] = ORIGIN
        assert client.post("/api/session?key=x", json={}).status_code == 403
        assert client.post("/api/session", content=b"{}").status_code == 415
        assert client.post("/api/overview", json={}).status_code == 401
        assert client.post("/api/session", json={"x": "a" * 8192}).status_code == 413
        sign_in(client)
        assert (
            client.post(
                "/api/session", headers={"Authorization": "Bearer " + TICKET}, json={}
            ).status_code
            == 401
        )
        assert client.post("/api/overview", json={}).status_code == 200
        assert client.post("/api/logout", json={}).status_code == 200
        assert client.post("/api/freeze", json={}).status_code == 401


def test_ticket_and_session_expire(box, monkeypatch):
    from types import SimpleNamespace

    clock = 0
    monkeypatch.setattr(console, "time", SimpleNamespace(monotonic=lambda: clock))
    with browser(box) as client:
        clock = 301
        assert client.post("/api/session", json={}).status_code == 401
    with browser(box) as client:
        sign_in(client)
        clock += 1801
        assert client.post("/api/overview", json={}).status_code == 401


def test_grants_stale_and_invalid(post, box):
    for changes in ({"ttl": 86401}, {"ttl": True}, {"expected": 1}, {"actor": "secret-canary"}):
        assert post("grant", GRANT | changes, 400) == {"error": "invalid_input"}
    for changes in ({"path": "/home"}, {"path": "/AI/../backup"}, {"principal": "admin"}):
        post("grant", GRANT | changes, 409)
    post("grant", GRANT)
    post("grant", GRANT | {"path": "/AI"}, 409)
    view = post("overview")
    assert "secret-canary" not in str(view)
    assert view["folders"] == ["/AI", "/AI/reports", "/backup"]
    assert box.catalog(OTHER)["dsm.file.list"].run({"path": GRANT["path"]}).ok
    assert not box.catalog(OWNER)["dsm.file.list"].run({"path": GRANT["path"]}).ok
    assert post("grant", GRANT, 409)["error"] == "stale_preview"
    edit = GRANT | {"expected": view["grants"][0]["revision"], "mode": "read"}
    post("grant", edit)
    post("grant", edit | {"mode": "revoke"}, 409)
    post("grant", edit | {"mode": "revoke", "expected": post("overview")["grants"][0]["revision"]})
    assert not post("overview")["grants"]


def prepare(box, folder="/home"):
    tools = box.catalog(OTHER)
    assert (
        tools["dsm.file.upload"]
        .run(
            {
                "dest_dir": folder,
                "name": "note",
                "source": {"kind": "inline", "content": "secret-canary"},
            }
        )
        .ok
    )
    r = tools["dsm.file.delete"].run({"paths": [folder + "/note"]})
    return {"key": r.error.details["action"]["action_id"], "expected": "pending"}


def test_decision_and_trash(post, box):
    post("grant", GRANT)
    request = prepare(box, GRANT["path"])
    view = post("overview")
    assert "secret-canary" not in str(view)
    assert "params" not in view["actions"][0]
    assert view["actions"][0]["state"] == "pending"
    post("execute", request, 404)
    post("approve", request)
    post("approve", request, 409)
    post("reject", request, 409)
    assert post("overview")["trash"] == []
    execute = {"action_id": request["key"]}
    assert not box.catalog(OWNER)["dsm.action.execute"].run(execute).ok
    assert box.catalog(OTHER)["dsm.action.execute"].run(execute).ok
    recovery = {"key": request["key"], "principal": OTHER.principal}
    first = post("overview")
    assert "secret-canary" not in str(first)
    assert first["trash"][0]["paths"] == ["/AI/reports/note"]
    post("restore", recovery | {"principal": OWNER.principal}, 409)
    post("grant", GRANT | {"mode": "revoke", "expected": first["grants"][0]["revision"]})
    assert post("overview")["trash"] == []
    post("restore", recovery, 409)
    post("grant", GRANT)
    post("freeze")
    post("restore", recovery, 409)
    post("resume", {"expected": post("overview")["epoch"]})
    post("restore", recovery)
    post("restore", recovery, 409)
    restored = post("overview")
    assert not restored["trash"]
    events = [e["event"] for e in restored["events"] if e["caller"]["transport"] == "console"]
    assert {"deny", "grant", "approve", "freeze", "resume", "read", "restore"} <= set(events)
    assert post("ledger")["head"] == restored["head"]


def test_revoking_approval(post, box):
    request = prepare(box)
    post("approve", request)
    post("reject", request | {"expected": "approved"})
    assert post("overview")["actions"][0]["state"] == "cancelled"


def test_freeze_races_and_invalidation(post, box):
    request = prepare(box)
    post("freeze")
    prior = post("overview")
    assert prior["frozen"] and prior["actions"][0]["state"] == "invalidated"
    post("grant", GRANT, 409)
    post("approve", request, 409)
    box.manage("freeze", operator=OWNER)
    assert post("resume", {"expected": prior["epoch"]}, 409)["error"] == "stale_preview"
    post("resume", {"expected": post("overview")["epoch"]})
    assert post("approve", request, 409)["error"] == "policy_changed"
    post("reject", {**request, "expected": prior["actions"][0]["previous_state"]})


def test_expiration(post, box, monkeypatch):
    request = prepare(box)
    later = sandbox.now() + timedelta(minutes=6)
    monkeypatch.setattr(sandbox, "now", lambda: later)
    assert post("overview")["actions"][0]["state"] == "expired"
    assert post("approve", request, 409)["error"] == "expired"


def test_independent_ledger_during_failure(post, box):
    original = post("overview")
    with store.transaction(box.root) as db:
        db.execute("DELETE FROM events")
    assert post("overview", code=503)["error"] == "audit_unavailable"
    post("freeze", code=409)
    report = post("ledger")
    assert "file" not in report and report["head"] == original["head"]


def test_disposable_demo(box):
    seeded = console.demonstration(box.root)
    with pytest.raises(FileExistsError):
        console.demonstration(box.root)
    with browser(seeded) as client:
        sign_in(client)
        r = client.post("/api/overview", json={})
        view = r.json()
        assert sum(a["state"] == "pending" for a in view["actions"]) == 3
        assert len(view["grants"]) == 3 and len(view["trash"]) == 2
        assert "synthetic fixture" not in r.text and "synthetic update" not in r.text


def test_launch_requires_explicit_context(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(console, "launch", lambda *args: calls.append(args))
    runner = CliRunner()
    persistent = ["--sandbox", str(tmp_path / "box"), "console"]
    for args in (
        ["console"],
        persistent,
        persistent + ["--demo"],
        ["console", "--demo", "--port", "65536"],
    ):
        assert runner.invoke(app, args).exit_code != 0
    assert runner.invoke(app, ["console", "--demo", "--no-browser"]).exit_code == 0
    assert calls == [(None, 0, True)]
