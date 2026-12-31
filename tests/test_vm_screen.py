"""VM live screen sessions, RFB WebSocket gate and iOS cookie handoff."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from muse_connect.main import build_runtime
from muse_connect.web.vm_screen import (
    SESSION_TTL_SECONDS,
    VmScreenService,
    VmScreenSession,
    extract_meta,
    serialize_session,
    summarize_tasks,
)
from tests.test_router import isolated_settings

HEADERS = {"Authorization": "Bearer vm-screen-test-token"}
FAKE_COOKIE = "hatch_sess=fake-session-value"


@pytest.fixture
def client(tmp_path):
    app = build_runtime(isolated_settings(tmp_path, ADMIN_TOKEN="vm-screen-test-token"))
    with TestClient(app) as test_client:
        yield test_client


def add_fake_account(client: TestClient) -> str:
    result = client.post(
        "/api/accounts", headers=HEADERS, json={"label": "工作", "cookie": FAKE_COOKIE}
    )
    assert result.status_code == 200, result.text
    assert FAKE_COOKIE not in result.text
    return result.json()["id"]


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("POST", "/api/vm-screen/start", None),
        ("GET", "/api/vm-screen/status", None),
        ("POST", "/api/vm-screen/takeover", None),
        ("POST", "/api/vm-screen/release", {}),
        ("POST", "/api/vm-screen/clipboard", {"text": "hi"}),
        ("GET", "/api/app/accounts", None),
        ("GET", "/api/app/accounts/default/cookie", None),
    ],
)
def test_vm_screen_and_app_routes_require_admin(client, method, url, body):
    assert client.request(method, url, json=body).status_code == 401
    wrong = {"Authorization": "Bearer wrong-token"}
    assert client.request(method, url, headers=wrong, json=body).status_code == 401


def test_app_accounts_list_and_cookie_handoff(client):
    key = add_fake_account(client)
    listed = client.get("/api/app/accounts", headers=HEADERS)
    assert listed.status_code == 200
    assert listed.headers["cache-control"] == "no-store"
    rows = listed.json()
    by_id = {row["id"]: row for row in rows}
    # No remark set: label falls back to the identity name for display.
    assert by_id["default"]["label"] == by_id["default"]["identity"] != ""
    assert by_id[key]["label"] == "工作"
    assert all(
        set(row)
        == {
            "id",
            "label",
            "identity",
            "connected",
            "authenticated",
            "expired",
            "cookie_present",
            "quota",
        }
        for row in rows
    )
    assert all(row["quota"] is None or "used_percent" in row["quota"] for row in rows)
    assert FAKE_COOKIE not in listed.text

    handed = client.get(f"/api/app/accounts/{key}/cookie", headers=HEADERS)
    assert handed.status_code == 200
    assert handed.headers["cache-control"] == "no-store"
    assert handed.json() == {"id": key, "label": "工作", "cookie": FAKE_COOKIE}

    # Mock primary has no credential to hand off; unknown accounts 404.
    assert client.get("/api/app/accounts/default/cookie", headers=HEADERS).status_code == 409
    assert client.get("/api/app/accounts/nope/cookie", headers=HEADERS).status_code == 404


def test_status_release_and_clipboard_without_session(client):
    status = client.get("/api/vm-screen/status", headers=HEADERS)
    assert status.status_code == 200
    assert status.json() == {
        "active": False,
        "account_id": "default",
        "task_id": None,
        "control_owner": "none",
        "current_url": "",
        "page_title": "",
        "width": 1920,
        "height": 1080,
        "session_token": None,
        "tasks": [],
    }
    released = client.post("/api/vm-screen/release", headers=HEADERS, json={})
    assert released.status_code == 200 and released.json()["active"] is False
    released_empty = client.post("/api/vm-screen/release", headers=HEADERS)
    assert released_empty.status_code == 200 and released_empty.json()["active"] is False

    paste = client.post("/api/vm-screen/clipboard", headers=HEADERS, json={"text": "hello"})
    assert paste.status_code == 409
    assert (
        client.post("/api/vm-screen/clipboard", headers=HEADERS, json={"text": ""}).status_code
        == 422
    )
    too_long = {"text": "x" * 4001}
    assert (
        client.post("/api/vm-screen/clipboard", headers=HEADERS, json=too_long).status_code == 422
    )


def test_start_and_takeover_are_unavailable_in_mock_mode(client):
    assert client.post("/api/vm-screen/start", headers=HEADERS).status_code == 409
    assert client.post("/api/vm-screen/takeover", headers=HEADERS).status_code == 409
    key = add_fake_account(client)
    selected = {**HEADERS, "X-Muse-Account": key}
    assert client.post("/api/vm-screen/start", headers=selected).status_code == 409
    status = client.get("/api/vm-screen/status", headers=selected)
    assert status.json()["account_id"] == key and status.json()["active"] is False
    unknown = {**HEADERS, "X-Muse-Account": "missing"}
    assert client.get("/api/vm-screen/status", headers=unknown).status_code == 404


def test_websocket_rejects_unknown_token(client):
    with pytest.raises(WebSocketDisconnect) as caught:
        with client.websocket_connect("/api/vm-screen/ws/not-a-session"):
            pass
    assert caught.value.code == 4401


def test_extract_meta_tolerates_nested_and_malformed_payloads():
    meta = extract_meta(
        {
            "lease": {"task_id": "task-1", "control_owner": "user"},
            "current_site": {"url": "https://example.com/", "page_title": "Example"},
            "width": "1280",
            "height": None,
        }
    )
    assert meta == {
        "task_id": "task-1",
        "control_owner": "user",
        "current_url": "https://example.com/",
        "page_title": "Example",
        "width": 1280,
        "height": 1080,
    }
    fallback = extract_meta(
        {"latest_tab": {"url": "https://example.org/", "title": "Tab"}, "width": "wide"},
        "task-2",
    )
    assert fallback["task_id"] == "task-2"
    assert fallback["control_owner"] == "agent"
    assert fallback["current_url"] == "https://example.org/"
    assert fallback["page_title"] == "Tab"
    assert fallback["width"] == 1920
    assert extract_meta({})["task_id"] == ""


def test_summarize_tasks_orders_main_agent_real_page_newest_first():
    tasks = summarize_tasks(
        [
            {
                "task_id": "agent-new",
                "owner_kind": "agent",
                "current_site": {"url": "https://a.example.com/"},
                "updated_at_ms": 300,
            },
            {
                "task_id": "main-chrome",
                "owner_kind": "main_agent",
                "current_site": {"url": "chrome://newtab/"},
                "updated_at_ms": 400,
            },
            {
                "task_id": "main-old",
                "owner_kind": "main_agent",
                "current_site": {"url": "https://b.example.com/path", "domain": "b.example.com"},
                "updated_at_ms": 100,
            },
            {
                "task_id": "main-new",
                "owner_kind": "main_agent",
                "current_site": {"url": "https://c.example.com/"},
                "updated_at_ms": 200,
            },
            {"owner_kind": "main_agent", "updated_at_ms": 999},
            "not-a-task",
        ]
    )
    assert [task["task_id"] for task in tasks] == [
        "main-new",
        "main-old",
        "main-chrome",
        "agent-new",
    ]
    assert tasks[0]["domain"] == "c.example.com"
    assert set(tasks[0]) == {
        "task_id",
        "control_owner",
        "current_url",
        "page_title",
        "width",
        "height",
        "owner_kind",
        "domain",
        "updated_at_ms",
    }
    assert summarize_tasks(None) == []
    assert summarize_tasks("nope") == []


def test_session_registry_expires_idle_sessions():
    service = VmScreenService(accounts=None)  # registry only; no gateway calls
    now = time.time()
    fresh = VmScreenSession(
        token="fresh-token",
        account_id="default",
        task_id="task-1",
        created_at=now,
        last_seen_at=now,
    )
    stale = VmScreenSession(
        token="stale-token",
        account_id="other",
        task_id="task-2",
        created_at=now - SESSION_TTL_SECONDS - 1,
        last_seen_at=now - SESSION_TTL_SECONDS - 1,
    )
    service._by_token = {fresh.token: fresh, stale.token: stale}
    service._by_account = {fresh.account_id: fresh, stale.account_id: stale}
    assert service.get_by_token("fresh-token") is fresh
    assert service.get_by_token("stale-token") is None
    assert "other" not in service._by_account
    view = serialize_session(fresh, "default")
    assert view["active"] is True and view["session_token"] == "fresh-token"
    assert set(view) == {
        "active",
        "account_id",
        "task_id",
        "control_owner",
        "current_url",
        "page_title",
        "width",
        "height",
        "session_token",
        "tasks",
    }
