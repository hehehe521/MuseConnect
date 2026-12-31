"""VM live screen (RFB over Noise) and iOS app cookie handoff.

Ported and adapted from Muse Hub (MIT License, Copyright (c) 2026 Muse Hub
Contributors): backend/app/services/vm_screen_service.py,
backend/app/services/vm_screen_bridge.py and backend/app/routes/vm_screen.py.
The RFB pump itself lives in muse_connect.muse.gateway.run_browser_stream;
here sessions are keyed by MuseConnect account id instead of Hub agent id,
every control call runs on a dedicated temporary gateway (never the shared
account gateway), and responses are returned bare (no ``data`` wrapper).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.websockets import WebSocketDisconnect

from muse_connect.web.accounts import account_id

if TYPE_CHECKING:
    from muse_connect.web.accounts import AccountManager

_LOG = logging.getLogger(__name__)
SESSION_TTL_SECONDS = 1800.0
HEARTBEAT_SECONDS = 25.0
_WS_CLOSE_UNAUTHORIZED = 4401


@dataclass
class VmScreenSession:
    token: str
    account_id: str
    task_id: str
    control_owner: str = "agent"
    current_url: str = ""
    page_title: str = ""
    width: int = 1920
    height: int = 1080
    created_at: float = 0.0
    last_seen_at: float = 0.0
    tasks: list[dict[str, Any]] = field(default_factory=list)


class _ReleaseIn(BaseModel):
    close_browser: bool = False


class _ClipboardIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def extract_meta(payload: dict[str, Any], fallback_task_id: str = "") -> dict[str, Any]:
    """Tolerant browser-task metadata extraction (Hub _extract_meta)."""
    payload = _dict(payload)
    lease = _dict(payload.get("lease"))
    site = _dict(payload.get("current_site"))
    tab = _dict(payload.get("latest_tab"))
    task_id = str(
        payload.get("browser_task_id")
        or payload.get("task_id")
        or payload.get("presented_task_id")
        or lease.get("task_id")
        or fallback_task_id
        or ""
    )
    return {
        "task_id": task_id,
        "control_owner": _text(payload.get("control_owner") or lease.get("control_owner"))
        or "agent",
        "current_url": _text(site.get("url") or tab.get("url")),
        "page_title": _text(site.get("page_title") or tab.get("title") or payload.get("title")),
        "width": _int(payload.get("width"), 1920) or 1920,
        "height": _int(payload.get("height"), 1080) or 1080,
    }


def summarize_tasks(raw_tasks: Any) -> list[dict[str, Any]]:
    """Normalize and prioritize browser tasks (main agent / real page / newest)."""
    if not isinstance(raw_tasks, list):
        return []
    items: list[dict[str, Any]] = []
    for row in raw_tasks:
        if not isinstance(row, dict):
            continue
        meta = extract_meta(row)
        if not meta["task_id"]:
            continue
        site = _dict(row.get("current_site"))
        domain = _text(site.get("domain")) or urlparse(meta["current_url"]).netloc
        items.append(
            {
                **meta,
                "owner_kind": _text(row.get("owner_kind")) or "agent",
                "domain": domain,
                "updated_at_ms": _int(row.get("updated_at_ms")),
            }
        )
    items.sort(
        key=lambda task: (
            task["owner_kind"] == "main_agent",
            bool(task["current_url"] and not task["current_url"].startswith("chrome://")),
            task["updated_at_ms"],
        ),
        reverse=True,
    )
    return items


def serialize_session(session: VmScreenSession | None, account: str) -> dict[str, Any]:
    if session is None:
        return {
            "active": False,
            "account_id": account,
            "task_id": None,
            "control_owner": "none",
            "current_url": "",
            "page_title": "",
            "width": 1920,
            "height": 1080,
            "session_token": None,
            "tasks": [],
        }
    return {
        "active": True,
        "account_id": session.account_id,
        "task_id": session.task_id,
        "control_owner": session.control_owner,
        "current_url": session.current_url,
        "page_title": session.page_title,
        "width": session.width,
        "height": session.height,
        "session_token": session.token,
        "tasks": list(session.tasks),
    }


async def _present_task(gateway: Any, meta: dict[str, Any]) -> dict[str, Any] | None:
    """Wake/present a browser task and merge its latest viewport/owner fields."""
    try:
        presented = await gateway.call_json(
            "browser_task.present", path_params={"task_id": meta["task_id"]}, body={}, timeout=20
        )
    except Exception as exc:  # noqa: BLE001 - fall back to leasing a fresh task
        _LOG.info("browser_task.present failed (%s)", type(exc).__name__)
        return None
    if isinstance(presented, dict):
        presented_meta = extract_meta(presented, meta["task_id"])
        return {
            **meta,
            "control_owner": presented_meta["control_owner"],
            "current_url": presented_meta["current_url"] or meta["current_url"],
            "page_title": presented_meta["page_title"] or meta["page_title"],
            "width": presented_meta["width"],
            "height": presented_meta["height"],
        }
    return meta


class VmScreenService:
    """Per-account VM screen sessions plus the RFB WebSocket bridge."""

    def __init__(self, accounts: AccountManager) -> None:
        self.accounts = accounts
        self._by_token: dict[str, VmScreenSession] = {}
        self._by_account: dict[str, VmScreenSession] = {}
        self._lock = asyncio.Lock()

    async def close(self) -> None:
        self._by_token.clear()
        self._by_account.clear()

    def _prune_expired(self, now: float | None = None) -> None:
        cutoff = (time.time() if now is None else now) - SESSION_TTL_SECONDS
        for session in list(self._by_token.values()):
            if (session.last_seen_at or session.created_at) < cutoff:
                self._by_token.pop(session.token, None)
                if self._by_account.get(session.account_id) is session:
                    self._by_account.pop(session.account_id, None)

    def get_by_token(self, token: str) -> VmScreenSession | None:
        self._prune_expired()
        return self._by_token.get(token)

    async def _ensure_browser_task(
        self, account: str, requested_task_id: str | None
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        async with self.accounts.temporary_gateway(account) as gateway:
            context = await gateway.call_json("computer.context", timeout=15)
            tasks = summarize_tasks(_dict(context).get("tasks"))
            chosen = next(
                (
                    task
                    for task in tasks
                    if requested_task_id and task["task_id"] == requested_task_id
                ),
                None,
            )
            if chosen is None and tasks:
                chosen = tasks[0]
            if chosen is not None:
                presented = await _present_task(gateway, chosen)
                if presented is not None:
                    return presented, tasks
            lease = await gateway.call_json(
                "browser.lease", body={"lease_id": str(uuid.uuid4())}, timeout=45
            )
            if not isinstance(lease, dict):
                raise HTTPException(502, "唤起 Muse 虚拟机浏览器失败。")
            meta = extract_meta(lease)
            if not meta["task_id"]:
                raise HTTPException(502, "Meta VM 未返回有效的浏览器任务 ID。")
            if not any(task["task_id"] == meta["task_id"] for task in tasks):
                tasks = [
                    {
                        **meta,
                        "owner_kind": "user",
                        "domain": urlparse(meta["current_url"]).netloc,
                        "updated_at_ms": int(time.time() * 1000),
                    },
                    *tasks,
                ]
            return meta, tasks

    async def start(self, account: str, task_id: str | None = None) -> dict[str, Any]:
        """Attach to an existing (or requested) browser task or lease one."""
        async with self._lock:
            self._prune_expired()
            meta, tasks = await self._ensure_browser_task(account, (task_id or "").strip() or None)
            now = time.time()
            old = self._by_account.get(account)
            if old is not None and old.task_id == meta["task_id"]:
                old.control_owner = meta["control_owner"]
                old.current_url = meta["current_url"] or old.current_url
                old.page_title = meta["page_title"] or old.page_title
                old.width = meta["width"]
                old.height = meta["height"]
                old.tasks = tasks
                old.last_seen_at = now
                return serialize_session(old, account)
            if old is not None:
                self._by_token.pop(old.token, None)
            session = VmScreenSession(
                token=secrets.token_urlsafe(24),
                account_id=account,
                task_id=meta["task_id"],
                control_owner=meta["control_owner"],
                current_url=meta["current_url"],
                page_title=meta["page_title"],
                width=meta["width"],
                height=meta["height"],
                created_at=now,
                last_seen_at=now,
                tasks=tasks,
            )
            self._by_token[session.token] = session
            self._by_account[account] = session
            return serialize_session(session, account)

    async def status(self, account: str) -> dict[str, Any]:
        """Refresh live browser status, control ownership and the task list."""
        self._prune_expired()
        session = self._by_account.get(account)
        if session is None:
            if account not in {row["id"] for row in await self.accounts.app_accounts()}:
                raise HTTPException(404, "账号已移除，请重新选择。")
            return serialize_session(None, account)
        session.last_seen_at = time.time()
        with contextlib.suppress(Exception):
            async with self.accounts.temporary_gateway(account) as gateway:
                context = await gateway.call_json("computer.context", timeout=10)
                if isinstance(context, dict):
                    session.tasks = summarize_tasks(context.get("tasks"))
                detail = await gateway.call_json(
                    "browser_task.get", path_params={"task_id": session.task_id}, timeout=10
                )
                if isinstance(detail, dict):
                    meta = extract_meta(detail, session.task_id)
                    session.control_owner = meta["control_owner"]
                    session.current_url = meta["current_url"] or session.current_url
                    session.page_title = meta["page_title"] or session.page_title
        return serialize_session(session, account)

    async def takeover(self, account: str) -> dict[str, Any]:
        """Claim interactive human control over the VM browser."""
        self._prune_expired()
        session = self._by_account.get(account)
        if session is None:
            return await self.start(account)
        async with self._lock:
            async with self.accounts.temporary_gateway(account) as gateway:
                try:
                    result = await gateway.call_json(
                        "browser_task.takeover",
                        path_params={"task_id": session.task_id},
                        body={},
                        timeout=15,
                    )
                    session.control_owner = (
                        extract_meta(result, session.task_id)["control_owner"]
                        if isinstance(result, dict)
                        else "user"
                    )
                except Exception:  # noqa: BLE001 - lease a fresh user task instead
                    lease = await gateway.call_json(
                        "browser.lease", body={"lease_id": str(uuid.uuid4())}, timeout=30
                    )
                    if isinstance(lease, dict):
                        meta = extract_meta(lease, session.task_id)
                        session.task_id = meta["task_id"] or session.task_id
                        session.control_owner = meta["control_owner"]
            session.last_seen_at = time.time()
            return serialize_session(session, account)

    async def release(self, account: str, close_browser: bool = False) -> dict[str, Any]:
        """Hand browser control back to Muse, optionally closing the task."""
        self._prune_expired()
        session = self._by_account.get(account)
        if session is None:
            return serialize_session(None, account)
        async with self._lock:
            async with self.accounts.temporary_gateway(account) as gateway:
                with contextlib.suppress(Exception):
                    await gateway.call_json(
                        "browser_task.release",
                        path_params={"task_id": session.task_id},
                        body={},
                        timeout=10,
                    )
                if close_browser:
                    with contextlib.suppress(Exception):
                        await gateway.call_json(
                            "browser_task.close",
                            path_params={"task_id": session.task_id},
                            body={},
                            timeout=10,
                        )
            if close_browser:
                self._by_account.pop(account, None)
                self._by_token.pop(session.token, None)
                return serialize_session(None, account)
            session.control_owner = "agent"
            session.last_seen_at = time.time()
            return serialize_session(session, account)

    async def clipboard(self, account: str, text: str) -> dict[str, Any]:
        """Push UTF-8 text into the active VM browser clipboard."""
        self._prune_expired()
        session = self._by_account.get(account)
        if session is None:
            raise HTTPException(409, "请先打开虚拟机实时画面后再粘贴文本。")
        async with self.accounts.temporary_gateway(account) as gateway:
            await gateway.call_json(
                "browser_task.clipboard.paste",
                path_params={"task_id": session.task_id},
                body={"text": text},
                timeout=10,
            )
        session.last_seen_at = time.time()
        return {"ok": True, "length": len(text)}

    async def _heartbeat_loop(self, session: VmScreenSession, stop: threading.Event) -> None:
        while not stop.is_set():
            await asyncio.sleep(HEARTBEAT_SECONDS)
            if stop.is_set():
                break
            session.last_seen_at = time.time()
            # The heartbeat holds its own temporary gateway; the pump's
            # connection is never shared with control calls.
            with contextlib.suppress(Exception):
                async with self.accounts.temporary_gateway(session.account_id) as gateway:
                    await gateway.call_json(
                        "browser_task.heartbeat",
                        path_params={"task_id": session.task_id},
                        body={},
                        timeout=10,
                    )

    async def websocket(self, websocket: WebSocket, token: str) -> None:
        """Token-gated binary RFB WebSocket bridged to the VM websockify stream."""
        session = self.get_by_token(token)
        if session is None:
            await websocket.close(code=_WS_CLOSE_UNAUTHORIZED)
            return
        requested = websocket.headers.get("sec-websocket-protocol", "")
        subprotocol = (
            "binary" if "binary" in [part.strip() for part in requested.split(",")] else None
        )
        await websocket.accept(subprotocol=subprotocol)
        session.last_seen_at = time.time()
        loop = asyncio.get_running_loop()
        out_q: queue.Queue[bytes] = queue.Queue()
        in_q: asyncio.Queue[bytes | None] = asyncio.Queue()
        stop = threading.Event()
        worker: threading.Thread | None = None
        tasks: list[asyncio.Task] = []

        async def ws_to_queue() -> None:
            try:
                while True:
                    data = await websocket.receive_bytes()
                    if data:
                        out_q.put_nowait(data)
            except (WebSocketDisconnect, asyncio.CancelledError, OSError, RuntimeError):
                pass

        async def queue_to_ws() -> None:
            try:
                while True:
                    chunk = await in_q.get()
                    if chunk is None:
                        break
                    await websocket.send_bytes(chunk)
            except (WebSocketDisconnect, asyncio.CancelledError, OSError, RuntimeError):
                pass

        def pump(gateway: Any) -> None:
            try:
                gateway.run_browser_stream(session.task_id, out_q, in_q, stop, loop)
            except Exception as exc:  # noqa: BLE001 - stream ends, WS closes below
                _LOG.warning("VM RFB pump closed (%s)", type(exc).__name__)

        try:
            async with self.accounts.temporary_gateway(session.account_id) as gateway:
                worker = threading.Thread(
                    target=pump, args=(gateway,), daemon=True, name="vm-screen-rfb"
                )
                worker.start()
                tasks = [
                    asyncio.create_task(ws_to_queue()),
                    asyncio.create_task(queue_to_ws()),
                    asyncio.create_task(self._heartbeat_loop(session, stop)),
                ]
                await asyncio.wait(tasks[:2], return_when=asyncio.FIRST_COMPLETED)
        except Exception as exc:  # noqa: BLE001 - never leak upstream detail to the socket
            _LOG.warning("VM screen WebSocket closed (%s)", type(exc).__name__)
        finally:
            stop.set()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if worker is not None:
                await asyncio.to_thread(worker.join, 10)
            with contextlib.suppress(Exception):
                await websocket.close()


def create_vm_screen_router(
    accounts: AccountManager, require_admin: Callable
) -> tuple[APIRouter, VmScreenService]:
    """Admin-only VM screen and iOS app routes; mount the WS separately."""
    service = VmScreenService(accounts)
    router = APIRouter(dependencies=[Depends(require_admin)])

    @router.post("/api/vm-screen/start")
    async def start_vm_screen(
        request: Request, task_id: str | None = Query(default=None)
    ) -> dict[str, Any]:
        return await service.start(account_id(request), task_id)

    @router.get("/api/vm-screen/status")
    async def vm_screen_status(request: Request) -> dict[str, Any]:
        return await service.status(account_id(request))

    @router.post("/api/vm-screen/takeover")
    async def takeover_vm_screen(request: Request) -> dict[str, Any]:
        return await service.takeover(account_id(request))

    @router.post("/api/vm-screen/release")
    async def release_vm_screen(
        request: Request, payload: _ReleaseIn | None = None
    ) -> dict[str, Any]:
        return await service.release(
            account_id(request), payload.close_browser if payload else False
        )

    @router.post("/api/vm-screen/clipboard")
    async def paste_vm_clipboard(request: Request, payload: _ClipboardIn) -> dict[str, Any]:
        return await service.clipboard(account_id(request), payload.text)

    @router.get("/api/app/accounts")
    async def app_accounts() -> JSONResponse:
        return JSONResponse(
            await accounts.app_accounts(), headers={"Cache-Control": "no-store"}
        )

    @router.get("/api/app/accounts/{key}/cookie")
    async def app_account_cookie(key: str) -> JSONResponse:
        # Credential handoff for the iOS app: admin-only, never cached,
        # never logged.
        return JSONResponse(
            await accounts.account_cookie(key), headers={"Cache-Control": "no-store"}
        )

    return router, service
