"""Unified proxy policy, strict proxy-only enforcement, masking, and connectivity checks."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, Field

from muse_connect.node_proxy import (
    NodeProxyError,
    NodeProxySupervisor,
    is_node_link,
    looks_like_node_json,
    mask_node_link,
    parse_node_link,
    shadowrocket_json_to_link,
)

if TYPE_CHECKING:
    from muse_connect.config import Settings
    from muse_connect.store import StateStore

logger = logging.getLogger(__name__)

ProxyScope = Literal["muse", "telegram", "stt", "tts", "onebot_media"]
ProxyRouteMode = Literal["default", "direct", "custom"]

ALL_PROXY_SCOPES: tuple[ProxyScope, ...] = ("muse", "telegram", "stt", "tts", "onebot_media")
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
DEFAULT_NO_PROXY = "localhost,127.0.0.1,::1,host.docker.internal"
PROXY_KV_KEY = "network:proxy_config"
_MASK_SENTINEL = "***"
_ALWAYS_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "host.docker.internal"})


class ProxyError(RuntimeError):
    """Base error for proxy policy failures."""


class ProxyValidationError(ValueError):
    """Raised when a proxy URL or policy payload is invalid."""


class ProxyRequiredError(ProxyError):
    """Raised in proxy-only mode when an external request lacks a valid proxy."""


class ProxyServiceRule(BaseModel):
    mode: ProxyRouteMode = "default"
    url: str = ""


class ProxyConfig(BaseModel):
    enabled: bool = False
    proxy_only: bool = False
    default_proxy: str = ""
    no_proxy: str = DEFAULT_NO_PROXY
    services: dict[ProxyScope, ProxyServiceRule] = Field(
        default_factory=lambda: default_service_rules()
    )


class ProxyServiceRuleView(BaseModel):
    mode: ProxyRouteMode
    url_masked: str = ""
    has_auth: bool = False
    effective_action: Literal["proxy", "direct", "blocked"]
    effective_proxy_masked: str = ""
    note: str = ""


class ProxyConfigView(BaseModel):
    enabled: bool
    proxy_only: bool
    default_proxy_masked: str = ""
    default_has_auth: bool = False
    no_proxy: str = DEFAULT_NO_PROXY
    source: Literal["env", "runtime"] = "env"
    services: dict[ProxyScope, ProxyServiceRuleView]


class AccountProxyView(BaseModel):
    """One account's own proxy setting as shown in the console (masked)."""

    mode: ProxyRouteMode = "default"
    url_masked: str = ""
    has_auth: bool = False


class ProxyServiceUpdate(BaseModel):
    mode: ProxyRouteMode = "default"
    url: str = ""


class ProxyUpdateRequest(BaseModel):
    enabled: bool
    proxy_only: bool = False
    default_proxy: str = ""
    no_proxy: str = DEFAULT_NO_PROXY
    services: dict[ProxyScope, ProxyServiceUpdate] = Field(default_factory=dict)


class ProxyProbeResult(BaseModel):
    scope: str
    label: str
    target_url: str
    ok: bool
    via_proxy: bool
    proxy_masked: str = ""
    status_code: int | None = None
    latency_ms: int | None = None
    exit_ip: str | None = None
    detail: str = ""


class ProxyTestResponse(BaseModel):
    ok: bool
    proxy_only: bool
    exit_ip: str | None = None
    results: list[ProxyProbeResult]


class ExitInfo(BaseModel):
    via_proxy: bool = False
    ip: str | None = None
    country: str | None = None
    country_code: str | None = None


_COUNTRY_ZH = {
    "KR": "韩国", "JP": "日本", "US": "美国", "HK": "香港", "TW": "台湾",
    "SG": "新加坡", "CN": "中国", "GB": "英国", "DE": "德国", "FR": "法国",
    "NL": "荷兰", "CA": "加拿大", "AU": "澳大利亚", "IN": "印度", "RU": "俄罗斯",
}


class ProxyRouteSummary(BaseModel):
    """Effective route for one scope, account rules included for muse."""

    action: Literal["proxy", "direct", "blocked"] = "direct"
    proxy_masked: str = ""
    note: str = ""


class ProxyStatusSummary(BaseModel):
    enabled: bool
    proxy_only: bool
    default_proxy_masked: str = ""
    source: Literal["env", "runtime"] = "env"
    routes: dict[ProxyScope, ProxyRouteSummary] = Field(default_factory=dict)


def default_service_rules() -> dict[ProxyScope, ProxyServiceRule]:
    return {
        "muse": ProxyServiceRule(mode="default"),
        "telegram": ProxyServiceRule(mode="default"),
        "stt": ProxyServiceRule(mode="default"),
        "tts": ProxyServiceRule(mode="default"),
        "onebot_media": ProxyServiceRule(mode="direct"),
    }


def validate_proxy_url(raw: str) -> str:
    """Validate and normalize a proxy URL (empty string allowed)."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if looks_like_node_json(cleaned):
        # Pasted Shadowrocket node JSON: convert to a share link and store
        # that instead, so the JSON (with credentials) is never persisted.
        try:
            cleaned = shadowrocket_json_to_link(cleaned)
        except NodeProxyError as exc:
            raise ProxyValidationError(str(exc)) from None
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise ProxyValidationError("代理地址不能包含空格或换行符。")
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        raise ProxyValidationError("代理地址格式无效，请检查协议、主机与端口。") from None
    scheme = parsed.scheme.lower()
    if is_node_link(cleaned):
        try:
            parse_node_link(cleaned)
        except NodeProxyError as exc:
            raise ProxyValidationError(str(exc)) from None
        return cleaned
    if scheme not in ALLOWED_PROXY_SCHEMES:
        raise ProxyValidationError(
            "代理协议仅支持 http://、https://、socks5://、socks5h://，"
            "hy2/vless/vmess/trojan/ss 节点链接，或小火箭节点 JSON。"
        )
    if not parsed.hostname:
        raise ProxyValidationError("代理地址缺少主机名。")
    if port is not None and not (1 <= port <= 65535):
        raise ProxyValidationError("代理端口号必须在 1 到 65535 之间。")
    return cleaned


def mask_proxy_url(raw: str) -> str:
    """Redact credentials in a proxy URL for UI display and logging."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if is_node_link(cleaned):
        return mask_node_link(cleaned)
    try:
        parsed = urlsplit(validate_proxy_url(cleaned))
        port_number = parsed.port
    except ProxyValidationError:
        return "<invalid-proxy>"
    if parsed.username is None and parsed.password is None:
        return cleaned
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{port_number}" if port_number is not None else ""
    if parsed.username is not None and parsed.password is not None:
        auth = f"{parsed.username}:{_MASK_SENTINEL}@"
    elif parsed.username is not None:
        auth = f"{parsed.username}@"
    else:
        auth = f":{_MASK_SENTINEL}@"
    return urlunsplit((parsed.scheme, f"{auth}{host}{port}", parsed.path, "", ""))


def proxy_has_auth(raw: str) -> bool:
    cleaned = raw.strip()
    if not cleaned:
        return False
    if is_node_link(cleaned):
        return True
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    return parsed.username is not None or parsed.password is not None


def merge_masked_proxy_url(submitted: str, existing: str) -> str:
    return _merge_masked_url(submitted, existing)


def _merge_masked_url(submitted: str, existing: str) -> str:
    """Preserve stored password if user resubmits the unchanged masked URL."""
    cleaned = submitted.strip()
    if not cleaned:
        return ""
    if existing and cleaned == mask_proxy_url(existing):
        return validate_proxy_url(existing)
    return validate_proxy_url(cleaned)


def _is_loopback_or_private(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if host in _ALWAYS_LOCAL_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


def _is_local_service_name(hostname: str) -> bool:
    # A bare service name is distinct from IPv4 literals in decimal/hex notation.
    return re.fullmatch(r"[a-z][a-z0-9_-]*", hostname, re.ASCII | re.IGNORECASE) is not None


def _host_matches_no_proxy(hostname: str, no_proxy: str, *, allow_wildcard: bool = True) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in _ALWAYS_LOCAL_HOSTS:
        return True
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    for raw_entry in no_proxy.split(","):
        entry = raw_entry.strip().lower()
        if not entry:
            continue
        if entry == "*":
            if allow_wildcard:
                return True
            continue
        if "/" in entry and host_ip is not None:
            try:
                if host_ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        if entry.startswith("["):
            entry_host = entry[1:].partition("]")[0]
        elif entry.count(":") > 1:
            entry_host = entry
        else:
            entry_host = entry.partition(":")[0].lstrip(".").rstrip(".")
        if host == entry_host or host.endswith(f".{entry_host}"):
            return True
    return False


def build_proxy_config_from_settings(settings: Settings) -> ProxyConfig:
    """Build initial ProxyConfig from environment Settings."""
    global_candidates = [
        settings.https_proxy.strip(),
        settings.http_proxy.strip(),
    ]
    default_proxy = next((c for c in global_candidates if c), "")
    muse_override = settings.muse_proxy.strip()
    if not default_proxy and muse_override:
        default_proxy = muse_override
        muse_override = ""

    services = default_service_rules()
    if muse_override:
        services["muse"] = ProxyServiceRule(mode="custom", url=muse_override)
    if settings.telegram_proxy.strip():
        services["telegram"] = ProxyServiceRule(
            mode="custom", url=settings.telegram_proxy.strip()
        )
    if settings.stt_proxy.strip():
        services["stt"] = ProxyServiceRule(mode="custom", url=settings.stt_proxy.strip())
    if settings.tts_proxy.strip():
        services["tts"] = ProxyServiceRule(mode="custom", url=settings.tts_proxy.strip())
    if settings.onebot_media_proxy.strip():
        services["onebot_media"] = ProxyServiceRule(
            mode="custom", url=settings.onebot_media_proxy.strip()
        )

    any_proxy = bool(default_proxy) or any(rule.url for rule in services.values())
    if settings.proxy_enabled is not None:
        enabled = settings.proxy_enabled
    else:
        enabled = any_proxy or settings.proxy_only

    return ProxyConfig(
        enabled=enabled,
        proxy_only=settings.proxy_only,
        default_proxy=default_proxy,
        no_proxy=settings.no_proxy.strip() or DEFAULT_NO_PROXY,
        services=services,
    )


def _effective_proxy_url(
    raw: str, supervisor: NodeProxySupervisor | None
) -> str:
    """Node links become a local http proxy URL served by sing-box."""
    cleaned = validate_proxy_url(raw)
    if is_node_link(cleaned):
        if supervisor is None:
            raise ProxyError("节点代理未初始化，无法使用节点链接。")
        try:
            return supervisor.local_url(cleaned)
        except NodeProxyError as exc:
            raise ProxyError(str(exc)) from None
    return cleaned


def resolve_proxy_for_config(
    config: ProxyConfig,
    scope: ProxyScope | str,
    *,
    target_url: str | None = None,
    supervisor: NodeProxySupervisor | None = None,
    account_rule: ProxyServiceRule | None = None,
) -> str | None:
    """Resolve effective proxy URL for a scope, enforcing proxy_only fail-closed semantics.

    Per-account rules apply to the muse scope only: an account set to
    "direct" or "custom" overrides the global default and the muse service
    rule for that account's own traffic. "default" follows the existing
    global/service policy. proxy_only still fails closed: an account set to
    direct is blocked rather than allowed to leak.
    """
    if target_url:
        try:
            hostname = urlsplit(target_url).hostname or ""
        except ValueError:
            hostname = ""
        if hostname:
            if _is_loopback_or_private(hostname) and _host_matches_no_proxy(
                hostname, config.no_proxy
            ):
                return None
            # Docker service names such as napcat need an explicit local exception.
            if (
                scope == "onebot_media"
                and _is_local_service_name(hostname)
                and _host_matches_no_proxy(hostname, config.no_proxy, allow_wildcard=False)
            ):
                return None
            if not config.proxy_only and _host_matches_no_proxy(hostname, config.no_proxy):
                return None

    if scope == "muse" and account_rule is not None and account_rule.mode != "default":
        if account_rule.mode == "direct":
            if config.proxy_only:
                raise ProxyRequiredError(
                    "已开启「仅走代理」模式，该账号设置为直连，已拦截直连请求。"
                )
            return None
        # custom: independent of the global enabled switch
        if not account_rule.url.strip():
            if config.proxy_only:
                raise ProxyRequiredError(
                    "已开启「仅走代理」模式，但该账号的自定义代理未填写地址，已拦截直连请求。"
                )
            return None
        try:
            return _effective_proxy_url(account_rule.url, supervisor)
        except (ProxyValidationError, ProxyError) as exc:
            if config.proxy_only:
                raise ProxyRequiredError(
                    f"已开启「仅走代理」模式，但该账号代理配置无效（{exc}），已拦截直连请求。"
                ) from None
            raise

    rule = config.services.get(scope, ProxyServiceRule(mode="default"))

    if config.proxy_only:
        if not config.enabled:
            raise ProxyRequiredError(
                f"已开启「仅走代理」模式，但代理总开关未启用，已拦截 {scope} 的直连请求。"
            )
        candidate = rule.url.strip() if rule.mode == "custom" and rule.url.strip() else ""
        if not candidate:
            candidate = config.default_proxy.strip()
        if not candidate:
            raise ProxyRequiredError(
                f"已开启「仅走代理」模式，但未为 {scope} 配置有效代理地址，已拦截直连请求。"
            )
        try:
            return _effective_proxy_url(candidate, supervisor)
        except (ProxyValidationError, ProxyError) as exc:
            raise ProxyRequiredError(
                f"已开启「仅走代理」模式，但代理配置无效（{exc}），已拦截直连请求。"
            ) from None

    if not config.enabled:
        return None
    if rule.mode == "direct":
        return None
    if rule.mode == "custom":
        return _effective_proxy_url(rule.url, supervisor) if rule.url.strip() else None
    return (
        _effective_proxy_url(config.default_proxy, supervisor)
        if config.default_proxy.strip()
        else None
    )


ProxyChangeCallback = Callable[[ProxyConfig], Awaitable[None]]


class ProxyManager:
    """Thread/async-safe runtime proxy manager with SQLite persistence & hot-reload hooks."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._env_config = build_proxy_config_from_settings(settings)
        self._config = self._env_config.model_copy(deep=True)
        self._source: Literal["env", "runtime"] = "env"
        self._callbacks: list[ProxyChangeCallback] = []
        self._lock = asyncio.Lock()
        self._node_supervisor = NodeProxySupervisor(settings.data_dir / "node-proxy")
        self._account_rules: dict[str, ProxyServiceRule] = {}
        self._exit_cache: dict[str, tuple[float, ExitInfo]] = {}

    @property
    def node_supervisor(self) -> NodeProxySupervisor:
        return self._node_supervisor

    def _configured_node_links(self, config: ProxyConfig | None = None) -> set[str]:
        cfg = config or self._config
        links: set[str] = set()
        if cfg.enabled or cfg.proxy_only:
            if is_node_link(cfg.default_proxy):
                links.add(cfg.default_proxy)
            for rule in cfg.services.values():
                if rule.mode == "custom" and is_node_link(rule.url):
                    links.add(rule.url)
        # Account-custom nodes run even when the global switch is off.
        for rule in self._account_rules.values():
            if rule.mode == "custom" and is_node_link(rule.url):
                links.add(rule.url)
        return links

    def set_account_rules(self, rules: dict[str, ProxyServiceRule]) -> None:
        """Replace the per-account proxy registry and sync node processes."""
        self._account_rules = {
            key: rule.model_copy() for key, rule in rules.items() if rule.mode != "default"
        }
        self._sync_node_processes()

    def account_rule(self, account: str | None) -> ProxyServiceRule | None:
        if not account:
            return None
        return self._account_rules.get(account)

    def account_view(self, rule: ProxyServiceRule | None) -> AccountProxyView:
        rule = rule or ProxyServiceRule()
        return AccountProxyView(
            mode=rule.mode,
            url_masked=mask_proxy_url(rule.url) if rule.mode == "custom" else "",
            has_auth=proxy_has_auth(rule.url) if rule.mode == "custom" else False,
        )

    def _sync_node_processes(self) -> None:
        self._node_supervisor.sync(self._configured_node_links())

    @property
    def config(self) -> ProxyConfig:
        return self._config

    @property
    def source(self) -> Literal["env", "runtime"]:
        return self._source

    @property
    def proxy_only(self) -> bool:
        return self._config.proxy_only

    @property
    def is_configured(self) -> bool:
        cfg = self._config
        if any(
            r.mode == "custom" and bool(r.url.strip())
            for r in self._account_rules.values()
        ):
            return True
        if not cfg.enabled:
            return False
        return bool(cfg.default_proxy.strip()) or any(
            r.mode == "custom" and bool(r.url.strip()) for r in cfg.services.values()
        )

    def add_change_listener(self, callback: ProxyChangeCallback) -> None:
        self._callbacks.append(callback)

    def remove_change_listener(self, callback: ProxyChangeCallback) -> None:
        self._callbacks = [cb for cb in self._callbacks if cb is not callback]

    async def load_from_store(self, store: StateStore) -> None:
        raw = await store.get_kv(PROXY_KV_KEY)
        if not raw:
            self._config = self._env_config.model_copy(deep=True)
            self._source = "env"
            self._sync_node_processes()
            return
        try:
            loaded = ProxyConfig.model_validate(json.loads(raw))
            merged_services = default_service_rules()
            merged_services.update(loaded.services)
            loaded.services = merged_services
            self._config = loaded
            self._source = "runtime"
        except ValueError as exc:
            logger.warning(
                "Runtime proxy config is unreadable; blocking external traffic (%s)",
                type(exc).__name__,
            )
            self._config = ProxyConfig(proxy_only=True)
            self._source = "runtime"
        self._sync_node_processes()

    def build_candidate(self, payload: ProxyUpdateRequest) -> ProxyConfig:
        current = self._config
        default_proxy = _merge_masked_url(payload.default_proxy, current.default_proxy)
        services = default_service_rules()
        for scope in ALL_PROXY_SCOPES:
            existing_rule = current.services.get(scope, services[scope])
            incoming = payload.services.get(scope)
            if incoming is None:
                services[scope] = existing_rule.model_copy()
            else:
                merged_url = (
                    _merge_masked_url(incoming.url, existing_rule.url)
                    if incoming.mode == "custom"
                    else ""
                )
                if incoming.mode == "custom" and not merged_url:
                    raise ProxyValidationError(f"服务 {scope} 选择了自定义代理，但未填写代理地址。")
                services[scope] = ProxyServiceRule(mode=incoming.mode, url=merged_url)

        enabled = payload.enabled
        if payload.proxy_only and not enabled:
            enabled = True
        if payload.proxy_only:
            has_any_proxy = bool(default_proxy) or all(
                services[s].mode == "custom" and bool(services[s].url)
                for s in ("muse", "telegram", "stt", "tts")
            )
            if not has_any_proxy:
                raise ProxyValidationError(
                    "开启「仅走代理」模式前，请先填写有效的全局代理地址（或为各服务分别配置自定义代理）。"
                )

        return ProxyConfig(
            enabled=enabled,
            proxy_only=payload.proxy_only,
            default_proxy=default_proxy,
            no_proxy=payload.no_proxy.strip() or DEFAULT_NO_PROXY,
            services=services,
        )

    async def update(self, store: StateStore, payload: ProxyUpdateRequest) -> ProxyConfigView:
        async with self._lock:
            candidate = self.build_candidate(payload)
            await store.set_kv(PROXY_KV_KEY, candidate.model_dump_json())
            self._config = candidate
            self._source = "runtime"
        self._sync_node_processes()
        await self._notify_listeners()
        return self.to_view()

    async def set_proxy_only(self, store: StateStore, enabled: bool) -> ProxyConfigView:
        async with self._lock:
            candidate = self._config.model_copy(deep=True)
            candidate.proxy_only = enabled
            if enabled:
                candidate.enabled = True
                if not candidate.default_proxy.strip():
                    raise ProxyValidationError("开启「仅走代理」模式前，请先配置全局代理地址。")
                validate_proxy_url(candidate.default_proxy)
            await store.set_kv(PROXY_KV_KEY, candidate.model_dump_json())
            self._config = candidate
            self._source = "runtime"
        self._sync_node_processes()
        await self._notify_listeners()
        return self.to_view()

    async def reset_to_env(self, store: StateStore) -> ProxyConfigView:
        async with self._lock:
            await store.set_kv(PROXY_KV_KEY, "")
            self._config = self._env_config.model_copy(deep=True)
            self._source = "env"
        self._sync_node_processes()
        await self._notify_listeners()
        return self.to_view()

    async def _notify_listeners(self) -> None:
        cfg = self._config.model_copy(deep=True)
        for callback in list(self._callbacks):
            try:
                await callback(cfg)
            except Exception as exc:
                logger.warning("Proxy hot-reload listener failed (%s)", type(exc).__name__)

    def resolve(
        self,
        scope: ProxyScope | str,
        *,
        target_url: str | None = None,
        account: str | None = None,
        account_rule: ProxyServiceRule | None = None,
    ) -> str | None:
        rule = account_rule if account_rule is not None else self.account_rule(account)
        return resolve_proxy_for_config(
            self._config,
            scope,
            target_url=target_url,
            supervisor=self._node_supervisor,
            account_rule=rule,
        )

    def httpx_client_kwargs(
        self,
        scope: ProxyScope | str,
        *,
        target_url: str | None = None,
        timeout: float = 45.0,
        follow_redirects: bool = False,
    ) -> dict[str, Any]:
        proxy = self.resolve(scope, target_url=target_url)
        return {
            "proxy": proxy,
            "trust_env": False,
            "timeout": timeout,
            "follow_redirects": follow_redirects,
        }

    def summary(self, account: str | None = None) -> ProxyStatusSummary:
        cfg = self._config
        routes: dict[ProxyScope, ProxyRouteSummary] = {}
        for scope in ALL_PROXY_SCOPES:
            rule = cfg.services.get(scope, ProxyServiceRule(mode="default"))
            account_rule = self.account_rule(account) if scope == "muse" else None
            if account_rule is not None and account_rule.mode == "custom":
                candidate, note = account_rule.url, "账号自定义代理"
            elif account_rule is not None and account_rule.mode == "direct":
                candidate, note = "", "账号直连"
            elif rule.mode == "custom":
                candidate, note = rule.url, "独立代理"
            elif rule.mode == "direct":
                candidate, note = "", "独立直连"
            else:
                candidate = cfg.default_proxy
                note = "跟随全局代理" if cfg.enabled else "全局代理未启用"
            try:
                resolved = self.resolve(scope, account=account)
            except ProxyError as exc:
                routes[scope] = ProxyRouteSummary(action="blocked", note=str(exc))
                continue
            if resolved:
                if not candidate:
                    candidate, note = cfg.default_proxy, "仅走代理模式强制接管"
                routes[scope] = ProxyRouteSummary(
                    action="proxy",
                    proxy_masked=mask_proxy_url(candidate or resolved),
                    note=note,
                )
            else:
                routes[scope] = ProxyRouteSummary(action="direct", note=note)
        return ProxyStatusSummary(
            enabled=cfg.enabled,
            proxy_only=cfg.proxy_only,
            default_proxy_masked=mask_proxy_url(cfg.default_proxy),
            source=self._source,
            routes=routes,
        )

    def to_view(self) -> ProxyConfigView:
        cfg = self._config
        views: dict[ProxyScope, ProxyServiceRuleView] = {}
        for scope in ALL_PROXY_SCOPES:
            rule = cfg.services.get(scope, ProxyServiceRule(mode="default"))
            try:
                resolved = resolve_proxy_for_config(
                    cfg, scope, supervisor=self._node_supervisor
                )
            except (ProxyRequiredError, ProxyValidationError, ProxyError) as exc:
                views[scope] = ProxyServiceRuleView(
                    mode=rule.mode,
                    url_masked=mask_proxy_url(rule.url),
                    has_auth=proxy_has_auth(rule.url),
                    effective_action="blocked",
                    effective_proxy_masked="",
                    note=str(exc),
                )
            else:
                if resolved:
                    note = (
                        "仅走代理模式强制接管"
                        if cfg.proxy_only and rule.mode == "direct"
                        else ("使用独立代理" if rule.mode == "custom" else "跟随全局代理")
                    )
                    views[scope] = ProxyServiceRuleView(
                        mode=rule.mode,
                        url_masked=mask_proxy_url(rule.url),
                        has_auth=proxy_has_auth(rule.url),
                        effective_action="proxy",
                        effective_proxy_masked=mask_proxy_url(
                            rule.url
                            if rule.mode == "custom" and is_node_link(rule.url)
                            else cfg.default_proxy
                            if is_node_link(cfg.default_proxy)
                            else resolved
                        ),
                        note=note,
                    )
                else:
                    views[scope] = ProxyServiceRuleView(
                        mode=rule.mode,
                        url_masked=mask_proxy_url(rule.url),
                        has_auth=proxy_has_auth(rule.url),
                        effective_action="direct",
                        effective_proxy_masked="",
                        note="直连（未启用代理）" if not cfg.enabled else "独立直连",
                    )

        return ProxyConfigView(
            enabled=cfg.enabled,
            proxy_only=cfg.proxy_only,
            default_proxy_masked=mask_proxy_url(cfg.default_proxy),
            default_has_auth=proxy_has_auth(cfg.default_proxy),
            no_proxy=cfg.no_proxy,
            source=self._source,
            services=views,
        )

    async def exit_info(
        self, scope: ProxyScope | str = "muse", *, account: str | None = None
    ) -> ExitInfo:
        """Current exit IP/country for a scope/account, cached for 5 minutes.

        Probe failures degrade to via_proxy/direct only, never raise.
        """
        try:
            proxy_url = self.resolve(scope, target_url="https://ipwho.is/", account=account)
        except ProxyError:
            return ExitInfo(via_proxy=True)
        cache_key = proxy_url or "direct"
        now = time.monotonic()
        cached = self._exit_cache.get(cache_key)
        if cached and now < cached[0]:
            return cached[1]
        info = ExitInfo(via_proxy=bool(proxy_url))
        ttl = 60.0
        try:
            async with httpx.AsyncClient(
                proxy=proxy_url, trust_env=False, timeout=8.0
            ) as client:
                response = await client.get("https://ipwho.is/")
            data = response.json()
            if response.is_success and isinstance(data, dict) and data.get("success", True):
                ip = data.get("ip")
                code = data.get("country_code")
                country = data.get("country")
                info.ip = ip if isinstance(ip, str) and ip else None
                info.country_code = code if isinstance(code, str) and code else None
                info.country = (
                    _COUNTRY_ZH.get(info.country_code or "")
                    or (country if isinstance(country, str) and country else None)
                )
                ttl = 300.0
        except Exception as exc:
            logger.debug("Exit probe failed (%s)", type(exc).__name__)
        self._exit_cache[cache_key] = (now + ttl, info)
        return info

    async def test_account_proxy(self, rule: ProxyServiceRule) -> ProxyTestResponse:
        """Probe one account proxy rule (candidate, not yet saved)."""
        if rule.mode == "custom" and is_node_link(rule.url):
            self._node_supervisor.sync(self._configured_node_links() | {rule.url})
        probes = [
            ("Muse.ai 上游", "https://muse.ai/", False),
            ("代理出口 IP 检测", "https://api.ipify.org?format=json", True),
        ]

        async def run_probe(label: str, url: str, parse_ip: bool) -> ProxyProbeResult:
            try:
                proxy_url = self.resolve("muse", target_url=url, account_rule=rule)
            except (ProxyRequiredError, ProxyError) as exc:
                return ProxyProbeResult(
                    scope="muse", label=label, target_url=url,
                    ok=False, via_proxy=False, detail=str(exc),
                )
            masked = mask_proxy_url(rule.url) if rule.mode == "custom" else ""
            started = time.perf_counter()
            try:
                async with httpx.AsyncClient(
                    proxy=proxy_url, trust_env=False, timeout=10.0, follow_redirects=True
                ) as client:
                    response = await client.get(url)
                latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                exit_ip: str | None = None
                if parse_ip and response.is_success:
                    try:
                        data = response.json()
                        if isinstance(data, dict) and isinstance(data.get("ip"), str):
                            exit_ip = data["ip"]
                    except ValueError:
                        pass
                ok = response.status_code < 500
                detail = (
                    f"HTTP {response.status_code} · 出口 IP {exit_ip}"
                    if exit_ip
                    else f"HTTP {response.status_code} · {'经由代理连通' if proxy_url else '直连连通'}"
                )
                return ProxyProbeResult(
                    scope="muse", label=label, target_url=url, ok=ok,
                    via_proxy=bool(proxy_url), proxy_masked=masked,
                    status_code=response.status_code, latency_ms=latency_ms,
                    exit_ip=exit_ip, detail=detail,
                )
            except Exception as exc:
                latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                return ProxyProbeResult(
                    scope="muse", label=label, target_url=url, ok=False,
                    via_proxy=bool(proxy_url), proxy_masked=masked,
                    latency_ms=latency_ms, detail=f"连接失败（{type(exc).__name__}）",
                )

        try:
            results = list(await asyncio.gather(*(run_probe(*probe) for probe in probes)))
        finally:
            self._sync_node_processes()
        exit_ip = next((r.exit_ip for r in results if r.exit_ip), None)
        return ProxyTestResponse(
            ok=all(r.ok for r in results),
            proxy_only=self._config.proxy_only,
            exit_ip=exit_ip,
            results=results,
        )

    async def test_connectivity(
        self, candidate: ProxyUpdateRequest | None = None
    ) -> ProxyTestResponse:
        config = self.build_candidate(candidate) if candidate is not None else self._config
        if candidate is not None:
            # Start node processes for the candidate so probes can use them;
            # restored to the saved config afterwards.
            self._node_supervisor.sync(
                self._configured_node_links(config) | self._configured_node_links()
            )
        probes: list[tuple[ProxyScope, str, str, bool]] = [
            ("muse", "Muse.ai 上游", "https://muse.ai/", False),
            ("telegram", "Telegram Bot API", "https://api.telegram.org/", False),
            ("muse", "代理出口 IP 检测", "https://api.ipify.org?format=json", True),
        ]

        async def run_probe(
            scope: ProxyScope, label: str, url: str, parse_ip: bool
        ) -> ProxyProbeResult:
            try:
                proxy_url = resolve_proxy_for_config(
                    config, scope, target_url=url, supervisor=self._node_supervisor
                )
                if proxy_url is None and config.proxy_only:
                    raise ProxyRequiredError("当前已开启「仅走代理」模式，已拦截直连探测。")
            except (ProxyRequiredError, ProxyError) as exc:
                return ProxyProbeResult(
                    scope=scope,
                    label=label,
                    target_url=url,
                    ok=False,
                    via_proxy=False,
                    detail=str(exc),
                )

            rule = config.services.get(scope)
            original = (
                rule.url
                if rule is not None and rule.mode == "custom" and rule.url.strip()
                else config.default_proxy
            )
            masked = mask_proxy_url(original) if is_node_link(original) else mask_proxy_url(proxy_url or "")
            started = time.perf_counter()
            try:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    trust_env=False,
                    timeout=10.0,
                    follow_redirects=True,
                ) as client:
                    response = await client.get(url)
                latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                exit_ip: str | None = None
                if parse_ip and response.is_success:
                    try:
                        data = response.json()
                        if isinstance(data, dict) and isinstance(data.get("ip"), str):
                            exit_ip = data["ip"]
                    except ValueError:
                        pass
                # Any HTTP response (even 302/401/404 from API root) proves network reachability.
                ok = response.status_code < 500
                detail = (
                    f"HTTP {response.status_code} · 出口 IP {exit_ip}"
                    if exit_ip
                    else f"HTTP {response.status_code} · {'经由代理连通' if proxy_url else '直连连通'}"
                )
                return ProxyProbeResult(
                    scope=scope,
                    label=label,
                    target_url=url,
                    ok=ok,
                    via_proxy=bool(proxy_url),
                    proxy_masked=masked,
                    status_code=response.status_code,
                    latency_ms=latency_ms,
                    exit_ip=exit_ip,
                    detail=detail,
                )
            except Exception as exc:
                latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                return ProxyProbeResult(
                    scope=scope,
                    label=label,
                    target_url=url,
                    ok=False,
                    via_proxy=bool(proxy_url),
                    proxy_masked=masked,
                    latency_ms=latency_ms,
                    detail=f"连接失败（{type(exc).__name__}）",
                )

        try:
            results = list(
                await asyncio.gather(*(run_probe(*probe) for probe in probes))
            )
        finally:
            if candidate is not None:
                self._sync_node_processes()
        exit_ip = next((r.exit_ip for r in results if r.exit_ip), None)
        overall_ok = all(r.ok for r in results[:2])
        return ProxyTestResponse(
            ok=overall_ok,
            proxy_only=config.proxy_only,
            exit_ip=exit_ip,
            results=results,
        )
