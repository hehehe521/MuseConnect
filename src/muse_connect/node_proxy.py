"""Multi-protocol proxy node links (hy2/vless/vmess/trojan/ss) via sing-box.

A node share link is parsed into a sing-box outbound, a local sing-box
subprocess exposes it as a mixed (HTTP+SOCKS) inbound on 127.0.0.1, and
the rest of MuseConnect talks http:// to that inbound so hostnames are
resolved at the node (socks5 local DNS can pick IPv6 addresses the node
cannot dial, which breaks curl-based clients). Config files
contain node credentials: they are written 0600 and never logged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

logger = logging.getLogger(__name__)

NODE_SCHEMES = frozenset({"hysteria2", "hy2", "vless", "vmess", "trojan", "ss"})
_BASE_PORT = 18080
_MAX_NODES = 16


class NodeProxyError(RuntimeError):
    """Raised when a node link cannot be parsed or sing-box cannot run."""


def is_node_link(raw: str) -> bool:
    scheme = raw.strip().split("://", 1)[0].lower() if "://" in raw else ""
    return scheme in NODE_SCHEMES


def _b64decode(text: str) -> bytes:
    cleaned = text.strip().replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned, validate=False)


def _params(query: str) -> dict[str, str]:
    return {k.lower(): v for k, v in parse_qsl(query, keep_blank_values=True)}


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def _host_port(parsed: Any, scheme: str) -> tuple[str, int]:
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if not host:
        raise NodeProxyError(f"{scheme} 节点链接缺少服务器地址。")
    if port is None:
        port = 443
    if not (1 <= port <= 65535):
        raise NodeProxyError(f"{scheme} 节点链接端口无效。")
    return host, port


def _tls(params: dict[str, str], *, server_name: str = "", reality: bool = False) -> dict[str, Any]:
    tls: dict[str, Any] = {"enabled": True}
    sni = params.get("sni") or params.get("peer") or server_name
    if sni:
        tls["server_name"] = sni
    if _truthy(params.get("insecure")) or _truthy(params.get("allowinsecure")):
        tls["insecure"] = True
    alpn = params.get("alpn", "")
    if alpn:
        tls["alpn"] = [part for part in alpn.split(",") if part]
    fingerprint = params.get("fp") or params.get("fingerprint")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if reality:
        public_key = params.get("pbk") or params.get("publickey") or ""
        if not public_key:
            raise NodeProxyError("vless reality 节点缺少 pbk（public key）参数。")
        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
            "short_id": params.get("sid") or params.get("shortid") or "",
        }
        if "utls" not in tls:
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


def _transport(params: dict[str, str], scheme: str) -> dict[str, Any] | None:
    kind = (params.get("type") or params.get("net") or "tcp").lower()
    if kind in {"tcp", "raw", "none", ""}:
        return None
    if kind == "ws":
        transport: dict[str, Any] = {"type": "ws", "path": params.get("path") or "/"}
        host = params.get("host") or ""
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if kind in {"grpc", "gun"}:
        return {"type": "grpc", "service_name": params.get("servicename") or params.get("path") or ""}
    if kind == "httpupgrade":
        transport = {"type": "httpupgrade", "path": params.get("path") or "/"}
        if params.get("host"):
            transport["host"] = params["host"]
        return transport
    if kind in {"http", "h2"}:
        transport = {"type": "http", "path": params.get("path") or "/"}
        if params.get("host"):
            transport["host"] = [h for h in params["host"].split(",") if h]
        return transport
    raise NodeProxyError(f"{scheme} 节点传输方式 {kind} 暂不支持（支持 tcp/ws/grpc/httpupgrade/http）。")


def _parse_hysteria2(parsed: Any) -> dict[str, Any]:
    host, port = _host_port(parsed, "hy2")
    password = unquote(parsed.password or parsed.username or "")
    if not password:
        raise NodeProxyError("hy2 节点链接缺少密码（格式 hysteria2://密码@服务器:端口?sni=域名）。")
    params = _params(parsed.query)
    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "node",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": _tls(params, server_name=host),
    }
    obfs = (params.get("obfs") or "").lower()
    if obfs:
        if obfs != "salamander":
            raise NodeProxyError(f"hy2 obfs 类型 {obfs} 暂不支持（仅 salamander）。")
        outbound["obfs"] = {"type": "salamander", "password": params.get("obfs-password") or ""}
    for key, field in (("up", "up_mbps"), ("down", "down_mbps")):
        value = params.get(key, "").strip()
        if value.isdigit():
            outbound[field] = int(value)
    return outbound


def _parse_vless(parsed: Any) -> dict[str, Any]:
    host, port = _host_port(parsed, "vless")
    uuid = unquote(parsed.username or "")
    if not uuid:
        raise NodeProxyError("vless 节点链接缺少 UUID。")
    params = _params(parsed.query)
    outbound: dict[str, Any] = {
        "type": "vless",
        "tag": "node",
        "server": host,
        "server_port": port,
        "uuid": uuid,
    }
    flow = params.get("flow") or ""
    if flow:
        outbound["flow"] = flow
    security = (params.get("security") or "none").lower()
    if security == "tls":
        outbound["tls"] = _tls(params, server_name=host)
    elif security == "reality":
        outbound["tls"] = _tls(params, server_name=host, reality=True)
    elif security not in {"none", ""}:
        raise NodeProxyError(f"vless security={security} 暂不支持（支持 tls/reality/none）。")
    transport = _transport(params, "vless")
    if transport:
        outbound["transport"] = transport
    return outbound


def _parse_trojan(parsed: Any) -> dict[str, Any]:
    host, port = _host_port(parsed, "trojan")
    password = unquote(parsed.password or parsed.username or "")
    if not password:
        raise NodeProxyError("trojan 节点链接缺少密码。")
    params = _params(parsed.query)
    outbound: dict[str, Any] = {
        "type": "trojan",
        "tag": "node",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": _tls(params, server_name=host),
    }
    transport = _transport(params, "trojan")
    if transport:
        outbound["transport"] = transport
    return outbound


def _parse_vmess(raw: str, parsed: Any) -> dict[str, Any]:
    body = raw.split("://", 1)[1].split("#", 1)[0].strip()
    # URI form: vmess://uuid@host:port?params
    if "@" in body and parsed.hostname:
        host, port = _host_port(parsed, "vmess")
        params = _params(parsed.query)
        outbound: dict[str, Any] = {
            "type": "vmess",
            "tag": "node",
            "server": host,
            "server_port": port,
            "uuid": unquote(parsed.username or ""),
            "security": params.get("encryption") or params.get("scy") or "auto",
            "alter_id": int(params.get("aid") or 0) if (params.get("aid") or "0").isdigit() else 0,
        }
        if (params.get("security") or "").lower() == "tls" or _truthy(params.get("tls")):
            outbound["tls"] = _tls(params, server_name=host)
        transport = _transport(params, "vmess")
        if transport:
            outbound["transport"] = transport
        if not outbound["uuid"]:
            raise NodeProxyError("vmess 节点链接缺少 UUID。")
        return outbound
    # Classic form: vmess://base64(json)
    try:
        data = json.loads(_b64decode(body).decode("utf-8"))
    except Exception:
        raise NodeProxyError("vmess 节点链接无法解析（应为 vmess:// + base64 配置）。") from None
    if not isinstance(data, dict) or not data.get("add") or not data.get("id"):
        raise NodeProxyError("vmess 节点配置缺少服务器地址或 UUID。")
    try:
        port = int(data.get("port") or 443)
    except (TypeError, ValueError):
        raise NodeProxyError("vmess 节点端口无效。") from None
    params = {
        "type": str(data.get("net") or "tcp"),
        "path": str(data.get("path") or ""),
        "host": str(data.get("host") or ""),
        "sni": str(data.get("sni") or ""),
        "alpn": str(data.get("alpn") or ""),
        "fp": str(data.get("fp") or ""),
        "servicename": str(data.get("path") or ""),
    }
    outbound = {
        "type": "vmess",
        "tag": "node",
        "server": str(data["add"]),
        "server_port": port,
        "uuid": str(data["id"]),
        "security": str(data.get("scy") or "auto"),
        "alter_id": int(data.get("aid") or 0) if str(data.get("aid") or "0").isdigit() else 0,
    }
    if str(data.get("tls") or "").lower() == "tls":
        outbound["tls"] = _tls(params, server_name=str(data["add"]))
    transport = _transport(params, "vmess")
    if transport:
        outbound["transport"] = transport
    return outbound


def _parse_ss(raw: str, parsed: Any) -> dict[str, Any]:
    body = raw.split("://", 1)[1].split("#", 1)[0]
    params = _params(parsed.query)
    method = password = ""
    host, port = "", 0
    if "@" in body:
        userinfo, _, _rest = body.rpartition("@")
        host, port = _host_port(parsed, "ss")
        decoded_user = unquote(userinfo)
        if ":" in decoded_user and not _looks_base64(decoded_user):
            method, _, password = decoded_user.partition(":")
        else:
            try:
                decoded = _b64decode(decoded_user).decode("utf-8")
            except Exception:
                raise NodeProxyError("ss 节点链接的用户信息无法解析。") from None
            method, _, password = decoded.partition(":")
    else:
        try:
            decoded = _b64decode(body.split("?", 1)[0]).decode("utf-8")
        except Exception:
            raise NodeProxyError("ss 节点链接无法解析。") from None
        creds, _, hostport = decoded.rpartition("@")
        method, _, password = creds.partition(":")
        host_part, _, port_part = hostport.rpartition(":")
        host = host_part.strip("[]")
        port = int(port_part) if port_part.isdigit() else 0
        if not host or not port:
            raise NodeProxyError("ss 节点链接缺少服务器地址或端口。")
    if not method or not password:
        raise NodeProxyError("ss 节点链接缺少加密方式或密码。")
    outbound: dict[str, Any] = {
        "type": "shadowsocks",
        "tag": "node",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    }
    plugin = params.get("plugin") or ""
    if plugin:
        name, _, opts = plugin.partition(";")
        outbound["plugin"] = name
        if opts:
            outbound["plugin_opts"] = opts
    return outbound


def _looks_base64(text: str) -> bool:
    return all(ch.isalnum() or ch in "+/=_-" for ch in text) and ":" not in text


def parse_node_link(raw: str) -> dict[str, Any]:
    """Parse a node share link into a sing-box outbound dict."""
    cleaned = raw.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\t", " ")):
        raise NodeProxyError("节点链接不能包含空格或换行符。")
    scheme = cleaned.split("://", 1)[0].lower() if "://" in cleaned else ""
    if scheme not in NODE_SCHEMES:
        raise NodeProxyError(
            "代理协议仅支持 http://、https://、socks5://，或 hy2/vless/vmess/trojan/ss 节点链接。"
        )
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        raise NodeProxyError("节点链接格式无效。") from None
    if scheme in {"hysteria2", "hy2"}:
        return _parse_hysteria2(parsed)
    if scheme == "vless":
        return _parse_vless(parsed)
    if scheme == "trojan":
        return _parse_trojan(parsed)
    if scheme == "vmess":
        return _parse_vmess(cleaned, parsed)
    return _parse_ss(cleaned, parsed)


# --- Shadowrocket node JSON -------------------------------------------------
# Shadowrocket exports a single node as a JSON object with fields such as
# host/port/type/password/peer(SNI)/obfs/uuid/method/plugin/proto/path.
# Convert it to the equivalent share link so storage, masking and the
# sing-box supervisor all keep working unchanged. The JSON text (which
# contains credentials) is never stored or echoed back.

_SR_TYPE_ALIASES = {
    "hysteria2": "hysteria2",
    "hy2": "hysteria2",
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "shadowsocks": "ss",
    "ss": "ss",
    "socks5": "socks5",
    "socks": "socks5",
    "http": "http",
    "https": "https",
}


def looks_like_node_json(raw: str) -> bool:
    return raw.strip()[:1] in {"{", "["}


def _sr_fields(node: dict[str, Any]) -> dict[str, Any]:
    return {str(k).lower(): v for k, v in node.items()}


def _sr_str(fields: dict[str, Any], *names: str) -> str:
    for name in names:
        value = fields.get(name.lower())
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _sr_truthy(fields: dict[str, Any], *names: str) -> bool:
    for name in names:
        value = fields.get(name.lower())
        if isinstance(value, bool):
            if value:
                return True
        elif isinstance(value, (int, float)):
            if value:
                return True
        elif isinstance(value, str) and value.strip().lower() in {"1", "true", "yes", "tls"}:
            return True
    return False


def _sr_host_port(fields: dict[str, Any], label: str) -> tuple[str, int]:
    host = _sr_str(fields, "host", "server", "add", "address")
    if not host:
        raise NodeProxyError(f"小火箭节点 JSON 缺少服务器地址（host）{label}。")
    raw_port = _sr_str(fields, "port")
    try:
        port = int(raw_port) if raw_port else 443
    except ValueError:
        raise NodeProxyError("小火箭节点 JSON 端口（port）无效。") from None
    if not (1 <= port <= 65535):
        raise NodeProxyError("小火箭节点 JSON 端口（port）无效。")
    return host, port


def _sr_transport(fields: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """Map Shadowrocket obfs/proto transport fields to link params."""
    kind = _sr_str(fields, "obfs", "proto", "net", "network").lower()
    obfs_param = _sr_str(fields, "obfsParam", "obfs-param")
    path = _sr_str(fields, "path")
    if kind in {"", "none", "tcp", "raw"}:
        return "", {}
    if kind in {"websocket", "ws"}:
        params = {"type": "ws", "path": path or "/"}
        if obfs_param:
            params["host"] = obfs_param
        return "ws", params
    if kind in {"grpc", "gun"}:
        return "grpc", {"type": "grpc", "serviceName": path or obfs_param}
    if kind in {"httpupgrade"}:
        params = {"type": "httpupgrade", "path": path or "/"}
        if obfs_param:
            params["host"] = obfs_param
        return "httpupgrade", params
    if kind in {"http", "h2"}:
        params = {"type": "http", "path": path or "/"}
        if obfs_param:
            params["host"] = obfs_param
        return "http", params
    raise NodeProxyError(
        f"小火箭节点传输方式 {kind} 暂不支持（支持 tcp/ws/grpc/httpupgrade/http）。"
    )


def _sr_link(scheme: str, credential: str, host: str, port: int, params: dict[str, str]) -> str:
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    query = f"?{urlencode(params)}" if params else ""
    return f"{scheme}://{quote(credential, safe='')}@{host_part}:{port}{query}"


def _sr_common_tls_params(fields: dict[str, Any]) -> dict[str, str]:
    params: dict[str, str] = {}
    peer = _sr_str(fields, "peer", "sni", "serverName", "servername")
    if peer:
        params["sni"] = peer
    alpn = _sr_str(fields, "alpn")
    if alpn:
        params["alpn"] = alpn
    if _sr_truthy(fields, "insecure", "allowInsecure", "skip-cert-verify", "skipCertVerify"):
        params["insecure"] = "1"
    fingerprint = _sr_str(fields, "fingerprint", "fp", "client-fingerprint")
    if fingerprint:
        params["fp"] = fingerprint
    return params


def shadowrocket_json_to_link(raw: str) -> str:
    """Convert a pasted Shadowrocket node JSON object to a share link."""
    try:
        data = json.loads(raw.strip())
    except (ValueError, TypeError):
        raise NodeProxyError("节点 JSON 格式无效，请粘贴小火箭导出的完整节点 JSON。") from None
    if isinstance(data, dict):
        for key in ("servers", "nodes", "proxies"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
    if isinstance(data, list):
        if len(data) != 1:
            raise NodeProxyError("节点 JSON 里有多个节点，只支持单个，请只粘贴一个节点。")
        data = data[0]
    if not isinstance(data, dict):
        raise NodeProxyError("节点 JSON 格式无效，请粘贴小火箭导出的单个节点 JSON。")
    fields = _sr_fields(data)
    raw_type = _sr_str(fields, "type", "protocol")
    scheme = _SR_TYPE_ALIASES.get(raw_type.lower().replace(" ", ""))
    if scheme is None:
        raise NodeProxyError(
            f"小火箭节点类型 {raw_type or '（空）'} 暂不支持"
            "（支持 Hysteria2/VLESS/VMess/Trojan/Shadowsocks/SOCKS5/HTTP/HTTPS）。"
        )
    if _sr_str(fields, "cert", "hpkp", "pinSHA256", "certificate"):
        raise NodeProxyError("该节点带证书锁定（cert/hpkp），暂不支持，请改用节点链接。")
    host, port = _sr_host_port(fields, "")
    password = _sr_str(fields, "password", "pass")
    uuid = _sr_str(fields, "uuid", "id")

    if scheme == "hysteria2":
        if not password:
            raise NodeProxyError("小火箭 hy2 节点 JSON 缺少密码（password）。")
        params = _sr_common_tls_params(fields)
        obfs = _sr_str(fields, "obfs").lower()
        if obfs and obfs != "none":
            if obfs != "salamander":
                raise NodeProxyError(f"hy2 obfs 类型 {obfs} 暂不支持（仅 salamander）。")
            params["obfs"] = "salamander"
            params["obfs-password"] = _sr_str(fields, "obfsParam", "obfs-password")
        for field, key in (("upmbps", "up"), ("downmbps", "down")):
            value = _sr_str(fields, field)
            if value.isdigit() and int(value) > 0:
                params[key] = value
        return _sr_link("hysteria2", password, host, port, params)

    if scheme in {"vless", "trojan"}:
        credential = uuid if scheme == "vless" else password
        if scheme == "vless":
            # Shadowrocket stores the VLESS UUID in "password"; its "uuid"
            # field is a node identifier and may not be a valid UUID.
            def _is_uuid(value: str) -> bool:
                parts = value.split("-")
                return [len(p) for p in parts] == [8, 4, 4, 4, 12] and all(
                    all(c in "0123456789abcdefABCDEF" for c in p) for p in parts
                )

            if _is_uuid(password) and not _is_uuid(credential):
                credential = password
            if not credential:
                credential = password
        if not credential:
            missing = "UUID（uuid）" if scheme == "vless" else "密码（password）"
            raise NodeProxyError(f"小火箭 {scheme} 节点 JSON 缺少{missing}。")
        params = _sr_common_tls_params(fields)
        _kind, transport = _sr_transport(fields)
        params.update(transport)
        if scheme == "vless":
            public_key = _sr_str(fields, "publicKey", "public-key", "pbk")
            flow = _sr_str(fields, "flow")
            proto_param = _sr_str(fields, "protoParam")
            if not flow and "xtls" in proto_param:
                flow = proto_param
            if not flow and _sr_str(fields, "xtls") in {"2", "vision", "xtls-rprx-vision"}:
                flow = "xtls-rprx-vision"
            if flow:
                params["flow"] = flow
            if public_key:
                params["security"] = "reality"
                params["pbk"] = public_key
                short_id = _sr_str(fields, "shortId", "short-id", "sid")
                if short_id:
                    params["sid"] = short_id
            elif _sr_truthy(fields, "tls") or "sni" in params:
                params["security"] = "tls"
            else:
                params["security"] = "none"
        return _sr_link(scheme, credential, host, port, params)

    if scheme == "vmess":
        if not uuid:
            uuid = password
        if not uuid:
            raise NodeProxyError("小火箭 vmess 节点 JSON 缺少 UUID（uuid）。")
        kind, transport = _sr_transport(fields)
        config = {
            "v": "2",
            "ps": _sr_str(fields, "title", "name", "remark"),
            "add": host,
            "port": str(port),
            "id": uuid,
            "aid": _sr_str(fields, "alterId", "alterid", "aid") or "0",
            "scy": _sr_str(fields, "method", "security", "scy") or "auto",
            "net": kind or "tcp",
            "type": "none",
            "host": transport.get("host", ""),
            "path": transport.get("path") or transport.get("serviceName", ""),
            "tls": "tls" if (_sr_truthy(fields, "tls") or _sr_str(fields, "peer", "sni")) else "",
            "sni": _sr_str(fields, "peer", "sni"),
            "alpn": _sr_str(fields, "alpn"),
            "fp": _sr_str(fields, "fingerprint", "fp"),
        }
        encoded = base64.b64encode(
            json.dumps(config, ensure_ascii=False).encode("utf-8")
        ).decode("ascii")
        return f"vmess://{encoded}"

    if scheme == "ss":
        method = _sr_str(fields, "method", "cipher")
        if not method or not password:
            raise NodeProxyError("小火箭 Shadowsocks 节点 JSON 缺少加密方式（method）或密码。")
        params: dict[str, str] = {}
        plugin = _sr_str(fields, "plugin")
        obfs = _sr_str(fields, "obfs").lower()
        obfs_param = _sr_str(fields, "obfsParam")
        if plugin:
            opts = _sr_str(fields, "pluginOpts", "plugin-opts", "protoParam")
            params["plugin"] = f"{plugin};{opts}" if opts else plugin
        elif obfs in {"http", "tls"}:
            plugin_opts = f"obfs-local;obfs={obfs}"
            if obfs_param:
                plugin_opts += f";obfs-host={obfs_param}"
            params["plugin"] = plugin_opts
        elif obfs and obfs != "none":
            raise NodeProxyError(f"Shadowsocks obfs 类型 {obfs} 暂不支持。")
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        query = f"?{urlencode(params)}" if params else ""
        return f"ss://{userinfo}@{host_part}:{port}{query}"

    # socks5 / http / https plain proxies
    user = _sr_str(fields, "user", "username")
    auth = ""
    if user:
        auth = quote(user, safe="")
        if password:
            auth += f":{quote(password, safe='')}"
        auth += "@"
    elif password:
        auth = f":{quote(password, safe='')}@"
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{auth}{host_part}:{port}"


def mask_node_link(raw: str) -> str:
    """scheme://***@host:port form for display; never leaks credentials."""
    cleaned = raw.strip()
    scheme = cleaned.split("://", 1)[0].lower() if "://" in cleaned else ""
    try:
        outbound = parse_node_link(cleaned)
    except NodeProxyError:
        return "<invalid-node>"
    return f"{scheme}://***@{outbound['server']}:{outbound['server_port']}"


def sing_box_config(outbound: dict[str, Any], port: int) -> dict[str, Any]:
    return {
        "log": {"level": "error", "timestamp": False},
        "inbounds": [
            {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}
        ],
        "outbounds": [outbound],
        "route": {"final": "node"},
    }


class _NodeProcess:
    def __init__(self, link: str, port: int, config_path: Path) -> None:
        self.link = link
        self.port = port
        self.config_path = config_path
        self.process: subprocess.Popen[bytes] | None = None
        self.restarts = 0
        self.next_retry = 0.0


class NodeProxySupervisor:
    """Runs one sing-box subprocess per distinct node link, with restart."""

    def __init__(self, config_dir: Path, binary: str | None = None) -> None:
        self._config_dir = config_dir
        self._binary = binary or os.environ.get("SING_BOX_BINARY") or shutil.which("sing-box") or ""
        self._nodes: dict[str, _NodeProcess] = {}
        self._lock = threading.Lock()
        self._watchdog: threading.Thread | None = None
        self._stopped = False

    @property
    def binary_available(self) -> bool:
        return bool(self._binary) and Path(self._binary).exists()

    def local_url(self, link: str) -> str:
        """Ensure the node process is running; return its local http proxy URL."""
        cleaned = link.strip()
        parse_node_link(cleaned)  # validate first, clear error
        if not self.binary_available:
            raise NodeProxyError(
                "节点代理核心 sing-box 未安装（当前镜像不含），无法使用节点链接；"
                "请改用 http/socks5 代理或更新镜像。"
            )
        with self._lock:
            node = self._nodes.get(cleaned)
            if node is None:
                if len(self._nodes) >= _MAX_NODES:
                    raise NodeProxyError("节点代理数量过多。")
                port = self._free_port()
                digest = hashlib.sha256(cleaned.encode()).hexdigest()[:16]
                node = _NodeProcess(cleaned, port, self._config_dir / f"node-{digest}.json")
                self._nodes[cleaned] = node
            self._start_locked(node)
            self._ensure_watchdog_locked()
            return f"http://127.0.0.1:{node.port}"

    def sync(self, links: set[str]) -> None:
        """Stop processes whose link is no longer configured."""
        wanted = {link.strip() for link in links if is_node_link(link)}
        with self._lock:
            for link in list(self._nodes):
                if link not in wanted:
                    self._stop_locked(self._nodes.pop(link))
        for link in wanted:
            try:
                self.local_url(link)
            except NodeProxyError as exc:
                logger.warning("Node proxy unavailable: %s", exc)

    def running_ports(self) -> dict[str, int]:
        with self._lock:
            return {
                mask_node_link(link): node.port
                for link, node in self._nodes.items()
                if node.process is not None and node.process.poll() is None
            }

    def shutdown(self) -> None:
        self._stopped = True
        with self._lock:
            for node in self._nodes.values():
                self._stop_locked(node)
            self._nodes.clear()

    def _free_port(self) -> int:
        used = {node.port for node in self._nodes.values()}
        port = _BASE_PORT
        while port in used:
            port += 1
        return port

    def _start_locked(self, node: _NodeProcess) -> None:
        if node.process is not None and node.process.poll() is None:
            return
        config = sing_box_config(parse_node_link(node.link), node.port)
        self._config_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._config_dir, 0o700)
        except OSError:
            pass
        fd = os.open(node.config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        os.chmod(node.config_path, 0o600)
        node.process = subprocess.Popen(  # noqa: S603 - fixed binary, no shell
            [self._binary, "run", "-c", str(node.config_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        logger.info("Node proxy started on 127.0.0.1:%d (%s)", node.port, mask_node_link(node.link))

    def _stop_locked(self, node: _NodeProcess) -> None:
        if node.process is not None and node.process.poll() is None:
            node.process.terminate()
            try:
                node.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                node.process.kill()
        node.process = None
        node.config_path.unlink(missing_ok=True)

    def _ensure_watchdog_locked(self) -> None:
        if self._watchdog is not None and self._watchdog.is_alive():
            return
        self._stopped = False
        self._watchdog = threading.Thread(
            target=self._watch, name="node-proxy-watchdog", daemon=True
        )
        self._watchdog.start()

    def _watch(self) -> None:
        while not self._stopped:
            time.sleep(5)
            with self._lock:
                if not self._nodes:
                    return
                now = time.monotonic()
                for node in self._nodes.values():
                    if node.process is not None and node.process.poll() is None:
                        continue
                    if now < node.next_retry:
                        continue
                    node.restarts += 1
                    node.next_retry = now + min(60, 5 * node.restarts)
                    logger.warning(
                        "Node proxy exited, restarting (%s, attempt %d)",
                        mask_node_link(node.link),
                        node.restarts,
                    )
                    try:
                        self._start_locked(node)
                    except Exception as exc:  # keep watchdog alive
                        logger.warning("Node proxy restart failed (%s)", type(exc).__name__)
