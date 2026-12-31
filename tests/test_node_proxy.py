import base64
import json
import stat

import pytest

from muse_connect.node_proxy import (
    NodeProxyError,
    NodeProxySupervisor,
    mask_node_link,
    parse_node_link,
    sing_box_config,
)
from muse_connect.proxy import ProxyValidationError, mask_proxy_url, validate_proxy_url

UUID = "11111111-2222-3333-4444-555555555555"


def test_parse_hysteria2_with_sni_and_obfs():
    outbound = parse_node_link(
        "hysteria2://fakepass@203.0.113.10:443?sni=node.example.com"
        "&obfs=salamander&obfs-password=obfspass#my-node"
    )
    assert outbound["type"] == "hysteria2"
    assert outbound["server"] == "203.0.113.10"
    assert outbound["server_port"] == 443
    assert outbound["password"] == "fakepass"
    assert outbound["tls"]["server_name"] == "node.example.com"
    assert outbound["obfs"] == {"type": "salamander", "password": "obfspass"}


def test_parse_hy2_alias_insecure():
    outbound = parse_node_link("hy2://fakepass@node.example.com:8443?insecure=1")
    assert outbound["server_port"] == 8443
    assert outbound["tls"]["insecure"] is True


def test_parse_vless_reality_ws():
    outbound = parse_node_link(
        f"vless://{UUID}@node.example.com:443?security=reality&sni=www.example.com"
        "&fp=chrome&pbk=FAKEPUBLICKEY&sid=abcd&type=ws&path=%2Fws&host=cdn.example.com"
    )
    assert outbound["type"] == "vless"
    assert outbound["uuid"] == UUID
    assert outbound["tls"]["reality"]["public_key"] == "FAKEPUBLICKEY"
    assert outbound["transport"] == {
        "type": "ws",
        "path": "/ws",
        "headers": {"Host": "cdn.example.com"},
    }


def test_parse_vless_missing_reality_key_errors():
    with pytest.raises(NodeProxyError, match="pbk"):
        parse_node_link(f"vless://{UUID}@node.example.com:443?security=reality")


def test_parse_trojan_grpc():
    outbound = parse_node_link(
        "trojan://fakepass@node.example.com:443?sni=node.example.com&type=grpc&serviceName=svc"
    )
    assert outbound["type"] == "trojan"
    assert outbound["transport"] == {"type": "grpc", "service_name": "svc"}


def test_parse_vmess_base64():
    payload = {
        "v": "2", "ps": "n", "add": "node.example.com", "port": "443",
        "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
        "host": "cdn.example.com", "path": "/vm", "tls": "tls", "sni": "node.example.com",
    }
    link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    outbound = parse_node_link(link)
    assert outbound["type"] == "vmess"
    assert outbound["server"] == "node.example.com"
    assert outbound["tls"]["server_name"] == "node.example.com"
    assert outbound["transport"]["path"] == "/vm"


def test_parse_ss_sip002_and_legacy():
    userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:fakepass").decode().rstrip("=")
    outbound = parse_node_link(f"ss://{userinfo}@node.example.com:8388#n")
    assert outbound["method"] == "aes-256-gcm"
    assert outbound["password"] == "fakepass"
    legacy = base64.b64encode(b"aes-128-gcm:fakepass@node.example.com:8389").decode()
    outbound = parse_node_link(f"ss://{legacy}")
    assert outbound["server_port"] == 8389
    assert outbound["method"] == "aes-128-gcm"


def test_invalid_links_raise_clear_errors():
    with pytest.raises(NodeProxyError):
        parse_node_link("hysteria2://@node.example.com:443")
    with pytest.raises(NodeProxyError):
        parse_node_link("vmess://not-base64-json!!!")
    with pytest.raises(ProxyValidationError):
        validate_proxy_url("wireguard://whatever")
    assert validate_proxy_url("socks5://127.0.0.1:1080") == "socks5://127.0.0.1:1080"


def test_mask_never_leaks_credentials():
    masked = mask_proxy_url("hysteria2://fakepass@node.example.com:443?sni=x.example.com")
    assert masked == "hysteria2://***@node.example.com:443"
    assert "fakepass" not in mask_node_link(f"vless://{UUID}@node.example.com:443")


def test_sing_box_config_shape():
    config = sing_box_config(parse_node_link("hy2://fakepass@node.example.com:443"), 18080)
    assert config["inbounds"][0]["listen_port"] == 18080
    # mixed inbound + http internal URL: hostname resolution at the node
    assert config["inbounds"][0]["type"] == "mixed"
    assert config["outbounds"][0]["type"] == "hysteria2"


def test_supervisor_missing_binary_errors(tmp_path):
    supervisor = NodeProxySupervisor(tmp_path, binary="/nonexistent/sing-box")
    with pytest.raises(NodeProxyError, match="sing-box"):
        supervisor.local_url("hy2://fakepass@node.example.com:443")


def test_supervisor_starts_and_stops_process(tmp_path):
    fake = tmp_path / "sing-box"
    fake.write_text("#!/bin/sh\nsleep 30\n")
    fake.chmod(0o755)
    supervisor = NodeProxySupervisor(tmp_path / "cfg", binary=str(fake))
    try:
        url = supervisor.local_url("hy2://fakepass@node.example.com:443?sni=node.example.com")
        assert url == "http://127.0.0.1:18080"
        # second distinct node gets its own port
        url2 = supervisor.local_url("trojan://fakepass@other.example.com:443")
        assert url2 == "http://127.0.0.1:18081"
        configs = list((tmp_path / "cfg").glob("*.json"))
        assert len(configs) == 2
        assert stat.S_IMODE(configs[0].stat().st_mode) == 0o600
        # sync dropping one node stops it and removes its config
        supervisor.sync({"hy2://fakepass@node.example.com:443?sni=node.example.com"})
        assert len(list((tmp_path / "cfg").glob("*.json"))) == 1
    finally:
        supervisor.shutdown()


def _sr_json(**overrides):
    node = {
        "host": "node.example.com", "port": "443", "type": "Hysteria2",
        "password": "fakepass", "peer": "sni.example.com", "obfs": "none",
        "obfsParam": "", "uuid": UUID, "method": "", "plugin": "",
        "proto": "none", "path": "", "alterId": "", "alpn": "", "udp": 1,
        "title": "fake-node",
    }
    node.update(overrides)
    return json.dumps(node)


def test_shadowrocket_hysteria2_json_converts():
    link = validate_proxy_url(_sr_json())
    assert link.startswith("hysteria2://fakepass@node.example.com:443")
    outbound = parse_node_link(link)
    assert outbound["type"] == "hysteria2"
    assert outbound["tls"]["server_name"] == "sni.example.com"
    assert mask_proxy_url(link) == "hysteria2://***@node.example.com:443"


def test_shadowrocket_hy2_obfs_json():
    link = validate_proxy_url(_sr_json(obfs="salamander", obfsParam="obfspass"))
    assert parse_node_link(link)["obfs"] == {"type": "salamander", "password": "obfspass"}


def test_shadowrocket_vless_reality_and_ws_json():
    link = validate_proxy_url(_sr_json(
        type="VLESS", publicKey="FAKEPUBLICKEY", shortId="abcd",
        obfs="websocket", obfsParam="cdn.example.com", path="/ws",
    ))
    outbound = parse_node_link(link)
    assert outbound["uuid"] == UUID
    assert outbound["tls"]["reality"]["public_key"] == "FAKEPUBLICKEY"
    assert outbound["transport"]["type"] == "ws"
    assert outbound["transport"]["headers"] == {"Host": "cdn.example.com"}


def test_shadowrocket_vless_password_uuid_and_xtls_vision_json():
    # Shadowrocket puts the VLESS UUID in "password" and a node id in
    # "uuid"; xtls=2 means xtls-rprx-vision flow.
    link = validate_proxy_url(_sr_json(
        type="VLESS", password=UUID, uuid="not-a-uuid", xtls=2,
        publicKey="FAKEPUBLICKEY", shortId="abcd",
    ))
    outbound = parse_node_link(link)
    assert outbound["uuid"] == UUID
    assert outbound["flow"] == "xtls-rprx-vision"


def test_shadowrocket_vmess_ws_json():
    link = validate_proxy_url(_sr_json(
        type="VMess", method="aes-128-gcm", alterId="0",
        obfs="websocket", obfsParam="cdn.example.com", path="/vm",
    ))
    outbound = parse_node_link(link)
    assert outbound["type"] == "vmess"
    assert outbound["uuid"] == UUID
    assert outbound["security"] == "aes-128-gcm"
    assert outbound["transport"] == {"type": "ws", "path": "/vm", "headers": {"Host": "cdn.example.com"}}
    assert outbound["tls"]["server_name"] == "sni.example.com"


def test_shadowrocket_trojan_json():
    outbound = parse_node_link(validate_proxy_url(_sr_json(type="Trojan")))
    assert outbound["type"] == "trojan"
    assert outbound["password"] == "fakepass"
    assert outbound["tls"]["server_name"] == "sni.example.com"


def test_shadowrocket_shadowsocks_json_with_obfs():
    link = validate_proxy_url(_sr_json(
        type="Shadowsocks", method="aes-256-gcm", port="8388",
        obfs="http", obfsParam="cdn.example.com", peer="",
    ))
    outbound = parse_node_link(link)
    assert outbound["method"] == "aes-256-gcm"
    assert outbound["plugin"] == "obfs-local"
    assert outbound["plugin_opts"] == "obfs=http;obfs-host=cdn.example.com"


def test_shadowrocket_socks5_and_http_json():
    assert validate_proxy_url(_sr_json(
        type="SOCKS5", user="fakeuser", port="1080", peer="",
    )) == "socks5://fakeuser:fakepass@node.example.com:1080"
    assert validate_proxy_url(_sr_json(
        type="HTTP", user="fakeuser", port="8080", peer="",
    )) == "http://fakeuser:fakepass@node.example.com:8080"
    assert validate_proxy_url(_sr_json(
        type="HTTPS", user="", password="", port="8443", peer="",
    )) == "https://node.example.com:8443"


def test_shadowrocket_json_array_single_and_multiple():
    assert validate_proxy_url(f"[{_sr_json()}]").startswith("hysteria2://")
    with pytest.raises(ProxyValidationError, match="多个节点"):
        validate_proxy_url(f"[{_sr_json()},{_sr_json()}]")


def test_shadowrocket_json_errors():
    with pytest.raises(ProxyValidationError, match="JSON 格式无效"):
        validate_proxy_url('{"host": ')
    with pytest.raises(ProxyValidationError, match="暂不支持"):
        validate_proxy_url(_sr_json(type="WireGuard"))
    with pytest.raises(ProxyValidationError, match="缺少密码"):
        validate_proxy_url(_sr_json(password=""))
    with pytest.raises(ProxyValidationError, match="缺少服务器地址"):
        validate_proxy_url(_sr_json(host=""))
