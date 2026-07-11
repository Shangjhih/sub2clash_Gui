#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Convert common Xray share links to Clash/Mihomo YAML.

Supported inputs:
  - vless:// URL links, including ws, tcp/raw, grpc, h2/http, httpupgrade, xhttp,
    tls and reality.
  - vmess:// legacy base64 JSON links and URL-style links.
  - ss:// SIP002 links.
  - trojan:// URL links.

Each non-empty line in the input txt file is treated as one node.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

import yaml


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_TEST_URL = "http://www.gstatic.com/generate_204"
APP_TITLE = "xray自建节点转换工具"


class NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def b64_decode_padded(value: str) -> str:
    value = value.strip().replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value).decode("utf-8", errors="replace")


def parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def split_alpn(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [item.strip() for item in re.split(r"[,|]", value) if item.strip()]
    return items or None


def normalize_network(value: str | None) -> str:
    network = (value or "tcp").strip().lower()
    aliases = {
        "raw": "tcp",
        "http": "h2",
        "http/2": "h2",
        "websocket": "ws",
        "splithttp": "xhttp",
    }
    return aliases.get(network, network)


def parse_query(query: str) -> dict[str, str]:
    return {key: value for key, value in parse_qsl(query, keep_blank_values=True)}


def parse_standard_url(line: str) -> dict[str, Any]:
    parsed = urlsplit(line)
    if not parsed.scheme:
        raise ValueError("missing URL scheme")
    if not parsed.hostname:
        raise ValueError("missing server host")
    if parsed.port is None:
        raise ValueError("missing server port")

    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    return {
        "scheme": parsed.scheme.lower(),
        "username": username,
        "password": password,
        "server": parsed.hostname,
        "port": parsed.port,
        "params": parse_query(parsed.query),
        "name": unquote(parsed.fragment) if parsed.fragment else "",
    }


def parse_vless(line: str) -> dict[str, Any]:
    data = parse_standard_url(line)
    if not data["username"]:
        raise ValueError("missing VLESS UUID")
    data["type"] = "vless"
    data["uuid"] = data["username"]
    data["name"] = data["name"] or f"VLESS-{data['server']}:{data['port']}"
    return data


def parse_trojan(line: str) -> dict[str, Any]:
    data = parse_standard_url(line)
    if not data["username"]:
        raise ValueError("missing Trojan password")
    data["type"] = "trojan"
    data["password"] = data["username"]
    data["name"] = data["name"] or f"Trojan-{data['server']}:{data['port']}"
    return data


def parse_ss(line: str) -> dict[str, Any]:
    parsed = urlsplit(line)
    if parsed.scheme.lower() != "ss":
        raise ValueError("not a Shadowsocks link")

    params = parse_query(parsed.query)
    name = unquote(parsed.fragment) if parsed.fragment else ""

    if parsed.hostname and parsed.port is not None:
        if parsed.password is not None:
            cipher = unquote(parsed.username or "")
            password = unquote(parsed.password or "")
        else:
            userinfo = unquote(parsed.username or "")
            decoded = b64_decode_padded(userinfo)
            cipher, password = decoded.split(":", 1)
        server = parsed.hostname
        port = parsed.port
    else:
        raw = line[5:].split("#", 1)[0].split("?", 1)[0]
        decoded = b64_decode_padded(raw)
        userinfo, server_part = decoded.rsplit("@", 1)
        cipher, password = userinfo.split(":", 1)
        server, port_text = server_part.rsplit(":", 1)
        port = int(port_text)

    return {
        "type": "ss",
        "name": name or f"SS-{server}:{port}",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "params": params,
    }


def parse_vmess(line: str) -> dict[str, Any]:
    payload = line[8:]
    try:
        decoded = b64_decode_padded(payload)
        if decoded.lstrip().startswith("{"):
            raw = json.loads(decoded)
            return {
                "type": "vmess",
                "name": raw.get("ps") or f"VMess-{raw.get('add')}:{raw.get('port')}",
                "server": raw.get("add", ""),
                "port": int(raw.get("port", 0)),
                "uuid": raw.get("id", ""),
                "alter_id": int(raw.get("aid") or 0),
                "cipher": raw.get("scy") or "auto",
                "network": normalize_network(raw.get("net")),
                "params": {
                    "type": raw.get("net") or "tcp",
                    "headerType": raw.get("type") or "",
                    "host": raw.get("host") or "",
                    "path": raw.get("path") or "",
                    "security": raw.get("tls") or "none",
                    "sni": raw.get("sni") or "",
                    "alpn": raw.get("alpn") or "",
                    "fp": raw.get("fp") or "",
                },
            }
    except Exception:
        pass

    data = parse_standard_url(line)
    params = data["params"]
    data.update(
        {
            "type": "vmess",
            "uuid": data["username"],
            "alter_id": int(params.get("alterId") or params.get("aid") or 0),
            "cipher": params.get("cipher") or params.get("scy") or "auto",
            "network": normalize_network(params.get("type")),
        }
    )
    data["name"] = data["name"] or f"VMess-{data['server']}:{data['port']}"
    return data


def parse_node(line: str) -> dict[str, Any]:
    scheme = line.split(":", 1)[0].lower()
    if scheme == "vless":
        return parse_vless(line)
    if scheme == "vmess":
        return parse_vmess(line)
    if scheme == "ss":
        return parse_ss(line)
    if scheme == "trojan":
        return parse_trojan(line)
    raise ValueError(f"unsupported scheme: {scheme or '<empty>'}")


def add_tls_fields(proxy: dict[str, Any], params: dict[str, str], default_tls: bool = False) -> None:
    security = (params.get("security") or params.get("tls") or "").lower()
    tls_enabled = default_tls or security in {"tls", "reality"} or parse_bool(params.get("tls"))
    if tls_enabled:
        proxy["tls"] = True

    servername = params.get("sni") or params.get("peer") or params.get("servername")
    if servername:
        if proxy["type"] == "trojan":
            proxy["sni"] = servername
        else:
            proxy["servername"] = servername

    if parse_bool(params.get("allowInsecure")) or parse_bool(params.get("insecure")):
        proxy["skip-cert-verify"] = True

    fingerprint = params.get("fp") or params.get("client-fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint

    alpn = split_alpn(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn

    if security == "reality":
        proxy["tls"] = True
        reality_opts: dict[str, Any] = {}
        if params.get("pbk"):
            reality_opts["public-key"] = params["pbk"]
        if params.get("sid"):
            reality_opts["short-id"] = params["sid"]
        if reality_opts:
            proxy["reality-opts"] = reality_opts


def add_transport_fields(proxy: dict[str, Any], params: dict[str, str], network: str) -> None:
    if network == "tcp":
        header_type = params.get("headerType") or params.get("header-type")
        if header_type and header_type != "none":
            proxy["tcp-opts"] = {"header-type": header_type}
        return

    if network == "ws":
        opts: dict[str, Any] = {}
        if params.get("path"):
            opts["path"] = params["path"]
        headers: dict[str, str] = {}
        if params.get("host"):
            headers["Host"] = params["host"]
        if headers:
            opts["headers"] = headers
        if opts:
            proxy["ws-opts"] = opts
        return

    if network == "grpc":
        service_name = params.get("serviceName") or params.get("service") or params.get("path")
        if service_name:
            proxy["grpc-opts"] = {"grpc-service-name": service_name.lstrip("/")}
        return

    if network == "h2":
        opts = {}
        if params.get("host"):
            opts["host"] = [item.strip() for item in params["host"].split(",") if item.strip()]
        if params.get("path"):
            opts["path"] = params["path"]
        if opts:
            proxy["h2-opts"] = opts
        return

    if network == "httpupgrade":
        opts = {}
        if params.get("path"):
            opts["path"] = params["path"]
        if params.get("host"):
            opts["host"] = params["host"]
        if opts:
            proxy["httpupgrade-opts"] = opts
        return

    if network == "xhttp":
        opts = {}
        if params.get("host"):
            opts["host"] = params["host"]
        if params.get("path"):
            opts["path"] = params["path"]
        if params.get("mode"):
            opts["mode"] = params["mode"]
        if params.get("extra"):
            try:
                extra = json.loads(params["extra"])
                padding = extra.get("xPaddingBytes") or extra.get("x-padding-bytes")
                if padding:
                    opts["x-padding-bytes"] = padding
            except json.JSONDecodeError:
                opts["extra"] = params["extra"]
        if opts:
            proxy["xhttp-opts"] = opts


def convert_vless(node: dict[str, Any]) -> dict[str, Any]:
    params = node["params"]
    network = normalize_network(params.get("type"))
    proxy = {
        "name": node["name"],
        "type": "vless",
        "server": node["server"],
        "port": node["port"],
        "uuid": node["uuid"],
        "udp": True,
        "network": network,
    }
    if params.get("flow"):
        proxy["flow"] = params["flow"]
    add_tls_fields(proxy, params)
    add_transport_fields(proxy, params, network)
    return proxy


def convert_vmess(node: dict[str, Any]) -> dict[str, Any]:
    params = node["params"]
    network = normalize_network(node.get("network") or params.get("type"))
    proxy = {
        "name": node["name"],
        "type": "vmess",
        "server": node["server"],
        "port": node["port"],
        "uuid": node["uuid"],
        "alterId": node.get("alter_id", 0),
        "cipher": node.get("cipher") or "auto",
        "udp": True,
        "network": network,
    }
    add_tls_fields(proxy, params)
    add_transport_fields(proxy, params, network)
    return proxy


def parse_plugin_opts(raw: str) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    for item in raw.split(";"):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            key, value = item.split("=", 1)
            opts[key.strip()] = value.strip()
        else:
            opts[item] = True
    return opts


def parse_ss_plugin(raw: str) -> tuple[str, dict[str, Any]]:
    parts = [part for part in raw.split(";") if part]
    plugin = parts[0] if parts else raw
    opts = parse_plugin_opts(";".join(parts[1:])) if len(parts) > 1 else {}
    if plugin == "v2ray-plugin" and "mode" not in opts:
        opts["mode"] = "websocket"
    return plugin, opts


def convert_ss(node: dict[str, Any]) -> dict[str, Any]:
    params = node["params"]
    proxy = {
        "name": node["name"],
        "type": "ss",
        "server": node["server"],
        "port": node["port"],
        "cipher": node["cipher"],
        "password": node["password"],
        "udp": True,
    }
    if params.get("plugin"):
        plugin, plugin_opts = parse_ss_plugin(params["plugin"])
        proxy["plugin"] = plugin
        if plugin_opts:
            proxy["plugin-opts"] = plugin_opts
    elif params.get("plugin-opts"):
        proxy["plugin-opts"] = parse_plugin_opts(params["plugin-opts"])
    return proxy


def convert_trojan(node: dict[str, Any]) -> dict[str, Any]:
    params = node["params"]
    network = normalize_network(params.get("type"))
    proxy = {
        "name": node["name"],
        "type": "trojan",
        "server": node["server"],
        "port": node["port"],
        "password": node["password"],
        "udp": True,
    }
    if network != "tcp":
        proxy["network"] = network
    add_tls_fields(proxy, params, default_tls=True)
    add_transport_fields(proxy, params, network)
    return proxy


def convert_node(node: dict[str, Any]) -> dict[str, Any]:
    if node["type"] == "vless":
        return convert_vless(node)
    if node["type"] == "vmess":
        return convert_vmess(node)
    if node["type"] == "ss":
        return convert_ss(node)
    if node["type"] == "trojan":
        return convert_trojan(node)
    raise ValueError(f"unsupported node type: {node['type']}")


def make_unique_names(proxies: list[dict[str, Any]]) -> list[str]:
    seen: dict[str, int] = {}
    names: list[str] = []
    for proxy in proxies:
        base = str(proxy["name"]).strip() or f"{proxy['type']}-{proxy['server']}:{proxy['port']}"
        count = seen.get(base, 0)
        seen[base] = count + 1
        name = base if count == 0 else f"{base}-{count + 1}"
        proxy["name"] = name
        names.append(name)
    return names


def build_proxy_groups(proxy_names: list[str]) -> list[dict[str, Any]]:
    return [
        {
            "name": "PROXY",
            "type": "select",
            "proxies": ["AUTO", "FALLBACK", "LOAD-BALANCE", "DIRECT"] + proxy_names,
        },
        {
            "name": "AUTO",
            "type": "url-test",
            "proxies": proxy_names,
            "url": DEFAULT_TEST_URL,
            "interval": 300,
            "tolerance": 50,
        },
        {
            "name": "FALLBACK",
            "type": "fallback",
            "proxies": proxy_names,
            "url": DEFAULT_TEST_URL,
            "interval": 300,
        },
        {
            "name": "LOAD-BALANCE",
            "type": "load-balance",
            "proxies": proxy_names,
            "url": DEFAULT_TEST_URL,
            "interval": 300,
            "strategy": "consistent-hashing",
        },
        {"name": "AI", "type": "select", "proxies": ["PROXY", "DIRECT"] + proxy_names},
        {"name": "STREAMING", "type": "select", "proxies": ["PROXY", "DIRECT"] + proxy_names},
        {"name": "TELEGRAM", "type": "select", "proxies": ["PROXY", "DIRECT"] + proxy_names},
        {"name": "APPLE", "type": "select", "proxies": ["DIRECT", "PROXY"] + proxy_names},
        {"name": "MICROSOFT", "type": "select", "proxies": ["DIRECT", "PROXY"] + proxy_names},
    ]


def build_rules(target: str) -> list[str]:
    common_rules = [
        "DOMAIN-SUFFIX,local,DIRECT",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,ads.google.com,REJECT",
        "DOMAIN-SUFFIX,doubleclick.net,REJECT",
        "DOMAIN-SUFFIX,googleadservices.com,REJECT",
        "DOMAIN-SUFFIX,telegram.org,TELEGRAM",
        "DOMAIN-SUFFIX,t.me,TELEGRAM",
        "IP-CIDR,91.108.4.0/22,TELEGRAM,no-resolve",
        "IP-CIDR,149.154.160.0/20,TELEGRAM,no-resolve",
        "DOMAIN-SUFFIX,openai.com,AI",
        "DOMAIN-SUFFIX,chatgpt.com,AI",
        "DOMAIN-SUFFIX,oaistatic.com,AI",
        "DOMAIN-SUFFIX,oaiusercontent.com,AI",
        "DOMAIN-SUFFIX,anthropic.com,AI",
        "DOMAIN-SUFFIX,netflix.com,STREAMING",
        "DOMAIN-SUFFIX,nflxvideo.net,STREAMING",
        "DOMAIN-SUFFIX,disneyplus.com,STREAMING",
        "DOMAIN-SUFFIX,youtube.com,STREAMING",
        "DOMAIN-SUFFIX,googlevideo.com,STREAMING",
        "DOMAIN-SUFFIX,ytimg.com,STREAMING",
        "DOMAIN-SUFFIX,github.com,PROXY",
        "DOMAIN-SUFFIX,githubusercontent.com,PROXY",
        "DOMAIN-SUFFIX,google.com,PROXY",
        "DOMAIN-KEYWORD,google,PROXY",
        "DOMAIN-SUFFIX,gstatic.com,PROXY",
        "DOMAIN-SUFFIX,facebook.com,PROXY",
        "DOMAIN-SUFFIX,instagram.com,PROXY",
        "DOMAIN-SUFFIX,x.com,PROXY",
        "DOMAIN-SUFFIX,twitter.com,PROXY",
        "DOMAIN-SUFFIX,apple.com,APPLE",
        "DOMAIN-SUFFIX,icloud.com,APPLE",
        "DOMAIN-SUFFIX,microsoft.com,MICROSOFT",
        "DOMAIN-SUFFIX,windowsupdate.com,MICROSOFT",
    ]

    if target == "mihomo":
        return common_rules + [
            "GEOSITE,private,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,private,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT,no-resolve",
            "MATCH,PROXY",
        ]

    return common_rules + [
        "GEOIP,CN,DIRECT",
        "MATCH,PROXY",
    ]


def build_config(proxies: list[dict[str, Any]], target: str) -> dict[str, Any]:
    proxy_names = make_unique_names(proxies)
    config: dict[str, Any] = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "external-controller": "127.0.0.1:9090",
        "ipv6": False,
        "proxies": proxies,
        "proxy-groups": build_proxy_groups(proxy_names),
        "rules": build_rules(target),
    }

    if target == "mihomo":
        config.update(
            {
                "unified-delay": True,
                "tcp-concurrent": True,
                "profile": {"store-selected": True, "store-fake-ip": True},
                "geodata-mode": True,
                "geo-auto-update": True,
                "geo-update-interval": 24,
                "dns": {
                    "enable": True,
                    "ipv6": False,
                    "use-system-hosts": True,
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "default-nameserver": ["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"],
                    "nameserver": ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"],
                    "fallback": ["tls://1.1.1.1", "tls://8.8.8.8", "https://1.1.1.1/dns-query"],
                    "proxy-server-nameserver": ["tls://1.1.1.1", "tls://8.8.8.8", "https://doh.pub/dns-query"],
                    "fallback-filter": {"geoip": True, "geoip-code": "CN"},
                },
            }
        )

    return config


def read_nodes(input_file: Path) -> tuple[list[dict[str, Any]], list[str]]:
    proxies: list[dict[str, Any]] = []
    warnings: list[str] = []

    with input_file.open("r", encoding="utf-8-sig") as handle:
        proxies, warnings = parse_lines(handle)

    return proxies, warnings


def parse_lines(lines: Any) -> tuple[list[dict[str, Any]], list[str]]:
    proxies: list[dict[str, Any]] = []
    warnings: list[str] = []

    for line_no, raw in enumerate(lines, 1):
        line = str(raw).strip()
        if not line or line.startswith("#"):
            continue
        try:
            node = parse_node(line)
            proxies.append(convert_node(node))
            print(f"[OK] line {line_no}: {proxies[-1]['name']}")
        except Exception as exc:
            message = f"line {line_no}: {exc}"
            warnings.append(message)
            print(f"[WARN] {message}")

    return proxies, warnings


def discover_default_input() -> Path:
    candidates = sorted(SCRIPT_DIR.glob("*.txt"))
    if not candidates:
        raise FileNotFoundError(f"no txt file found in {SCRIPT_DIR}")

    for preferred in ("sub.txt", "vless.txt", "nodes.txt"):
        candidate = SCRIPT_DIR / preferred
        if candidate in candidates:
            return candidate

    if len(candidates) > 1:
        print(f"[INFO] multiple txt files found, using {candidates[0].name}")
    return candidates[0]


def default_output_path(input_file: Path, target: str) -> Path:
    suffix = "mihomo" if target == "mihomo" else "clash"
    return input_file.with_name(f"{input_file.stem}_{suffix}.yaml")


def convert_file(input_file: Path, output_file: Path | None = None, target: str = "mihomo") -> bool:
    input_file = input_file.resolve()
    output_file = output_file.resolve() if output_file else default_output_path(input_file, target)

    proxies, warnings = read_nodes(input_file)
    if not proxies:
        print("No valid node was converted.")
        return False

    config = build_config(proxies, target)
    write_config(config, output_file)

    print()
    print(f"Converted nodes: {len(proxies)}")
    print(f"Warnings: {len(warnings)}")
    print(f"Output: {output_file}")
    return True


def write_config(config: dict[str, Any], output_file: Path) -> None:
    with output_file.open("w", encoding="utf-8") as handle:
        yaml.dump(
            config,
            handle,
            Dumper=NoAliasDumper,
            allow_unicode=True,
            default_flow_style=False,
            sort_keys=False,
        )


def convert_text_to_file(text: str, output_file: Path, target: str = "mihomo") -> tuple[int, list[str]]:
    proxies, warnings = parse_lines(text.splitlines())
    if not proxies:
        raise ValueError("没有成功解析任何节点，请检查输入内容。")
    config = build_config(proxies, target)
    write_config(config, output_file)
    return len(proxies), warnings


def get_desktop_dir() -> Path:
    desktop = Path.home() / "Desktop"
    if desktop.exists():
        return desktop
    return Path.home()


def output_filename() -> str:
    return f"clash_{date.today().strftime('%Y-%m-%d')}.yaml"


def ask_output_dir(root: Any) -> Path | None:
    import tkinter as tk
    from tkinter import filedialog

    selected: dict[str, Path | None] = {"path": None}
    dialog = tk.Toplevel(root)
    dialog.title("请选择配置文件将要保存的目录")
    dialog.resizable(False, False)
    dialog.transient(root)
    dialog.grab_set()

    frame = tk.Frame(dialog, padx=24, pady=20)
    frame.pack(fill="both", expand=True)

    label = tk.Label(frame, text="请选择配置文件将要保存的目录", font=("Microsoft YaHei UI", 11))
    label.pack(anchor="w", pady=(0, 16))

    button_frame = tk.Frame(frame)
    button_frame.pack(fill="x")

    def choose_desktop() -> None:
        selected["path"] = get_desktop_dir()
        dialog.destroy()

    def choose_custom() -> None:
        directory = filedialog.askdirectory(parent=dialog, title="请选择配置文件将要保存的目录")
        if directory:
            selected["path"] = Path(directory)
            dialog.destroy()

    tk.Button(button_frame, text="保存到桌面", width=14, command=choose_desktop).pack(side="left", padx=(0, 12))
    tk.Button(button_frame, text="自定义目录", width=14, command=choose_custom).pack(side="left")

    dialog.update_idletasks()
    x = root.winfo_x() + (root.winfo_width() - dialog.winfo_width()) // 2
    y = root.winfo_y() + (root.winfo_height() - dialog.winfo_height()) // 2
    dialog.geometry(f"+{max(x, 0)}+{max(y, 0)}")
    root.wait_window(dialog)
    return selected["path"]


def launch_gui() -> int:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title(APP_TITLE)
    root.geometry("780x520")
    root.minsize(640, 420)

    root.columnconfigure(0, weight=1)
    root.rowconfigure(1, weight=1)

    header = tk.Frame(root, padx=18, pady=8)
    header.grid(row=0, column=0, sticky="ew", pady=(8, 0))
    header.columnconfigure(0, weight=1)

    title = tk.Label(header, text=APP_TITLE, font=("Microsoft YaHei UI", 16, "bold"))
    title.grid(row=0, column=0, sticky="w")

    hint = tk.Label(
        header,
        text="请在下方输入 Xray 形式节点信息，每行一条节点。",
        font=("Microsoft YaHei UI", 10),
        fg="#555555",
    )
    hint.grid(row=1, column=0, sticky="w", pady=(6, 0))

    body = tk.Frame(root, padx=18, pady=8)
    body.grid(row=1, column=0, sticky="nsew")
    body.columnconfigure(0, weight=1)
    body.rowconfigure(0, weight=1)

    text_box = tk.Text(body, wrap="none", undo=True, font=("Consolas", 10), height=16)
    text_box.grid(row=0, column=0, sticky="nsew")

    y_scroll = tk.Scrollbar(body, orient="vertical", command=text_box.yview)
    y_scroll.grid(row=0, column=1, sticky="ns")
    text_box.configure(yscrollcommand=y_scroll.set)

    x_scroll = tk.Scrollbar(body, orient="horizontal", command=text_box.xview)
    x_scroll.grid(row=1, column=0, sticky="ew")
    text_box.configure(xscrollcommand=x_scroll.set)

    footer = tk.Frame(root, padx=18, pady=8)
    footer.grid(row=2, column=0, sticky="ew", pady=(0, 8))
    footer.columnconfigure(0, weight=1)

    status_var = tk.StringVar(value="等待输入节点。")
    status = tk.Label(footer, textvariable=status_var, anchor="w", fg="#555555")
    status.grid(row=0, column=0, sticky="ew")

    def handle_convert() -> None:
        raw_text = text_box.get("1.0", "end").strip()
        if not raw_text:
            messagebox.showwarning(APP_TITLE, "请先输入至少一条 Xray 节点信息。")
            return

        output_dir = ask_output_dir(root)
        if output_dir is None:
            status_var.set("已取消保存。")
            return

        output_file = output_dir / output_filename()
        try:
            count, warnings = convert_text_to_file(raw_text, output_file, target="mihomo")
        except Exception as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            status_var.set("转换失败，请检查节点格式。")
            return

        if warnings:
            message = f"文件已保存至{output_file}\n成功转换 {count} 条节点，{len(warnings)} 条节点未能解析。"
        else:
            message = f"文件已保存至{output_file}"
        messagebox.showinfo(APP_TITLE, message)
        status_var.set(f"已保存：{output_file}")

    convert_button = tk.Button(footer, text="转换", width=14, height=2, command=handle_convert)
    convert_button.grid(row=0, column=1, padx=(14, 0))

    root.mainloop()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Convert Xray share links from txt to Clash/Mihomo YAML.",
    )
    parser.add_argument("input", nargs="?", help="Input txt file. Defaults to txt file in script folder.")
    parser.add_argument("output", nargs="?", help="Output yaml file.")
    parser.add_argument(
        "--target",
        choices=("mihomo", "clash"),
        default="mihomo",
        help="Output profile flavor. Default: mihomo.",
    )
    parser.add_argument("--gui", action="store_true", help="Launch the GUI window.")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.gui or (getattr(sys, "frozen", False) and not argv):
        return launch_gui()

    try:
        input_file = Path(args.input).resolve() if args.input else discover_default_input()
    except FileNotFoundError as exc:
        print(f"Error: {exc}")
        return 1

    output_file = Path(args.output).resolve() if args.output else None

    print("Xray to Clash/Mihomo converter")
    print(f"Input: {input_file}")
    print(f"Target: {args.target}")
    print()

    try:
        return 0 if convert_file(input_file, output_file, args.target) else 1
    except FileNotFoundError:
        print(f"Error: input file not found: {input_file}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
