#!/usr/bin/env python3
"""
Airtight 拓扑生成器：用一份 TOML 描述代理结构，输出完整的 mihomo 防泄漏覆写。

支持的结构（可任意组合）：
  直连单跳      机场节点直接出网
  链式          机场（前置）→ 落地（住宅 IP / 自建 VPS）
  中转          自建中转（前置）→ 落地
  多落地        不同服务走不同落地（AI → 美国住宅，支付 → 新加坡 VPS …）
  多层链        前置 → 中间跳 → 落地（落地 via 另一个落地）

用法：
  python3 tools/airtight_gen.py profiles/chain.toml -o my.yaml
  python3 tools/airtight_gen.py profiles/chain.toml --strict      # 警告视为错误
  python3 tools/airtight_gen.py --list-services

需要 Python 3.11+（标准库 tomllib），无第三方依赖。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tomllib
from pathlib import Path

FRONT = "🛫 前置节点"
FIXED = "🔒 固定出口"
DEFAULT = "🌐 默认代理"
JUNK = "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset"
TEST_URL = "https://www.gstatic.com/generate_204"

# 服务 → (组名, 规则匹配条件)。顺序即规则优先级：越具体越靠前
SERVICES: dict[str, tuple[str, list[str]]] = {
    "payment":   ("💳 支付",     ["GEOSITE,paypal", "GEOSITE,stripe"]),
    "crypto":    ("🪙 加密货币", ["GEOSITE,category-cryptocurrency"]),
    "ai":        ("🤖 AI 服务",  ["GEOSITE,category-ai-!cn"]),
    "social":    ("💬 社交",     ["GEOSITE,telegram", "GEOSITE,twitter", "GEOSITE,facebook", "GEOSITE,instagram"]),
    "streaming": ("🎬 流媒体",   ["GEOSITE,netflix", "GEOSITE,disney", "GEOSITE,youtube", "GEOSITE,spotify"]),
    "dev":       ("🧑‍💻 开发",    ["GEOSITE,github"]),
    "google":    ("🔍 Google",   ["GEOSITE,google"]),
}

# 出口探针：让检测脚本的请求走指定服务组，从而验证该组的真实出口
PROBE_DOMAINS = ["api.ipify.org", "api6.ipify.org", "api64.ipify.org", "ipv4.icanhazip.com", "ipv6.icanhazip.com",
                 "ifconfig.me", "checkip.amazonaws.com", "ipinfo.io",
                 "stun.cloudflare.com", "stun.l.google.com"]

DOH_BLOCK = ["dns.google", "cloudflare-dns.com", "doh.opendns.com", "dns.quad9.net", "dns.nextdns.io",
             "dns.adguard-dns.com", "doh.dns.sb", "dns.alidns.com", "doh.pub", "doh.360.cn"]

def _is_zh() -> bool:
    v = (os.environ.get("AIRTIGHT_LANG") or os.environ.get("LC_ALL")
         or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or "")
    if not v and sys.platform == "win32":
        try:
            import ctypes
            return (ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x04  # LANG_CHINESE
        except Exception:
            return False
    return v.lower().startswith("zh")


ZH = _is_zh()


def T(en: str, zh: str) -> str:
    """Messages: English by default, Chinese when AIRTIGHT_LANG or the system language is Chinese.
    Generated config files are not affected, so the outputs stay the same everywhere."""
    return zh if ZH else en


UDP_CAPABLE_HINT = T("socks5/http landings usually don't carry UDP; if yours does, set udp = true",
                     "socks5/http 落地通常不转发 UDP；如落地支持请显式写 udp = true")

BASE = """\
# ==============================================================================
# Airtight · mihomo 防泄漏覆写（由 tools/airtight_gen.py 生成，请勿手改，改 profile 后重新生成）
# 拓扑：{topology}
# 来源：{source}
#
# 原则：DNS 单一出口 · 敏感服务出口固定 · 任何组都不含 DIRECT · 进程被杀由 killswitch/ 兜底
# ==============================================================================

mode: rule
ipv6: false
log-level: warning
unified-delay: true
tcp-concurrent: true
find-process-mode: strict

profile:
  store-selected: true
  store-fake-ip: true

dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: fake-ip          # 真实解析在代理远端完成：DNS 地域 = 出口地域（链式下 = 落地地域）
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.localhost"
    - "+.home.arpa"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "+.pool.ntp.org"
    - "time.*.com"
    - "time.*.gov"
  respect-rules: true             # DNS 查询本身也按规则分流
  default-nameserver: [223.5.5.5, 119.29.29.29]
  proxy-server-nameserver:        # 仅解析第一跳节点域名（落地请写 IP，见 README「链式代理」）
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver:                     # 默认上游：海外 DoH，经代理发出
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  nameserver-policy:              # 白名单例外：仅国内与私有域名使用国内 DoH
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
  # 刻意不使用 fallback：它会并发查询国内与海外上游，本身就是泄漏

tun:
  enable: true
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  strict-route: true
  dns-hijack: ["any:53", "tcp://any:53"]

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP: {{ports: [80, 8080-8880]}}
    TLS: {{ports: [443, 8443]}}
    QUIC: {{ports: [443, 8443]}}
  skip-domain: ["+.push.apple.com"]
"""


class ProfileError(Exception):
    pass


# ---------------------------------------------------------------- YAML emit
_PLAIN_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)  # JSON 字符串是合法的 YAML


def _key(k: str) -> str:
    return k if _PLAIN_KEY.match(k) else json.dumps(k, ensure_ascii=False)


def _flow(v) -> str:
    if isinstance(v, dict):
        return "{" + ", ".join(f"{_key(k)}: {_flow(x)}" for k, x in v.items()) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(_flow(x) for x in v) + "]"
    return _scalar(v)


def emit(obj, indent: int = 0) -> list[str]:
    pad = " " * indent
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict) and v:
                out.append(f"{pad}{_key(k)}:")
                out += emit(v, indent + 2)
            elif isinstance(v, list) and v and any(isinstance(x, (dict, list)) for x in v):
                out.append(f"{pad}{_key(k)}:")
                out += emit(v, indent + 2)
            elif isinstance(v, list) and len(_flow(v)) > 100:
                out.append(f"{pad}{_key(k)}:")
                out += [f"{pad}  - {_flow(x)}" for x in v]
            else:
                out.append(f"{pad}{_key(k)}: {_flow(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                sub = emit(item, indent + 2)
                out.append(f"{pad}- {sub[0].lstrip()}")
                out += sub[1:]
            else:
                out.append(f"{pad}- {_flow(item)}")
    return out


# ---------------------------------------------------------------- build
def go_escape(text: str) -> str:
    """转义 Go RE2 元字符（re.escape 会转义空格等字符，RE2 不接受）"""
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", text)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def compile_profile(profile: dict, strict: bool) -> dict:
    """把 profile 编译为与客户端无关的模型；各 render_* 再把模型输出成具体格式"""
    warnings: list[str] = []
    topology = profile.get("topology", "custom")
    front = profile.get("front", {})
    front_source = front.get("source", "airport")
    strategy = front.get("strategy", "url-test")
    if strategy not in ("url-test", "select", "fallback"):
        raise ProfileError(T(f"front.strategy must be url-test, select or fallback, not {strategy}", f"front.strategy 只能是 url-test / select / fallback，而不是 {strategy}"))

    front_nodes = front.get("nodes", [])
    landings = profile.get("landing", [])
    names = [n["name"] for n in front_nodes] + [l["name"] for l in landings]
    if len(names) != len(set(names)):
        raise ProfileError(T("Duplicate node names", "节点名称重复"))
    if front_source == "nodes" and not front_nodes:
        raise ProfileError(T("front.source = \"nodes\" needs [[front.nodes]]", "front.source = \"nodes\" 时需要提供 [[front.nodes]]"))
    landing_by_name = {l["name"]: l for l in landings}

    # --- 落地节点：via → dialer-proxy
    proxies = []
    for n in front_nodes:
        proxies.append({k: v for k, v in n.items()})
    for l in landings:
        if "server" not in l:
            raise ProfileError(T(f"Landing {l['name']} has no server", f"落地 {l['name']} 缺少 server"))
        if not is_ip(str(l["server"])):
            warnings.append(T(f"Landing {l['name']} uses a domain ({l['server']}): resolving it goes through local DNS "
                              "and shows that you connect to this landing; use an IP instead",
                              f"落地 {l['name']} 的 server 是域名（{l['server']}）：解析会经过本地 DNS，"
                              "暴露你在连接该落地；建议改写为 IP"))
        via = l.get("via", "front")
        p = {k: v for k, v in l.items() if k != "via"}
        if via == "front":
            p["dialer-proxy"] = FRONT
        elif via == "fixed":
            p["dialer-proxy"] = FIXED
        elif via == "none":
            warnings.append(T(f"Landing {l['name']} has via = \"none\": it becomes a first hop that connects directly, and the kill switch will allow it", f"落地 {l['name']} via = \"none\"：它将作为第一跳直连，kill switch 会放行它"))
        elif via in names:
            if via == l["name"]:
                raise ProfileError(T(f"Landing {l['name']} cannot go via itself", f"落地 {l['name']} 不能 via 自己"))
            p["dialer-proxy"] = via
        else:
            raise ProfileError(T(f"Landing {l['name']}: via = {via!r} does not exist", f"落地 {l['name']} 的 via = {via!r} 不存在"))
        proxies.append(p)
    _check_cycles(landings)

    # --- 前置组
    exclude_names = "|".join(go_escape(l["name"]) for l in landings)
    exclude = JUNK + (f"|{exclude_names}" if exclude_names else "")
    if front_source == "airport":
        pool = {"include-all": True, "exclude-filter": exclude}
        if front.get("filter"):
            pool["filter"] = front["filter"]
    elif front_source == "nodes":
        pool = {"proxies": [n["name"] for n in front_nodes]}
    else:
        raise ProfileError(T("front.source must be airport or nodes", "front.source 只能是 airport 或 nodes"))

    front_group = {"name": FRONT, "type": strategy, **pool}
    if strategy in ("url-test", "fallback"):
        front_group.update({"url": TEST_URL, "interval": 300, "lazy": True})
        if strategy == "url-test":
            front_group["tolerance"] = int(front.get("tolerance", 150))
    groups = [front_group, {"name": FIXED, "type": "select", **pool}]

    # --- 服务组
    services = dict(profile.get("services", {}))
    default_target = services.pop("default", "fixed" if not landings else "front")
    custom = profile.get("custom_services", {})
    rules_services: list[str] = []
    udp_rejects: list[str] = []
    udp_blocked: list[str] = []
    resolved: list[dict] = []

    def resolve_target(svc: str, target) -> tuple[list[str], str, bool]:
        """返回 (proxies, group_type, 是否需要封 UDP)"""
        targets = target if isinstance(target, list) else [target]
        out, need_udp_block = [], False
        for t in targets:
            if t == "front":
                out.append(FRONT)
            elif t == "fixed":
                out.append(FIXED)
            elif t in landing_by_name:
                out.append(t)
                if not landing_by_name[t].get("udp", False):
                    need_udp_block = True
            elif t in [n["name"] for n in front_nodes]:
                out.append(t)
            else:
                raise ProfileError(T(f"Service {svc} points at a target that does not exist: {t!r}", f"服务 {svc} 指向不存在的目标 {t!r}"))
        gtype = "fallback" if len(out) > 1 else "select"
        return out, gtype, need_udp_block

    all_services = {k: (SERVICES[k][0], SERVICES[k][1]) for k in SERVICES if k in services}
    unknown = [k for k in services if k not in SERVICES]
    if unknown:
        raise ProfileError(T(f"Unknown service: {', '.join(unknown)} (available: {', '.join(SERVICES)}; or use custom_services)", f"未知服务：{', '.join(unknown)}（可用：{', '.join(SERVICES)}；或使用 custom_services）"))
    for key, spec in custom.items():
        all_services[key] = (spec.get("name", key), spec["rules"])
        services[key] = spec["via"]

    for key in list(SERVICES) + list(custom):
        if key not in all_services:
            continue
        gname, matchers = all_services[key]
        members, gtype, udp_block = resolve_target(key, services[key])
        g = {"name": gname, "type": gtype, "proxies": members}
        if gtype == "fallback":
            g.update({"url": TEST_URL, "interval": 120, "lazy": False})
            warnings.append(T(f"Service {key} has several landings; they are used as same-region backups, and mixing regions changes the exit country", f"服务 {key} 配置了多个落地，作为同地区备份使用；不同地区会导致出口国家变化"))
        groups.append(g)
        resolved.append({"key": key, "name": gname, "members": members, "type": gtype, "udp_block": udp_block})
        if udp_block:
            udp_blocked.append(key)
            for m in matchers:
                udp_rejects.append(f"AND,((NETWORK,UDP),({m})),REJECT")
        rules_services += [f"{m},{gname}" for m in matchers]

    if udp_blocked:
        warnings.append(T(f"The landing of {', '.join(udp_blocked)} doesn't declare udp = true, so UDP is blocked for it "
                          "to stop UDP from skipping the landing and leaving from the front. ",
                          f"服务 {', '.join(udp_blocked)} 的落地未声明 udp = true，已封锁其 UDP，"
                          "防止 UDP 绕开落地从前置出网。") + UDP_CAPABLE_HINT)
    d_members, _, d_udp = resolve_target("default", default_target)
    groups.append({"name": DEFAULT, "type": "select",
                   "proxies": d_members + [x for x in (FIXED, FRONT) if x not in d_members]})
    if d_udp:
        warnings.append(T("The default exit is a landing without UDP: all UDP will be blocked", "默认出口是不支持 UDP 的落地：全局 UDP 将被封锁"))

    # --- 规则
    rules = ["DST-PORT,853,REJECT"] + [f"DOMAIN-SUFFIX,{d},REJECT" for d in DOH_BLOCK]
    rules += ["GEOSITE,private,DIRECT", "GEOIP,private,DIRECT,no-resolve"]
    probe = profile.get("check", {}).get("probe_via")
    if probe:
        if probe not in all_services:
            raise ProfileError(T(f"check.probe_via = {probe!r} is not an enabled service", f"check.probe_via = {probe!r} 不是已启用的服务"))
        pname = all_services[probe][0]
        rules += [f"DOMAIN,{d},{pname}" for d in PROBE_DOMAINS]
    rules += udp_rejects + rules_services
    rules += ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve"]
    if d_udp:
        rules.append("NETWORK,UDP,REJECT")
    rules.append(f"MATCH,{DEFAULT}")

    if strict and warnings:
        raise ProfileError(T("strict mode:", "strict 模式：") + "\n  - " + "\n  - ".join(warnings))

    body = {}
    if proxies:
        body["proxies"] = proxies
    body["proxy-groups"] = groups
    body["rules"] = rules
    return {
        "topology": topology, "body": body, "warnings": warnings,
        "front_source": front_source, "front_strategy": strategy,
        "front_nodes": [n["name"] for n in front_nodes],
        "landings": [{"name": l["name"], "via": l.get("via", "front"), "udp": bool(l.get("udp", False)),
                      "type": l.get("type", "?"), "server": l.get("server")} for l in landings],
        "exclude_names": [l["name"] for l in landings],
        "services": resolved, "default_members": groups[-1]["proxies"], "default_udp_block": d_udp,
        "probe": all_services[probe][0] if probe else None,
        "custom": {k: v for k, v in custom.items()},
        "sr": profile.get("shadowrocket", {}),
    }


# ---------------------------------------------------------------- render: mihomo YAML
def render_mihomo(model: dict, source: str) -> str:
    return BASE.format(topology=model["topology"], source=source) + "\n" + "\n".join(emit(model["body"])) + "\n"


# ---------------------------------------------------------------- render: mihomo JS 覆写（FlClash / Clash Verge Rev）
# 与 BASE（YAML 文本）语义完全一致；CI 中用 node 执行 JS，与 YAML 输出逐字段比对
BASE_DICT = {
    "mode": "rule", "ipv6": False, "log-level": "warning", "unified-delay": True,
    "tcp-concurrent": True, "find-process-mode": "strict",
    "profile": {"store-selected": True, "store-fake-ip": True},
    "dns": {
        "enable": True, "listen": "127.0.0.1:1053", "ipv6": False, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["+.lan", "+.local", "+.localhost", "+.home.arpa", "+.msftconnecttest.com",
                           "+.msftncsi.com", "+.pool.ntp.org", "time.*.com", "time.*.gov"],
        "respect-rules": True,
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
        "direct-nameserver": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
        "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        "nameserver-policy": {"geosite:cn,private": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]},
    },
    "tun": {"enable": True, "stack": "mixed", "auto-route": True, "auto-detect-interface": True,
            "strict-route": True, "dns-hijack": ["any:53", "tcp://any:53"]},
    "sniffer": {"enable": True, "force-dns-mapping": True, "parse-pure-ip": True, "override-destination": True,
                "sniff": {"HTTP": {"ports": [80, "8080-8880"]}, "TLS": {"ports": [443, 8443]},
                          "QUIC": {"ports": [443, 8443]}},
                "skip-domain": ["+.push.apple.com"]},
}

JS_TEMPLATE = """\
// ==============================================================================
// Airtight · mihomo 防泄漏覆写脚本（由 tools/airtight_gen.py 生成，请勿手改）
// 拓扑：{topology}
// 来源：{source}
//
// FlClash：工具 → 进阶配置 → 脚本 → 添加；再在 配置 → 右键订阅 → 扩展 → 脚本 → 扩展脚本 中选择它
// FlClash: Tools → Advanced configuration → Script → add; then Profiles → right-click → Extend → Script → Extend script
// 也适用：Clash Verge Rev（全局扩展脚本）、Clash Party
// 作用：保留订阅里的节点与 proxy-providers，覆盖 DNS / TUN / 嗅探 / 代理组 / 规则。
// 注意：FlClash「进阶配置 → DNS」的覆写项保持为空，否则会替换本脚本的 DNS 设置。
// ==============================================================================
function main(config) {{
  var A = {payload};

  // 1) 通用防泄漏设置
  for (var k in A.base) {{ config[k] = A.base[k]; }}

  // 2) 节点：保留订阅节点，追加（或替换同名）落地 / 中转节点
  var own = A.proxies.map(function (p) {{ return p.name; }});
  var subs = (config.proxies || []).filter(function (p) {{ return own.indexOf(p.name) < 0; }});
  config.proxies = subs.concat(A.proxies);

  // 3) 代理组与规则整体替换：任何组都不含 DIRECT，节点全挂 = 请求失败
  config["proxy-groups"] = A.groups;
  config.rules = A.rules;
  return config;
}}
"""


def render_mihomo_js(model: dict, source: str) -> str:
    payload = {"base": BASE_DICT, "proxies": model["body"].get("proxies", []),
               "groups": model["body"]["proxy-groups"], "rules": model["body"]["rules"]}
    text = json.dumps(payload, ensure_ascii=False, indent=2).replace("\n", "\n  ")
    return JS_TEMPLATE.format(topology=model["topology"], source=source, payload=text)


# ---------------------------------------------------------------- render: Shadowrocket（iPhone / iPad / Mac）
BM = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket"
SR_SERVICES = {   # 服务 → blackmatrix7 规则集（不带 _Resolve：IP 规则均为 no-resolve，不触发本地解析）
    "payment":   ["PayPal", "Stripe"],
    "crypto":    ["Cryptocurrency"],
    "ai":        ["OpenAI", "Claude", "Gemini"],
    "social":    ["Telegram", "Twitter", "Facebook", "Instagram"],
    "streaming": ["Netflix", "Disney", "YouTube", "Spotify"],
    "dev":       ["GitHub"],
    "google":    ["Google"],
}
SR_LAN = f"{BM}/Lan/Lan.list"
SR_CN = f"{BM}/ChinaMax/ChinaMax_Domain.list"
SR_DNS = {
    # strict：所有查询走海外 DoH（经代理），国内服务商看不到任何查询；国内网站可能略慢
    "strict":   ("https://1.1.1.1/dns-query,https://8.8.8.8/dns-query",
                 "https://1.0.0.1/dns-query,https://8.8.4.4/dns-query"),
    # balanced：国内 DoH，国内网站更快；但国内 DNS 服务商能看到你查询的域名（运营商仍看不到）
    "balanced": ("https://223.5.5.5/dns-query,https://1.12.12.12/dns-query",
                 "https://223.6.6.6/dns-query,https://120.53.53.53/dns-query"),
}


def _sr_rule_list(name: str) -> str:
    return f"{BM}/{name}/{name}.list"


def render_shadowrocket(model: dict, source: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    sr = model["sr"]
    dns_mode = sr.get("dns", "strict")
    if dns_mode not in SR_DNS:
        raise ProfileError(T('shadowrocket.dns must be "strict" or "balanced"', 'shadowrocket.dns 只能是 "strict" 或 "balanced"'))
    dns, fallback = SR_DNS[dns_mode]
    bypass_system = "true" if sr.get("bypass_system", False) else "false"

    excl = "|".join(re.escape(n) for n in model["exclude_names"])
    junk = "官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset"
    regex = f"^(?!.*({junk}{'|' + excl if excl else ''})).*$"
    test = f"url={TEST_URL},interval=600,timeout=5"

    lines = [
        "# ==============================================================================",
        "# Airtight · Shadowrocket 防泄漏配置（由 tools/airtight_gen.py 生成，请勿手改）",
        f"# 拓扑：{model['topology']}",
        f"# 来源：{source}",
        "#",
        "# 导入：Shadowrocket → 配置 → 右上角 ＋ → 粘贴本文件的 Raw 地址 → 下载 → 点击使用",
        "# ==============================================================================",
        "",
        "[General]",
        f"bypass-system = {bypass_system}",
        "ipv6 = false",
        "prefer-ipv6 = false",
        f"dns-server = {dns}",
        "# 回落 DNS 留空等于使用系统 DNS（运营商），必须显式指定",
        f"fallback-dns-server = {fallback}",
        "dns-direct-system = false",
        "dns-direct-fallback-proxy = true",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "private-ip-answer = true",
        "# 节点不支持 UDP 时丢弃，而不是直连",
        "udp-policy-not-supported-behaviour = REJECT",
        "# 代理链中转丢失时拒绝连接，而不是跳过中转直连落地（否则落地服务商会看到你的真实 IP）",
        "close-if-proxy-chain-missing = true",
        "skip-proxy = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,localhost,*.local,captive.apple.com",
        "tun-excluded-routes = 10.0.0.0/8,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,255.255.255.255/32",
        "",
        "[Proxy Group]",
    ]
    if model["front_source"] == "airport":
        ftype = {"url-test": f"url-test,{test},tolerance=100", "fallback": f"fallback,{test}",
                 "select": "select"}[model["front_strategy"]]
        lines.append(f"{FRONT} = {ftype},policy-regex-filter={regex}")
        lines.append(f"{FIXED} = select,policy-regex-filter={regex}")
    else:
        members = ",".join(model["front_nodes"])
        lines.append(f"{FRONT} = select,{members}")
        lines.append(f"{FIXED} = select,{members}")

    for svc in model["services"]:
        members = ",".join(svc["members"])
        if svc["type"] == "fallback":
            lines.append(f"{svc['name']} = fallback,{members},{test}")
        elif any(m in model["exclude_names"] for m in svc["members"]):
            # 落地节点需在 App 内手动添加；未添加时选中 REJECT，宁断勿漂
            lines.append(f"{svc['name']} = select,{members},REJECT")
        else:
            lines.append(f"{svc['name']} = select,{members}")
    lines.append(f"{DEFAULT} = select,{','.join(model['default_members'])}")

    lines += ["", "[Rule]",
              "# 1) 封堵 DNS 旁路：DoT 与浏览器内置 DoH",
              "DST-PORT,853,REJECT"]
    lines += [f"DOMAIN-SUFFIX,{d},REJECT" for d in DOH_BLOCK]
    lines += ["# 本配置自身使用的海外 DoH 必须经代理发出",
              f"IP-CIDR,1.1.1.1/32,{DEFAULT},no-resolve", f"IP-CIDR,1.0.0.1/32,{DEFAULT},no-resolve",
              f"IP-CIDR,8.8.8.8/32,{DEFAULT},no-resolve", f"IP-CIDR,8.8.4.4/32,{DEFAULT},no-resolve",
              "# 2) 局域网", f"RULE-SET,{SR_LAN},DIRECT"]
    if model["probe"]:
        lines.append(f"# 3) 出口探针：检测页的请求走 {model['probe']}，验证的就是该组的真实出口")
        lines += [f"DOMAIN,{d},{model['probe']}" for d in PROBE_DOMAINS]
    lines.append("# 4) 服务分流")
    for svc in model["services"]:
        if svc["key"] in SR_SERVICES:
            lines += [f"RULE-SET,{_sr_rule_list(n)},{svc['name']}" for n in SR_SERVICES[svc["key"]]]
        else:
            for r in model["custom"][svc["key"]]["rules"]:
                if r.split(",")[0].upper() in ("GEOSITE",):
                    notes.append(T(f"Shadowrocket has no GEOSITE; skipped custom rule: {r}", f"Shadowrocket 不支持 GEOSITE，已跳过自定义规则：{r}"))
                    continue
                lines.append(f"{r},{svc['name']}")
    lines += ["# 5) 国内直连（仅按域名，不触发本地解析）", f"RULE-SET,{SR_CN},DIRECT",
              "GEOIP,CN,DIRECT,no-resolve"]
    lines += [f"FINAL,{DEFAULT}", ""]
    # UDP：由 [General] 的 udp-policy-not-supported-behaviour = REJECT 统一兜底

    # 手动步骤：Shadowrocket 的节点与代理链只能在 App 内设置
    steps = []
    steps_en = []
    for l in model["landings"]:
        via = {"front": FRONT, "fixed": FIXED}.get(l["via"], l["via"])
        step = f"添加 {l['type']} 节点 {l['server']}，备注名必须为「{l['name']}」"
        step_en = f"add a {l['type']} server {l['server']} with the remark \"{l['name']}\""
        if l["via"] != "none":
            step += f"；点 ⓘ →「代理通过」选择「{via}」"
            step_en += f"; tap ⓘ → Proxy Pass → choose \"{via}\""
        steps.append(step)
        steps_en.append(step_en)
    if model["front_source"] == "nodes":
        for n in model["front_nodes"]:
            steps.insert(0, f"添加中转节点，备注名必须为「{n}」")
            steps_en.insert(0, f"add your relay server with the remark \"{n}\"")
    if True:  # 每种拓扑都需要「全局路由 → 配置」
        lines += ["# ------------------------------------------------------------------------------",
                  "# 导入后必须在 App 内完成："]
        lines += [f"#   {i}. {s}" for i, s in enumerate(steps, 1)]
        lines += [f"#   {len(steps) + 1}. 首页 → 全局路由：选「配置」（选「代理」时本配置的规则全部不生效）",
                  "#   * 节点备注名与上面完全一致，否则对应的组会失效",
                  "#   * 设置 → 隧道 → 按需求连接：开启（iOS 没有系统级 kill switch，这是最接近的保障）"]
        notes += [T(f"In the app, step {i}: {e}", f"App 内操作 {i}：{z}") for i, (e, z) in enumerate(zip(steps_en, steps), 1)]
    notes.append(T("Home → Global Routing: choose Config, or none of the rules in this config apply",
                   "首页 → 全局路由：选「配置」，否则配置里的规则全部不生效"))
    notes.append(T("iOS has no system-level kill switch: turn on Settings → On Demand and verify with the web checker",
                   "iOS 没有系统级 kill switch：请开启「设置 → 按需求连接」，并用网页检测页验证"))
    if dns_mode == "strict":
        notes.append(T("DNS is in strict mode: every query goes to overseas DoH. If Chinese sites get slow, set [shadowrocket] dns = \"balanced\" in the profile",
                       "DNS 为 strict 模式：全部查询走海外 DoH；国内网站若变慢，可在 profile 中设置 [shadowrocket] dns = \"balanced\""))
    return "\n".join(lines) + "\n", notes


def _check_cycles(landings: list[dict]) -> None:
    via = {l["name"]: l.get("via", "front") for l in landings}
    for start in via:
        seen, cur = set(), start
        while cur in via:
            if cur in seen:
                raise ProfileError(T(f"The chain loops back on itself: {start}", f"链路成环：{start}"))
            seen.add(cur)
            cur = via[cur]


def main() -> int:
    ap = argparse.ArgumentParser(description=T("Airtight topology generator", "Airtight 拓扑生成器"))
    ap.add_argument("profile", nargs="?", help=T("TOML topology profile", "TOML 拓扑描述文件"))
    ap.add_argument("-o", "--output", help=T("output file (default: standard output)", "输出文件（默认打印到标准输出）"))
    ap.add_argument("--strict", action="store_true", help=T("treat warnings as errors", "把警告视为错误"))
    ap.add_argument("-t", "--target", default="mihomo", choices=["mihomo", "mihomo-js", "shadowrocket"],
                    help=T("mihomo = YAML (import into Clash Verge Rev / Clash Party / FlClash); "
                           "mihomo-js = override script (FlClash / Verge global extend script); shadowrocket = .conf",
                           "mihomo = YAML（Clash Verge Rev / Clash Party / FlClash 导入）；"
                           "mihomo-js = 覆写脚本（FlClash / Verge 全局扩展脚本）；shadowrocket = 小火箭 .conf"))
    ap.add_argument("--list-services", action="store_true")
    a = ap.parse_args()

    if a.list_services:
        for k, (name, m) in SERVICES.items():
            print(f"{k:<10} {name:<10} {', '.join(m)}")
        return 0
    if not a.profile:
        ap.error(T("a profile file is required", "需要 profile 文件"))

    path = Path(a.profile)
    try:
        profile = tomllib.loads(path.read_text(encoding="utf-8"))
        notes: list[str] = []
        model = compile_profile(profile, a.strict)
        warnings = list(model["warnings"])
        if a.target == "mihomo":
            text = render_mihomo(model, path.as_posix())
        elif a.target == "mihomo-js":
            text = render_mihomo_js(model, path.as_posix())
        else:
            text, notes = render_shadowrocket(model, path.as_posix())
    except (ProfileError, tomllib.TOMLDecodeError, KeyError) as e:
        print(T(f"airtight-gen: error: {e}", f"airtight-gen: 错误：{e}"), file=sys.stderr)
        return 2
    for w in warnings:
        print(T(f"airtight-gen: warning: {w}", f"airtight-gen: 警告：{w}"), file=sys.stderr)
    for n in notes:
        print(T(f"airtight-gen: note: {n}", f"airtight-gen: 提示：{n}"), file=sys.stderr)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
        print(T(f"airtight-gen: wrote {a.output}", f"airtight-gen: 已生成 {a.output}"), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
