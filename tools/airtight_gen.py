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
PROBE_DOMAINS = ["api.ipify.org", "api6.ipify.org", "ipv4.icanhazip.com", "ipv6.icanhazip.com",
                 "ifconfig.me", "checkip.amazonaws.com", "ipinfo.io",
                 "stun.cloudflare.com", "stun.l.google.com"]

DOH_BLOCK = ["dns.google", "cloudflare-dns.com", "doh.opendns.com", "dns.quad9.net", "dns.nextdns.io",
             "dns.adguard-dns.com", "doh.dns.sb", "dns.alidns.com", "doh.pub", "doh.360.cn"]

UDP_CAPABLE_HINT = "socks5/http 落地通常不转发 UDP；如落地支持请显式写 udp = true"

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


def build(profile: dict, source: str, strict: bool) -> tuple[str, list[str]]:
    warnings: list[str] = []
    topology = profile.get("topology", "custom")
    front = profile.get("front", {})
    front_source = front.get("source", "airport")
    strategy = front.get("strategy", "url-test")
    if strategy not in ("url-test", "select", "fallback"):
        raise ProfileError(f"front.strategy 只能是 url-test / select / fallback，而不是 {strategy}")

    front_nodes = front.get("nodes", [])
    landings = profile.get("landing", [])
    names = [n["name"] for n in front_nodes] + [l["name"] for l in landings]
    if len(names) != len(set(names)):
        raise ProfileError("节点名称重复")
    if front_source == "nodes" and not front_nodes:
        raise ProfileError("front.source = \"nodes\" 时需要提供 [[front.nodes]]")
    landing_by_name = {l["name"]: l for l in landings}

    # --- 落地节点：via → dialer-proxy
    proxies = []
    for n in front_nodes:
        proxies.append({k: v for k, v in n.items()})
    for l in landings:
        if "server" not in l:
            raise ProfileError(f"落地 {l['name']} 缺少 server")
        if not is_ip(str(l["server"])):
            warnings.append(f"落地 {l['name']} 的 server 是域名（{l['server']}）：解析会经过本地 DNS，"
                            "暴露你在连接该落地；建议改写为 IP")
        via = l.get("via", "front")
        p = {k: v for k, v in l.items() if k != "via"}
        if via == "front":
            p["dialer-proxy"] = FRONT
        elif via == "fixed":
            p["dialer-proxy"] = FIXED
        elif via == "none":
            warnings.append(f"落地 {l['name']} via = \"none\"：它将作为第一跳直连，kill switch 会放行它")
        elif via in names:
            if via == l["name"]:
                raise ProfileError(f"落地 {l['name']} 不能 via 自己")
            p["dialer-proxy"] = via
        else:
            raise ProfileError(f"落地 {l['name']} 的 via = {via!r} 不存在")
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
        raise ProfileError("front.source 只能是 airport 或 nodes")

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
                raise ProfileError(f"服务 {svc} 指向不存在的目标 {t!r}")
        gtype = "fallback" if len(out) > 1 else "select"
        return out, gtype, need_udp_block

    all_services = {k: (SERVICES[k][0], SERVICES[k][1]) for k in SERVICES if k in services}
    unknown = [k for k in services if k not in SERVICES]
    if unknown:
        raise ProfileError(f"未知服务：{', '.join(unknown)}（可用：{', '.join(SERVICES)}；或使用 custom_services）")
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
            warnings.append(f"服务 {key} 配置了多个落地，作为同地区备份使用；不同地区会导致出口国家变化")
        groups.append(g)
        if udp_block:
            udp_blocked.append(key)
            for m in matchers:
                udp_rejects.append(f"AND,((NETWORK,UDP),({m})),REJECT")
        rules_services += [f"{m},{gname}" for m in matchers]

    if udp_blocked:
        warnings.append(f"服务 {', '.join(udp_blocked)} 的落地未声明 udp = true，已封锁其 UDP，"
                        "防止 UDP 绕开落地从前置出网。" + UDP_CAPABLE_HINT)
    d_members, _, d_udp = resolve_target("default", default_target)
    groups.append({"name": DEFAULT, "type": "select",
                   "proxies": d_members + [x for x in (FIXED, FRONT) if x not in d_members]})
    if d_udp:
        warnings.append("默认出口是不支持 UDP 的落地：全局 UDP 将被封锁")

    # --- 规则
    rules = ["DST-PORT,853,REJECT"] + [f"DOMAIN-SUFFIX,{d},REJECT" for d in DOH_BLOCK]
    rules += ["GEOSITE,private,DIRECT", "GEOIP,private,DIRECT,no-resolve"]
    probe = profile.get("check", {}).get("probe_via")
    if probe:
        if probe not in all_services:
            raise ProfileError(f"check.probe_via = {probe!r} 不是已启用的服务")
        pname = all_services[probe][0]
        rules += [f"DOMAIN,{d},{pname}" for d in PROBE_DOMAINS]
    rules += udp_rejects + rules_services
    rules += ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve"]
    if d_udp:
        rules.append("NETWORK,UDP,REJECT")
    rules.append(f"MATCH,{DEFAULT}")

    if strict and warnings:
        raise ProfileError("strict 模式：\n  - " + "\n  - ".join(warnings))

    body = {}
    if proxies:
        body["proxies"] = proxies
    body["proxy-groups"] = groups
    body["rules"] = rules
    text = BASE.format(topology=topology, source=source) + "\n" + "\n".join(emit(body)) + "\n"
    return text, warnings


def _check_cycles(landings: list[dict]) -> None:
    via = {l["name"]: l.get("via", "front") for l in landings}
    for start in via:
        seen, cur = set(), start
        while cur in via:
            if cur in seen:
                raise ProfileError(f"链路成环：{start}")
            seen.add(cur)
            cur = via[cur]


def main() -> int:
    ap = argparse.ArgumentParser(description="Airtight 拓扑生成器")
    ap.add_argument("profile", nargs="?", help="TOML 拓扑描述文件")
    ap.add_argument("-o", "--output", help="输出文件（默认打印到标准输出）")
    ap.add_argument("--strict", action="store_true", help="把警告视为错误")
    ap.add_argument("--list-services", action="store_true")
    a = ap.parse_args()

    if a.list_services:
        for k, (name, m) in SERVICES.items():
            print(f"{k:<10} {name:<10} {', '.join(m)}")
        return 0
    if not a.profile:
        ap.error("需要 profile 文件")

    path = Path(a.profile)
    try:
        profile = tomllib.loads(path.read_text(encoding="utf-8"))
        text, warnings = build(profile, path.as_posix(), a.strict)
    except (ProfileError, tomllib.TOMLDecodeError, KeyError) as e:
        print(f"airtight-gen: 错误：{e}", file=sys.stderr)
        return 2
    for w in warnings:
        print(f"airtight-gen: 警告：{w}", file=sys.stderr)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
        print(f"airtight-gen: 已生成 {a.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
