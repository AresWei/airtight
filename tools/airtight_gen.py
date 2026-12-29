#!/usr/bin/env python3
"""
Airtight topology generator: describe your proxy layout in one TOML file and get a
complete leak-proof mihomo override (YAML or JS) or Shadowrocket config.

Layouts (combine freely):
  direct        provider node straight to the site
  chain         provider (front) → landing (residential IP / own VPS)
  relay         own relay (front) → landing
  multi-landing a different landing per service (AI → US residential, payments → SG VPS …)
  double chain  front → middle hop → landing (a landing via another landing)

Usage:
  python3 tools/airtight_gen.py profiles/chain.toml -o my.yaml
  python3 tools/airtight_gen.py profiles/chain.toml --strict      # warnings become errors
  python3 tools/airtight_gen.py profiles/chain.toml --lang zh      # Chinese group names and comments
  python3 tools/airtight_gen.py --list-services

The output language comes from --lang, else the profile's top-level `lang`, else English.
Needs Python 3.11+ (standard library tomllib); no third-party packages.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import os
import re
import sys
import tomllib
from pathlib import Path

# Group names follow the output language (set_output_lang); Chinese values below are the zh set
FRONT = "🛫 前置节点"
FIXED = "🔒 固定出口"
DEFAULT = "🌐 默认代理"
OUT_LANG = "zh"
NAMES = {
    "en": {"front": "🛫 Front", "fixed": "🔒 Fixed exit", "default": "🌐 Default",
           "payment": "💳 Payments", "crypto": "🪙 Crypto", "ai": "🤖 AI", "social": "💬 Social",
           "streaming": "🎬 Streaming", "dev": "🧑‍💻 Dev", "google": "🔍 Google"},
    "zh": {"front": "🛫 前置节点", "fixed": "🔒 固定出口", "default": "🌐 默认代理",
           "payment": "💳 支付", "crypto": "🪙 加密货币", "ai": "🤖 AI 服务", "social": "💬 社交",
           "streaming": "🎬 流媒体", "dev": "🧑‍💻 开发", "google": "🔍 Google"},
}
JUNK = "(?i)官网|流量|剩余|到期|过期|套餐|订阅|重置|traffic|expire|subscription|reset"
TEST_URL = "https://www.gstatic.com/generate_204"

# service → (group name, rule matchers). Order is rule priority: the more specific, the earlier
SERVICES: dict[str, tuple[str, list[str]]] = {
    "payment":   ("💳 支付",     ["GEOSITE,paypal", "GEOSITE,stripe"]),
    "crypto":    ("🪙 加密货币", ["GEOSITE,category-cryptocurrency"]),
    "ai":        ("🤖 AI 服务",  ["GEOSITE,category-ai-!cn"]),
    "social":    ("💬 社交",     ["GEOSITE,telegram", "GEOSITE,twitter", "GEOSITE,facebook", "GEOSITE,instagram"]),
    "streaming": ("🎬 流媒体",   ["GEOSITE,netflix", "GEOSITE,disney", "GEOSITE,youtube", "GEOSITE,spotify"]),
    "dev":       ("🧑‍💻 开发",    ["GEOSITE,github"]),
    "google":    ("🔍 Google",   ["GEOSITE,google"]),
}

# Exit probe: send the checker's requests through a chosen service group, to test that group's real exit
PROBE_DOMAINS = ["api.ipify.org", "api6.ipify.org", "api64.ipify.org", "ipv4.icanhazip.com", "ipv6.icanhazip.com",
                 "ifconfig.me", "checkip.amazonaws.com", "ipinfo.io",
                 "stun.cloudflare.com", "stun.l.google.com"]


# Where you are decides how node domains are resolved before the proxy is up (bootstrap DNS)
# and how your own country's sites are recognised when they go direct.
BOOT = {
    "cn":       (["223.5.5.5", "119.29.29.29"], ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]),
    "overseas": (["1.0.0.1", "9.9.9.9"], ["https://1.0.0.1/dns-query", "https://9.9.9.9/dns-query"]),
}
CN_DOH = ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]
REMOTE_DOH = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]

# Home countries other than China: their sites are recognised by country-code TLD and by GeoIP
# (MaxMind codes, so the UK is GB). China uses the much richer geosite:cn list instead.
HOMES = {
    "US": (["us", "gov", "mil", "edu"], "US"), "UK": (["uk"], "GB"), "CA": (["ca"], "CA"),
    "AU": (["au"], "AU"), "DE": (["de"], "DE"), "FR": (["fr"], "FR"), "JP": (["jp"], "JP"),
    "KR": (["kr"], "KR"), "SG": (["sg"], "SG"), "HK": (["hk"], "HK"), "TW": (["tw"], "TW"),
}
# Lets the kill switch tell the core's own connections apart on Linux (SO_MARK); other systems ignore it
ROUTING_MARK = 6666

# Exit regions: node names are matched by flag, Chinese and English names (case-insensitive),
# or by the two-letter code standing alone (case-sensitive, so "US" does not match "Russia")
REGIONS = {
    "HK": ("🇭🇰|香港|Hong ?Kong", "HK|HKG"),
    "TW": ("🇹🇼|台湾|台灣|Taiwan|Taipei", "TW|TWN"),
    "JP": ("🇯🇵|日本|东京|東京|大阪|Japan|Tokyo|Osaka", "JP|JPN"),
    "SG": ("🇸🇬|新加坡|狮城|Singapore", "SG|SGP"),
    "KR": ("🇰🇷|韩国|韓國|首尔|Korea|Seoul", "KR|KOR"),
    "US": ("🇺🇸|美国|美國|洛杉矶|圣何塞|硅谷|西雅图|纽约|United States|America|Los Angeles|San Jose|Seattle|New York", "US|USA"),
    "UK": ("🇬🇧|英国|英國|伦敦|United Kingdom|Britain|London", "UK|GB|GBR"),
    "DE": ("🇩🇪|德国|德國|法兰克福|Germany|Frankfurt", "DE|DEU"),
    "FR": ("🇫🇷|法国|法國|巴黎|France|Paris", "FR|FRA"),
    "CA": ("🇨🇦|加拿大|Canada|Toronto|Vancouver", "CA|CAN"),
    "AU": ("🇦🇺|澳大利亚|澳洲|悉尼|Australia|Sydney", "AU|AUS"),
}


def region_regex(codes: list[str]) -> str:
    names = "|".join(REGIONS[c][0] for c in codes)
    abbr = "|".join(REGIONS[c][1] for c in codes)
    return f"(?i:{names})|(^|[^A-Za-z])({abbr})([^A-Za-z]|$)"


def resolve_region(profile: dict) -> dict:
    r = profile.get("region", {})
    if "location" in r:
        raise ProfileError(T('region.location was replaced by region.home: write the country you are in, such as home = "US"',
                             'region.location 已改为 region.home：请写你所在的国家，如 home = "US"'))
    home = str(r.get("home", "CN")).upper()
    if home != "CN" and home not in HOMES:
        raise ProfileError(T(f"region.home: unknown country {home} (available: CN, {', '.join(HOMES)})",
                             f"region.home：未知国家 {home}（可用：CN、{'、'.join(HOMES)}）"))
    direct = r.get("direct", "home")
    if direct not in ("home", "none"):
        raise ProfileError(T(f'region.direct must be "home" or "none", not {direct!r}',
                             f'region.direct 只能是 "home" 或 "none"，而不是 {direct!r}'))
    exit_ = r.get("exit", [])
    codes = [exit_] if isinstance(exit_, str) else list(exit_)
    codes = [c.upper() for c in codes if c]
    bad = [c for c in codes if c not in REGIONS]
    if bad:
        raise ProfileError(T(f"region.exit: unknown region {', '.join(bad)} (available: {', '.join(REGIONS)})",
                             f"region.exit：未知地区 {', '.join(bad)}（可用：{', '.join(REGIONS)}）"))
    extra = list(r.get("direct_rules", []))
    return {"home": home, "location": "cn" if home == "CN" else "overseas", "direct": direct,
            "exit": codes, "direct_rules": extra}


def home_suffixes(region: dict) -> list[str]:
    return [] if region["home"] == "CN" or region["direct"] != "home" else HOMES[region["home"]][0]


def home_rules(region: dict) -> list[str]:
    """Rules that send your own country's sites direct (mihomo syntax)."""
    out = [f"{r},DIRECT" for r in region["direct_rules"]]
    if region["direct"] != "home":
        return out
    if region["home"] == "CN":
        return out + ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve"]
    tlds, geo = HOMES[region["home"]]
    return out + [f"DOMAIN-SUFFIX,{t},DIRECT" for t in tlds] + [f"GEOIP,{geo},DIRECT"]


def dns_servers(region: dict) -> dict:
    plain, boot = BOOT[region["location"]]
    home_cn = region["home"] == "CN" and region["direct"] == "home"
    direct = CN_DOH if home_cn else boot
    if home_cn:
        policy = {"geosite:cn,private": CN_DOH}
    else:
        # geosite lists and plain domains can't share a key: mihomo reads every entry of a
        # "geosite:" key as a geosite list name
        policy = {"geosite:private": direct}
        if home_suffixes(region):
            policy[",".join(f"+.{t}" for t in home_suffixes(region))] = direct
    return {"default-nameserver": plain, "proxy-server-nameserver": boot, "direct-nameserver": direct,
            "nameserver": REMOTE_DOH, "nameserver-policy": policy}


def dns_servers_yaml(region: dict) -> str:
    d = dns_servers(region)
    out = [f"  default-nameserver: [{', '.join(d['default-nameserver'])}]",
           "  proxy-server-nameserver:        # " + O("only for first-hop node domains (write landings as IPs; see README, chain proxies)",
                                                    "仅解析第一跳节点域名（落地请写 IP，见 README「链式代理」）")]
    out += [f"    - {u}" for u in d["proxy-server-nameserver"]]
    out += ["  direct-nameserver:"] + [f"    - {u}" for u in d["direct-nameserver"]]
    out += ["  nameserver:                     # " + O("default upstream: overseas DoH, sent through the proxy", "默认上游：海外 DoH，经代理发出")]
    out += [f"    - {u}" for u in d["nameserver"]]
    if region["direct"] == "home" and region["home"] == "CN":
        out += ["  nameserver-policy:              # " + O("exception: only Chinese and private domains use domestic DoH",
                                                          "白名单例外：仅国内与私有域名使用国内 DoH")]
    elif region["direct"] == "home":
        out += ["  nameserver-policy:              # " + O(f"private names and your country's domains ({region['home']}) resolve locally; the rest goes through the proxy",
                                                          f"私有域名与你所在国家（{region['home']}）的域名在本地解析；其余经代理发出")]
    else:
        out += ["  nameserver-policy:              # " + O("only private names resolve locally; every other query, Chinese sites included, goes through the proxy",
                                                          "仅私有域名在本地解析；其余查询（包括国内网站）全部经代理发出")]
    for k, v in d["nameserver-policy"].items():
        out += [f'    "{k}":'] + [f"      - {u}" for u in v]
    out += ["  # " + O("no fallback on purpose: it queries domestic and overseas upstreams at once, which is itself a leak",
                       "刻意不使用 fallback：它会并发查询国内与海外上游，本身就是泄漏")]
    return "\n".join(out)


def set_output_lang(lang: str) -> None:
    """Language of generated files: group names and comments. Messages use T() instead."""
    global OUT_LANG, FRONT, FIXED, DEFAULT
    if lang not in NAMES:
        raise ProfileError(T(f"lang must be en or zh, not {lang!r}", f"lang 只能是 en 或 zh，而不是 {lang!r}"))
    OUT_LANG = lang
    n = NAMES[lang]
    FRONT, FIXED, DEFAULT = n["front"], n["fixed"], n["default"]
    for k, (_, match) in list(SERVICES.items()):
        SERVICES[k] = (n[k], match)


def O(en: str, zh: str) -> str:
    """Text written into generated files, in the output language."""
    return zh if OUT_LANG == "zh" else en


def localize(template: str) -> str:
    """Resolve the <<English||中文>> pairs of a template to the output language."""
    return re.sub(r"<<(.*?)\|\|(.*?)>>", lambda m: O(m.group(1), m.group(2)), template)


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


def udp_capable_hint() -> str:  # a function, so it follows ZH when the web generator changes it
    return T("socks5/http landings usually don't carry UDP; if yours does, set udp = true",
             "socks5/http 落地通常不转发 UDP；如落地支持请显式写 udp = true")

BASE = """\
# ==============================================================================
# <<Airtight · leak-proof mihomo override (generated by tools/airtight_gen.py; edit the profile and regenerate instead of editing this file)||Airtight · mihomo 防泄漏覆写（由 tools/airtight_gen.py 生成，请勿手改，改 profile 后重新生成）>>
# <<Topology: {topology}||拓扑：{topology}>>
# <<Source: {source}||来源：{source}>>
#
# <<Rules of thumb: one DNS exit · fixed exits for sensitive services · no DIRECT in any group · killswitch/ covers a killed core||原则：DNS 单一出口 · 敏感服务出口固定 · 任何组都不含 DIRECT · 进程被杀由 killswitch/ 兜底>>
# ==============================================================================

mode: rule
ipv6: false
log-level: warning
unified-delay: true
tcp-concurrent: true
find-process-mode: strict
routing-mark: 6666                # <<Linux: lets the kill switch allow the core's own connections, DIRECT ones included; ignored elsewhere||Linux：让 kill switch 放行代理内核自己的连接（含直连）；其他系统忽略此项>>

profile:
  store-selected: true
  store-fake-ip: true

dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: fake-ip          # <<real resolution happens at the far end: DNS region = exit region (the landing's, in a chain)||真实解析在代理远端完成：DNS 地域 = 出口地域（链式下 = 落地地域）>>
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
  respect-rules: true             # <<DNS queries follow the rules too||DNS 查询本身也按规则分流>>
{dns_servers}

tun:
  enable: true
  device: Meta                    # <<named, so the kill switch finds it (Concord leaves an unnamed TUN to the system)||写明网卡名，防泄漏开关才认得出（Concord 不写名会交给系统命名）>>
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
    return json.dumps(str(v), ensure_ascii=False)  # a JSON string is valid YAML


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
    """Escape Go RE2 metacharacters (re.escape also escapes spaces and the like, which RE2 rejects)."""
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", text)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def compile_profile(profile: dict, strict: bool) -> dict:
    """Compile a profile into a client-independent model; each render_* turns the model into one format."""
    warnings: list[str] = []
    topology = profile.get("topology", "custom")
    front = profile.get("front", {})
    front_source = front.get("source", "airport")
    strategy = front.get("strategy", "url-test")
    if strategy not in ("url-test", "select", "fallback"):
        raise ProfileError(T(f"front.strategy must be url-test, select or fallback, not {strategy}", f"front.strategy 只能是 url-test / select / fallback，而不是 {strategy}"))

    region = resolve_region(profile)
    front_nodes = front.get("nodes", [])
    landings = profile.get("landing", [])
    names = [n["name"] for n in front_nodes] + [l["name"] for l in landings]
    if len(names) != len(set(names)):
        raise ProfileError(T("Duplicate node names", "节点名称重复"))
    if front_source == "nodes" and not front_nodes:
        raise ProfileError(T("front.source = \"nodes\" needs [[front.nodes]]", "front.source = \"nodes\" 时需要提供 [[front.nodes]]"))
    landing_by_name = {l["name"]: l for l in landings}

    # --- landing nodes: via → dialer-proxy
    proxies = []
    for n in front_nodes:
        proxies.append(dict(n))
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

    # --- front groups
    exclude_names = "|".join(go_escape(l["name"]) for l in landings)
    exclude = JUNK + (f"|{exclude_names}" if exclude_names else "")
    if front_source == "airport":
        pool = {"include-all": True, "exclude-filter": exclude}
        if front.get("filter") and region["exit"]:
            raise ProfileError(T("Use either front.filter or region.exit, not both", "front.filter 与 region.exit 只能二选一"))
        if front.get("filter"):
            pool["filter"] = front["filter"]
        elif region["exit"]:
            pool["filter"] = region_regex(region["exit"])
    elif front_source == "nodes":
        pool = {"proxies": [n["name"] for n in front_nodes]}
    else:
        raise ProfileError(T("front.source must be airport or nodes", "front.source 只能是 airport 或 nodes"))

    subscription = front.get("subscription")
    if subscription is not None:
        if front_source != "airport":
            raise ProfileError(T('front.subscription needs front.source = "airport"', 'front.subscription 需要 front.source = "airport"'))
        if not re.match(r"^https?://\S+$", str(subscription)):
            raise ProfileError(T("front.subscription must be an http(s) URL", "front.subscription 必须是 http(s) 地址"))

    front_group = {"name": FRONT, "type": strategy, **pool}
    if strategy in ("url-test", "fallback"):
        front_group.update({"url": TEST_URL, "interval": 300, "lazy": True})
        if strategy == "url-test":
            front_group["tolerance"] = int(front.get("tolerance", 150))
    groups = [front_group, {"name": FIXED, "type": "select", **pool}]

    # --- service groups
    services = dict(profile.get("services", {}))
    default_target = services.pop("default", "fixed" if not landings else "front")
    custom = profile.get("custom_services", {})
    rules_services: list[str] = []
    udp_rejects: list[str] = []
    udp_blocked: list[str] = []
    resolved: list[dict] = []

    def resolve_target(svc: str, target) -> tuple[list[str], str, bool]:
        """Return (proxies, group_type, whether UDP must be blocked)."""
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
        resolved.append({"key": key, "name": gname, "members": members, "type": gtype, "udp_block": udp_block,
                         "matchers": list(matchers)})
        if udp_block:
            udp_blocked.append(key)
            for m in matchers:
                udp_rejects.append(f"AND,((NETWORK,UDP),({m})),REJECT")
        rules_services += [f"{m},{gname}" for m in matchers]

    if udp_blocked:
        warnings.append(T(f"The landing of {', '.join(udp_blocked)} doesn't declare udp = true, so UDP is blocked for it "
                          "to stop UDP from skipping the landing and leaving from the front. ",
                          f"服务 {', '.join(udp_blocked)} 的落地未声明 udp = true，已封锁其 UDP，"
                          "防止 UDP 绕开落地从前置出网。") + udp_capable_hint())
    d_members, _, d_udp = resolve_target("default", default_target)
    groups.append({"name": DEFAULT, "type": "select",
                   "proxies": d_members + [x for x in (FIXED, FRONT) if x not in d_members]})
    if d_udp:
        warnings.append(T("The default exit is a landing without UDP: all UDP will be blocked", "默认出口是不支持 UDP 的落地：全局 UDP 将被封锁"))

    # --- rules
    rules = ["DST-PORT,853,REJECT"] + [f"DOMAIN-SUFFIX,{d},REJECT" for d in DOH_BLOCK]
    rules += ["GEOSITE,private,DIRECT", "GEOIP,private,DIRECT,no-resolve"]
    probe = profile.get("check", {}).get("probe_via")
    if probe:
        if probe not in all_services:
            raise ProfileError(T(f"check.probe_via = {probe!r} is not an enabled service", f"check.probe_via = {probe!r} 不是已启用的服务"))
        pname = all_services[probe][0]
        rules += [f"DOMAIN,{d},{pname}" for d in PROBE_DOMAINS]
    rules += udp_rejects + rules_services
    rules += home_rules(region)
    if d_udp:
        rules.append("NETWORK,UDP,REJECT")
    rules.append(f"MATCH,{DEFAULT}")

    if strict and warnings:
        raise ProfileError(T("strict mode:", "strict 模式：") + "\n  - " + "\n  - ".join(warnings))

    # mihomo fills an empty group (no node matched the filter, or the subscription failed to load)
    # with COMPATIBLE, which is a DIRECT outbound. REJECT keeps it fail-closed instead.
    for g in groups:
        g["empty-fallback"] = "REJECT"

    body = {}
    if proxies:
        body["proxies"] = proxies
    if subscription:
        # Only the full YAML needs this: an override script keeps the client's own subscription
        body["proxy-providers"] = {"provider": {
            "type": "http", "url": str(subscription), "path": "./providers/airtight.yaml", "interval": 86400,
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300, "lazy": True}}}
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
        "custom": dict(custom),
        "sr": profile.get("shadowrocket", {}),
        "front_pool": pool, "front_group": front_group,
        "needs_subscription": front_source == "airport" and not subscription,
        "region": region,
    }


# ---------------------------------------------------------------- render: mihomo YAML
def render_mihomo(model: dict, source: str) -> str:
    return localize(BASE).format(topology=model["topology"], source=source,
                                      dns_servers=dns_servers_yaml(model["region"])) + "\n" + "\n".join(emit(model["body"])) + "\n"


# ---------------------------------------------------------------- render: mihomo JS override (FlClash / Clash Verge Rev)
# Same meaning as BASE (the YAML text); CI runs the JS in node and compares it with the YAML field by field
BASE_DICT = {
    "mode": "rule", "ipv6": False, "log-level": "warning", "unified-delay": True,
    "tcp-concurrent": True, "find-process-mode": "strict", "routing-mark": ROUTING_MARK,
    "profile": {"store-selected": True, "store-fake-ip": True},
    "dns": {
        "enable": True, "listen": "127.0.0.1:1053", "ipv6": False, "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["+.lan", "+.local", "+.localhost", "+.home.arpa", "+.msftconnecttest.com",
                           "+.msftncsi.com", "+.pool.ntp.org", "time.*.com", "time.*.gov"],
        "respect-rules": True,
        # the nameserver keys depend on the region: dns_servers() adds them
    },
    # device: mihomo's own default, written out because Concord (FlClash 0.9.6+) leaves an unnamed TUN to the
    # system (tun0 on Linux), and the kill switches find the core's TUN by this name
    "tun": {"enable": True, "device": "Meta", "stack": "mixed", "auto-route": True, "auto-detect-interface": True,
            "strict-route": True, "dns-hijack": ["any:53", "tcp://any:53"]},
    "sniffer": {"enable": True, "force-dns-mapping": True, "parse-pure-ip": True, "override-destination": True,
                "sniff": {"HTTP": {"ports": [80, "8080-8880"]}, "TLS": {"ports": [443, 8443]},
                          "QUIC": {"ports": [443, 8443]}},
                "skip-domain": ["+.push.apple.com"]},
}

JS_TEMPLATE = """\
// ==============================================================================
// <<Airtight · leak-proof mihomo override script (generated by tools/airtight_gen.py; do not edit by hand)||Airtight · mihomo 防泄漏覆写脚本（由 tools/airtight_gen.py 生成，请勿手改）>>
// <<Topology: {topology}||拓扑：{topology}>>
// <<Source: {source}||来源：{source}>>
//
// <<FlClash: Tools → Advanced configuration → Script → add; then Profiles → right-click → Extend → Script → Extend script||FlClash：工具 → 进阶配置 → 脚本 → 添加；再在 配置 → 右键订阅 → 扩展 → 脚本 → 扩展脚本 中选择它>>
// <<Also works in Clash Verge Rev (global extend script) and Clash Party||也适用：Clash Verge Rev（全局扩展脚本）、Clash Party>>
// <<Keeps the subscription's nodes and proxy-providers; replaces DNS, TUN, sniffing, proxy groups and rules.||作用：保留订阅里的节点与 proxy-providers，覆盖 DNS / TUN / 嗅探 / 代理组 / 规则。>>
// <<Keep FlClash's Advanced configuration → DNS → Override entries empty, or they replace this script's DNS.||注意：FlClash「进阶配置 → DNS」的覆写项保持为空，否则会替换本脚本的 DNS 设置。>>
// ==============================================================================
function main(config) {{
  var A = {payload};

  // <<1) Leak-proof base settings||1) 通用防泄漏设置>>
  for (var k in A.base) {{ config[k] = A.base[k]; }}

  // <<2) Nodes: keep the subscription's nodes, add (or replace by name) landing and relay nodes||2) 节点：保留订阅节点，追加（或替换同名）落地 / 中转节点>>
  var own = A.proxies.map(function (p) {{ return p.name; }});
  var subs = (config.proxies || []).filter(function (p) {{ return own.indexOf(p.name) < 0; }});
  config.proxies = subs.concat(A.proxies);

  // <<3) Replace groups and rules: no group contains DIRECT, so if every node is down, requests fail||3) 代理组与规则整体替换：任何组都不含 DIRECT，节点全挂 = 请求失败>>
  config["proxy-groups"] = A.groups;
  config.rules = A.rules;
  return config;
}}
"""


def render_mihomo_js(model: dict, source: str) -> str:
    base = json.loads(json.dumps(BASE_DICT))
    base["dns"].update(dns_servers(model["region"]))
    payload = {"base": base, "proxies": model["body"].get("proxies", []),
               "groups": model["body"]["proxy-groups"], "rules": model["body"]["rules"]}
    text = json.dumps(payload, ensure_ascii=False, indent=2).replace("\n", "\n  ")
    return localize(JS_TEMPLATE).format(topology=model["topology"], source=source, payload=text)


# ---------------------------------------------------------------- render: Shadowrocket（iPhone / iPad / Mac）
BM = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket"
SR_SERVICES = {   # service → blackmatrix7 rule sets (not the _Resolve ones: IP rules are no-resolve, so nothing resolves locally)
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
    # strict: every query goes to overseas DoH through the proxy, so no Chinese provider sees a query; Chinese sites may be a little slower
    "strict":   ("https://1.1.1.1/dns-query,https://8.8.8.8/dns-query",
                 "https://1.0.0.1/dns-query,https://8.8.4.4/dns-query"),
    # balanced: Chinese DoH, faster for Chinese sites; the Chinese DNS provider sees your queries (the ISP still does not)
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
    if dns_mode == "balanced" and not (model["region"]["home"] == "CN" and model["region"]["direct"] == "home"):
        raise ProfileError(T('shadowrocket.dns = "balanced" uses Chinese DNS, which only fits home = "CN" with direct = "home"; use "strict"',
                             'shadowrocket.dns = "balanced" 使用国内 DNS，只适用于 home = "CN" 且 direct = "home"，请使用 "strict"'))
    dns, fallback = SR_DNS[dns_mode]
    bypass_system = "true" if sr.get("bypass_system", False) else "false"

    excl = "|".join(re.escape(n) for n in model["exclude_names"])
    junk = JUNK.removeprefix("(?i)")
    # (?!(?!…)) is a positive lookahead written without "=", which Shadowrocket's key=value parser could split on
    region_filter = f"(?!(?!.*(?:{region_regex(model['region']['exit'])})))" if model["region"]["exit"] else ""
    regex = f"^{region_filter}(?!.*({junk}{'|' + excl if excl else ''})).*$"
    test = f"url={TEST_URL},interval=600,timeout=5"

    lines = [
        "# ==============================================================================",
        O("# Airtight · leak-proof Shadowrocket config (generated by tools/airtight_gen.py; do not edit by hand)", "# Airtight · Shadowrocket 防泄漏配置（由 tools/airtight_gen.py 生成，请勿手改）"),
        O(f"# Topology: {model['topology']}", f"# 拓扑：{model['topology']}"),
        O(f"# Source: {source}", f"# 来源：{source}"),
        "#",
        O("# Import: Shadowrocket → Config → + (top right) → paste this file's Raw URL → download → tap it → Use Config", "# 导入：Shadowrocket → 配置 → 右上角 ＋ → 粘贴本文件的 Raw 地址 → 下载 → 点击使用"),
        "# ==============================================================================",
        "",
        "[General]",
        f"bypass-system = {bypass_system}",
        "ipv6 = false",
        "prefer-ipv6 = false",
        f"dns-server = {dns}",
        O("# an empty fallback DNS means the system (ISP) DNS, so set it explicitly", "# 回落 DNS 留空等于使用系统 DNS（运营商），必须显式指定"),
        f"fallback-dns-server = {fallback}",
        "dns-direct-system = false",
        "dns-direct-fallback-proxy = true",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "private-ip-answer = true",
        O("# drop UDP when the node can't carry it, instead of going direct", "# 节点不支持 UDP 时丢弃，而不是直连"),
        "udp-policy-not-supported-behaviour = REJECT",
        O("# refuse the connection when a chain hop is missing, instead of dialing the landing directly (which would show it your real IP)", "# 代理链中转丢失时拒绝连接，而不是跳过中转直连落地（否则落地服务商会看到你的真实 IP）"),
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
            # landing nodes are added by hand in the app; until then the group selects REJECT: fail rather than drift
            lines.append(f"{svc['name']} = select,{members},REJECT")
        else:
            lines.append(f"{svc['name']} = select,{members}")
    lines.append(f"{DEFAULT} = select,{','.join(model['default_members'])}")

    lines += ["", "[Rule]",
              O("# 1) Close DNS bypasses: DoT and browsers' built-in DoH", "# 1) 封堵 DNS 旁路：DoT 与浏览器内置 DoH"),
              "DST-PORT,853,REJECT"]
    lines += [f"DOMAIN-SUFFIX,{d},REJECT" for d in DOH_BLOCK]
    lines += [O("# the overseas DoH this config uses must go through the proxy", "# 本配置自身使用的海外 DoH 必须经代理发出"),
              f"IP-CIDR,1.1.1.1/32,{DEFAULT},no-resolve", f"IP-CIDR,1.0.0.1/32,{DEFAULT},no-resolve",
              f"IP-CIDR,8.8.8.8/32,{DEFAULT},no-resolve", f"IP-CIDR,8.8.4.4/32,{DEFAULT},no-resolve",
              O("# 2) LAN", "# 2) 局域网"), f"RULE-SET,{SR_LAN},DIRECT"]
    if model["probe"]:
        lines.append(O(f"# 3) Exit probe: the checker's requests go through {model['probe']}, so you test that group's real exit", f"# 3) 出口探针：检测页的请求走 {model['probe']}，验证的就是该组的真实出口"))
        lines += [f"DOMAIN,{d},{model['probe']}" for d in PROBE_DOMAINS]
    lines.append(O("# 4) Services", "# 4) 服务分流"))
    for svc in model["services"]:
        if svc["key"] in SR_SERVICES:
            lines += [f"RULE-SET,{_sr_rule_list(n)},{svc['name']}" for n in SR_SERVICES[svc["key"]]]
        else:
            for r in model["custom"][svc["key"]]["rules"]:
                if r.split(",")[0].upper() in ("GEOSITE",):
                    notes.append(T(f"Shadowrocket has no GEOSITE; skipped custom rule: {r}", f"Shadowrocket 不支持 GEOSITE，已跳过自定义规则：{r}"))
                    continue
                lines.append(f"{r},{svc['name']}")
    reg = model["region"]
    lines += [f"{r},DIRECT" for r in reg["direct_rules"] if r.split(",")[0].upper() != "GEOSITE"]
    if reg["direct"] == "home" and reg["home"] == "CN":
        lines += [O("# 5) Chinese sites go direct (by domain only, so nothing is resolved locally)", "# 5) 国内直连（仅按域名，不触发本地解析）"),
                  f"RULE-SET,{SR_CN},DIRECT", "GEOIP,CN,DIRECT,no-resolve"]
    elif reg["direct"] == "home":
        tlds, geo = HOMES[reg["home"]]
        lines += [O(f"# 5) Sites in your country ({reg['home']}) go direct: by domain suffix, then by GeoIP",
                    f"# 5) 你所在国家（{reg['home']}）的网站直连：先按域名后缀，再按 GeoIP")]
        lines += [f"DOMAIN-SUFFIX,{t},DIRECT" for t in tlds] + [f"GEOIP,{geo},DIRECT"]
    else:
        lines.append(O("# 5) Nothing else goes direct: Chinese sites also see the proxy's exit",
                       "# 5) 除局域网外不直连：国内网站看到的也是代理出口"))
    lines += [f"FINAL,{DEFAULT}", ""]
    # UDP: covered by udp-policy-not-supported-behaviour = REJECT in [General]

    # Manual steps: Shadowrocket nodes and proxy chains can only be set inside the app
    steps: list[tuple[str, str]] = []   # (English, Chinese)
    for l in model["landings"]:
        via = {"front": FRONT, "fixed": FIXED}.get(l["via"], l["via"])
        en = f"Add a {l['type']} server {l['server']} with the remark \"{l['name']}\""
        zh = f"添加 {l['type']} 节点 {l['server']}，备注名必须为「{l['name']}」"
        if l["via"] != "none":
            en += f"; tap ⓘ → Proxy Pass → choose \"{via}\""
            zh += f"；点 ⓘ →「代理通过」选择「{via}」"
        steps.append((en, zh))
    if model["front_source"] == "nodes":
        for n in model["front_nodes"]:
            steps.insert(0, (f"Add your relay server with the remark \"{n}\"", f"添加中转节点，备注名必须为「{n}」"))
    lines += ["# ------------------------------------------------------------------------------",
              O("# After importing, finish these steps in the app:", "# 导入后必须在 App 内完成：")]
    lines += [f"#   {i}. {O(en, zh)}" for i, (en, zh) in enumerate(steps, 1)]
    lines += [O(f"#   {len(steps) + 1}. Home → Global Routing: choose Config (with Proxy, none of the rules in this config apply)",
                f"#   {len(steps) + 1}. 首页 → 全局路由：选「配置」（选「代理」时本配置的规则全部不生效）"),
              O("#   * Remarks must match the names above exactly, or the matching group stops working",
                "#   * 节点备注名与上面完全一致，否则对应的组会失效"),
              O("#   * Settings → Tunnel → On Demand: on (iOS has no system-level kill switch; this is the closest thing)",
                "#   * 设置 → 隧道 → 按需求连接：开启（iOS 没有系统级 kill switch，这是最接近的保障）")]
    notes += [T(f"In the app, step {i}: {en}", f"App 内操作 {i}：{zh}") for i, (en, zh) in enumerate(steps, 1)]
    notes.append(T("Home → Global Routing: choose Config, or none of the rules in this config apply",
                   "首页 → 全局路由：选「配置」，否则配置里的规则全部不生效"))
    notes.append(T("iOS has no system-level kill switch: turn on Settings → On Demand and verify with the web checker",
                   "iOS 没有系统级 kill switch：请开启「设置 → 按需求连接」，并用网页检测页验证"))
    if dns_mode == "strict":
        notes.append(T("DNS is in strict mode: every query goes to overseas DoH. If Chinese sites get slow, set [shadowrocket] dns = \"balanced\" in the profile",
                       "DNS 为 strict 模式：全部查询走海外 DoH；国内网站若变慢，可在 profile 中设置 [shadowrocket] dns = \"balanced\""))
    return "\n".join(lines) + "\n", notes


# ---------------------------------------------------------------- render: sing-box JSON (1.12 and later)
# sing-box can't take nodes from a provider's subscription by itself: provider nodes come in as a list (a Clash subscription's proxies,
# or a sing-box subscription's outbounds), and the front groups list them by name.
SB_GEOSITE = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{}.srs"
SB_GEOIP = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{}.srs"
SB_NODE_TYPES = {"shadowsocks", "vmess", "vless", "trojan", "hysteria2", "tuic", "socks", "http", "anytls", "hysteria"}
SB_FAKEIP_LOCAL = ["lan", "local", "localhost", "home.arpa"]      # fake-ip-filter names that stay on the LAN
SB_FAKEIP_REAL = ["msftconnecttest.com", "msftncsi.com", "pool.ntp.org"]  # real answers, from the remote DoH
SB_FAKEIP_REGEX = [r"^time\.[^.]+\.(com|gov)$"]


def _opts(p: dict, key: str) -> dict:
    """A node's *-opts mapping; anything else (a typo, a string) counts as none."""
    o = p.get(key)
    return o if isinstance(o, dict) else {}


def _sb_tls(p: dict, default_on: bool = False, sni_key: str = "servername") -> dict | None:
    on = bool(p.get("tls", default_on))
    reality = _opts(p, "reality-opts")
    if not on and not reality:
        return None
    if p.get("fingerprint"):   # a certificate pin: dropping it would leave insecure TLS open to interception
        raise ValueError(T("its certificate pin (fingerprint) has no sing-box equivalent",
                           "它的证书固定（fingerprint）在 sing-box 中没有对应"))
    t: dict = {"enabled": True}
    sni = p.get(sni_key) or p.get("sni") or p.get("servername")
    if sni:
        t["server_name"] = str(sni)
    if p.get("skip-cert-verify"):
        t["insecure"] = True
    if p.get("alpn"):
        t["alpn"] = [str(a) for a in (p["alpn"] if isinstance(p["alpn"], list) else [p["alpn"]])]
    fp = p.get("client-fingerprint")
    if reality:
        t["reality"] = {"enabled": True, "public_key": str(reality.get("public-key", ""))}
        if reality.get("short-id") is not None:
            t["reality"]["short_id"] = str(reality["short-id"])
        fp = fp or "chrome"  # REALITY needs a uTLS fingerprint
    if fp:
        t["utls"] = {"enabled": True, "fingerprint": str(fp)}
    return t


def _ws_path_early_data(path: str) -> tuple[str, int | None]:
    """Split "?ed=N" off a ws path, as mihomo does: (path without ed, N), or (path, None) if there is no usable ed."""
    path, hash_, frag = path.partition("#")
    base, sep, query = path.partition("?")
    parts = query.split("&") if sep else []
    ed = next((kv.partition("=")[2] for kv in parts if kv.partition("=")[0] == "ed"), None)
    if ed is None or not re.fullmatch(r"[+-]?[0-9]+", ed):   # mihomo looks at the first ed only, and only if it's a number
        return path + hash_ + frag, None
    rest = [kv for kv in parts if kv and kv.partition("=")[0] != "ed"]
    return base + ("?" + "&".join(rest) if rest else "") + hash_ + frag, int(ed)


def _sb_transport(p: dict) -> dict | None:
    net = p.get("network", "tcp")
    if net == "ws":
        o = _opts(p, "ws-opts")
        path, ed = _ws_path_early_data(str(o.get("path") or "/"))
        headers = {str(k): str(v) for k, v in o["headers"].items() if isinstance(v, (str, int, float))} if isinstance(o.get("headers"), dict) else {}
        if o.get("v2ray-http-upgrade") is True:   # mihomo writes HTTPUpgrade as a ws option; sing-box's has no early data
            t: dict = {"type": "httpupgrade", "path": path}
            host = next((headers.pop(k) for k in list(headers) if k.lower() == "host"), None)
            if host:
                t["host"] = host
            if headers:
                t["headers"] = headers
            return t
        t = {"type": "ws", "path": path}
        if headers:
            t["headers"] = headers
        if ed is not None:   # ?ed= wins over max-early-data, and ?ed=0 turns early data off
            if ed > 0:
                t["max_early_data"] = ed
                t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        elif int(o.get("max-early-data") or 0) > 0:   # mihomo sends no early data for 0 or less
            t["max_early_data"] = int(o["max-early-data"])
            if o.get("early-data-header-name"):   # without a name the early data goes in the path, in mihomo and sing-box alike
                t["early_data_header_name"] = str(o["early-data-header-name"])
        return t
    if net == "grpc":
        o = _opts(p, "grpc-opts")
        return {"type": "grpc", "service_name": str(o.get("grpc-service-name", ""))}
    if net == "h2":
        o = _opts(p, "h2-opts")
        t = {"type": "http", "path": str(o.get("path", "/"))}
        if o.get("host"):
            t["host"] = [str(h) for h in o["host"]]
        return t
    if net == "http":
        o = _opts(p, "http-opts")
        t = {"type": "http", "method": str(o.get("method", "GET"))}
        path = o.get("path")
        if path:
            t["path"] = str(path[0] if isinstance(path, list) else path)
        hosts = _opts(o, "headers").get("Host")
        if hosts:
            t["host"] = [str(h) for h in (hosts if isinstance(hosts, list) else [hosts])]
        return t
    if net == "httpupgrade":
        o = _opts(p, "http-upgrade-opts") or _opts(p, "ws-opts")
        t = {"type": "httpupgrade", "path": str(o.get("path", "/"))}
        host = _opts(o, "headers").get("Host") or o.get("host")
        if host:
            t["host"] = str(host)
        return t
    if net in ("tcp", None, ""):
        return None
    raise ValueError(T(f"transport {net!r} has no sing-box equivalent", f"传输方式 {net!r} 在 sing-box 中没有对应"))


def _ws_names(o: dict) -> None:
    """Fill in a missing TLS name (vmess, vless) or ws Host (trojan) from the other, as mihomo does."""
    tls, tr = o.get("tls"), o.get("transport")
    if not tls or not tr or tr["type"] not in ("ws", "httpupgrade"):
        return
    headers = tr.get("headers", {})
    host = tr.get("host") or next((v for k, v in headers.items() if k.lower() == "host"), "")
    if o["type"] in ("vmess", "vless"):
        if host and not tls.get("server_name"):
            tls["server_name"] = host
    elif not host and tls.get("server_name") and tr["type"] == "ws":   # for httpupgrade, sing-box does this itself
        tr["headers"] = {k: v for k, v in headers.items() if k.lower() != "host"} | {"Host": tls["server_name"]}


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SB_SS_METHODS = {"none", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
                 "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                 "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
                 "rc4-md5", "chacha20-ietf", "xchacha20"}


def _ss2022_key_ok(method: str, password: str) -> bool:
    """Shadowsocks 2022 keys (a server key, then any user keys, joined by ":") are base64 of 16 or 32 bytes."""
    want = 16 if "aes-128" in method else 32
    try:
        return all(len(base64.b64decode(k, validate=True)) == want for k in password.split(":"))
    except (ValueError, binascii.Error):
        return False


def _mbps(v) -> int | None:
    """mihomo's bandwidth ("100", "30 Mbps", "1 Gbps", "500 Kbps", "10 MBps") → whole Mbps, or None."""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(?:([KMGT])?(bps|Bps|b|B)?)?\s*$", str(v or ""), re.I)
    if not m:
        return None
    n = float(m.group(1)) * {"K": 0.001, "M": 1, "G": 1000, "T": 1000000}[(m.group(2) or "M").upper()]
    if m.group(3) in ("Bps", "B"):
        n *= 8
    return int(n) or None


def _sb_ports(v) -> list[str]:
    """mihomo's ports ("443,20000-30000") → sing-box server_ports (["443", "20000:30000"])."""
    out = []
    for part in str(v).replace("/", ",").split(","):
        part = part.strip()
        if part:
            out.append(part.replace("-", ":") if "-" in part else f"{part}:{part}")
    return out


def clash_to_singbox(p: dict) -> dict:
    """One Clash / mihomo proxy → one sing-box outbound. ValueError if sing-box can't carry it."""
    kind = str(p.get("type", "")).lower()
    name = str(p.get("name", ""))
    if not name:
        raise ValueError(T("a node without a name", "一个没有名字的节点"))
    base: dict = {"tag": name, "server": str(p.get("server", "")), "server_port": int(p.get("port", 0) or 0)}
    if not base["server"] or not base["server_port"] and kind not in ("hysteria2", "hy2"):   # Hysteria 2 may give ports
        raise ValueError(T(f"{name}: no server or port", f"{name}：缺少 server 或 port"))
    tcp_only = p.get("udp") is False
    if kind == "ss":
        o = {"type": "shadowsocks", **base, "method": str(p.get("cipher", "")), "password": str(p.get("password", ""))}
        plugin = p.get("plugin")
        if plugin:
            po = _opts(p, "plugin-opts")
            if plugin == "obfs":
                o["plugin"] = "obfs-local"
                opts = [f"obfs={po.get('mode', 'http')}"] + ([f"obfs-host={po['host']}"] if po.get("host") else [])
            elif plugin == "v2ray-plugin":
                o["plugin"] = "v2ray-plugin"
                opts = [f"mode={po.get('mode', 'websocket')}"] + ([f"host={po['host']}"] if po.get("host") else []) \
                    + ([f"path={po['path']}"] if po.get("path") else []) + (["tls"] if po.get("tls") else [])
            else:
                raise ValueError(T(f"{name}: shadowsocks plugin {plugin!r} has no sing-box equivalent",
                                   f"{name}：shadowsocks 插件 {plugin!r} 在 sing-box 中没有对应"))
            o["plugin_opts"] = ";".join(opts)
        if p.get("udp-over-tcp"):
            o["udp_over_tcp"] = True
    elif kind == "vmess":
        o = {"type": "vmess", **base, "uuid": str(p.get("uuid", "")), "security": str(p.get("cipher", "auto")),
             "alter_id": int(p.get("alterId", 0) or 0)}
        tls = _sb_tls(p)
        if tls:
            o["tls"] = tls
        tr = _sb_transport(p)
        if tr:
            o["transport"] = tr
    elif kind == "vless":
        o = {"type": "vless", **base, "uuid": str(p.get("uuid", ""))}
        if p.get("flow"):
            o["flow"] = str(p["flow"])
        tls = _sb_tls(p)
        if tls:
            o["tls"] = tls
        tr = _sb_transport(p)
        if tr:
            o["transport"] = tr
        o["packet_encoding"] = "xudp"
    elif kind == "trojan":
        o = {"type": "trojan", **base, "password": str(p.get("password", ""))}
        o["tls"] = _sb_tls(p, default_on=True, sni_key="sni")
        tr = _sb_transport(p)
        if tr:
            o["transport"] = tr
    elif kind in ("hysteria2", "hy2"):
        o = {"type": "hysteria2", **base, "password": str(p.get("password", p.get("auth", "")))}
        if p.get("ports"):
            o["server_ports"] = _sb_ports(p["ports"])
        if not o["server_port"] and not o.get("server_ports"):
            raise ValueError(T(f"{name}: no port", f"{name}：缺少端口"))
        if not o["server_port"]:
            del o["server_port"]
        if p.get("obfs"):
            o["obfs"] = {"type": str(p["obfs"]), "password": str(p.get("obfs-password", ""))}
        for k, sk in (("up", "up_mbps"), ("down", "down_mbps")):
            mbps = _mbps(p.get(k))
            if mbps:
                o[sk] = mbps
        o["tls"] = _sb_tls(p, default_on=True, sni_key="sni")
    elif kind == "tuic":
        o = {"type": "tuic", **base, "uuid": str(p.get("uuid", "")), "password": str(p.get("password", ""))}
        if p.get("congestion-controller"):
            o["congestion_control"] = str(p["congestion-controller"])
        if p.get("udp-relay-mode"):
            o["udp_relay_mode"] = str(p["udp-relay-mode"])
        if p.get("reduce-rtt"):
            o["zero_rtt_handshake"] = True
        o["tls"] = _sb_tls(p, default_on=True, sni_key="sni") or {"enabled": True}
        if p.get("alpn") is None:   # mihomo offers h3 when no alpn is given; sing-box offers none, and a TUIC server refuses that
            o["tls"]["alpn"] = ["h3"]
        if p.get("disable-sni"):
            o["tls"]["disable_sni"] = True
    elif kind == "anytls":
        o = {"type": "anytls", **base, "password": str(p.get("password", ""))}
        o["tls"] = _sb_tls(p, default_on=True, sni_key="sni")
    elif kind in ("socks5", "socks"):
        o = {"type": "socks", **base, "version": "5"}
        if p.get("username"):
            o["username"], o["password"] = str(p["username"]), str(p.get("password", ""))
        if p.get("tls"):
            raise ValueError(T(f"{name}: socks5 over TLS has no sing-box equivalent", f"{name}：sing-box 不支持 TLS 上的 socks5"))
    elif kind == "http":
        o = {"type": "http", **base}
        if p.get("username"):
            o["username"], o["password"] = str(p["username"]), str(p.get("password", ""))
        tls = _sb_tls(p, sni_key="sni")
        if tls:
            o["tls"] = tls
    else:
        raise ValueError(T(f"{name}: sing-box has no {kind or '?'} outbound", f"{name}：sing-box 没有 {kind or '?'} 类型的出站"))
    _ws_names(o)
    if tcp_only and o["type"] in ("shadowsocks", "vmess", "vless", "trojan", "socks", "anytls"):
        o["network"] = "tcp"
    return _sb_valid(o)


def _sb_valid(o: dict) -> dict:
    """The outbound, if sing-box would start with it; ValueError (and why) if one bad node would stop the whole config."""
    port = o.get("server_port", 0)
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError(T(f"port {port} is out of range", f"端口 {port} 超出范围"))
    if not port and not o.get("server_ports"):
        raise ValueError(T("no port", "缺少端口"))
    tr = o.get("transport")
    ed = tr.get("max_early_data", 0) if isinstance(tr, dict) else 0
    if not isinstance(ed, int) or not 0 <= ed <= 0xFFFFFFFF:
        raise ValueError(T(f"early data {ed} is out of range", f"早期数据长度 {ed} 超出范围"))
    if o["type"] in ("vmess", "vless", "tuic") and not UUID_RE.match(str(o.get("uuid", ""))):
        raise ValueError(T("no valid uuid", "缺少有效的 uuid"))
    if o["type"] == "shadowsocks":
        method = str(o.get("method", ""))
        if method not in SB_SS_METHODS:
            raise ValueError(T(f"sing-box has no cipher {method or '?'}", f"sing-box 没有加密方式 {method or '?'}"))
        if method.startswith("2022-") and not _ss2022_key_ok(method, str(o.get("password", ""))):
            raise ValueError(T("the 2022 key is not base64 of the right length", "2022 密钥不是正确长度的 base64"))
    return o


def singbox_nodes(nodes: list) -> tuple[list[dict], list[str]]:
    """Provider nodes (Clash proxies or sing-box outbounds) → (sing-box outbounds, warnings for the ones left out)."""
    out, skipped, seen = [], [], set()
    for n in nodes or []:
        if not isinstance(n, dict):
            continue
        if "tag" in n and str(n.get("type", "")) not in SB_NODE_TYPES:
            continue   # a sing-box subscription's own groups, direct and dns outbounds: not nodes
        try:
            if "tag" in n:   # already a sing-box outbound: keep it, without links to outbounds or resolvers it brought along
                if not isinstance(n["tag"], str) or not n["tag"]:
                    raise ValueError(T("a node without a name", "一个没有名字的节点"))
                o = _sb_valid({k: v for k, v in n.items() if k not in ("detour", "domain_resolver")})
            else:
                o = clash_to_singbox(n)
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError) as e:
            name, msg = str(n.get("name") or n.get("tag") or ""), str(e)
            skipped.append(msg if not name or msg.startswith(name) else f"{name}: {msg}")
            continue
        if o["tag"] in seen:
            skipped.append(T(f"{o['tag']}: a second node with this name", f"{o['tag']}：同名节点重复"))
            continue
        seen.add(o["tag"])
        out.append(o)
    warnings = []
    if skipped:
        warnings.append(T(f"{len(skipped)} node(s) left out, sing-box can't use them: ", f"有 {len(skipped)} 个节点 sing-box 用不了，已略去：")
                        + "; ".join(skipped[:5]) + ("…" if len(skipped) > 5 else ""))
    return out, warnings


def parse_subscription(text: str) -> list:
    """A downloaded subscription → its nodes: Clash / mihomo YAML (proxies) or sing-box JSON (outbounds)."""
    t = text.strip()
    data = None
    if t.startswith("{"):
        data = json.loads(t)
    else:
        try:
            import yaml  # type: ignore
        except ImportError:
            raise ProfileError(T("Reading a Clash subscription needs PyYAML: pip install pyyaml",
                                 "读取 Clash 订阅需要 PyYAML：pip install pyyaml"))
        try:
            data = yaml.safe_load(t)
        except yaml.YAMLError:
            data = None
    if isinstance(data, dict) and isinstance(data.get("proxies"), list):
        return data["proxies"]
    if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
        return [o for o in data["outbounds"] if isinstance(o, dict) and o.get("type") in SB_NODE_TYPES]
    if re.match(r"^[A-Za-z0-9+/=\s_-]+$", t) or re.search(r"^(ss|ssr|vmess|vless|trojan|hysteria2|hy2|tuic)://", t, re.M):
        raise ProfileError(T("This subscription is a list of share links, not a Clash or sing-box config. "
                             "Ask your provider for the Clash (mihomo) link, or add &flag=clash to it",
                             "这个订阅是一串分享链接，不是 Clash 或 sing-box 配置。请在机场后台复制 Clash（mihomo）订阅，"
                             "或在链接末尾加上 &flag=clash"))
    raise ProfileError(T("This doesn't look like a Clash or sing-box subscription", "这看起来不是 Clash 或 sing-box 订阅"))


def fetch_subscription(url: str) -> str:
    """Download a subscription as a Clash client would (most providers answer this user agent with Clash YAML)."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "clash.meta"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (the user's own subscription URL)
        return r.read().decode("utf-8", "replace")


def _sb_match(m: str, rule_sets: dict) -> dict:
    """One mihomo matcher (no target) → sing-box rule fields; GEOSITE / GEOIP become remote rule-sets."""
    kind, _, val = m.partition(",")
    val = val.split(",")[0].strip()
    kind = kind.strip().upper()
    if kind == "GEOSITE":
        tag = f"geosite-{val.lower()}"
        rule_sets[tag] = SB_GEOSITE.format(val.lower())
        return {"rule_set": [tag]}
    if kind == "GEOIP":
        if val.lower() == "private":
            return {"ip_is_private": True}
        tag = f"geoip-{val.lower()}"
        rule_sets[tag] = SB_GEOIP.format(val.lower())
        return {"rule_set": [tag]}
    simple = {"DOMAIN": "domain", "DOMAIN-SUFFIX": "domain_suffix", "DOMAIN-KEYWORD": "domain_keyword",
              "DOMAIN-REGEX": "domain_regex", "IP-CIDR": "ip_cidr", "IP-CIDR6": "ip_cidr",
              "PROCESS-NAME": "process_name", "PROCESS-PATH": "process_path"}
    if kind in simple:
        return {simple[kind]: [val]}
    if kind in ("DST-PORT", "PORT"):
        if "-" in val:
            return {"port_range": [val.replace("-", ":")]}
        return {"port": [int(val)]}
    if kind == "NETWORK":
        return {"network": [val.lower()]}
    raise ProfileError(T(f"sing-box output can't express the rule {m!r}", f"sing-box 输出无法表达规则 {m!r}"))


def render_singbox(model: dict, nodes: list | None, linux: bool = False) -> tuple[str, list[str], list[str]]:
    warnings, notes = [], []
    region = model["region"]
    by_name = {}
    for p in model["body"].get("proxies", []):
        o = clash_to_singbox({k: v for k, v in p.items() if k != "dialer-proxy"})
        if p.get("dialer-proxy"):
            o["detour"] = p["dialer-proxy"]
        by_name[o["tag"]] = o
    own = list(by_name)

    # the provider's nodes, filtered as the mihomo pool would be
    pool = model["front_pool"]
    if "include-all" in pool:
        sub, w = singbox_nodes(nodes or [])
        warnings += w
        try:
            excl = re.compile(pool["exclude-filter"])
            keep = re.compile(pool["filter"]) if pool.get("filter") else None
        except re.error as e:
            raise ProfileError(T(f"front.filter can't be used for sing-box ({e}): write it without inline flags such as (?i)",
                                 f"front.filter 无法用于 sing-box（{e}）：请去掉 (?i) 这类内联标记")) from e
        # a provider node may not take the name of a group or of an outbound Airtight adds
        taken = set(by_name) | {g["name"] for g in model["body"]["proxy-groups"]} | {"direct"}
        clash = [o["tag"] for o in sub if o["tag"] in taken and o["tag"] not in by_name]
        if clash:
            warnings.append(T(f"{len(clash)} provider node(s) left out, their names are taken by groups: " + "; ".join(clash[:5]),
                              f"有 {len(clash)} 个机场节点与分组重名，已略去：" + "；".join(clash[:5])))
        picked = [o for o in sub if o["tag"] not in taken and not excl.search(o["tag"])
                  and (keep is None or keep.search(o["tag"]))]
        if not nodes:
            raise ProfileError(T("sing-box can't take nodes from a provider's subscription by itself: give the provider's nodes (--nodes-from, "
                                 "a Clash or sing-box subscription file or link)",
                                 "sing-box 不能自己从机场订阅里取节点：请提供机场节点（--nodes-from，Clash 或 sing-box 订阅的文件或链接）"))
        if not picked:
            raise ProfileError(T("No provider node is left after the filters (junk names, landings, region): "
                                 "the front group would be empty", "按过滤条件（无效节点、落地、地区）筛完后没有剩下机场节点：前置组会是空的")
                               + "".join(f"\n  {x}" for x in w))
        provider = [o["tag"] for o in picked]
        node_outbounds = picked
    else:
        provider = list(pool["proxies"])
        node_outbounds = []
        if nodes:
            notes.append(T("front.source = \"nodes\": the provider nodes you gave are not used",
                           "front.source = \"nodes\"：提供的机场节点不会被使用"))

    outbounds: list[dict] = []
    fallback_seen = False
    for g in model["body"]["proxy-groups"]:
        members = provider if g["name"] in (FRONT, FIXED) else list(g["proxies"])
        if g["type"] == "select":
            outbounds.append({"type": "selector", "tag": g["name"], "outbounds": members,
                              "interrupt_exist_connections": True})
        else:
            if g["type"] == "fallback":
                fallback_seen = True
            ob = {"type": "urltest", "tag": g["name"], "outbounds": members, "url": TEST_URL,
                  "interval": f"{int(g.get('interval', 300))}s", "interrupt_exist_connections": True}
            if g["type"] == "url-test":
                ob["tolerance"] = int(g.get("tolerance", 150))
            else:
                ob["tolerance"] = 60000  # fallback: keep the first one that works, switch only when it fails
            outbounds.append(ob)
    if fallback_seen:
        notes.append(T("sing-box has no fallback group: urltest with a very high tolerance stands in for it, so it "
                       "stays on a working node and moves only when that node fails, though not always to the first in order",
                       "sing-box 没有 fallback 组：用容差极大的 urltest 代替，它会停留在可用节点上，只在该节点失效时切换，但不一定按顺序选第一个"))
    outbounds += [by_name[n] for n in own] + node_outbounds
    outbounds.append({"type": "direct", "tag": "direct"})

    # rules, in the mihomo order
    rule_sets: dict[str, str] = {}
    rules: list[dict] = [
        {"action": "sniff"},
        {"type": "logical", "mode": "or", "rules": [{"protocol": "dns"}, {"port": 53}], "action": "hijack-dns"},
        {"ip_version": 6, "action": "reject"},
        {"port": 853, "action": "reject"},
        {"domain_suffix": list(DOH_BLOCK), "action": "reject"},
        {**_sb_match("GEOSITE,private", rule_sets), "outbound": "direct"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    if model["probe"]:
        rules.append({"domain": list(PROBE_DOMAINS), "outbound": model["probe"]})
    for svc in model["services"]:
        if svc["udp_block"]:
            rules += [{"network": ["udp"], **_sb_match(m, rule_sets), "action": "reject"} for m in svc["matchers"]]
    for svc in model["services"]:
        rules += [{**_sb_match(m, rule_sets), "outbound": svc["name"]} for m in svc["matchers"]]
    home_dns: list[dict] = []
    for m in region["direct_rules"]:
        rules.append({**_sb_match(m, rule_sets), "outbound": "direct"})
    if region["direct"] == "home":
        if region["home"] == "CN":
            rules.append({**_sb_match("GEOSITE,cn", rule_sets), "outbound": "direct"})
            rules.append({**_sb_match("GEOIP,CN", rule_sets), "outbound": "direct"})
            home_dns.append({"rule_set": ["geosite-cn"], "server": "local"})
        else:
            tlds, geo = HOMES[region["home"]]
            rules.append({"domain_suffix": list(tlds), "outbound": "direct"})
            rules.append({**_sb_match(f"GEOIP,{geo}", rule_sets), "outbound": "direct"})
            home_dns.append({"domain_suffix": list(tlds), "server": "local"})
    if model["default_udp_block"]:
        rules.append({"network": ["udp"], "action": "reject"})

    d = dns_servers(region)
    host = lambda u: re.sub(r"^https://([^/]+)/.*$", r"\1", u)  # noqa: E731
    dns = {
        "servers": [
            {"type": "https", "tag": "remote", "server": host(d["nameserver"][0]), "detour": DEFAULT},
            {"type": "https", "tag": "local", "server": host(d["direct-nameserver"][0])},
            {"type": "https", "tag": "boot", "server": host(d["proxy-server-nameserver"][0])},
            {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"},
        ],
        "rules": [{"domain_suffix": SB_FAKEIP_LOCAL, "server": "local"},
                  {"rule_set": ["geosite-private"], "server": "local"},
                  {"domain_suffix": SB_FAKEIP_REAL, "server": "remote"},
                  {"domain_regex": SB_FAKEIP_REGEX, "server": "remote"}]
                 + home_dns + [{"query_type": ["A", "AAAA"], "server": "fakeip"}],
        "final": "remote",
        "strategy": "ipv4_only",
    }
    route = {"rules": rules, "final": DEFAULT, "auto_detect_interface": True,
             "default_domain_resolver": "boot",
             "rule_set": [{"type": "remote", "tag": t, "format": "binary", "url": u, "download_detour": DEFAULT}
                          for t, u in rule_sets.items()]}
    if linux:
        route["default_mark"] = ROUTING_MARK
    config = {
        "log": {"level": "warn"},
        "dns": dns,
        "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                      "auto_route": True, "strict_route": True, "stack": "mixed"}],
        "outbounds": outbounds,
        "route": route,
        "experimental": {"cache_file": {"enabled": True, "store_fakeip": True}},
    }
    if not linux:
        notes.append(T("Made for the sing-box apps and macOS / Windows. For sing-box on Linux, make it with the Linux "
                       "option (--linux): it sets the routing mark the kill switch lets through",
                       "适用于 sing-box 客户端和 macOS / Windows。Linux 上的 sing-box 请用 Linux 选项（--linux）生成："
                       "它会设置 kill switch 放行所需的路由标记"))
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n", warnings, notes


def _check_cycles(landings: list[dict]) -> None:
    via = {l["name"]: l.get("via", "front") for l in landings}
    for start in via:
        seen, cur = set(), start
        while cur in via:
            if cur in seen:
                raise ProfileError(T(f"The chain loops back on itself: {start}", f"链路成环：{start}"))
            seen.add(cur)
            cur = via[cur]


def generate(profile: dict, target: str = "mihomo", source: str = "profile.toml",
             lang: str | None = None, strict: bool = False, nodes: list | None = None,
             linux: bool = False) -> tuple[str, list[str], list[str]]:
    """One profile → (text, warnings, notes). Used by the command line and by the web generator.
    nodes: the provider's nodes for sing-box (Clash proxies or sing-box outbounds); linux: sing-box on Linux."""
    set_output_lang(lang or profile.get("lang", "en"))
    model = compile_profile(profile, strict)
    if target == "mihomo":
        warnings = list(model["warnings"])
        if model["needs_subscription"]:
            warnings.append(T("This YAML lists no provider nodes. Import it as an override script instead (-t mihomo-js), "
                              "or set front.subscription so the YAML downloads your subscription itself",
                              "这份 YAML 里没有机场节点。请改用覆写脚本（-t mihomo-js），"
                              "或设置 front.subscription，让 YAML 自己下载订阅"))
        return render_mihomo(model, source), warnings, []
    if target == "mihomo-js":
        return render_mihomo_js(model, source), list(model["warnings"]), []
    if target == "shadowrocket":
        text, notes = render_shadowrocket(model, source)
        return text, list(model["warnings"]), notes
    if target == "sing-box":
        text, warnings, notes = render_singbox(model, nodes, linux)
        if strict and warnings:
            raise ProfileError(T("strict mode:", "strict 模式：") + "\n  - " + "\n  - ".join(warnings))
        return text, list(model["warnings"]) + warnings, notes
    raise ProfileError(T(f"Unknown target: {target}", f"未知输出格式：{target}"))


def main() -> int:
    ap = argparse.ArgumentParser(description=T("Airtight topology generator", "Airtight 拓扑生成器"))
    ap.add_argument("profile", nargs="?", help=T("TOML topology profile", "TOML 拓扑描述文件"))
    ap.add_argument("-o", "--output", help=T("output file (default: standard output)", "输出文件（默认打印到标准输出）"))
    ap.add_argument("--strict", action="store_true", help=T("treat warnings as errors", "把警告视为错误"))
    ap.add_argument("-t", "--target", default="mihomo", choices=["mihomo", "mihomo-js", "shadowrocket", "sing-box"],
                    help=T("mihomo = YAML (import into Clash Verge Rev / Clash Party / FlClash); "
                           "mihomo-js = override script (FlClash / Verge global extend script); shadowrocket = .conf; "
                           "sing-box = JSON for sing-box 1.12 or later (needs --nodes-from)",
                           "mihomo = YAML（Clash Verge Rev / Clash Party / FlClash 导入）；"
                           "mihomo-js = 覆写脚本（FlClash / Verge 全局扩展脚本）；shadowrocket = 小火箭 .conf；"
                           "sing-box = sing-box 1.12 及以上版本的 JSON（需要 --nodes-from）"))
    ap.add_argument("--nodes-from", metavar="FILE_OR_URL",
                    help=T("sing-box: the provider's nodes, from a Clash or sing-box subscription (a file, or its link)",
                           "sing-box：机场节点来源，Clash 或 sing-box 订阅（文件或订阅链接）"))
    ap.add_argument("--linux", action="store_true",
                    help=T("sing-box: for sing-box on Linux (sets the routing mark the kill switch lets through)",
                           "sing-box：用于 Linux 上的 sing-box（设置 kill switch 放行所需的路由标记）"))
    ap.add_argument("--lang", choices=["en", "zh"],
                    help=T("language of group names and comments in the output (default: the profile's lang, else en)",
                           "输出文件中组名与注释的语言（默认取 profile 的 lang，否则为 en）"))
    ap.add_argument("--list-services", action="store_true")
    a = ap.parse_args()

    if a.list_services:
        set_output_lang(a.lang or ("zh" if ZH else "en"))
        for k, (name, m) in SERVICES.items():
            print(f"{k:<10} {name:<10} {', '.join(m)}")
        return 0
    if not a.profile:
        ap.error(T("a profile file is required", "需要 profile 文件"))
    if a.target != "sing-box" and (a.nodes_from or a.linux):
        ap.error(T("--nodes-from and --linux are for -t sing-box only", "--nodes-from 和 --linux 只用于 -t sing-box"))

    path = Path(a.profile)
    try:
        profile = tomllib.loads(path.read_text(encoding="utf-8"))
        nodes = None
        if a.nodes_from:
            src = a.nodes_from
            sub_text = fetch_subscription(src) if re.match(r"^https?://", src) else Path(src).read_text(encoding="utf-8")
            nodes = parse_subscription(sub_text)
        text, warnings, notes = generate(profile, a.target, path.as_posix(), a.lang, a.strict, nodes, a.linux)
    except (ProfileError, tomllib.TOMLDecodeError, KeyError, OSError, ValueError) as e:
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
