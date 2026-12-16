#!/usr/bin/env python3
"""Airtight config audit: read any mihomo / Clash config or Shadowrocket .conf and list its leak risks.

Works on configs Airtight did not make. Each finding says what leaks and how to fix it.

  python3 check/airtight_audit.py config.yaml            # mihomo / Clash (needs PyYAML for YAML; JSON works without)
  python3 check/airtight_audit.py shadowrocket.conf
  python3 check/airtight_audit.py config.yaml --home CN  # also flag resolvers in your own country
  python3 check/airtight_audit.py config.yaml --json

Exit code: 2 when there is a high risk, 1 for a medium one, 0 otherwise.
The web page (docs/audit/) runs the same audit() in the browser.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"
WEIGHT = {HIGH: 30, MEDIUM: 10, LOW: 3, INFO: 0}


def _is_zh() -> bool:
    v = (os.environ.get("AIRTIGHT_LANG") or os.environ.get("LC_ALL")
         or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or "")
    return v.lower().startswith("zh")


ZH = _is_zh()


def T(en: str, zh: str) -> str:
    return zh if ZH else en


# Public resolvers run from mainland China. Seeing them as the default upstream means every name you look up
# is answered (and seen) in China, and sites that locate visitors by resolver see China.
CN_RESOLVERS = ("223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28", "182.254.116.116", "114.114.114.114",
                "114.114.115.115", "180.76.76.76", "1.12.12.12", "120.53.53.53", "180.184.1.1", "180.184.2.2",
                "dns.alidns.com", "doh.pub", "dns.pub", "doh.360.cn", "dns.ipv6dns.com")
PLAIN_DNS = re.compile(r"^(udp://|tcp://)?\[?[0-9a-f.:]+\]?(:\d+)?$|^(udp|tcp)://", re.I)
LOCAL_DNS = ("system", "dhcp://", "127.", "localhost")


def finding(fid: str, level: str, title: str, detail: str, fix: str) -> dict:
    return {"id": fid, "level": level, "title": title, "detail": detail, "fix": fix}


# ------------------------------------------------------------------ mihomo / Clash
def _servers(v) -> list[str]:
    if v is None or isinstance(v, (bool, dict)):
        return []
    if isinstance(v, str):
        return [v]
    if not isinstance(v, list):
        return [str(v)]
    out = []
    for x in v:
        out += _servers(x)
    return out


def _host(server: str) -> str:
    s = re.sub(r"^[a-z]+://", "", server.strip(), flags=re.I)
    s = s.split("/")[0].split("#")[0]
    if s.startswith("["):
        return s[1:].split("]")[0]
    return s.rsplit(":", 1)[0] if s.count(":") == 1 else s


def _is_cn(server: str) -> bool:
    h = _host(server).lower()
    return any(h == r or h.endswith("." + r) for r in CN_RESOLVERS)


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def _public_net(cidr: str) -> bool:
    """True when a route range covers addresses that are not private, loopback or link-local."""
    try:
        n = ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        return False
    return not (n.is_private or n.is_loopback or n.is_link_local or n.is_multicast)


IP_RULES = ("GEOIP", "IP-CIDR", "IP-CIDR6", "IP-ASN", "SRC-GEOIP")
# The rule parser of the Concord core, which FlClash 0.9.6 and later run, ported from crates/config/src/rule.rs and
# net.rs (concord 62ba5f9). Concord refuses the whole profile over one rule it can't read, then routes everything
# direct, so the audit reads rules the way it does. Regex payloads are not compiled here.
CONCORD_RULES = frozenset((
    "DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD DOMAIN-REGEX GEOSITE GEOIP SRC-GEOIP IP-CIDR IP-CIDR6 SRC-IP-CIDR IP-SUFFIX "
    "SRC-IP-SUFFIX SRC-PORT DST-PORT IN-PORT PROCESS-NAME PROCESS-PATH PROCESS-NAME-REGEX PROCESS-PATH-REGEX "
    "PROCESS-NAME-WILDCARD PROCESS-PATH-WILDCARD NETWORK UID IN-TYPE IN-USER AND OR NOT RULE-SET MATCH SUB-RULE IP-ASN "
    "SRC-IP-ASN DOMAIN-WILDCARD DSCP IN-NAME REMATCH-NAME URL-REGEX USER-AGENT SCRIPT").split())
_C_IN_TYPES = frozenset("HTTP HTTPS SOCKS4 SOCKS5 SHADOWSOCKS SNELL VMESS VLESS REDIR TPROXY TROJAN TUNNEL TUN TUIC "
                        "HYSTERIA2 ANYTLS MIERU SUDOKU TRUSTTUNNEL SHADOWQUIC INNER SOCKS".split())
_C_BODY = {"NOT", "OR", "AND", "SUB-RULE", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"}


class _Refused(Exception):
    pass


def _c_fields(text: str) -> list[str]:
    return [f.strip(" ") for f in text.split(",")]


def _c_split(line: str, need_target: bool) -> tuple[str, str, str]:
    head, sep, rest = line.partition(",")
    kind, payload, target = head.strip(" ").upper(), "", ""
    if not sep:
        return kind, payload, target
    if kind in ("URL-REGEX", "USER-AGENT"):
        m = re.match(r' *"(.*?)" *(?:,(.*))?$', rest, re.S)
        if m:
            tail = _c_fields(m.group(2)) if m.group(2) is not None else []
            return kind, m.group(1), (tail[0] if tail and need_target else "")
    if kind == "MATCH":
        return kind, payload, _c_fields(rest)[0]
    if kind in _C_BODY:
        body: str | None = rest
        if need_target:
            body, _, last = rest.rpartition(",") if "," in rest else (None, "", rest)
            target = last.strip(" ")
        return kind, (",".join(_c_fields(body)) if body is not None else ""), target
    items = _c_fields(rest)
    return kind, items[0], (items[1] if need_target and len(items) > 1 else "")


def _c_ranges(text: str, top: int) -> list:
    text = text.strip()
    if not text or text == "*":
        return []
    parts = text.replace(",", "/").split("/")
    if len(parts) > 28:
        raise _Refused(T("more than 28 ranges", "超过 28 段范围"))
    out = []
    for part in (p.strip() for p in parts):
        if not part:
            continue
        for bound in part.split("-", 1):
            bound = bound.strip("[] ")
            if not (bound.isascii() and bound.isdigit()):
                raise _Refused(T(f"{bound!r} is not a number", f"{bound!r} 不是数字"))
            if len(bound.lstrip("0")) > len(str(top)) or int(bound) > top:
                n = _cut(bound, 12)
                raise _Refused(T(f"{n} is out of range (0–{top})", f"{n} 超出范围（0–{top}）"))
        out.append(part)
    return out


def _cut(text: str, n: int = 60) -> str:
    return text if len(text) <= n else text[:n] + "…"


def _c_cidr(text: str) -> None:
    addr, sep, bits = text.partition("/")
    try:
        ip = ipaddress.ip_address(addr) if sep and "%" not in addr else None
    except ValueError:
        ip = None
    if (ip is None or not (bits.isascii() and bits.isdigit()) or (len(bits) > 1 and bits[0] == "0")
            or len(bits) > 3 or int(bits) > ip.max_prefixlen):
        n = _cut(text)
        raise _Refused(T(f"{n!r} is not an address range (addr/bits)", f"{n!r} 不是地址段（地址/位数）"))


def _c_logic(payload: str, depth: int, seen: list) -> list[None]:
    if not (payload.startswith("(") and payload.endswith(")")):
        raise _Refused(T("its conditions are not in parentheses", "条件没有写在括号里"))
    stack, spans, quoted = [], [], False
    for i, ch in enumerate(payload):
        if ch == '"':
            quoted = not quoted
        elif quoted:
            continue
        elif ch == "(":
            stack.append(i)
        elif ch == ")":
            if not stack:
                raise _Refused(T("a ')' has no '('", "有 ')' 没有对应的 '('"))
            spans.append((stack.pop(), i))
    if stack:
        raise _Refused(T("a '(' is not closed", "有 '(' 没有闭合"))
    top: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if (s, e) != (0, len(payload) - 1) and not any(a < s and b > e for a, b in top):
            top.append((s, e))
    out = []
    for s, e in top:
        kind, sub, _ = _c_split(payload[s + 1:e], False)
        if kind in ("MATCH", "SUB-RULE"):
            raise _Refused(T(f"{kind} is not allowed inside a logic rule", f"逻辑规则里不能用 {kind}"))
        if not kind:
            raise _Refused(T(f"({_cut(payload[s + 1:e])}) is not a rule", f"({_cut(payload[s + 1:e])}) 不是规则"))
        out.append(_c_cond(kind, sub, seen, depth))
    return out


def _c_cond(kind: str, payload: str, seen: list, depth: int = 32) -> None:
    """Check one condition; RULE-SET names it uses are added to seen."""
    if depth <= 0:
        raise _Refused(T("rules are nested too deep", "规则嵌套太深"))
    if kind != "MATCH" and not payload:
        raise _Refused(T(f"{_cut(kind)} has nothing to match", f"{_cut(kind)} 缺少匹配内容"))
    if kind in ("IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "SRC-IP-CIDR", "SRC-IP-SUFFIX"):
        _c_cidr(payload)
    elif kind in ("SRC-PORT", "DST-PORT", "IN-PORT"):
        if not _c_ranges(payload, 65535):
            raise _Refused(T(f"{kind} has no port", f"{kind} 没有端口"))
    elif kind == "DSCP":
        _c_ranges(payload, 63)
    elif kind == "UID":
        if not _c_ranges(payload, 2**32 - 1):
            raise _Refused(T("UID has no number", "UID 没有数字"))
    elif kind == "NETWORK" and payload.upper() not in ("TCP", "UDP"):
        raise _Refused(T(f"NETWORK takes TCP or UDP, not {payload}", f"NETWORK 只能是 TCP 或 UDP，不能是 {payload}"))
    elif kind in ("IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME"):
        for item in (i.strip() for i in payload.split("/")):
            if not item or (kind == "IN-TYPE" and item.upper() not in _C_IN_TYPES):
                raise _Refused(T(f"{kind} has an empty or unknown item", f"{kind} 有空的或未知的项"))
    elif kind == "RULE-SET":
        seen.append(payload)
    elif kind in ("AND", "OR"):
        _c_logic(payload, depth - 1, seen)
    elif kind in ("NOT", "SUB-RULE"):
        if len(_c_logic(payload if kind == "NOT" else f"({payload})", depth - 1, seen)) != 1:
            raise _Refused(T(f"{kind} must hold exactly one rule", f"{kind} 里必须恰好有一条规则"))
    elif kind not in CONCORD_RULES:
        raise _Refused(T(f"Concord has no {_cut(kind)} rule", f"Concord 没有 {_cut(kind)} 规则"))


_C_BUILTIN = frozenset("DIRECT REJECT REJECT-DROP PASS PASS-RULE COMPATIBLE GLOBAL REJECT-NO-DROP REJECT-TINYGIF "
                       "REJECT-IMG REJECT-DICT REJECT-ARRAY REJECT-200 REJECT-VIDEO".split())


def _concord_refuses(rule: str, names: set | None = None, sets: set | None = None, subs: set | None = None,
                     in_sub: bool = False) -> str | None:
    """Why Concord refuses this rule line, or None. With names (proxies and groups), sets (rule-providers) and subs
    (sub-rules), also what the rule points at must exist, as Concord checks when it loads the profile. Inside
    sub-rules (in_sub), a SUB-RULE must point at another sub-rule."""
    kind, payload, target = _c_split(rule, True)
    try:
        if not target:
            raise _Refused(T("it has no target (policy)", "没有写目标（策略）"))
        seen: list[str] = []
        _c_cond(kind, payload, seen)
        if names is not None:
            known = target in _C_BUILTIN or target in names
            if kind == "SUB-RULE" and not ((known and not in_sub) or target in (subs or ())):
                raise _Refused(T(f"there is no sub-rule {target}", f"没有名为 {target} 的子规则"))
            if kind != "SUB-RULE" and not known:
                raise _Refused(T(f"there is no proxy or group {target}", f"没有名为 {target} 的节点或代理组"))
            for name in seen:
                if name not in (sets or ()):
                    raise _Refused(T(f"there is no rule set {_cut(name)}", f"没有名为 {_cut(name)} 的规则集"))
    except _Refused as e:
        return str(e)
    return None


def _c_sub_loop(sub_map: dict[str, list[str]]) -> list[str] | None:
    """A loop of SUB-RULE references between sub-rules, which Concord refuses even when nothing uses it."""
    edges = {k: [t for kind, _, t in (_c_split(r, True) for r in v) if kind == "SUB-RULE" and t in sub_map]
             for k, v in sub_map.items()}
    state: dict[str, int] = {}  # 1 = on the current path, 2 = done; a stack, not recursion, so long chains can't crash
    for start in edges:
        if start in state:
            continue
        state[start], path, stack = 1, [start], [iter(edges[start])]
        while stack:
            nxt = next(stack[-1], None)
            if nxt is None:
                state[path.pop()] = 2
                stack.pop()
            elif state.get(nxt) == 1:
                return path[path.index(nxt):] + [nxt]
            elif nxt not in state:
                state[nxt] = 1
                path.append(nxt)
                stack.append(iter(edges[nxt]))
    return None


def audit_mihomo(c: dict, home: str | None = None) -> list[dict]:
    out: list[dict] = []
    add = lambda *a: out.append(finding(*a))  # noqa: E731
    dns = _d(c.get("dns"))
    tun = _d(c.get("tun"))
    rules = [str(r) for r in _l(c.get("rules"))]
    groups = [g for g in _l(c.get("proxy-groups")) if isinstance(g, dict)]
    proxies = [p for p in _l(c.get("proxies")) if isinstance(p, dict)]

    # -- TUN: without it, only apps that honour the system proxy use the proxy
    if not tun.get("enable"):
        add("tun-off", HIGH, T("TUN is off", "未开启 TUN"),
            T("Only apps that honour the system proxy use it. Other apps, games, the system itself and almost all UDP "
              "(WebRTC, QUIC, calls) leave from your real address.",
              "只有遵守系统代理的程序会走代理。其他程序、游戏、系统自身以及几乎所有 UDP（WebRTC、QUIC、通话）都会从你的真实地址出去。"),
            T("Turn on TUN mode in the client, or set tun.enable: true.", "在客户端里开启 TUN 模式，或设置 tun.enable: true。"))
    else:
        if tun.get("auto-route") is False:
            add("tun-no-route", HIGH, T("TUN does not take the routes", "TUN 没有接管路由"),
                T("With auto-route off, traffic keeps using the network card unless something else routes it into the TUN.",
                  "auto-route 关闭时，除非另有设置把流量导入 TUN，否则流量仍走物理网卡。"),
                T("Set tun.auto-route: true.", "设置 tun.auto-route: true。"))
        if not tun.get("strict-route"):
            add("tun-loose", MEDIUM, T("TUN routes are not strict", "TUN 路由未设为严格"),
                T("Without strict-route, some traffic (for example DNS to the router, or apps that pick a network card) "
                  "can still leave around the TUN on Windows and Linux.",
                  "未开启 strict-route 时，在 Windows 和 Linux 上，一部分流量（例如发往路由器的 DNS、自行选择网卡的程序）仍可能绕过 TUN。"),
                T("Set tun.strict-route: true.", "设置 tun.strict-route: true。"))
        hijack = [str(h).lower() for h in _l(tun.get("dns-hijack"))]
        if not any(h.endswith("any:53") for h in hijack):
            add("dns-not-hijacked", HIGH, T("DNS queries are not taken over", "DNS 查询没有被接管"),
                T("Without dns-hijack any:53, apps that ask your router's or ISP's DNS directly are answered by it, "
                  "so the ISP sees every name they look up.",
                  "没有 dns-hijack any:53 时，直接向路由器或运营商 DNS 查询的程序会由它们作答，运营商能看到这些程序查询的每个域名。"),
                T('Set tun.dns-hijack: ["any:53", "tcp://any:53"].', '设置 tun.dns-hijack: ["any:53", "tcp://any:53"]。'))

    # -- DNS
    if not dns.get("enable"):
        add("dns-off", HIGH, T("The core's DNS is off", "内核的 DNS 未启用"),
            T("Names are looked up by the system resolver, usually your router or ISP, from your real address.",
              "域名由系统解析器查询，通常就是路由器或运营商，而且是从你的真实地址发出。"),
            T("Set dns.enable: true with enhanced-mode: fake-ip.", "设置 dns.enable: true 和 enhanced-mode: fake-ip。"))
    else:
        mode = str(dns.get("enhanced-mode") or "").lower()
        respect = bool(dns.get("respect-rules"))
        ns = _servers(dns.get("nameserver"))
        if mode != "fake-ip":
            add("dns-not-fakeip", MEDIUM, T("DNS is resolved locally (not fake-ip)", "DNS 在本地解析（不是 fake-ip）"),
                T("Every name is looked up on this device before routing, so the lookups' path decides what leaks; with "
                  "fake-ip the name travels to the proxy and is resolved at the far end, in the exit's region.",
                  "每个域名在路由前都先在本机查询，泄不泄漏取决于这些查询走哪条路；fake-ip 则把域名交给代理，在远端、也就是出口所在地解析。"),
                T("Set dns.enhanced-mode: fake-ip.", "设置 dns.enhanced-mode: fake-ip。"))
        plain = [s for s in ns if PLAIN_DNS.match(s.strip()) and not s.lower().startswith(LOCAL_DNS)]
        local = [s for s in ns if s.lower().startswith(LOCAL_DNS)]
        if local:
            add("dns-system", HIGH, T("The default DNS is the system's", "默认 DNS 用的是系统 DNS"),
                T(f"{', '.join(local)} sends lookups to your router or ISP.", f"{', '.join(local)} 会把查询发给路由器或运营商。"),
                T("Use encrypted resolvers (https://…) in dns.nameserver.", "dns.nameserver 改用加密解析器（https://…）。"))
        if plain and not respect:
            add("dns-plain-direct", HIGH, T("Unencrypted DNS goes out directly", "未加密的 DNS 直接发出"),
                T(f"{', '.join(plain)} are plain DNS, and without respect-rules the queries leave directly: your ISP reads "
                  "every name.", f"{', '.join(plain)} 是明文 DNS，又没有 respect-rules，查询会直接发出：运营商能读到每个域名。"),
                T("Use https:// resolvers and set dns.respect-rules: true.", "改用 https:// 解析器，并设置 dns.respect-rules: true。"))
        elif ns and not respect:
            add("dns-direct", MEDIUM, T("DNS queries do not follow the rules", "DNS 查询不遵循规则"),
                T("Without respect-rules the core's own lookups go out directly: the resolver sees your real address, "
                  "and sites that locate visitors by resolver see your real region.",
                  "没有 respect-rules 时，内核自己的查询直接发出：解析器会看到你的真实地址，按解析器判断位置的网站会看到你的真实地区。"),
                T("Set dns.respect-rules: true (and proxy-server-nameserver for node domains).",
                  "设置 dns.respect-rules: true（节点域名用 proxy-server-nameserver 解析）。"))
        cn = [s for s in ns if _is_cn(s)]
        if cn:  # a leak at home in China; elsewhere it still tells sites and the resolver too much
            add("dns-cn-default", HIGH if (home or "").upper() == "CN" else MEDIUM, T("The default DNS is in mainland China", "默认 DNS 位于中国大陆"),
                T(f"{', '.join(cn)} answer every name not routed elsewhere, so they see what you look up, and sites that "
                  "locate visitors by resolver see China.",
                  f"{', '.join(cn)} 会解析所有没有另行指定的域名：它们能看到你查询了什么，按解析器判断位置的网站会看到中国。"),
                T("Keep Chinese resolvers for Chinese domains only (nameserver-policy geosite:cn) and use overseas DoH as the default.",
                  "国内解析器只用于国内域名（nameserver-policy 的 geosite:cn），默认上游改用海外 DoH。"))
        if dns.get("fallback"):
            add("dns-fallback", MEDIUM, T("DNS fallback is set", "设置了 DNS fallback"),
                T("fallback queries the default and the fallback resolvers at the same time, so the domestic ones still "
                  "see every name.", "fallback 会同时向默认和备用解析器查询，所以国内解析器仍能看到每个域名。"),
                T("Remove dns.fallback; use nameserver-policy to pick resolvers by domain.",
                  "删除 dns.fallback，改用 nameserver-policy 按域名选择解析器。"))

    # -- browsers' own encrypted DNS and DoT
    if not any(re.match(r"DST-PORT,853,REJECT", r, re.I) for r in rules):
        add("dot-open", LOW, T("DoT (port 853) is not blocked", "没有封锁 DoT（853 端口）"),
            T("Apps and Android's Private DNS can use their own encrypted DNS, so your DNS policy and region don't apply to them.",
              "程序和 Android 的「私人 DNS」可以使用自己的加密 DNS，你的 DNS 策略和地区设置对它们不起作用。"),
            T("Add the rule DST-PORT,853,REJECT near the top.", "在规则顶部加入 DST-PORT,853,REJECT。"))

    # -- final rule
    match = next((r for r in reversed(rules) if r.upper().startswith("MATCH,")), None)
    if rules and match is None:
        add("no-match", MEDIUM, T("No MATCH rule", "没有 MATCH 规则"),
            T("Traffic that no rule matches goes DIRECT.", "没有命中任何规则的流量会直连。"),
            T("End the rules with MATCH,<your proxy group>.", "规则最后加上 MATCH,<代理组>。"))
    elif match and match.split(",")[1].strip().upper() == "DIRECT":
        add("match-direct", HIGH, T("Everything unmatched goes DIRECT", "所有未命中的流量都直连"),
            T(f"The last rule is {match}: any site not in a list leaves from your real address.",
              f"最后一条规则是 {match}：任何不在规则列表里的网站都会从你的真实地址访问。"),
            T("End the rules with MATCH,<your proxy group>.", "规则最后改成 MATCH,<代理组>。"))

    # -- a rule Concord can't read: FlClash 0.9.6+ then runs a built-in empty profile that sends everything direct
    sub_map = {str(k): [str(r) for r in _l(v)] for k, v in _d(c.get("sub-rules")).items()}
    # a fragment with no proxies or groups (an override, a partial file) skips the target checks rather than guess
    names = {str(x.get("name")) for x in proxies + groups} if proxies or groups else None
    sets, subs = set(map(str, _d(c.get("rule-providers")))), set(sub_map)
    refused = [(r, why) for r in rules if (why := _concord_refuses(r, names, sets, subs))]
    refused += [(r, why) for v in sub_map.values() for r in v if (why := _concord_refuses(r, names, sets, subs, True))]
    if not refused and (loop := _c_sub_loop(sub_map)):
        refused = [(f"sub-rules: {' → '.join(loop)}", T("the sub-rules point at each other in a loop",
                                                        "子规则互相指向，形成了循环"))]
    if refused:
        r, why = refused[0]
        r = r if len(r) <= 120 else r[:120] + "…"
        add("concord-refuses", HIGH, T("A rule the Concord core refuses", "有 Concord 内核会拒绝的规则"),
            T(f"{r}: {why}. FlClash 0.9.6 and later run the Concord core, which refuses the whole profile over such a "
              "rule and runs a built-in empty one instead, sending everything direct from your real address.",
              f"{r}：{why}。FlClash 0.9.6 及以后用的是 Concord 内核，遇到这样的规则会拒绝整份配置，改用内置的空配置，"
              "所有流量都从你的真实地址直连。")
            + (T(f" {len(refused) - 1} more rule(s) like it.", f"另有 {len(refused) - 1} 条类似的规则。") if len(refused) > 1 else ""),
            T("Fix or remove the rule. To check a profile before use, run concord -t -c config.yaml "
              "(concord is at github.com/concord-net/concord/releases).",
              "修正或删掉这条规则。使用前可以先运行 concord -t -c config.yaml 检查"
              "（concord 在 github.com/concord-net/concord/releases 下载）。"))

    # -- proxy groups
    for g in groups:
        name, gtype = str(g.get("name", "?")), str(g.get("type", "")).lower()
        members = [str(p) for p in _l(g.get("proxies"))]
        if "DIRECT" in members and gtype in ("url-test", "fallback", "load-balance"):
            add("group-direct-auto", HIGH, T(f"“{name}” can switch itself to DIRECT", f"「{name}」会自己切换到 DIRECT"),
                T(f"It is a {gtype} group with DIRECT in it: when the nodes fail or are slow, it goes direct without asking.",
                  f"它是包含 DIRECT 的 {gtype} 组：节点失效或变慢时，会不经提示直接直连。"),
                T("Remove DIRECT from the group.", "把 DIRECT 移出这个组。"))
        elif "DIRECT" in members and gtype == "select" and name.upper() not in ("DIRECT", "🎯 DIRECT"):
            add("group-direct-select", LOW, T(f"“{name}” has DIRECT as a choice", f"「{name}」可以选 DIRECT"),
                T("One click sends this group's traffic out from your real address.", "点错一下，这个组的流量就会从真实地址出去。"),
                T("Remove DIRECT unless the group is meant for direct sites.", "除非这个组本来就是直连用，否则移除 DIRECT。"))
        dynamic = g.get("include-all") or g.get("include-all-proxies") or g.get("use") or g.get("filter")
        if dynamic and str(g.get("empty-fallback", "")).upper() != "REJECT":
            add("group-empty-direct", MEDIUM, T(f"“{name}” goes DIRECT when it is empty", f"「{name}」为空时会直连"),
                T("Its nodes come from a filter or a provider. If none match (a filter typo, a failed subscription update), "
                  "mihomo fills it with a direct connection.",
                  "它的节点来自筛选或订阅。如果一个都没匹配上（筛选写错、订阅更新失败），mihomo 会用直连填充它。"),
                T("Add empty-fallback: REJECT to the group.", "给这个组加上 empty-fallback: REJECT。"))

    # -- nodes written as domains (TunnelCrack "ServerIP"): whoever answers the lookup picks the address
    #    that the kill switch allows straight out, so a hostile Wi-Fi can point it at any site.
    named = [str(p.get("name")) for p in proxies if p.get("server") and not _is_ip(str(p.get("server")))]
    if named:
        psn = _servers(dns.get("proxy-server-nameserver"))
        safe_psn = bool(psn) and all(re.match(r"^(https|tls|quic)://", x.strip(), re.I) for x in psn)
        shown = "、".join(named[:3]) + ("…" if len(named) > 3 else "")
        shown_en = ", ".join(named[:3]) + ("…" if len(named) > 3 else "")
        add("node-domain", MEDIUM if safe_psn else HIGH,
            T(f"{len(named)} node(s) are written as domains ({shown_en})", f"有 {len(named)} 个节点写成了域名（{shown}）"),
            T("A node's address comes from a DNS lookup. On a network that answers lookups falsely (public Wi-Fi, a hostile router), "
              "the lookup can return any site's address, and the kill switch then lets traffic to that site go straight out "
              "around the tunnel (the TunnelCrack ServerIP attack). Plain lookups also show the network which provider you use."
              + ("" if safe_psn else " proxy-server-nameserver is missing or unencrypted, so the core's own lookups are exposed too."),
              "节点地址来自 DNS 解析。在会伪造解析结果的网络上（公共 Wi-Fi、被控制的路由器），解析可以返回任意网站的地址，"
              "kill switch 随后会放行到这个网站的直连流量，绕过隧道（TunnelCrack 的 ServerIP 攻击）。明文解析还会让网络看到你用的是哪家机场。"
              + ("" if safe_psn else "proxy-server-nameserver 缺失或未加密，内核自己的解析也同样暴露。")),
            T("Write first-hop nodes as IP addresses (most providers list them). If you must keep domains, set "
              "proxy-server-nameserver to an encrypted resolver (https:// or tls://) and run the kill switch's Refresh only on a network you trust.",
              "把第一跳节点改写为 IP 地址（多数机场都会列出）。如果必须保留域名，把 proxy-server-nameserver 设为加密解析（https:// 或 tls://），"
              "并且只在可信网络上执行 kill switch 的 Refresh。"))

    # -- chains: a landing without UDP lets UDP leave from the front node
    landings = [p for p in proxies if p.get("dialer-proxy")]
    rejects_udp = any("NETWORK,UDP" in r.upper() and r.upper().endswith(",REJECT") for r in rules)
    for p in landings:
        if str(p.get("type", "")).lower() in ("socks5", "http") and not p.get("udp") and not rejects_udp:
            add("landing-udp", MEDIUM, T(f"UDP can skip the landing “{p.get('name')}”", f"UDP 可能绕过落地「{p.get('name')}」"),
                T("socks5 and http landings usually don't carry UDP, so QUIC, WebRTC and calls leave from the front node "
                  "and sites see two different addresses.",
                  "socks5 和 http 落地通常不转发 UDP，于是 QUIC、WebRTC 和通话从前置节点出去，网站会看到两个不同的地址。"),
                T("Add AND,((NETWORK,UDP),(<that service's rule>)),REJECT before its rules, or set udp: true if the landing carries UDP.",
                  "在该服务的规则前加上 AND,((NETWORK,UDP),(<该服务的规则>)),REJECT；如果落地支持 UDP，就设置 udp: true。"))

    # -- subscriptions and downloads over plain http: whoever sits on the path can rewrite them
    #    (inject DIRECT rules or their own nodes). Subscription poisoning.
    for kind, key in (("proxy", "proxy-providers"), ("rule", "rule-providers")):
        for pname, pv in _d(c.get(key)).items():
            url = str(_d(pv).get("url") or "")
            if url.lower().startswith("http://"):
                add(f"{kind}-provider-http", HIGH,
                    T(f"The {kind} provider “{pname}” downloads over plain http", f"{'节点' if kind == 'proxy' else '规则'}订阅「{pname}」用明文 http 下载"),
                    T("Anyone on the path (the Wi-Fi, the ISP) can rewrite it in transit: "
                      + ("add their own nodes, which then see all your traffic." if kind == "proxy"
                         else "add DIRECT rules, so chosen sites leave from your real address."),
                      "链路上的任何人（Wi-Fi、运营商）都能在传输中改写它："
                      + ("塞进他们自己的节点，你的流量就全经过他们。" if kind == "proxy" else "塞进 DIRECT 规则，让指定网站从你的真实地址访问。")),
                    T("Use the https:// address of the same file.", "改用同一文件的 https:// 地址。"))
    for key, what_en, what_zh in (("geox-url", "geo databases", "地理数据库"), ("external-ui-url", "the dashboard", "控制面板")):
        v = c.get(key)
        urls = [str(x) for x in (_d(v).values() if isinstance(v, dict) else [v] if v else [])]
        if any(u.lower().startswith("http://") for u in urls):
            add(f"{key}-http", MEDIUM, T(f"{what_en.capitalize()} download over plain http", f"{what_zh}用明文 http 下载"),
                T(f"A rewritten {what_en} file can send chosen sites DIRECT"
                  + (" or run code with full control of the core." if key == "external-ui-url" else "."),
                  f"被改写的{what_zh}文件可以让指定网站直连" + ("，或者以完全控制内核的权限运行代码。" if key == "external-ui-url" else "。")),
                T(f"Use https:// in {key}.", f"{key} 改用 https://。"))

    # -- certificates not checked: a man in the middle can pose as the node
    insecure = [str(p.get("name")) for p in proxies if p.get("skip-cert-verify") is True or p.get("allow-insecure") is True]
    insecure += [f"{n} (override)" for n, pv in _d(c.get("proxy-providers")).items()
                 if _d(_d(pv).get("override")).get("skip-cert-verify") is True]
    if insecure:
        add("skip-cert-verify", HIGH, T(f"{len(insecure)} node(s) don't check the certificate", f"有 {len(insecure)} 个节点不校验证书"),
            T(f"{', '.join(insecure[:3])}{'…' if len(insecure) > 3 else ''}: with skip-cert-verify, a hostile network can pose as "
              "the node, read what the tunnel carries and send it on from wherever it likes.",
              f"{'、'.join(insecure[:3])}{'…' if len(insecure) > 3 else ''}：开启 skip-cert-verify 时，恶意网络可以冒充节点，读取隧道里的内容，再从任意地方转发出去。"),
            T("Set skip-cert-verify: false; if the node has a self-signed certificate, pin it with fingerprint.",
              "设置 skip-cert-verify: false；如果节点用的是自签证书，用 fingerprint 固定它。"))

    # -- the whole core set to direct
    mode = str(c.get("mode") or "").lower()
    if mode == "direct":
        add("mode-direct", HIGH, T("The core is in direct mode", "内核处于直连模式"),
            T("mode: direct ignores every rule and proxy: all traffic leaves from your real address.",
              "mode: direct 会忽略所有规则和代理：全部流量都从你的真实地址出去。"),
            T("Set mode: rule.", "设置 mode: rule。"))

    # -- TUN carve-outs that cover public addresses go around the tunnel
    if tun.get("enable"):
        wide = [str(x) for k in ("route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address")
                for x in _l(tun.get(k)) if _public_net(str(x))]
        if wide:
            add("tun-exclude-public", MEDIUM, T("Public address ranges are routed around TUN", "公网地址段被排除在 TUN 之外"),
                T(f"{', '.join(wide[:3])}{'…' if len(wide) > 3 else ''}: traffic to these leaves through the network card, "
                  "past every rule.", f"{'、'.join(wide[:3])}{'…' if len(wide) > 3 else ''}：发往这些地址的流量直接走网卡，不经过任何规则。"),
                T("Keep route-exclude-address to private ranges; send sites DIRECT with rules instead.",
                  "route-exclude-address 只保留私有地址段；需要直连的网站用规则 DIRECT。"))
        if _l(tun.get("exclude-package")) or _l(tun.get("exclude-uid")):
            add("tun-exclude-apps", LOW, T("Some apps are left out of TUN", "部分程序被排除在 TUN 之外"),
                T("Apps in exclude-package or exclude-uid go online directly, from your real address.",
                  "exclude-package 或 exclude-uid 里的程序会直接联网，使用真实地址。"),
                T("Remove them unless they should never use the proxy.", "除非它们本来就不该走代理，否则移除。"))

    # -- IP rules without no-resolve: in a non-fake-ip setup every domain that reaches them is looked up locally first
    if str(dns.get("enhanced-mode") or "").lower() != "fake-ip":
        resolve = [r for r in rules if r.split(",")[0].strip().upper() in IP_RULES and "no-resolve" not in r.lower()]
        if resolve:
            add("ip-rule-resolve", MEDIUM, T(f"{len(resolve)} IP rule(s) resolve domains locally", f"有 {len(resolve)} 条 IP 规则会在本地解析域名"),
                T(f"{resolve[0]}: to test a domain against an IP rule, the core first looks the domain up with its "
                  "default resolver, so names you visit through the proxy are also asked locally.",
                  f"{resolve[0]}：为了拿域名去匹配 IP 规则，内核会先用默认解析器查询这个域名，于是你通过代理访问的域名也会在本地被查询。"),
                T("Add ,no-resolve to IP rules (GEOIP, IP-CIDR, IP-ASN), or use fake-ip.",
                  "给 IP 规则（GEOIP、IP-CIDR、IP-ASN）加上 ,no-resolve，或改用 fake-ip。"))

    # -- nameserver-policy that sends some domains to the system resolver
    sys_pol = [str(k) for k, v in _d(dns.get("nameserver-policy")).items()
               if any(str(x).lower().startswith(LOCAL_DNS) for x in _servers(v))
               and not re.search(r"(geosite:(cn|private)|\.lan$|\.local$|localhost)", str(k), re.I)]
    if sys_pol:
        add("dns-policy-system", MEDIUM, T("Some domains are looked up with the system DNS", "部分域名用系统 DNS 查询"),
            T(f"nameserver-policy sends {', '.join(sys_pol[:3])} to the system resolver, so your router or ISP sees those names.",
              f"nameserver-policy 把 {'、'.join(sys_pol[:3])} 交给系统解析器，路由器或运营商能看到这些域名。"),
            T("Use encrypted resolvers for them, or remove the entries.", "给它们改用加密解析器，或删除这些条目。"))

    # -- IPv6
    if c.get("ipv6"):
        add("ipv6-on", MEDIUM, T("IPv6 is on", "IPv6 已开启"),
            T("If your nodes don't carry IPv6, IPv6 sites and WebRTC can show a second address from your network card.",
              "如果节点不支持 IPv6，IPv6 网站和 WebRTC 可能显示网卡上的第二个地址。"),
            T("Set ipv6: false unless every node carries IPv6.", "除非每个节点都支持 IPv6，否则设置 ipv6: false。"))

    # -- control and sharing
    ctl = str(c.get("external-controller") or "")
    if ctl and not ctl.startswith(("127.", "localhost", "[::1]")) and not c.get("secret"):
        add("controller-open", HIGH, T("The control API is open to the network with no secret", "控制接口对网络开放且没有密钥"),
            T(f"Anyone who can reach {ctl} can read your nodes, switch them, or turn routing off.",
              f"任何能访问 {ctl} 的人都能读取、切换你的节点，或者关掉分流。"),
            T("Bind external-controller to 127.0.0.1, or set a secret.", "把 external-controller 绑定到 127.0.0.1，或设置 secret。"))
    if ctl and ctl.startswith(("127.", "localhost", "[::1]")) and not c.get("secret"):
        add("controller-no-secret", MEDIUM, T("The control API has no secret", "控制接口没有密钥"),
            T("Any program on this computer, and any web page through your browser (the core answers cross-site requests), "
              "can read your nodes, switch them or turn routing off.",
              "这台电脑上的任何程序，以及你浏览器里打开的任何网页（内核会响应跨站请求），都能读取、切换你的节点或关掉分流。"),
            T("Set a long random secret.", "设置一个足够长的随机 secret。"))
    elif ctl and c.get("secret") and len(str(c.get("secret"))) < 12:
        add("controller-weak-secret", LOW, T("The control API's secret is short", "控制接口的密钥太短"),
            T("A short secret can be guessed by a page or program that tries many.", "短密钥可能被反复尝试的网页或程序猜中。"),
            T("Use a random secret of at least 16 characters.", "使用至少 16 位的随机密钥。"))
    if c.get("allow-lan") and not _l(c.get("authentication")) and str(c.get("bind-address", "*")) in ("*", "0.0.0.0", "::"):
        add("lan-no-auth", MEDIUM, T("The shared proxy has no password", "共享的代理没有密码"),
            T("With allow-lan on every address and no authentication, anyone on the same Wi-Fi can send traffic through your nodes.",
              "allow-lan 监听所有地址且没有 authentication 时，同一 Wi-Fi 下的任何人都能用你的节点上网。"),
            T("Set authentication: [\"user:long-password\"], or allow-lan: false.", "设置 authentication: [\"用户:长密码\"]，或 allow-lan: false。"))
    dl = str(dns.get("listen") or "")
    if dns.get("enable") and dl.startswith(("0.0.0.0", ":", "[::]")):
        add("dns-listen-open", LOW, T("The core's DNS answers the whole network", "内核的 DNS 对整个网络开放"),
            T(f"dns.listen {dl} lets other devices use it, and can be abused to look things up through you.",
              f"dns.listen {dl} 允许其他设备使用它，也可能被利用来借你的网络查询。"),
            T("Listen on 127.0.0.1 only.", "只监听 127.0.0.1。"))
    if c.get("allow-lan"):
        add("allow-lan", LOW, T("Other devices on the network can use this proxy", "局域网内的其他设备可以使用这个代理"),
            T("allow-lan opens the proxy ports to the local network.", "allow-lan 会把代理端口开放给局域网。"),
            T("Set allow-lan: false unless you share the proxy on purpose.", "除非有意共享，否则设置 allow-lan: false。"))
    if "routing-mark" not in c and any(r.upper().endswith(",DIRECT") or ",DIRECT," in r.upper() for r in rules):
        add("no-routing-mark", INFO, T("No routing-mark", "没有 routing-mark"),
            T("On Linux, Airtight's kill switch recognises the core's own direct connections by this mark; without it, "
              "direct sites stop working while the kill switch is on.",
              "在 Linux 上，Airtight 的 kill switch 靠这个标记识别内核自己的直连；没有它，开启 kill switch 时直连网站会打不开。"),
            T("Add routing-mark: 6666 if you use the kill switch on Linux.", "如果在 Linux 上使用 kill switch，加上 routing-mark: 6666。"))
    return out


# ------------------------------------------------------------------ Shadowrocket
def parse_conf(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    cur = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            cur = m.group(1).strip().lower()
            sections.setdefault(cur, [])
        else:
            sections.setdefault(cur, []).append(line)
    return sections


def audit_shadowrocket(text: str, home: str | None = None) -> list[dict]:
    out: list[dict] = []
    add = lambda *a: out.append(finding(*a))  # noqa: E731
    s = parse_conf(text)
    general = {}
    for line in s.get("general", []):
        if "=" in line:
            k, v = line.split("=", 1)
            general[k.strip().lower()] = v.strip()
    rules = s.get("rule", [])

    if general.get("udp-policy-not-supported-behaviour", "").upper() != "REJECT":
        add("sr-udp", HIGH, T("UDP falls back to direct when a node can't carry it",
                              "节点不支持 UDP 时，UDP 会改为直连"),
            T("Without udp-policy-not-supported-behaviour = REJECT, WebRTC, QUIC and calls leave from your real address "
              "whenever the chosen node has no UDP.",
              "没有 udp-policy-not-supported-behaviour = REJECT 时，只要所选节点不支持 UDP，WebRTC、QUIC 和通话就会从你的真实地址出去。"),
            T("Add udp-policy-not-supported-behaviour = REJECT under [General].",
              "在 [General] 中加入 udp-policy-not-supported-behaviour = REJECT。"))
    if general.get("ipv6", "").lower() == "true":
        add("sr-ipv6", MEDIUM, T("IPv6 is on", "IPv6 已开启"),
            T("If your nodes don't carry IPv6, IPv6 sites and WebRTC can show your phone's own IPv6 address.",
              "如果节点不支持 IPv6，IPv6 网站和 WebRTC 可能显示手机自己的 IPv6 地址。"),
            T("Set ipv6 = false.", "设置 ipv6 = false。"))
    dns = [x.strip() for x in general.get("dns-server", "").split(",") if x.strip()]
    if not dns or any(x.lower() == "system" for x in dns):
        add("sr-dns-system", MEDIUM, T("DNS uses the system resolver", "DNS 使用系统解析器"),
            T("Lookups go to the Wi-Fi router or the carrier, which see every name.", "查询会发给 Wi-Fi 路由器或运营商，它们能看到每个域名。"),
            T("Set dns-server to encrypted resolvers, for example https://1.1.1.1/dns-query.",
              "把 dns-server 设为加密解析器，例如 https://1.1.1.1/dns-query。"))
    cn = [x for x in dns if _is_cn(x)]
    if cn:
        add("sr-dns-cn", HIGH if (home or "").upper() == "CN" else MEDIUM,
            T("The default DNS is in mainland China", "默认 DNS 位于中国大陆"),
            T(f"{', '.join(cn)} see every name you look up, and sites that locate visitors by resolver see China.",
              f"{', '.join(cn)} 能看到你查询的每个域名，按解析器判断位置的网站会看到中国。"),
            T("Use overseas encrypted resolvers in dns-server.", "dns-server 改用海外加密解析器。"))
    plain = [x for x in dns if PLAIN_DNS.match(x) and x.lower() != "system"]
    if plain:
        add("sr-dns-plain", MEDIUM, T("Unencrypted DNS servers", "未加密的 DNS 服务器"),
            T(f"{', '.join(plain)} are plain DNS: anyone on the path can read the names.", f"{', '.join(plain)} 是明文 DNS：链路上的任何人都能读到域名。"),
            T("Use https:// resolvers.", "改用 https:// 解析器。"))
    final = next((r for r in reversed(rules) if r.upper().startswith("FINAL,")), None)
    if final and final.split(",")[1].strip().upper() == "DIRECT":
        add("sr-final-direct", HIGH, T("Everything unmatched goes DIRECT", "所有未命中的流量都直连"),
            T(f"The last rule is {final}.", f"最后一条规则是 {final}。"),
            T("End the rules with FINAL,PROXY or your proxy group.", "规则最后改成 FINAL,PROXY 或你的代理组。"))
    if rules and not any(re.match(r"DST-PORT,853,REJECT", r, re.I) for r in rules):
        add("sr-dot", LOW, T("DoT (port 853) is not blocked", "没有封锁 DoT（853 端口）"),
            T("Apps can use their own encrypted DNS, outside your DNS settings.", "程序可以使用自己的加密 DNS，绕过你的 DNS 设置。"),
            T("Add DST-PORT,853,REJECT at the top of [Rule].", "在 [Rule] 顶部加入 DST-PORT,853,REJECT。"))
    if general.get("bypass-system", "").lower() == "true":
        add("sr-bypass-system", MEDIUM, T("System traffic bypasses the tunnel", "系统流量绕过隧道"),
            T("bypass-system = true lets iOS's own services go online directly, from your real address.",
              "bypass-system = true 会让 iOS 自身的服务直接联网，使用你的真实地址。"),
            T("Set bypass-system = false.", "设置 bypass-system = false。"))
    fb = [x.strip() for x in general.get("fallback-dns-server", "").split(",") if x.strip()]
    if dns and (not fb or any(x.lower() == "system" for x in fb)):
        add("sr-fallback-system", MEDIUM, T("The fallback DNS is the system's", "备用 DNS 是系统 DNS"),
            T("An empty or system fallback-dns-server sends lookups to the Wi-Fi router or carrier whenever the main resolvers are slow.",
              "fallback-dns-server 为空或为 system 时，只要主解析器变慢，查询就会发给 Wi-Fi 路由器或运营商。"),
            T("Set fallback-dns-server to encrypted resolvers.", "把 fallback-dns-server 设为加密解析器。"))
    if general.get("dns-direct-system", "").lower() == "true":
        add("sr-dns-direct-system", MEDIUM, T("Direct domains are looked up with the system DNS", "直连域名用系统 DNS 查询"),
            T("dns-direct-system = true asks the router or carrier for every DIRECT domain.",
              "dns-direct-system = true 会把所有直连域名交给路由器或运营商查询。"),
            T("Set dns-direct-system = false.", "设置 dns-direct-system = false。"))
    wide = [x.strip() for x in general.get("tun-excluded-routes", "").split(",") if _public_net(x)]
    if wide:
        add("sr-tun-exclude-public", MEDIUM, T("Public address ranges bypass the tunnel", "公网地址段绕过隧道"),
            T(f"tun-excluded-routes has {', '.join(wide[:3])}: traffic to them leaves directly.",
              f"tun-excluded-routes 里有 {'、'.join(wide[:3])}：发往这些地址的流量直接出去。"),
            T("Keep tun-excluded-routes to private ranges.", "tun-excluded-routes 只保留私有地址段。"))
    skip = [x.strip() for x in general.get("skip-proxy", "").split(",") if x.strip()]
    skip_bad = [x for x in skip if _public_net(x) or (x.startswith("*") and not re.search(r"\.(local|lan)$", x, re.I))]
    if skip_bad:
        add("sr-skip-proxy-wide", LOW, T("skip-proxy sends public sites around the proxy", "skip-proxy 让公网网站绕过代理"),
            T(f"{', '.join(skip_bad[:3])} in skip-proxy go direct for apps that use the system proxy.",
              f"skip-proxy 里的 {'、'.join(skip_bad[:3])} 会让使用系统代理的程序直连。"),
            T("Keep skip-proxy to private ranges and *.local; use DIRECT rules for sites.",
              "skip-proxy 只保留私有地址和 *.local；需要直连的网站用 DIRECT 规则。"))
    http_sets = [r for r in rules if re.match(r"^RULE-SET\s*,\s*http://", r, re.I)]
    if http_sets:
        add("sr-ruleset-http", HIGH, T("A rule set downloads over plain http", "规则集用明文 http 下载"),
            T("Anyone on the path can rewrite it in transit and add DIRECT rules for chosen sites.",
              "链路上的任何人都能在传输中改写它，给指定网站加上 DIRECT 规则。"),
            T("Use the https:// address of the same rule set.", "改用同一规则集的 https:// 地址。"))
    insecure = [ln.split("=")[0].strip() for ln in s.get("proxy", [])
                if re.search(r"(skip-cert-verify|allowinsecure|allow-insecure)\s*=\s*(true|1)", ln, re.I)]
    if insecure:
        add("sr-skip-cert-verify", HIGH, T(f"{len(insecure)} node(s) don't check the certificate", f"有 {len(insecure)} 个节点不校验证书"),
            T("A hostile network can pose as these nodes and read what the tunnel carries.",
              "恶意网络可以冒充这些节点，读取隧道里的内容。"),
            T("Remove skip-cert-verify / allowInsecure from them.", "去掉这些节点的 skip-cert-verify / allowInsecure。"))
    add("sr-on-demand", INFO, T("iOS has no kill switch", "iOS 没有 kill switch"),
        T("If Shadowrocket stops, the phone goes online directly. On Demand reconnects it quickly.",
          "Shadowrocket 停止时手机会直接联网。「按需求连接」可以让它尽快重连。"),
        T("Settings → Tunnel → On Demand: on.", "设置 → 隧道 → 按需求连接：开启。"))
    return out


# ------------------------------------------------------------------ entry points
def detect(text: str) -> str:
    return "shadowrocket" if re.search(r"^\s*\[(General|Rule|Proxy Group)\]\s*$", text, re.M | re.I) else "mihomo"


def score(findings: list[dict]) -> dict:
    n = max(0, 100 - sum(WEIGHT[f["level"]] for f in findings))
    worst = next((lv for lv in (HIGH, MEDIUM, LOW) if any(f["level"] == lv for f in findings)), None)
    grade = "A" if n >= 90 and worst not in (HIGH, MEDIUM) else "B" if n >= 75 and worst != HIGH else \
        "C" if n >= 60 and worst != HIGH else "D" if n >= 40 else "F"
    return {"score": n, "grade": grade, "worst": worst}


def audit(text: str | dict, home: str | None = None, kind: str | None = None) -> dict:
    """text: the config file's text, or an already parsed mihomo config (a dict)."""
    if isinstance(text, dict):
        kind, findings = "mihomo", audit_mihomo(text, home)
    else:
        kind = kind or detect(text)
        if kind == "shadowrocket":
            findings = audit_shadowrocket(text, home)
        else:
            findings = audit_mihomo(_load_yaml(text), home)
    order = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3}
    findings.sort(key=lambda f: order[f["level"]])
    return {"kind": kind, "findings": findings, **score(findings)}


# ------------------------------------------------------------------ one-click fixes
SAFE_DOH = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
CN_DOH = ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]


def _proxy_target(c: dict) -> str | None:
    """The group (or node) that unmatched traffic should go to: the first select group that isn't DIRECT."""
    for g in _l(c.get("proxy-groups")):
        if isinstance(g, dict) and str(g.get("type", "")).lower() == "select" and str(g.get("name", "")).upper() != "DIRECT":
            return str(g.get("name"))
    for g in _l(c.get("proxy-groups")):
        if isinstance(g, dict) and g.get("name"):
            return str(g.get("name"))
    p = next((p for p in _l(c.get("proxies")) if isinstance(p, dict) and p.get("name")), None)
    return str(p["name"]) if p else None


def fix_mihomo(c: dict, home: str | None = None) -> dict:
    """Fix what can be fixed without guessing the user's intent. Returns {"config", "fixed", "manual"}:
    the fixed config, the finding ids it cleared, and the ids that still need a person."""
    import copy
    import secrets
    c = copy.deepcopy(c)
    before = {f["id"] for f in audit_mihomo(c, home)}
    tun = c["tun"] = _d(c.get("tun"))
    dns = c["dns"] = _d(c.get("dns"))
    if "tun-off" in before:
        tun["enable"] = True
        tun.setdefault("stack", "mixed")
    if before & {"tun-off", "tun-no-route"}:
        tun["auto-route"] = True
        tun.setdefault("auto-detect-interface", True)
    if before & {"tun-off", "tun-loose"}:
        tun["strict-route"] = True
    if before & {"tun-off", "dns-not-hijacked"}:
        tun["dns-hijack"] = ["any:53", "tcp://any:53"]
    if "tun-exclude-public" in before:
        for k in ("route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address"):
            if k in tun:
                tun[k] = [x for x in _l(tun[k]) if not _public_net(str(x))]
    if "dns-off" in before:
        dns["enable"] = True
    if before & {"dns-off", "dns-not-fakeip"}:
        dns["enhanced-mode"] = "fake-ip"
        dns.setdefault("fake-ip-range", "198.18.0.1/16")
    if before & {"dns-off", "dns-system", "dns-plain-direct", "dns-cn-default"}:
        ns = _servers(dns.get("nameserver"))
        cn = [s for s in ns if _is_cn(s)]
        dns["nameserver"] = SAFE_DOH[:]
        if cn:  # keep Chinese resolvers for Chinese domains, encrypted
            pol = dns["nameserver-policy"] = _d(dns.get("nameserver-policy"))
            pol.setdefault("geosite:cn", CN_DOH[:])
    if before & {"dns-off", "dns-plain-direct", "dns-direct", "dns-system"}:
        dns["respect-rules"] = True
    if dns.get("respect-rules") or "node-domain" in before:
        psn = _servers(dns.get("proxy-server-nameserver"))
        if not psn or not all(re.match(r"^(https|tls|quic)://", x.strip(), re.I) for x in psn):
            dns["proxy-server-nameserver"] = CN_DOH[:] if (home or "").upper() == "CN" else SAFE_DOH[:]
    if "dns-fallback" in before:
        dns.pop("fallback", None)
        dns.pop("fallback-filter", None)
    if "dns-policy-system" in before:
        pol = _d(dns.get("nameserver-policy"))
        for k, v in list(pol.items()):
            if any(str(x).lower().startswith(LOCAL_DNS) for x in _servers(v)):
                pol[k] = SAFE_DOH[:]
    if "dns-listen-open" in before:
        port = str(dns.get("listen")).rsplit(":", 1)[-1]
        dns["listen"] = f"127.0.0.1:{port if port.isdigit() else 1053}"

    rules = c["rules"] = [str(r) for r in _l(c.get("rules"))]
    if "ip-rule-resolve" in before:
        rules[:] = [r + ",no-resolve" if r.split(",")[0].strip().upper() in IP_RULES and "no-resolve" not in r.lower() else r
                    for r in rules]
    if "dot-open" in before:
        rules.insert(0, "DST-PORT,853,REJECT")
    target = _proxy_target(c)
    if target and before & {"no-match", "match-direct"}:
        rules[:] = [r for r in rules if not r.upper().startswith("MATCH,")] + [f"MATCH,{target}"]
    if not rules:
        c.pop("rules")
    for g in _l(c.get("proxy-groups")):
        if not isinstance(g, dict):
            continue
        if str(g.get("type", "")).lower() in ("url-test", "fallback", "load-balance") and "DIRECT" in _l(g.get("proxies")):
            g["proxies"] = [p for p in g["proxies"] if p != "DIRECT"]
            if not g["proxies"] and not (g.get("use") or g.get("include-all") or g.get("include-all-proxies")):
                g["proxies"] = ["REJECT"]
        if g.get("include-all") or g.get("include-all-proxies") or g.get("use") or g.get("filter"):
            g["empty-fallback"] = "REJECT"
    for p in _l(c.get("proxies")):
        if isinstance(p, dict):
            for k in ("skip-cert-verify", "allow-insecure"):
                if p.get(k) is True:
                    p[k] = False
    for pv in _d(c.get("proxy-providers")).values():
        ov = _d(_d(pv).get("override"))
        if ov.get("skip-cert-verify") is True:
            ov["skip-cert-verify"] = False
    # plain-http downloads: ask for the same file over https (if the host has no https, the download fails closed)
    up = lambda u: re.sub(r"(?i)^http://", "https://", u) if isinstance(u, str) else u  # noqa: E731
    for key in ("proxy-providers", "rule-providers"):
        for pv in _d(c.get(key)).values():
            if isinstance(pv, dict) and "url" in pv:
                pv["url"] = up(pv["url"])
    if isinstance(c.get("geox-url"), dict):
        c["geox-url"] = {k: up(v) for k, v in c["geox-url"].items()}
    if "external-ui-url" in c:
        c["external-ui-url"] = up(c["external-ui-url"])
    if "mode-direct" in before:
        c["mode"] = "rule"
    if "ipv6-on" in before:
        c["ipv6"] = False
    if before & {"allow-lan", "lan-no-auth"}:
        c["allow-lan"] = False
    ctl = str(c.get("external-controller") or "")
    if "controller-open" in before:
        c["external-controller"] = "127.0.0.1:" + (ctl.rsplit(":", 1)[-1] if ctl.rsplit(":", 1)[-1].isdigit() else "9090")
    if before & {"controller-open", "controller-no-secret", "controller-weak-secret"}:
        c["secret"] = secrets.token_urlsafe(24)
    if "no-routing-mark" in before:
        c["routing-mark"] = 6666
    after = {f["id"] for f in audit_mihomo(c, home)}
    return {"config": c, "fixed": sorted(before - after), "manual": sorted(after & before),
            "new": sorted(after - before)}


def fix_shadowrocket(text: str, home: str | None = None) -> dict:
    """The same for a Shadowrocket .conf: edits [General] and [Rule] in place and keeps everything else as written."""
    before = {f["id"] for f in audit_shadowrocket(text, home)}
    want = {}
    if "sr-udp" in before:
        want["udp-policy-not-supported-behaviour"] = "REJECT"
    if "sr-ipv6" in before:
        want["ipv6"] = "false"
    if before & {"sr-dns-system", "sr-dns-cn", "sr-dns-plain"}:
        want["dns-server"] = ",".join(SAFE_DOH)
    if "sr-fallback-system" in before:
        want["fallback-dns-server"] = "https://1.0.0.1/dns-query,https://8.8.4.4/dns-query"
    if "sr-bypass-system" in before:
        want["bypass-system"] = "false"
    if "sr-dns-direct-system" in before:
        want["dns-direct-system"] = "false"
    lines = text.splitlines()
    out, cur, seen, rule_start = [], "", set(), None
    for ln in lines:
        m = re.match(r"^\s*\[(.+)\]\s*$", ln)
        if m:
            if cur == "general":
                out += [f"{k} = {v}" for k, v in want.items() if k not in seen]
            cur = m.group(1).strip().lower()
            out.append(ln)
            if cur == "rule":
                rule_start = len(out)
            continue
        if cur == "general" and "=" in ln and not ln.lstrip().startswith(("#", ";", "//")):
            k, v = ln.split("=", 1)
            k = k.strip().lower()
            if k in want:
                seen.add(k)
                ln = f"{k} = {want[k]}"
            elif k in ("tun-excluded-routes", "skip-proxy") and before & {"sr-tun-exclude-public", "sr-skip-proxy-wide"}:
                keep = [x.strip() for x in v.split(",") if x.strip() and not _public_net(x)
                        and not (k == "skip-proxy" and x.strip().startswith("*") and not re.search(r"\.(local|lan)$", x.strip(), re.I))]
                ln = f"{k} = {','.join(keep)}"
        if cur == "rule":
            if re.match(r"^\s*FINAL\s*,\s*DIRECT", ln, re.I) and "sr-final-direct" in before:
                ln = re.sub(r"(?i)^(\s*FINAL\s*,\s*)DIRECT", r"\1PROXY", ln)
            if re.match(r"^\s*RULE-SET\s*,\s*http://", ln, re.I):
                ln = re.sub(r"(?i)http://", "https://", ln, count=1)
        if cur == "proxy":
            ln = re.sub(r"(?i)(skip-cert-verify|allowinsecure|allow-insecure)\s*=\s*(true|1)", r"\1=false", ln)
        out.append(ln)
    if cur == "general":
        out += [f"{k} = {v}" for k, v in want.items() if k not in seen]
    if "sr-dot" in before and rule_start is not None:
        out.insert(rule_start, "DST-PORT,853,REJECT")
    if "general" not in parse_conf(text) and want:
        out = ["[General]"] + [f"{k} = {v}" for k, v in want.items()] + out
    fixed_text = "\n".join(out) + "\n"
    after = {f["id"] for f in audit_shadowrocket(fixed_text, home)}
    return {"config": fixed_text, "fixed": sorted(before - after), "manual": sorted(after & before),
            "new": sorted(after - before)}


def fix(text: str | dict, home: str | None = None, kind: str | None = None) -> dict:
    """One-click fix: the config with every fix that needs no guessing applied, and what is left for a person."""
    if isinstance(text, dict):
        return {"kind": "mihomo", **fix_mihomo(text, home)}
    kind = kind or detect(text)
    if kind == "shadowrocket":
        return {"kind": kind, **fix_shadowrocket(text, home)}
    return {"kind": "mihomo", **fix_mihomo(_load_yaml(text), home)}


def _load_yaml(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit(T("Reading YAML needs PyYAML: pip install pyyaml (or pass the config as JSON)",
                               "读取 YAML 需要 PyYAML：pip install pyyaml（或把配置转成 JSON）"))
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SystemExit(T("This doesn't look like a mihomo / Clash config.", "这看起来不是 mihomo / Clash 配置。"))
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=T("Audit a mihomo / Clash config or a Shadowrocket .conf for leaks",
                                               "体检 mihomo / Clash 配置或 Shadowrocket .conf 的泄漏风险"))
    ap.add_argument("file")
    ap.add_argument("--home", help=T("your country code, e.g. CN or US", "你所在国家的代码，如 CN、US"))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fix", metavar="OUT", help=T("write a fixed copy of the config to OUT", "把修复后的配置写到 OUT"))
    a = ap.parse_args()
    with open(a.file, encoding="utf-8-sig") as f:
        text = f.read()
    if a.fix:
        fx = fix(text, a.home)
        body = fx["config"]
        if fx["kind"] == "mihomo":
            try:
                import yaml  # type: ignore
                body = yaml.safe_dump(body, allow_unicode=True, sort_keys=False)
            except ImportError:
                body = json.dumps(body, ensure_ascii=False, indent=2)
        with open(a.fix, "w", encoding="utf-8") as f:
            f.write(body)
        print(T(f"Wrote {a.fix}: fixed {len(fx['fixed'])}, left for you {len(fx['manual'])} {fx['manual']}",
                f"已写入 {a.fix}：修好 {len(fx['fixed'])} 项，需要你处理 {len(fx['manual'])} 项 {fx['manual']}"))
        if fx["kind"] == "mihomo":
            print(T("Comments in the original YAML are not kept. A new controller secret, if any, is in the file.",
                    "原 YAML 里的注释不会保留。如果生成了新的控制接口密钥，就写在文件里。"))
        text = body
    r = audit(text, a.home)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        label = {HIGH: T("HIGH", "高"), MEDIUM: T("MED ", "中"), LOW: T("LOW ", "低"), INFO: T("INFO", "提示")}
        color = {HIGH: "31", MEDIUM: "33", LOW: "36", INFO: "90"}
        tty = sys.stdout.isatty()
        print(T(f"{a.file}: {r['kind']} config, grade {r['grade']} ({r['score']}/100)",
                f"{a.file}：{r['kind']} 配置，评级 {r['grade']}（{r['score']}/100）"))
        for f in r["findings"]:
            tag = f"[{label[f['level']]}]"
            print(f"\n{chr(27)}[{color[f['level']]}m{tag}{chr(27)}[0m " if tty else f"\n{tag} ", end="")
            print(f["title"])
            print("  " + f["detail"])
            print("  → " + f["fix"])
        if not [f for f in r["findings"] if f["level"] != INFO]:
            print(T("\nNo leak risks found.", "\n没有发现泄漏风险。"))
    return 2 if r["worst"] == HIGH else 1 if r["worst"] == MEDIUM else 0


if __name__ == "__main__":
    sys.exit(main())
