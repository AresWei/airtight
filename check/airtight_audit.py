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
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    out = []
    for x in v:
        out += _servers(x) if isinstance(x, list) else [str(x)]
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


def audit_mihomo(c: dict, home: str | None = None) -> list[dict]:
    out: list[dict] = []
    add = lambda *a: out.append(finding(*a))  # noqa: E731
    dns = c.get("dns") or {}
    tun = c.get("tun") or {}
    rules = [str(r) for r in (c.get("rules") or [])]
    groups = c.get("proxy-groups") or []
    proxies = c.get("proxies") or []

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
        hijack = [str(h).lower() for h in (tun.get("dns-hijack") or [])]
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

    # -- proxy groups
    for g in groups:
        name, gtype = g.get("name", "?"), str(g.get("type", "")).lower()
        members = [str(p) for p in (g.get("proxies") or [])]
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
    def _is_ip(h: str) -> bool:
        try:
            ipaddress.ip_address(h.strip("[]"))
            return True
        except ValueError:
            return False

    named = [str(p.get("name")) for p in proxies
             if isinstance(p, dict) and p.get("server") and not _is_ip(str(p.get("server")))]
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
    landings = [p for p in proxies if isinstance(p, dict) and p.get("dialer-proxy")]
    rejects_udp = any("NETWORK,UDP" in r.upper() and r.upper().endswith(",REJECT") for r in rules)
    for p in landings:
        if str(p.get("type", "")).lower() in ("socks5", "http") and not p.get("udp") and not rejects_udp:
            add("landing-udp", MEDIUM, T(f"UDP can skip the landing “{p.get('name')}”", f"UDP 可能绕过落地「{p.get('name')}」"),
                T("socks5 and http landings usually don't carry UDP, so QUIC, WebRTC and calls leave from the front node "
                  "and sites see two different addresses.",
                  "socks5 和 http 落地通常不转发 UDP，于是 QUIC、WebRTC 和通话从前置节点出去，网站会看到两个不同的地址。"),
                T("Add AND,((NETWORK,UDP),(<that service's rule>)),REJECT before its rules, or set udp: true if the landing carries UDP.",
                  "在该服务的规则前加上 AND,((NETWORK,UDP),(<该服务的规则>)),REJECT；如果落地支持 UDP，就设置 udp: true。"))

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
    a = ap.parse_args()
    with open(a.file, encoding="utf-8-sig") as f:
        r = audit(f.read(), a.home)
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
