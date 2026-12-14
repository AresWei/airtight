#!/usr/bin/env python3
"""
Build the Airtight doc diagrams (SVG, one English and one Chinese set) into docs/images/{en,zh}/.

    python3 tools/make_diagrams.py

All text comes from the L dict below, so both languages share one layout. Standard library only.
"""
from __future__ import annotations

import html
import re
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"

# -- Visual system: the same "pressure chamber" palette as the checker page --
CHAMBER = "#EDF1F4"
PLATE = "#F9FBFC"
CARD = "#FFFFFF"
INK = "#13283B"
MUTED = "#586B7B"
SEAM = "#D5DEE5"
SEALED = "#0E7668"
LEAK = "#BF3926"
AMBER = "#B7791F"
AMBER_TEXT = "#8A5A12"   # amber dark enough for small text on a light tint
FONT = ("Inter, -apple-system, 'Segoe UI', 'Helvetica Neue', Arial, 'PingFang SC', "
        "'Hiragino Sans GB', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif")
MONO = "'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, Consolas, monospace"

L = {
    "en": {
        # how it works
        "hw_title": "What Airtight adds",
        "hw_left": "Proxy running",
        "hw_right": "Proxy crashed or killed",
        "apps": "Your apps", "tun": "TUN", "core": "mihomo core",
        "first_hop": "First-hop node", "internet": "Internet",
        "nic": "Network card", "fw": "Airtight firewall",
        "fw_rule": "Only LAN and first-hop nodes may leave",
        "fw_rule_wrap": "Only LAN and first-hop\nnodes may leave",   # beside the first-hop box
        "tun_gone": "TUN is gone",
        "blocked": "Blocked",
        "hw_ok": "Traffic exits through the proxy",
        "hw_bad": "Without Airtight: silent fallback to your real IP",
        "hw_good": "With Airtight: no traffic leaves",
        # topologies
        "tp_title": "Pick a topology",
        "you": "You", "site": "Website",
        "airport": "Provider node", "landing": "Landing", "relay": "Own relay",
        "mid": "Middle hop", "resi": "Residential IP",
        "us_res": "US residential", "sg_vps": "SG VPS",
        "t_direct": "Direct", "t_chain": "Chain", "t_relay": "Relay",
        "t_multi": "Multi-landing", "t_double": "Double chain",
        "x_airport": "Exit: provider IP, may change",
        "x_landing": "Exit: landing IP, never changes",
        "x_resi": "Exit: residential IP",
        "x_multi": "Exit: one fixed IP per service",
        "svc_ai": "AI", "svc_pay": "Payments", "svc_rest": "Everything else",
        # udp pitfall
        "ud_title": "The UDP trap in chain proxies",
        "ud_before": "Common setup",
        "ud_after": "Airtight",
        "tcp": "TCP", "udp": "UDP (QUIC, WebRTC, calls)",
        "ud_bad": "The site sees two different IPs",
        "ud_good": "One exit, or UDP refused",
        "ud_blocked": "UDP refused",
        # regions
        "rg_title": "Where you are, and what websites see",
        "rg_rows": [
            ("In China (default)", "You · in China", "Proxy node", "Chinese sites", "Other sites", "direct",
             "Chinese sites direct, rest proxied", AMBER,
             'home = "CN" · Chinese domains use Chinese DoH, the rest overseas DoH via the proxy'),
            ("Full tunnel", "You · in China", "Proxy · US", "Chinese sites", "Other sites", "proxy",
             "Every site sees a US IP", SEALED,
             'home = "CN", direct = "none" · every query, Chinese domains included, goes through the proxy'),
            ("In the US", "You · in the US", "Proxy · Japan", "US sites", "Other sites", "direct",
             "US sites direct, others see Japan", AMBER,
             'home = "US", exit = "JP" · US sites by .us/.gov/.edu and GeoIP; node domains via Cloudflare / Quad9'),
        ],
        "rg_legend_proxy": "Through the proxy", "rg_legend_direct": "Direct: the proxy core's own connection, which the kill switch lets through",
        # kill switch: rules
        "kr_title": "What the kill switch lets out",
        "kr_sub": "Rules sit on the physical network cards. Traffic inside the TUN is handled by the proxy core.",
        "kr_traffic": "Outbound traffic", "kr_result": "Result",
        "kr_os": ["Linux · nftables", "macOS · pf", "Windows · Defender Firewall"],
        "kr_where": ["table inet airtight", "anchor com.apple/250.Airtight", "rule group Airtight"],
        "kr_rows": [
            ("Loopback and the TUN adapter", "allow", ["oifname lo / TUN", "pass on utun", "rules only on physical cards"]),
            ("Replies to inbound connections", "allow", ["ct direction reply", "pass in keep state", "stateful by default"]),
            ("The proxy core's own connections", "allow", ["meta mark 6666", "user root", "core as SYSTEM (LocalUser)"]),
            ("LAN devices: printer, NAS, casting", "allow", ["@lan4 / @lan6", "<airtight_lan>", "outside the block ranges"]),
            ("DNS to LAN addresses (53, 853)", "block", ["drop before LAN accept", "block … port {53 853}", "Block LAN DNS (TCP/UDP)"]),
            ("First-hop proxy nodes", "allow", ["@nodes4 / @nodes6", "<airtight_nodes>", "outside the block ranges"]),
            ("Bootstrap DNS servers", "allow", ["tcp 53/443, udp 53", "tcp/udp 53, 443", "outside the block ranges"]),
            ("Other SYSTEM services you name", "block", ["—", "—", "-BlockServices NAME"]),
            ("Landing nodes, even from the core", "block", ["drop @land4 first", "block to <airtight_land>", "Block direct to landing"]),
            ("Everything else, incl. IPv6 and DoT", "block", ["policy drop + log", "block drop out log", "block ranges, 2000::/3, 853"]),
        ],
        "kr_allow": "Allowed", "kr_block": "Blocked",
        "kr_flags": "Flags: --no-lan / -NoLan blocks LAN · --allow-lan-dns / -AllowLanDns allows LAN DNS · --no-core-direct / -NoCoreDirect blocks the core",
        # kill switch: commands
        "kf_title": "Kill switch commands",
        "kf_setup": "Set up once", "kf_daily": "Day to day",
        "kf_steps": [
            ("detect", "Detect", "Find the running core,\nits config and the TUN"),
            ("doctor", "Doctor", "List leak paths on this\nmachine and how to fix them"),
            ("up --config auto", "Up -Config auto", "Allow LAN and first-hop\nnodes, block the rest"),
            ("install", "(rules persist)", "Keep protection\nfrom boot"),
        ],
        "kf_daily_items": [
            ("status", "Status", "Is it on? Which rules?"),
            ("refresh", "Refresh", "Provider changed node IPs"),
            ("pause 120", "Pause -Seconds 120", "Hotel Wi-Fi sign-in page"),
            ("down", "Down", "Turn off, back to normal"),
        ],
        "kf_unix": "Linux / macOS", "kf_win": "Windows",
        "kf_note": "Bold: Linux / macOS, run as  sudo ./killswitch/<os>/airtight.sh <command>\nGrey: Windows, run in an admin PowerShell as  .\\killswitch\\windows\\airtight.ps1 <Command>",
    },
    "zh": {
        "hw_title": "Airtight 补上的是哪一环",
        "hw_left": "代理正常运行",
        "hw_right": "代理崩溃或被杀",
        "apps": "你的应用", "tun": "TUN", "core": "mihomo 内核",
        "first_hop": "第一跳节点", "internet": "互联网",
        "nic": "物理网卡", "fw": "Airtight 防火墙",
        "fw_rule": "只允许局域网与第一跳节点出网",
        "fw_rule_wrap": "只允许局域网与第一跳节点出网",
        "tun_gone": "TUN 已消失",
        "blocked": "已拦截",
        "hw_ok": "流量经代理出网",
        "hw_bad": "没有 Airtight：静默回落，暴露真实 IP",
        "hw_good": "有 Airtight：一个包也出不去",
        "tp_title": "选择你的代理结构",
        "you": "你", "site": "网站",
        "airport": "机场节点", "landing": "落地", "relay": "自建中转",
        "mid": "中间跳", "resi": "住宅 IP",
        "us_res": "美国住宅", "sg_vps": "新加坡 VPS",
        "t_direct": "直连", "t_chain": "链式", "t_relay": "中转",
        "t_multi": "多落地", "t_double": "多层链",
        "x_airport": "出口：机场 IP，可能变化",
        "x_landing": "出口：落地 IP，始终不变",
        "x_resi": "出口：住宅 IP",
        "x_multi": "出口：每个服务各自固定",
        "svc_ai": "AI", "svc_pay": "支付", "svc_rest": "其余流量",
        "ud_title": "链式代理里的 UDP 陷阱",
        "ud_before": "常见配置",
        "ud_after": "Airtight",
        "tcp": "TCP", "udp": "UDP（QUIC、WebRTC、通话）",
        "ud_bad": "网站看到两个不同的 IP",
        "ud_good": "只有一个出口，或 UDP 被拒绝",
        "ud_blocked": "UDP 被拒绝",
        # regions
        "rg_title": "你在哪里，网站看到的是哪里",
        "rg_rows": [
            ("人在国内（默认）", "你 · 在国内", "代理节点", "国内网站", "其他网站", "direct",
             "国内网站直连，其他经代理", AMBER,
             'home = "CN" · 国内域名用国内 DoH，其余用海外 DoH 并经代理发出'),
            ("全局出境", "你 · 在国内", "代理 · 美国", "国内网站", "其他网站", "proxy",
             "所有网站都看到美国 IP", SEALED,
             'home = "CN", direct = "none" · 所有查询（包括国内域名）都经代理发出'),
            ("人在美国", "你 · 在美国", "代理 · 日本", "美国网站", "其他网站", "direct",
             "美国网站直连，其他看到日本", AMBER,
             'home = "US", exit = "JP" · 美国网站按 .us/.gov/.edu 与 GeoIP 识别；节点域名用 Cloudflare / Quad9 解析'),
        ],
        "rg_legend_proxy": "经代理", "rg_legend_direct": "直连：由代理内核自己发出，kill switch 会放行",
        # kill switch: rules
        "kr_title": "kill switch 放行什么、拦什么",
        "kr_sub": "规则只作用于物理网卡；TUN 里的流量交给代理内核处理。",
        "kr_traffic": "出站流量", "kr_result": "结果",
        "kr_os": ["Linux · nftables", "macOS · pf", "Windows · Defender 防火墙"],
        "kr_where": ["table inet airtight", "anchor com.apple/250.Airtight", "规则组 Airtight"],
        "kr_rows": [
            ("本机回环与 TUN 虚拟网卡", "allow", ["oifname lo / TUN", "pass on utun", "规则只加在物理网卡上"]),
            ("入站连接的回包", "allow", ["ct direction reply", "pass in keep state", "防火墙默认有状态"]),
            ("代理内核自己的连接（含直连）", "allow", ["meta mark 6666", "user root", "内核以 SYSTEM 运行（LocalUser）"]),
            ("局域网设备：打印机、NAS、投屏", "allow", ["@lan4 / @lan6", "<airtight_lan>", "不在阻止范围内"]),
            ("发往局域网的 DNS（53、853）", "block", ["先于局域网放行丢弃", "block … port {53 853}", "Block LAN DNS (TCP/UDP)"]),
            ("第一跳代理节点", "allow", ["@nodes4 / @nodes6", "<airtight_nodes>", "不在阻止范围内"]),
            ("引导用 DNS 服务器", "allow", ["tcp 53/443、udp 53", "tcp/udp 53、443", "不在阻止范围内"]),
            ("你指定的其他 SYSTEM 服务", "block", ["—", "—", "-BlockServices 服务名"]),
            ("链式代理的落地节点（内核也不行）", "block", ["先丢弃 @land4", "block to <airtight_land>", "Block direct to landing"]),
            ("其余一切，包括 IPv6 与 DoT", "block", ["policy drop + 日志", "block drop out log", "阻止范围、2000::/3、853"]),
        ],
        "kr_allow": "放行", "kr_block": "拦截",
        "kr_flags": "参数：--no-lan / -NoLan 拦截局域网 · --allow-lan-dns / -AllowLanDns 放行局域网 DNS · --no-core-direct / -NoCoreDirect 连内核也拦截",
        # kill switch: commands
        "kf_title": "kill switch 命令",
        "kf_setup": "首次设置", "kf_daily": "日常使用",
        "kf_steps": [
            ("detect", "Detect", "找到正在运行的内核、\n配置文件和 TUN"),
            ("doctor", "Doctor", "列出本机的泄漏途径\n和修复方法"),
            ("up --config auto", "Up -Config auto", "放行局域网和第一跳\n节点，其余全部拦截"),
            ("install", "（规则自动持久）", "开机即受保护"),
        ],
        "kf_daily_items": [
            ("status", "Status", "是否启用？有哪些规则？"),
            ("refresh", "Refresh", "机场更换了节点 IP"),
            ("pause 120", "Pause -Seconds 120", "酒店 Wi-Fi 登录页"),
            ("down", "Down", "关闭，恢复正常上网"),
        ],
        "kf_unix": "Linux / macOS", "kf_win": "Windows",
        "kf_note": "粗体：Linux / macOS，执行  sudo ./killswitch/<系统>/airtight.sh <命令>\n灰色：Windows，在管理员 PowerShell 中执行  .\\killswitch\\windows\\airtight.ps1 <命令>",
    },
}


# ---------------------------------------------------------------- drawing primitives
def tw(text: str, size: float) -> float:
    """Estimate text width: CJK characters are full width, the rest 0.56em."""
    w = 0.0
    for ch in text:
        w += size * (1.0 if unicodedata.east_asian_width(ch) in "WF" else 0.56)
    return w


class SVG:
    def __init__(self, w: int, h: int, title: str):
        self.w, self.h, self.parts = w, h, []
        self.title = title

    def add(self, s: str):
        self.parts.append(s)

    def text(self, x, y, s, size=15, weight=400, fill=INK, anchor="start", mono=False):
        lines = s.split("\n")
        ls = ' letter-spacing="-0.3"' if size >= 22 else ""   # titles, tightened like the README's pictures
        for i, line in enumerate(lines):
            self.add(f'<text x="{x}" y="{y + i * size * 1.35:.1f}" font-size="{size}" font-weight="{weight}" '
                     f'fill="{fill}" text-anchor="{anchor}" font-family="{MONO if mono else FONT}"{ls}>'
                     f'{html.escape(line)}</text>')

    def rect(self, x, y, w, h, fill=PLATE, stroke=SEAM, rx=12, sw=1.5, dash=None, lift=False):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        f = ' filter="url(#lift)"' if lift else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="{sw}"{d}{f}/>')

    def box(self, x, y, w, h, label, kind="plain", sub=None):
        fill, stroke, color = {
            "plain": (CARD, SEAM, INK), "you": (INK, INK, "#FFFFFF"),
            "ok": ("#F1F8F6", SEALED, INK), "bad": ("#FDF3F1", LEAK, INK),
            "ghost": (CHAMBER, SEAM, MUTED), "site": (CARD, SEAM, INK),
        }[kind]
        self.rect(x, y, w, h, fill, stroke, sw=1.75 if kind in ("ok", "bad") else 1.25,
                  dash="5 5" if kind == "ghost" else None, lift=kind != "ghost")
        cy = y + h / 2 + (5 if not sub else -2)
        self.text(x + w / 2, cy, label, 15, 600, color, "middle")
        if sub:
            self.text(x + w / 2, cy + 18, sub, 12, 400, MUTED if kind != "you" else "#C9D4DC", "middle")

    def arrow(self, x1, y1, x2, y2, color=INK, dash=None, width=1.75):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        mid = {INK: "a-ink", SEALED: "a-ok", LEAK: "a-bad", MUTED: "a-muted", AMBER: "a-amber"}[color]
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}"'
                 f'{d} marker-end="url(#{mid})"/>')

    def path(self, d, color=INK, dash=None, width=1.75, arrow=True):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        mid = {INK: "a-ink", SEALED: "a-ok", LEAK: "a-bad", MUTED: "a-muted", AMBER: "a-amber"}[color]
        me = f' marker-end="url(#{mid})"' if arrow else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{da}{me}/>')

    def pill(self, x, y, s, color, anchor="start", size=13):
        # a tinted chip with coloured text, like the labels in the README's pictures
        w = tw(s, size) + 24
        x0 = x - w / 2 if anchor == "middle" else (x - w if anchor == "end" else x)
        self.add(f'<rect x="{x0:.1f}" y="{y - 15}" width="{w:.1f}" height="25" rx="12.5" fill="{color}" '
                 f'fill-opacity="0.11" stroke="{color}" stroke-opacity="0.38" stroke-width="1"/>')
        self.text(x0 + w / 2, y + 2.5, s, size, 600, AMBER_TEXT if color == AMBER else color, "middle")
        return w

    def cross(self, cx, cy, r=13):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{LEAK}"/>')
        k = r * 0.42
        self.add(f'<path d="M{cx-k},{cy-k} L{cx+k},{cy+k} M{cx+k},{cy-k} L{cx-k},{cy+k}" '
                 f'stroke="#fff" stroke-width="2.6" stroke-linecap="round"/>')

    def check(self, cx, cy, r=13):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{SEALED}"/>')
        self.add(f'<path d="M{cx-r*.45},{cy} L{cx-r*.1},{cy+r*.35} L{cx+r*.5},{cy-r*.38}" fill="none" '
                 f'stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>')

    def render(self) -> str:
        # open chevrons, as in the README's pictures; a soft two-layer shadow lifts the cards off their panel
        markers = "".join(
            f'<marker id="{i}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" '
            f'orient="auto-start-reverse"><path d="M1.5,1 L8.5,5 L1.5,9" fill="none" stroke="{c}" stroke-width="1.9" '
            f'stroke-linecap="round" stroke-linejoin="round"/></marker>'
            for i, c in (("a-ink", INK), ("a-ok", SEALED), ("a-bad", LEAK), ("a-muted", MUTED), ("a-amber", AMBER)))
        markers += ('<filter id="lift" x="-10%" y="-20%" width="120%" height="160%">'
                    '<feDropShadow dx="0" dy="1" stdDeviation="1" flood-color="#13283B" flood-opacity="0.06"/>'
                    '<feDropShadow dx="0" dy="4" stdDeviation="6" flood-color="#13283B" flood-opacity="0.05"/></filter>'
                    '<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
                    f'<stop offset="0" stop-color="#F4F7F9"/><stop offset="1" stop-color="{CHAMBER}"/></linearGradient>')
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" '
                f'height="{self.h}" role="img" aria-label="{html.escape(self.title)}">'
                f'<title>{html.escape(self.title)}</title><defs>{markers}</defs>'
                f'<rect width="{self.w}" height="{self.h}" rx="18" fill="url(#bg)"/>'
                + "".join(self.parts) + "</svg>\n")


# ---------------------------------------------------------------- figure 1: how it works
def how_it_works(t) -> SVG:
    s = SVG(1000, 470, t["hw_title"])
    s.text(40, 52, t["hw_title"], 24, 700)
    for col, (x0, head) in enumerate(((40, t["hw_left"]), (520, t["hw_right"]))):
        s.rect(x0, 78, 440, 352, PLATE, SEAM, rx=16)
        s.text(x0 + 24, 112, head, 17, 700, SEALED if col == 0 else LEAK)
        # apps → TUN → core
        s.box(x0 + 24, 136, 120, 52, t["apps"], "you")
        if col == 0:
            s.arrow(x0 + 144, 162, x0 + 172, 162)
            s.box(x0 + 176, 136, 84, 52, t["tun"], "ok")
            s.arrow(x0 + 260, 162, x0 + 288, 162)
            s.box(x0 + 292, 136, 124, 52, t["core"], "ok")
            s.arrow(x0 + 354, 188, x0 + 354, 232, SEALED)
        else:
            s.box(x0 + 176, 136, 84, 52, t["tun"], "ghost")
            s.box(x0 + 292, 136, 124, 52, t["core"], "ghost")
            s.text(x0 + 218, 206, t["tun_gone"], 12, 600, MUTED, "middle")
            s.path(f"M{x0+84},188 L{x0+84},232", LEAK)
        # physical card + firewall
        s.rect(x0 + 24, 236, 392, 96, CHAMBER if col else "#EAF4F1", SEALED if col == 0 else LEAK, rx=12, sw=2)
        s.text(x0 + 40, 262, t["nic"], 14, 600, INK)
        s.text(x0 + 40, 284, t["fw"], 14, 700, SEALED if col == 0 else LEAK)
        s.text(x0 + 40, 306, t["fw_rule_wrap" if col == 0 else "fw_rule"], 12, 400, MUTED)
        if col == 0:
            s.box(x0 + 276, 254, 130, 60, t["first_hop"], "ok")
            s.arrow(x0 + 348, 314, x0 + 348, 362, SEALED)
            s.box(x0 + 292, 364, 112, 40, t["internet"], "site")
            s.check(x0 + 40, 382, 11)
            s.text(x0 + 60, 387, t["hw_ok"], 14, 600, SEALED)
        else:
            s.cross(x0 + 348, 284, 16)
            s.text(x0 + 348, 324, t["blocked"], 13, 700, LEAK, "middle")
            s.text(x0 + 24, 370, t["hw_bad"], 13, 600, LEAK)
            s.check(x0 + 35, 398, 11)
            s.text(x0 + 54, 403, t["hw_good"], 14, 700, SEALED)
    return s


# ---------------------------------------------------------------- figure 2: topologies
def topologies(t) -> SVG:
    W = 1100
    s = SVG(W, 676, t["tp_title"])
    s.text(40, 52, t["tp_title"], 24, 700)
    rows = [
        ("t_direct", ["airport"], "x_airport", AMBER),
        ("t_chain", ["airport", "landing"], "x_landing", SEALED),
        ("t_relay", ["relay", "landing"], "x_landing", SEALED),
        ("t_double", ["airport", "mid", "resi"], "x_resi", SEALED),
    ]
    HW, GAP, X0 = 116, 34, 190
    y = 84
    for key, hops, exit_key, color in rows:
        s.rect(40, y, W - 80, 76, PLATE, SEAM, rx=14)
        s.text(64, y + 44, t[key], 16, 700)
        x = X0
        s.box(x, y + 16, 64, 44, t["you"], "you")
        x += 64
        for i, h in enumerate(hops):
            s.arrow(x + 4, y + 38, x + GAP - 4, y + 38)
            x += GAP
            last = i == len(hops) - 1
            s.box(x, y + 16, HW, 44, t[h], "ok" if (last and color == SEALED) else "plain")
            x += HW
        s.arrow(x + 4, y + 38, x + GAP - 4, y + 38)
        x += GAP
        s.box(x, y + 16, 88, 44, t["site"], "site")
        s.pill(W - 64, y + 41, t[exit_key], color, "end", 12)
        y += 92
    # multi-landing: three branches, landing boxes aligned in one column
    s.rect(40, y, W - 80, 208, PLATE, SEAM, rx=14)
    s.text(64, y + 92, t["t_multi"], 16, 700)
    s.box(X0, y + 64, 64, 44, t["you"], "you")
    s.arrow(X0 + 68, y + 86, X0 + GAP + 60, y + 86)
    ax = X0 + 64 + GAP
    s.box(ax, y + 64, HW, 44, t["airport"], "plain")
    sx, lx = ax + HW + 70, ax + HW + 180
    for k, (svc, land) in enumerate((("svc_ai", "us_res"), ("svc_pay", "sg_vps"), ("svc_rest", None))):
        by = y + 22 + k * 50
        s.path(f"M{ax+HW},{y+86} C{ax+HW+36},{y+86} {ax+HW+30},{by+16} {sx-8},{by+16}", INK)
        s.text(sx, by + 21, t[svc], 13, 600, MUTED)
        if land:
            s.arrow(sx + tw(t[svc], 13) + 10, by + 17, lx - 6, by + 17, MUTED)
            s.box(lx, by, 140, 34, t[land], "ok")
            s.arrow(lx + 144, by + 17, lx + 144 + GAP - 8, by + 17)
            s.box(lx + 144 + GAP, by, 88, 34, t["site"], "site")
        else:
            s.arrow(lx, by + 17, lx + 144 + GAP - 4, by + 17, MUTED, dash="4 4")
            s.box(lx + 144 + GAP, by, 88, 34, t["site"], "site")
    s.pill(W - 64, y + 186, t["x_multi"], SEALED, "end", 12)
    return s


# ---------------------------------------------------------------- figure 3: the UDP trap
def udp_trap(t) -> SVG:
    s = SVG(1000, 430, t["ud_title"])
    s.text(40, 52, t["ud_title"], 24, 700)
    for col, (x0, head) in enumerate(((40, t["ud_before"]), (520, t["ud_after"]))):
        s.rect(x0, 78, 440, 312, PLATE, SEAM, rx=16)
        s.text(x0 + 24, 112, head, 17, 700, LEAK if col == 0 else SEALED)
        s.box(x0 + 24, 196, 72, 48, t["you"], "you")
        s.box(x0 + 128, 196, 108, 48, t["airport"], "plain")
        s.box(x0 + 268, 140, 108, 48, t["landing"], "ok")
        s.box(x0 + 330, 262, 88, 48, t["site"], "site")
        s.arrow(x0 + 96, 220, x0 + 124, 220)
        # TCP: front → landing → site
        s.path(f"M{x0+236},208 C{x0+252},208 {x0+252},164 {x0+264},164", SEALED)
        s.path(f"M{x0+322},188 L{x0+360},258", SEALED)
        s.text(x0 + 352, 222, t["tcp"], 12, 700, SEALED)
        if col == 0:
            s.path(f"M{x0+236},236 C{x0+280},236 {x0+290},286 {x0+326},286", LEAK, dash="6 5")
            s.text(x0 + 140, 300, t["udp"], 12, 700, LEAK)
            s.cross(x0 + 42, 350, 11)
            s.text(x0 + 62, 355, t["ud_bad"], 14, 700, LEAK)
        else:
            s.path(f"M{x0+236},236 L{x0+270},236", LEAK, dash="6 5", arrow=False)
            s.cross(x0 + 284, 236, 11)
            s.text(x0 + 284, 266, t["ud_blocked"], 12, 700, LEAK, "middle")
            s.check(x0 + 42, 350, 11)
            s.text(x0 + 62, 355, t["ud_good"], 14, 700, SEALED)
    return s


# ---------------------------------------------------------------- figure 4: kill switch rules
def killswitch_rules(t) -> SVG:
    rows = t["kr_rows"]
    x0, cw, rh, top, lw = 40, 236, 54, 176, 324
    W = x0 * 2 + lw + 3 * cw
    s = SVG(W, top + len(rows) * rh + 92, t["kr_title"])
    s.text(x0, 52, t["kr_title"], 24, 700)
    s.text(x0, 80, t["kr_sub"], 14, 400, MUTED)
    s.rect(x0, 100, W - 2 * x0, len(rows) * rh + 80, PLATE, SEAM, rx=16)
    s.text(x0 + 24, 132, t["kr_traffic"], 13, 700, MUTED)
    for i, (os_, where) in enumerate(zip(t["kr_os"], t["kr_where"])):
        cx = x0 + lw + i * cw
        s.text(cx + 12, 132, os_, 14, 700, INK)
        s.text(cx + 12, 152, where, 11, 400, MUTED, mono=True)
    for r, (label, res, how) in enumerate(rows):
        y = top + r * rh
        s.add(f'<line x1="{x0+16}" y1="{y}" x2="{W-x0-16}" y2="{y}" stroke="{SEAM}" stroke-width="1"/>')
        ok = res == "allow"
        (s.check if ok else s.cross)(x0 + 38, y + rh / 2, 11)
        s.text(x0 + 58, y + rh / 2 + 5, label, 14, 600, INK)
        for i, h in enumerate(how):
            cx = x0 + lw + i * cw
            # "—": that system has nothing to do here
            s.text(cx + 12, y + rh / 2 + 4, h, 12, 400, MUTED if h == "—" else SEALED if ok else LEAK, mono=True)
    yl = top + len(rows) * rh + 34
    s.check(x0 + 30, yl - 4, 9); s.text(x0 + 46, yl + 1, t["kr_allow"], 13, 600, SEALED)
    lx = x0 + 60 + tw(t["kr_allow"], 13)
    s.cross(lx + 12, yl - 4, 9); s.text(lx + 28, yl + 1, t["kr_block"], 13, 600, LEAK)
    s.text(lx + 56 + tw(t["kr_block"], 13), yl + 1, t["kr_flags"], 12, 400, MUTED)
    return s


# ---------------------------------------------------------------- figure 5: kill switch commands
def killswitch_flow(t) -> SVG:
    s = SVG(1000, 520, t["kf_title"])
    s.text(40, 52, t["kf_title"], 24, 700)
    s.rect(40, 74, 920, 196, PLATE, SEAM, rx=16)
    s.text(64, 106, t["kf_setup"], 16, 700, SEALED)
    bw, gap = 196, 30
    for i, (unix, win, desc) in enumerate(t["kf_steps"]):
        x = 64 + i * (bw + gap)
        s.rect(x, 122, bw, 128, "#FFFFFF", SEALED if i == 2 else SEAM, rx=12, sw=2 if i == 2 else 1.5)
        s.add(f'<circle cx="{x+20}" cy="{142}" r="11" fill="{SEALED}"/>')
        s.text(x + 20, 146, str(i + 1), 12, 700, "#FFFFFF", "middle")
        s.text(x + 38, 147, unix, 14, 700, INK, mono=True)
        s.text(x + 16, 172, win, 12, 400, MUTED, mono=True)
        s.text(x + 16, 200, desc, 13, 400, INK)
        if i < 3:
            s.arrow(x + bw + 2, 186, x + bw + gap - 2, 186, SEALED)
    s.rect(40, 290, 920, 152, PLATE, SEAM, rx=16)
    s.text(64, 322, t["kf_daily"], 16, 700, AMBER_TEXT)
    dw = 206
    for i, (unix, win, desc) in enumerate(t["kf_daily_items"]):
        x = 64 + i * (dw + 18)
        s.rect(x, 338, dw, 88, "#FFFFFF", SEAM, rx=12)
        s.text(x + 14, 362, unix, 14, 700, INK, mono=True)
        s.text(x + 14, 384, win, 11, 400, MUTED, mono=True)
        s.text(x + 14, 410, desc, 12, 400, INK)
    s.text(40, 474, t["kf_note"], 12, 400, MUTED, mono=True)
    return s


# ---------------------------------------------------------------- figure 6: regions
def regions(t) -> SVG:
    W, RH = 1100, 150
    rows = t["rg_rows"]
    s = SVG(W, 84 + len(rows) * (RH + 14) + 46, t["rg_title"])
    s.text(40, 52, t["rg_title"], 24, 700)
    y = 76
    for label, you, proxy, cn_sites, other, cn_path, seen, color, note in rows:
        s.rect(40, y, W - 80, RH, PLATE, SEAM, rx=14)
        s.text(64, y + 40, label, 16, 700)
        s.box(64, y + 56, 150, 44, you, "you")
        s.box(330, y + 56, 150, 44, proxy, "ok")
        s.box(600, y + 20, 140, 40, cn_sites, "site")
        s.box(600, y + 82, 140, 40, other, "site")
        s.arrow(218, y + 78, 326, y + 78, SEALED)
        s.path(f"M480,{y+78} C540,{y+78} 540,{y+102} 596,{y+102}", SEALED)
        if cn_path == "direct":
            s.path(f"M214,{y+64} C300,{y+40} 450,{y+40} 596,{y+40}", AMBER, dash="6 5")
        else:
            s.path(f"M480,{y+78} C540,{y+78} 540,{y+40} 596,{y+40}", SEALED)
        s.pill(W - 64, y + 52, seen, color, "end", 12)
        s.text(64, y + RH - 14, note, 12, 400, MUTED, mono=True)
        y += RH + 14
    s.add(f'<line x1="44" y1="{y+14}" x2="80" y2="{y+14}" stroke="{SEALED}" stroke-width="2.5"/>')
    s.text(88, y + 19, t["rg_legend_proxy"], 13, 600, SEALED)
    lx = 88 + tw(t["rg_legend_proxy"], 13) + 36
    s.add(f'<line x1="{lx}" y1="{y+14}" x2="{lx+36}" y2="{y+14}" stroke="{AMBER}" stroke-width="2.5" stroke-dasharray="6 5"/>')
    s.text(lx + 44, y + 19, t["rg_legend_direct"], 13, 600, AMBER_TEXT)
    return s


DIAGRAMS = {
    "how-it-works": how_it_works,
    "topologies": topologies,
    "udp-trap": udp_trap,
    "killswitch-rules": killswitch_rules,
    "killswitch-commands": killswitch_flow,
    "regions": regions,
}


# The dark twin of each diagram: the same drawing with every colour swapped for the app's dark tokens.
# White maps to the dark card, so white text on an ink box becomes dark text on a light box.
DARK = {
    CHAMBER: "#0E1720", "#F4F7F9": "#131F2A", PLATE: "#15212C", CARD: "#1B2935", INK: "#E3EAF0", MUTED: "#97A7B5",
    SEAM: "#2E3F4D", SEALED: "#3DBFA8", LEAK: "#F06A55", AMBER: "#E2A84B", AMBER_TEXT: "#E2A84B",
    "#F1F8F6": "#16302F", "#EAF4F1": "#142B2B", "#FDF3F1": "#33211F", "#C9D4DC": "#4A5B69",
}


def dark(svg: str) -> str:
    svg = svg.replace(f'flood-color="{INK}"', 'flood-color="#000000"')   # shadows stay shadows
    svg = re.sub(r"#[0-9A-Fa-f]{6}\b", lambda m: DARK.get(m.group(0).upper(), m.group(0)), svg)
    left = set(re.findall(r"#[0-9A-Fa-f]{6}\b", svg)) - set(DARK.values()) - {"#000000"}
    if left:
        raise SystemExit(f"no dark colour for {sorted(left)}")
    return svg


def main() -> None:
    for lang, t in L.items():
        d = OUT / lang
        d.mkdir(parents=True, exist_ok=True)
        for name, fn in DIAGRAMS.items():
            svg = fn(t).render()
            (d / f"{name}.svg").write_text(svg, encoding="utf-8")
            (d / f"{name}-dark.svg").write_text(dark(svg), encoding="utf-8")
    print(f"wrote {2 * len(DIAGRAMS) * len(L)} diagrams to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
