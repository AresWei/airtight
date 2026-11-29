#!/usr/bin/env python3
"""
生成 Airtight 文档图解（英文 / 中文两套 SVG），输出到 docs/images/{en,zh}/。

    python3 tools/make_diagrams.py

图中文字全部来自下方 L 字典，两种语言的版式完全一致。只用标准库。
"""
from __future__ import annotations

import html
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"

# —— 视觉体系：与检测页一致的「压力舱」配色 ——
CHAMBER = "#E6ECF0"
PLATE = "#F5F8FA"
INK = "#13283B"
MUTED = "#5C7080"
SEAM = "#C9D4DC"
SEALED = "#0E7A6B"
LEAK = "#D23F2A"
AMBER = "#B7791F"
FONT = ("-apple-system, 'Segoe UI', 'Helvetica Neue', Arial, 'PingFang SC', "
        "'Hiragino Sans GB', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif")
MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"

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
        # iphone
        "ip_title": "iPhone setup with Shadowrocket",
        "ip_s1": "Import config", "ip_s1d": "Config tab, then +,\nthen paste the Raw URL",
        "ip_s2": "Add landing node", "ip_s2d": "Remark must match\nthe name in the config",
        "ip_s3": "Set Proxy Via", "ip_s3d": "Tap the info icon,\nthen choose Front",
        "ip_s4": "On Demand: on", "ip_s4d": "Settings, then turn on\nconnect on demand",
        "ip_s5": "Run the checker", "ip_s5d": "Open the check page\nin Safari",
        "ip_url": "…/chain.conf", "ip_remark": "Remark", "ip_landing": "🏠 Landing-US",
        "ip_via": "Proxy Via", "ip_front": "🛫 Front", "ip_ondemand": "On Demand",
        "ip_sealed": "Sealed",
        # flclash windows
        "fl_title": "Windows setup with FlClash",
        "fl_s1": "Paste the script", "fl_s1d": "Profiles, then Script,\nthen New",
        "fl_s2": "DNS override: off", "fl_s2d": "Otherwise FlClash replaces\nAirtight's DNS",
        "fl_s3": "TUN: on", "fl_s3d": "Grant admin rights\nwhen asked",
        "fl_s4": "Kill switch: up", "fl_s4d": "Admin PowerShell",
        "fl_s5": "Run the checker", "fl_s5d": "Expect the landing IP",
        "fl_dns": "DNS override", "fl_tun": "Virtual NIC (TUN)",
    },
    "zh": {
        "hw_title": "Airtight 补上的是哪一环",
        "hw_left": "代理正常运行",
        "hw_right": "代理崩溃或被杀",
        "apps": "你的应用", "tun": "TUN", "core": "mihomo 内核",
        "first_hop": "第一跳节点", "internet": "互联网",
        "nic": "物理网卡", "fw": "Airtight 防火墙",
        "fw_rule": "只允许局域网与第一跳节点出网",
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
        "ip_title": "iPhone 设置流程（Shadowrocket）",
        "ip_s1": "导入配置", "ip_s1d": "配置 → ＋\n粘贴 Raw 地址",
        "ip_s2": "添加落地节点", "ip_s2d": "备注名必须与\n配置中一致",
        "ip_s3": "设置代理通过", "ip_s3d": "点 ⓘ 图标\n选择前置节点",
        "ip_s4": "开启按需求连接", "ip_s4d": "设置 → 按需求连接",
        "ip_s5": "运行检测页", "ip_s5d": "用 Safari 打开\n检测页",
        "ip_url": "…/chain.conf", "ip_remark": "备注", "ip_landing": "🏠 落地-US",
        "ip_via": "代理通过", "ip_front": "🛫 前置节点", "ip_ondemand": "按需求连接",
        "ip_sealed": "密封",
        "fl_title": "Windows 设置流程（FlClash）",
        "fl_s1": "粘贴覆写脚本", "fl_s1d": "配置 → 脚本 → 新建",
        "fl_s2": "关闭覆写 DNS", "fl_s2d": "否则 FlClash 会替换\nAirtight 的 DNS",
        "fl_s3": "开启 TUN", "fl_s3d": "按提示授予\n管理员权限",
        "fl_s4": "启用 kill switch", "fl_s4d": "管理员 PowerShell",
        "fl_s5": "运行检测", "fl_s5d": "出口应为落地 IP",
        "fl_dns": "覆写 DNS", "fl_tun": "虚拟网卡（TUN）",
    },
}


# ---------------------------------------------------------------- 绘图原语
def tw(text: str, size: float) -> float:
    """估算文字宽度：中日韩字符按全宽，其余按 0.56em"""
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
        for i, line in enumerate(lines):
            self.add(f'<text x="{x}" y="{y + i * size * 1.35:.1f}" font-size="{size}" font-weight="{weight}" '
                     f'fill="{fill}" text-anchor="{anchor}" font-family="{MONO if mono else FONT}">'
                     f'{html.escape(line)}</text>')

    def rect(self, x, y, w, h, fill=PLATE, stroke=SEAM, rx=12, sw=1.5, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def box(self, x, y, w, h, label, kind="plain", sub=None):
        fill, stroke, color = {
            "plain": (PLATE, SEAM, INK), "you": (INK, INK, "#FFFFFF"),
            "ok": (PLATE, SEALED, INK), "bad": (PLATE, LEAK, INK),
            "ghost": (CHAMBER, SEAM, MUTED), "site": ("#FFFFFF", SEAM, INK),
        }[kind]
        self.rect(x, y, w, h, fill, stroke, sw=2 if kind in ("ok", "bad") else 1.5,
                  dash="5 5" if kind == "ghost" else None)
        cy = y + h / 2 + (5 if not sub else -2)
        self.text(x + w / 2, cy, label, 15, 600, color, "middle")
        if sub:
            self.text(x + w / 2, cy + 18, sub, 12, 400, MUTED if kind != "you" else "#C9D4DC", "middle")

    def arrow(self, x1, y1, x2, y2, color=INK, dash=None, width=2):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        mid = {INK: "a-ink", SEALED: "a-ok", LEAK: "a-bad", MUTED: "a-muted", AMBER: "a-amber"}[color]
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}"'
                 f'{d} marker-end="url(#{mid})"/>')

    def path(self, d, color=INK, dash=None, width=2, arrow=True):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        mid = {INK: "a-ink", SEALED: "a-ok", LEAK: "a-bad", MUTED: "a-muted", AMBER: "a-amber"}[color]
        me = f' marker-end="url(#{mid})"' if arrow else ""
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{da}{me}/>')

    def pill(self, x, y, s, color, anchor="start", size=13):
        w = tw(s, size) + 22
        x0 = x - w / 2 if anchor == "middle" else (x - w if anchor == "end" else x)
        self.add(f'<rect x="{x0:.1f}" y="{y - 15}" width="{w:.1f}" height="24" rx="12" fill="{color}"/>')
        self.text(x0 + w / 2, y + 2, s, size, 600, "#FFFFFF", "middle")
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
        markers = "".join(
            f'<marker id="{i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
            for i, c in (("a-ink", INK), ("a-ok", SEALED), ("a-bad", LEAK), ("a-muted", MUTED), ("a-amber", AMBER)))
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" '
                f'height="{self.h}" role="img" aria-label="{html.escape(self.title)}">'
                f'<title>{html.escape(self.title)}</title><defs>{markers}</defs>'
                f'<rect width="{self.w}" height="{self.h}" rx="18" fill="{CHAMBER}"/>'
                + "".join(self.parts) + "</svg>\n")


# ---------------------------------------------------------------- 图 1：工作原理
def how_it_works(t) -> SVG:
    s = SVG(1000, 470, t["hw_title"])
    s.text(40, 52, t["hw_title"], 24, 700)
    for col, (x0, head) in enumerate(((40, t["hw_left"]), (520, t["hw_right"]))):
        s.rect(x0, 78, 440, 352, PLATE, SEAM, rx=16)
        s.text(x0 + 24, 112, head, 17, 700, SEALED if col == 0 else LEAK)
        # 应用 → TUN → 内核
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
        # 物理网卡 + 防火墙
        s.rect(x0 + 24, 236, 392, 96, CHAMBER if col else "#EAF4F1", SEALED if col == 0 else LEAK, rx=12, sw=2)
        s.text(x0 + 40, 262, t["nic"], 14, 600, INK)
        s.text(x0 + 40, 284, t["fw"], 14, 700, SEALED if col == 0 else LEAK)
        s.text(x0 + 40, 306, t["fw_rule"], 12, 400, MUTED)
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


# ---------------------------------------------------------------- 图 2：拓扑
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
    # 多落地：三条分支，落地框对齐在同一列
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
            s.box(lx, by, 140, 34, t[land], "ok")
            s.arrow(lx + 144, by + 17, lx + 144 + GAP - 8, by + 17)
            s.box(lx + 144 + GAP, by, 88, 34, t["site"], "site")
        else:
            s.arrow(lx, by + 17, lx + 144 + GAP - 4, by + 17, MUTED, dash="4 4")
            s.box(lx + 144 + GAP, by, 88, 34, t["site"], "site")
    s.pill(W - 64, y + 186, t["x_multi"], SEALED, "end", 12)
    return s


# ---------------------------------------------------------------- 图 3：UDP 陷阱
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
        # TCP：前置 → 落地 → 网站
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


# ---------------------------------------------------------------- 图 4/5：设置流程（示意，不是截图）
def phone(s: SVG, x, y, w=150, h=230):
    s.rect(x, y, w, h, "#FFFFFF", INK, rx=26, sw=2.5)
    s.add(f'<rect x="{x + w/2 - 22}" y="{y + 10}" width="44" height="8" rx="4" fill="{INK}"/>')


def window(s: SVG, x, y, w=150, h=230):
    s.rect(x, y, w, h, "#FFFFFF", INK, rx=10, sw=2.5)
    s.add(f'<rect x="{x}" y="{y}" width="{w}" height="22" rx="10" fill="{INK}"/>')
    s.add(f'<rect x="{x}" y="{y + 12}" width="{w}" height="10" fill="{INK}"/>')
    for i in range(3):
        s.add(f'<circle cx="{x + w - 38 + i * 12}" cy="{y + 11}" r="3.5" fill="{SEAM}"/>')


def toggle(s: SVG, x, y, on=True):
    s.rect(x, y, 40, 22, SEALED if on else SEAM, "none", rx=11, sw=0)
    s.add(f'<circle cx="{x + (29 if on else 11)}" cy="{y + 11}" r="8.5" fill="#fff"/>')


def steps(t, prefix, frame) -> SVG:
    s = SVG(1000, 420, t[prefix + "_title"])
    s.text(40, 52, t[prefix + "_title"], 24, 700)
    for i in range(5):
        x = 40 + i * 188
        frame(s, x + 10, 78)
        cx = x + 85
        n = str(i + 1)
        s.add(f'<circle cx="{x + 10}" cy="{78}" r="15" fill="{SEALED}" stroke="{CHAMBER}" stroke-width="4"/>')
        s.text(x + 10, 83, n, 14, 700, "#FFFFFF", "middle")
        draw_screen(s, prefix, i, x + 10, 78, t)
        s.text(cx, 340, t[f"{prefix}_s{i+1}"], 15, 700, INK, "middle")
        s.text(cx, 364, t[f"{prefix}_s{i+1}d"], 12, 400, MUTED, "middle")
        if i < 4:
            s.arrow(x + 166, 193, x + 194, 193, MUTED)
    return s


def draw_screen(s: SVG, prefix, i, x, y, t):
    cx = x + 75
    if prefix == "ip":
        if i == 0:
            s.rect(x + 12, y + 70, 126, 30, CHAMBER, SEAM, rx=8)
            s.text(x + 20, y + 89, t["ip_url"], 9, 400, INK, mono=True)
            s.rect(x + 40, y + 116, 70, 28, INK, INK, rx=8)
            s.text(cx, y + 135, "＋", 16, 700, "#FFFFFF", "middle")
        elif i == 1:
            s.text(x + 18, y + 70, t["ip_remark"], 11, 600, MUTED)
            s.rect(x + 14, y + 78, 122, 30, CHAMBER, SEALED, rx=8, sw=2)
            s.text(x + 22, y + 98, t["ip_landing"], 12, 600, INK)
            s.text(x + 18, y + 132, "socks5 · 203.0.113.50", 9, 400, MUTED, mono=True)
        elif i == 2:
            s.text(x + 18, y + 70, t["ip_via"], 11, 600, MUTED)
            s.rect(x + 14, y + 78, 122, 30, "#EAF4F1", SEALED, rx=8, sw=2)
            s.text(x + 22, y + 98, t["ip_front"], 12, 600, INK)
            s.check(x + 120, y + 93, 8)
        elif i == 3:
            s.text(x + 75, y + 96, t["ip_ondemand"], 13, 600, INK, "middle")
            toggle(s, x + 55, y + 110)
        else:
            s.add(f'<circle cx="{cx}" cy="{y + 112}" r="40" fill="none" stroke="{SEALED}" stroke-width="8"/>')
            s.text(cx, y + 118, t["ip_sealed"], 15, 700, SEALED, "middle")
    else:
        if i == 0:
            for k in range(5):
                s.add(f'<rect x="{x + 16}" y="{y + 44 + k * 18}" width="{[96, 70, 110, 84, 60][k]}" height="7" '
                      f'rx="3.5" fill="{SEALED if k == 0 else SEAM}"/>')
            s.text(x + 16, y + 160, "function main(config)", 9, 400, INK, mono=True)
        elif i == 1:
            s.text(x + 75, y + 96, t["fl_dns"], 13, 600, INK, "middle")
            toggle(s, x + 55, y + 110, on=False)
        elif i == 2:
            s.text(x + 75, y + 96, t["fl_tun"], 13, 600, INK, "middle")
            toggle(s, x + 55, y + 110)
        elif i == 3:
            s.rect(x + 10, y + 40, 130, 120, INK, INK, rx=6)
            s.text(x + 18, y + 64, "PS> .\\airtight.ps1", 9, 400, "#9FE3D6", mono=True)
            s.text(x + 18, y + 80, "  Up -Config auto", 9, 400, "#9FE3D6", mono=True)
            s.text(x + 18, y + 104, "airtight: enabled", 9, 400, "#FFFFFF", mono=True)
        else:
            s.add(f'<circle cx="{cx}" cy="{y + 112}" r="40" fill="none" stroke="{SEALED}" stroke-width="8"/>')
            s.text(cx, y + 118, t["ip_sealed"], 15, 700, SEALED, "middle")


DIAGRAMS = {
    "how-it-works": how_it_works,
    "topologies": topologies,
    "udp-trap": udp_trap,
    "setup-iphone": lambda t: steps(t, "ip", phone),
    "setup-flclash-windows": lambda t: steps(t, "fl", window),
}


def main() -> None:
    for lang, t in L.items():
        d = OUT / lang
        d.mkdir(parents=True, exist_ok=True)
        for name, fn in DIAGRAMS.items():
            (d / f"{name}.svg").write_text(fn(t).render(), encoding="utf-8")
    print(f"wrote {len(DIAGRAMS) * len(L)} diagrams to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
