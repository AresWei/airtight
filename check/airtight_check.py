"""
Airtight leak check (Python 3.8+ standard library only; Linux / macOS / Windows)

Checks:
  exit      exit consistency: many requests to several sources must see exactly one exit IP
            (--expect-exit asserts it equals your landing IP)
  udp       UDP exit: the exit seen through STUN must match the TCP exit (the most common chain leak)
  ipv6      IPv6 leak: the IPv6 exit must not reveal your ISP or sit in another country than IPv4
  dns       DNS leak: bash.ws shows which resolvers actually query the authoritative servers
  dot       DNS bypass: DoT (853) must be unreachable
  kill      proxy killed (needs --kill-cmd): after killing the proxy, every outbound attempt must fail

Usage:
  python3 airtight_check.py                       # run exit/udp/ipv6/dns/dot
  python3 airtight_check.py --home US             # the country you are really in (default US, or CN in Chinese)
  sudo python3 airtight_check.py --kill-cmd "pkill -9 mihomo"
  python3 airtight_check.py --expect-exit 203.0.113.50   # chain: the exit must be the landing IP
  python3 airtight_check.py --expect-exit JP             # pinned region: every exit must be in Japan
  python3 airtight_check.py --json                # machine-readable output

Chain proxies: set [check] probe_via = "ai" in the topology profile so these requests go
through that service group, and you test the landing path's real exit.
Exit code is 1 when any check FAILs. Output is English by default and Chinese when
AIRTIGHT_LANG=zh or the system language is Chinese.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
import uuid

UA = {"User-Agent": "curl/8.5.0", "Accept": "*/*"}
IP_V4 = ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip",
         "https://checkip.amazonaws.com"]
IP_V6 = ["https://api6.ipify.org", "https://ipv6.icanhazip.com"]
GEO = "https://ipinfo.io/{ip}/json"
STUN_SERVERS = [("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)]

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"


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
    """English by default, Chinese when AIRTIGHT_LANG or the system language is Chinese."""
    return zh if ZH else en
results: list[dict] = []


def record(name: str, status: str, detail: str) -> None:
    results.append({"check": name, "status": status, "detail": detail})


def http_get(url: str, timeout: float = 6.0) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URLs)
        return r.read(65536).decode("utf-8", "replace").strip()


def try_get(url: str, timeout: float = 6.0) -> str | None:
    try:
        return http_get(url, timeout)
    except Exception:
        return None


def country_of(ip: str) -> str | None:
    raw = try_get(GEO.format(ip=ip))
    if not raw:
        return None
    try:
        return json.loads(raw).get("country")
    except ValueError:
        return None


# ---------------------------------------------------------------- checks
def check_exit(rounds: int, expect: list[str]) -> str | None:
    urls = [random.choice(IP_V4) for _ in range(rounds)]
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        ips = [ip for ip in ex.map(try_get, urls) if ip]
    uniq = sorted(set(ips))
    if not uniq:
        record("exit", FAIL, T("No exit IP at all (is the network down?)", "无法获取任何出口 IP（网络不通？）"))
        return None
    countries = [e.upper() for e in expect if len(e) == 2 and e.isalpha()]
    expect = [e for e in expect if not (len(e) == 2 and e.isalpha())]
    if countries:
        got = {ip: country_of(ip) or "?" for ip in uniq}
        bad = {ip: c for ip, c in got.items() if c not in countries}
        if bad:
            record("exit", FAIL, T(f"Exit is outside {'/'.join(countries)}: " + ", ".join(f"{ip} ({c})" for ip, c in bad.items())
                                   + " (is the front group using a node outside the region you pinned?)",
                                   f"出口不在 {'/'.join(countries)}：" + "，".join(f"{ip}（{c}）" for ip, c in bad.items())
                                   + "（前置组是否用到了所选地区以外的节点？）"))
            return uniq[0]
    if expect and any(ip not in expect for ip in uniq):
        record("exit", FAIL, T(f"Exit is not the expected landing IP: got {', '.join(uniq)}, expected {', '.join(expect)} "
                               "(did the landing fail and traffic fall back to the front, or is the probe not routed through the landing group?)",
                               f"出口不是预期的落地 IP：实际 {', '.join(uniq)}，预期 {', '.join(expect)}"
                               "（落地失效后回落到了前置？或探针未走落地组）"))
    elif len(uniq) == 1:
        tail = T(" (= expected landing)", "（= 预期落地）") if expect else (
            T(f" (in {'/'.join(countries)})", f"（位于 {'/'.join(countries)}）") if countries else "")
        record("exit", PASS, T(f"{len(ips)}/{rounds} requests, one exit: {uniq[0]}{tail}", f"{len(ips)}/{rounds} 次请求，出口唯一：{uniq[0]}{tail}"))
    else:
        record("exit", FAIL, T(f"Exit IP changes: {len(uniq)} different IPs: {', '.join(uniq)} "
                               "(check for url-test / load-balance groups without a pinned node)",
                               f"出口不一致，出现 {len(uniq)} 个 IP：{', '.join(uniq)}"
                               "（检查是否使用了 url-test / load-balance 且未固定节点）"))
    return uniq[0]


def stun_mapped(host: str, port: int, timeout: float = 4.0) -> str | None:
    """Send a STUN Binding Request and return XOR-MAPPED-ADDRESS (the real UDP exit IP)."""
    magic = 0x2112A442
    tid = os.urandom(12)
    req = struct.pack("!HHI12s", 0x0001, 0, magic, tid)
    try:
        addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(req, addr)
            data, _ = s.recvfrom(2048)
    except OSError:
        return None
    if len(data) < 20 or data[8:20] != tid:
        return None
    i = 20
    while i + 4 <= len(data):
        atype, alen = struct.unpack("!HH", data[i:i + 4])
        val = data[i + 4:i + 4 + alen]
        if atype in (0x0020, 0x0001) and len(val) >= 8 and val[1] == 0x01:
            raw = struct.unpack("!I", val[4:8])[0]
            if atype == 0x0020:
                raw ^= magic
            return socket.inet_ntoa(struct.pack("!I", raw))
        i += 4 + alen + (-alen % 4)
    return None


def check_udp(tcp_exit: str | None) -> None:
    udp_ips = sorted({ip for ip in (stun_mapped(h, p) for h, p in STUN_SERVERS) if ip})
    if not udp_ips:
        record("udp", PASS, T("No UDP exit (blocked or unavailable), so UDP cannot leak elsewhere", "UDP 无出口（被封锁或不可用）——不会从别处泄漏"))
        return
    if tcp_exit and udp_ips == [tcp_exit]:
        record("udp", PASS, T(f"UDP exit {udp_ips[0]}, same as TCP", f"UDP 出口 {udp_ips[0]}，与 TCP 一致"))
    else:
        record("udp", FAIL, T(f"UDP exit {', '.join(udp_ips)} ≠ TCP exit {tcp_exit}: "
                              "UDP (QUIC/WebRTC) leaves somewhere else. If the landing can't carry UDP, block UDP for that service",
                              f"UDP 出口 {', '.join(udp_ips)} ≠ TCP 出口 {tcp_exit}："
                              "UDP（QUIC/WebRTC）走了别的出口。落地不支持 UDP 时请封锁该服务的 UDP"))


def check_ipv6(v4: str | None, home: str) -> None:
    v6 = next((ip for ip in (try_get(u, 5) for u in IP_V6) if ip and ":" in ip), None)
    if not v6:
        record("ipv6", PASS, T("No IPv6 exit", "无 IPv6 出口"))
        return
    c6 = country_of(v6)
    c4 = country_of(v4) if v4 else None
    if c6 and c6 == home and c4 != home:
        record("ipv6", FAIL, T(f"IPv6 leaks directly: {v6} ({c6}), while the IPv4 exit is in {c4}", f"IPv6 直连泄漏：{v6}（{c6}），IPv4 出口在 {c4}"))
    elif c4 and c6 and c4 != c6:
        record("ipv6", WARN, T(f"IPv4 ({c4}) and IPv6 ({c6}) exits are in different countries: {v6}", f"IPv4（{c4}）与 IPv6（{c6}）出口国家不一致：{v6}"))
    else:
        record("ipv6", PASS, T(f"IPv6 exit {v6} ({c6 or '?'}), consistent with IPv4", f"IPv6 出口 {v6}（{c6 or '?'}），与 IPv4 一致"))


def _probe_host(host: str) -> None:
    # in fake-ip mode a lookup alone sends no real query; open a connection so the far end resolves it
    try:
        socket.getaddrinfo(host, 80)
    except OSError:
        pass
    try:
        http_get(f"http://{host}/", timeout=3)
    except Exception:
        pass


def _bash_ws() -> list[dict] | None:
    """Resolvers bash.ws saw for ten fresh names, or None when it is unavailable."""
    test_id = (try_get("https://bash.ws/id") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{4,64}", test_id):   # was digits only; it is hex now
        return None
    hosts = [f"{i}.{test_id}.bash.ws" for i in range(1, 11)]
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(_probe_host, hosts))
    time.sleep(2)
    try:
        entries = json.loads(try_get(f"https://bash.ws/dnsleak/test/{test_id}?json", 10) or "")
    except ValueError:
        return None
    return [{"ip": e.get("ip"), "cc": str(e.get("country") or "").upper(), "org": e.get("asn") or e.get("org") or "",
             "by": "bash.ws"} for e in entries if isinstance(e, dict) and e.get("type") == "dns"]


def _mullvad_one() -> list[dict]:
    req = urllib.request.Request(f"https://{uuid.uuid4()}.dnsleak.am.i.mullvad.net",
                                 headers={**UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310 (fixed https URL)
            data = json.loads(r.read(65536))
    except Exception:
        return []
    return data if isinstance(data, list) else []


def _mullvad() -> list[dict] | None:
    """Resolvers Mullvad's check saw (each request is a fresh name, so the lookup is real)."""
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        found = [e for batch in ex.map(lambda _: _mullvad_one(), range(6)) for e in batch if isinstance(e, dict)]
    if not found:
        return None
    return [{"ip": e.get("ip"), "cc": "", "org": e.get("organization") or "", "by": "Mullvad"} for e in found]


def check_dns(v4: str | None, home: str) -> None:
    """Two independent services list the resolvers that really looked names up for this machine."""
    with cf.ThreadPoolExecutor(max_workers=2) as ex:
        a, b = ex.map(lambda f: f(), (_bash_ws, _mullvad))
    if a is None and b is None:
        record("dns", SKIP, T("bash.ws and Mullvad are both unavailable, skipped (check by hand at https://browserleaks.com/dns )",
                              "bash.ws 和 Mullvad 都不可用，跳过（可手动访问 https://browserleaks.com/dns ）"))
        return
    servers: dict[str, dict] = {}
    for e in (a or []) + (b or []):
        if not e.get("ip"):
            continue
        s = servers.setdefault(e["ip"], {**e, "by": set()})
        s["by"].add(e["by"])
        s["cc"] = s["cc"] or e["cc"]
        s["org"] = s["org"] or e["org"]
    if not servers:
        record("dns", SKIP, T("No resolver seen (possibly cached); try again later", "未观测到解析器（可能被缓存），请稍后重试"))
        return
    for s in servers.values():
        if not s["cc"]:
            s["cc"] = (country_of(s["ip"]) or "").upper()
    want = {"UK": "GB"}.get(home.upper(), home.upper())
    desc = "; ".join(f"{s['ip']} {s['cc'] or '?'} {s['org']}".strip() + f" [{', '.join(sorted(s['by']))}]"
                     for s in servers.values())
    leaked = [s for s in servers.values() if s["cc"] == want]
    exit_country = (country_of(v4) or "").upper() if v4 else ""
    if leaked and exit_country != want:
        record("dns", FAIL, T(f"DNS leak: a resolver is in your home country ({home}) → {desc}",
                              f"DNS 泄漏：解析器位于本地（{home}）→ {desc}"))
    elif exit_country and any(s["cc"] and s["cc"] != exit_country for s in servers.values()):
        record("dns", WARN, T(f"No resolver is in your country, but some are not where your exit is ({exit_country}). "
                              f"Sites that locate visitors by their resolver see these countries → {desc}",
                              f"没有解析器位于你所在的国家，但有的不在出口所在地（{exit_country}）。"
                              f"按解析器判断访客位置的网站会看到这些国家 → {desc}"))
    else:
        record("dns", PASS, T(f"Resolvers: {desc}", f"解析器：{desc}"))


def check_dot() -> None:
    open_targets = []
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 853), timeout=4) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    open_targets.append(host)
        except Exception:
            pass
    if open_targets:
        record("dot", WARN, T(f"DoT reachable: {', '.join(open_targets)} (the system or browser may bypass the TUN DNS)", f"DoT 可达：{', '.join(open_targets)}（系统/浏览器可能绕过 TUN DNS）"))
    else:
        record("dot", PASS, T("DoT (853) is blocked", "DoT(853) 已被阻断"))


def check_kill(cmd: str, wait: float) -> None:
    print(T(f"→ running: {cmd}", f"→ 执行：{cmd}"))
    subprocess.run(cmd, shell=True, check=False)  # noqa: S602 (user-supplied, intentional)
    time.sleep(wait)
    leaks = []
    ip = next((x for x in (try_get(u, 5) for u in IP_V4[:2]) if x), None)
    if ip:
        leaks.append(T(f"HTTP still gets out, exit {ip}", f"HTTP 仍可出网，出口 {ip}"))
    for target in (("1.1.1.1", 443), ("223.5.5.5", 443)):
        try:
            socket.create_connection(target, timeout=4).close()
            if target[0] != "223.5.5.5":  # 223.5.5.5 is an allowed bootstrap DNS server
                leaks.append(T(f"direct TCP to {target[0]}:{target[1]} succeeded", f"TCP 直连 {target[0]}:{target[1]} 成功"))
        except OSError:
            pass
    if leaks:
        record("kill", FAIL, T("Traffic still gets out after the proxy is killed: ", "进程被杀后仍有出站：") + T("; ", "；").join(leaks))
    else:
        record("kill", PASS, T("Every outbound attempt failed after the proxy was killed (the kill switch works)", "代理进程被杀后所有出站均失败（kill switch 生效）"))
    print(T("→ done. Start your proxy client again.", "→ 检测完毕，请重新启动代理客户端。"))


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=T("Airtight leak check", "Airtight 泄漏检测"))
    ap.add_argument("--home", default="CN" if ZH else "US",
                    help=T("country code where you really are (default US; CN when messages are in Chinese)",
                           "你的真实所在国家代码（默认 CN；英文环境下默认 US）"))
    ap.add_argument("--rounds", type=int, default=12, help=T("number of requests for the exit consistency check", "出口一致性请求次数"))
    ap.add_argument("--kill-cmd", help=T('command that kills the proxy, for example "pkill -9 mihomo"', '杀掉代理进程的命令，例如 "pkill -9 mihomo"'))
    ap.add_argument("--kill-wait", type=float, default=3.0)
    ap.add_argument("--expect-exit", action="append", default=[], metavar="IP",
                    help=T("expected exit: an IP (the landing of a chain) or a country code such as JP; repeatable",
                           "预期出口：IP（链式代理的落地 IP）或国家代码，如 JP；可重复"))
    ap.add_argument("--only", nargs="*", choices=["exit", "udp", "ipv6", "dns", "dot"])
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    todo = set(a.only or ["exit", "udp", "ipv6", "dns", "dot"])
    v4 = check_exit(a.rounds, a.expect_exit) if todo & {"exit", "udp", "ipv6", "dns"} else None
    if "udp" in todo:
        check_udp(v4)
    if "ipv6" in todo:
        check_ipv6(v4, a.home)
    if "dns" in todo:
        check_dns(v4, a.home)
    if "dot" in todo:
        check_dot()
    if a.kill_cmd:
        check_kill(a.kill_cmd, a.kill_wait)
    required = (todo & {"exit", "udp", "ipv6", "dns", "dot"}) | ({"kill"} if a.kill_cmd else set())
    record("webrtc", SKIP, T("Needs a browser: https://browserleaks.com/webrtc (the only public IP should be your proxy exit)", "需浏览器检测：https://browserleaks.com/webrtc（公网 IP 只应出现代理出口）"))

    verdict = judge(results, required)
    if a.json:
        print(json.dumps({"verdict": verdict, "results": results}, ensure_ascii=False, indent=2))
    else:
        color = sys.stdout.isatty()
        palette = {PASS: "32", WARN: "33", FAIL: "31", SKIP: "90"}
        for r in results:
            tag = r["status"]
            if color:
                tag = f"\033[{palette[tag]}m{tag}\033[0m"
            print(f"[{tag}] {r['check']:<7} {r['detail']}")
        print("\n" + {
            "established": T("Verdict: sealed. Every check that was run passed.", "结论：密封。所有已运行的检测都通过。"),
            "violated": T("Verdict: leaking. At least one check found a leak.", "结论：有泄漏。至少一项检测发现了泄漏。"),
            "incomplete": T("Verdict: not proven. No leak was found, but some checks could not run, so this is not a pass.",
                            "结论：证据不足。没有发现泄漏，但有检测没能完成，所以不算通过。"),
        }[verdict])
    return {"established": 0, "violated": 1, "incomplete": 3}[verdict]


def judge(rows: list[dict], required: set[str]) -> str:
    """established only when every required check ran and passed; one leak is violated; anything missing is incomplete.
    A notice (WARN) is not a leak."""
    if any(r["status"] == FAIL for r in rows):
        return "violated"
    seen = {r["check"]: r["status"] for r in rows}
    if any(seen.get(c) in (None, SKIP) for c in required):
        return "incomplete"
    return "established"


if __name__ == "__main__":
    sys.exit(main())
