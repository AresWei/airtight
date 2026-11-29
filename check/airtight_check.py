#!/usr/bin/env python3
"""
Airtight 泄漏检测（仅依赖 Python 3.8+ 标准库，Linux / macOS / Windows 通用）

检测项：
  exit      出口一致性：多次、多源请求出口 IP，必须只有一个
  ipv6      IPv6 泄漏：IPv6 出口不能暴露本地运营商 / 与 IPv4 出口国家不一致
  dns       DNS 泄漏：通过 bash.ws 观测实际向权威服务器发起查询的解析器
  dot       DNS 旁路：DoT(853) 必须不可达
  kill      进程被杀（需 --kill-cmd）：杀掉代理后，任何出站都必须失败

用法：
  python3 airtight_check.py                       # 运行 exit/ipv6/dns/dot
  python3 airtight_check.py --home CN             # 指定你的真实所在国家（默认 CN）
  sudo python3 airtight_check.py --kill-cmd "pkill -9 mihomo"
  python3 airtight_check.py --json                # 机器可读输出
退出码：存在 FAIL 时为 1。
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import random
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

UA = {"User-Agent": "curl/8.5.0", "Accept": "*/*"}
IP_V4 = ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip",
         "https://checkip.amazonaws.com"]
IP_V6 = ["https://api6.ipify.org", "https://ipv6.icanhazip.com"]
GEO = "https://ipinfo.io/{ip}/json"

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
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
def check_exit(rounds: int) -> str | None:
    urls = [random.choice(IP_V4) for _ in range(rounds)]
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        ips = [ip for ip in ex.map(try_get, urls) if ip]
    uniq = sorted(set(ips))
    if not uniq:
        record("exit", FAIL, "无法获取任何出口 IP（网络不通？）")
        return None
    if len(uniq) == 1:
        record("exit", PASS, f"{len(ips)}/{rounds} 次请求，出口唯一：{uniq[0]}")
    else:
        record("exit", FAIL, f"出口不一致，出现 {len(uniq)} 个 IP：{', '.join(uniq)}"
                             "（检查是否使用了 url-test / load-balance 且未固定节点）")
    return uniq[0]


def check_ipv6(v4: str | None, home: str) -> None:
    v6 = next((ip for ip in (try_get(u, 5) for u in IP_V6) if ip and ":" in ip), None)
    if not v6:
        record("ipv6", PASS, "无 IPv6 出口")
        return
    c6 = country_of(v6)
    c4 = country_of(v4) if v4 else None
    if c6 and c6 == home and c4 != home:
        record("ipv6", FAIL, f"IPv6 直连泄漏：{v6}（{c6}），IPv4 出口在 {c4}")
    elif c4 and c6 and c4 != c6:
        record("ipv6", WARN, f"IPv4（{c4}）与 IPv6（{c6}）出口国家不一致：{v6}")
    else:
        record("ipv6", PASS, f"IPv6 出口 {v6}（{c6 or '?'}），与 IPv4 一致")


def _probe_host(host: str) -> None:
    # fake-ip 模式下仅解析不会产生真实查询，需要再发起一次连接，让远端去解析
    try:
        socket.getaddrinfo(host, 80)
    except OSError:
        pass
    try:
        http_get(f"http://{host}/", timeout=3)
    except Exception:
        pass


def check_dns(v4: str | None, home: str) -> None:
    test_id = try_get("https://bash.ws/id")
    if not test_id or not test_id.isdigit():
        record("dns", SKIP, "bash.ws 不可用，跳过（可手动访问 https://browserleaks.com/dns ）")
        return
    hosts = [f"{i}.{test_id}.bash.ws" for i in range(1, 11)]
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(_probe_host, hosts))
    time.sleep(2)
    raw = try_get(f"https://bash.ws/dnsleak/test/{test_id}?json", 10)
    try:
        entries = json.loads(raw or "[]")
    except ValueError:
        entries = []
    servers = [e for e in entries if e.get("type") == "dns"]
    if not servers:
        record("dns", SKIP, "未观测到解析器（可能被缓存），请稍后重试")
        return
    desc = "; ".join(f"{s.get('ip')} {s.get('country_name', '')} {s.get('asn', '')}".strip() for s in servers)
    exit_country = country_of(v4) if v4 else None
    leaked = [s for s in servers if (s.get("country_name") or "") and _is_home(s, home)]
    if leaked and exit_country != home:
        record("dns", FAIL, f"DNS 泄漏：解析器位于本地（{home}）→ {desc}")
    else:
        record("dns", PASS, f"解析器：{desc}")


def _is_home(server: dict, home: str) -> bool:
    names = {"CN": "China", "HK": "Hong Kong", "TW": "Taiwan", "RU": "Russia", "IR": "Iran"}
    return names.get(home, home).lower() in str(server.get("country_name", "")).lower()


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
        record("dot", WARN, f"DoT 可达：{', '.join(open_targets)}（系统/浏览器可能绕过 TUN DNS）")
    else:
        record("dot", PASS, "DoT(853) 已被阻断")


def check_kill(cmd: str, wait: float) -> None:
    print(f"→ 执行：{cmd}")
    subprocess.run(cmd, shell=True, check=False)  # noqa: S602 (user-supplied, intentional)
    time.sleep(wait)
    leaks = []
    ip = next((x for x in (try_get(u, 5) for u in IP_V4[:2]) if x), None)
    if ip:
        leaks.append(f"HTTP 仍可出网，出口 {ip}")
    for target in (("1.1.1.1", 443), ("223.5.5.5", 443)):
        try:
            socket.create_connection(target, timeout=4).close()
            if target[0] != "223.5.5.5":  # 223.5.5.5 属于引导 DNS 白名单，允许
                leaks.append(f"TCP 直连 {target[0]}:{target[1]} 成功")
        except OSError:
            pass
    if leaks:
        record("kill", FAIL, "进程被杀后仍有出站：" + "；".join(leaks))
    else:
        record("kill", PASS, "代理进程被杀后所有出站均失败（kill switch 生效）")
    print("→ 检测完毕，请重新启动代理客户端。")


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Airtight 泄漏检测")
    ap.add_argument("--home", default="CN", help="你的真实所在国家代码，默认 CN")
    ap.add_argument("--rounds", type=int, default=12, help="出口一致性请求次数")
    ap.add_argument("--kill-cmd", help='杀掉代理进程的命令，例如 "pkill -9 mihomo"')
    ap.add_argument("--kill-wait", type=float, default=3.0)
    ap.add_argument("--only", nargs="*", choices=["exit", "ipv6", "dns", "dot"])
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    todo = set(a.only or ["exit", "ipv6", "dns", "dot"])
    v4 = check_exit(a.rounds) if "exit" in todo or todo & {"ipv6", "dns"} else None
    if "ipv6" in todo:
        check_ipv6(v4, a.home)
    if "dns" in todo:
        check_dns(v4, a.home)
    if "dot" in todo:
        check_dot()
    if a.kill_cmd:
        check_kill(a.kill_cmd, a.kill_wait)
    record("webrtc", SKIP, "需浏览器检测：https://browserleaks.com/webrtc（公网 IP 只应出现代理出口）")

    if a.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        color = sys.stdout.isatty()
        palette = {PASS: "32", WARN: "33", FAIL: "31", SKIP: "90"}
        for r in results:
            tag = r["status"]
            if color:
                tag = f"\033[{palette[tag]}m{tag}\033[0m"
            print(f"[{tag}] {r['check']:<7} {r['detail']}")
    return 1 if any(r["status"] == FAIL for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
