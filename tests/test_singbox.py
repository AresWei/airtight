"""sing-box output: every profile, the leak rules, and the Clash → sing-box node conversion.

    python tests/test_singbox.py                 # structure only
    SING_BOX=/path/to/sing-box python tests/test_singbox.py   # also `sing-box check` on every output
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tools")]
import airtight_gen as gen  # noqa: E402

SING_BOX = os.environ.get("SING_BOX")
NODES = gen.parse_subscription((ROOT / "tests/fixtures/clash-subscription.yaml").read_text(encoding="utf-8"))
GROUP_TYPES = {"selector", "urltest"}
failed = 0


def report(name: str, problems: list[str]) -> None:
    global failed
    print(("FAIL " if problems else "PASS ") + name + "".join(f"\n  {p}" for p in problems))
    failed += bool(problems)


def check_config(c: dict, profile: dict, linux: bool) -> list[str]:
    p = []
    obs = {o["tag"]: o for o in c["outbounds"]}
    groups = {t: o for t, o in obs.items() if o["type"] in GROUP_TYPES}
    nodes = {t: o for t, o in obs.items() if o["type"] not in GROUP_TYPES | {"direct"}}
    landing_names = {l["name"] for l in profile.get("landing", [])}
    for t, g in groups.items():
        if "direct" in g["outbounds"]:
            p.append(f"group {t} contains direct")
        if not g["outbounds"]:
            p.append(f"group {t} is empty")
        for m in g["outbounds"]:
            if m not in obs:
                p.append(f"group {t} names {m!r}, which is not an outbound")
    # first hops: what the machine connects to itself. A landing is never one, unless via = "none"
    for t, o in nodes.items():
        if t in landing_names:
            via = next(l.get("via", "front") for l in profile["landing"] if l["name"] == t)
            if via != "none" and not o.get("detour"):
                p.append(f"landing {t} has no detour: it would be a first hop")
        if o.get("detour") and o["detour"] not in obs:
            p.append(f"{t}: detour {o['detour']!r} is not an outbound")
    junk = re.compile(gen.JUNK)
    for t in nodes:
        if junk.search(t):
            p.append(f"a junk node made it in: {t}")
    r = c["route"]
    if r["final"] not in groups:
        p.append(f"route.final {r['final']!r} is not a group")
    actions = [x.get("action", "route") for x in r["rules"]]
    first_out = actions.index("route") if "route" in actions else len(actions)
    must_reject = [{"port": 853}, {"ip_version": 6}]
    for m in must_reject:
        i = next((k for k, x in enumerate(r["rules"]) if all(x.get(a) == v for a, v in m.items())), None)
        if i is None or r["rules"][i].get("action") != "reject":
            p.append(f"no reject rule for {m}")
        elif i > first_out:
            p.append(f"the reject rule for {m} comes after a routing rule")
    if not any(x.get("action") == "reject" and "dns.google" in x.get("domain_suffix", []) for x in r["rules"]):
        p.append("DoH hosts are not rejected")
    for x in r["rules"]:
        if x.get("outbound") and x["outbound"] not in obs:
            p.append(f"a rule routes to {x['outbound']!r}, which is not an outbound")
    tags = {s["tag"] for s in r.get("rule_set", [])}
    for x in r["rules"] + c["dns"]["rules"]:
        for t in x.get("rule_set", []):
            if t not in tags:
                p.append(f"rule-set {t} is used but not defined")
    for s in r.get("rule_set", []):
        if s.get("download_detour") not in groups:
            p.append(f"rule-set {s['tag']} is not downloaded through the proxy")
    d = c["dns"]
    remote = next((s for s in d["servers"] if s["tag"] == d["final"]), None)
    if not remote or remote.get("detour") not in groups:
        p.append("the default DNS server does not go through the proxy")
    if d.get("strategy") != "ipv4_only":
        p.append("DNS is not IPv4 only")
    if not any(s["type"] == "fakeip" for s in d["servers"]):
        p.append("no fake-ip")
    if any(s.get("type") in ("udp", "tcp", "local") for s in d["servers"]):
        p.append("a plain DNS server: queries could be read on the way")
    tun = c["inbounds"][0]
    if not (tun["type"] == "tun" and tun.get("strict_route") and tun.get("auto_route")):
        p.append("TUN is not auto_route with strict_route")
    if linux != ("default_mark" in r):
        p.append("default_mark is set" + ("" if linux else " outside Linux"))
    if region_direct(profile) == "none" and any(x.get("outbound") == "direct" and "rule_set" in x and
                                                 any(t.startswith(("geosite-cn", "geoip-cn")) for t in x["rule_set"])
                                                 for x in r["rules"]):
        p.append("direct = none, yet Chinese sites go direct")
    return p


def region_direct(profile: dict) -> str:
    return profile.get("region", {}).get("direct", "home")


def sing_box_check(text: str) -> str | None:
    if not SING_BOX:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        f.write(text)
    try:
        r = subprocess.run([SING_BOX, "check", "-c", f.name], capture_output=True, text=True)
        return None if r.returncode == 0 else (r.stderr or r.stdout).strip()[:300]
    finally:
        os.unlink(f.name)


# --- every profile, as the sing-box apps and as sing-box on Linux
profiles = sorted(ROOT.glob("profiles/**/*.toml")) + sorted(ROOT.glob("tests/fixtures/*.toml"))
for path in profiles:
    profile = tomllib.loads(path.read_text(encoding="utf-8"))
    for linux in (False, True):
        problems = []
        try:
            text, warnings, notes = gen.generate(profile, "sing-box", path.name, profile.get("lang", "en"), nodes=NODES, linux=linux)
            c = json.loads(text)
            problems += check_config(c, profile, linux)
            err = sing_box_check(text)
            if err:
                problems.append(f"sing-box check: {err}")
            if profile.get("front", {}).get("source", "airport") == "airport":
                if not any("ssr" in w for w in warnings):
                    problems.append("the ssr node was left out without a warning")
        except gen.ProfileError as e:
            problems.append(f"error: {e}")
        report(f"{path.relative_to(ROOT).as_posix()}{' (linux)' if linux else ''}", problems)

# --- the region filter: the overseas preset pins Japan, so only Japanese nodes are in the front
prof = tomllib.loads((ROOT / "profiles/overseas.toml").read_text(encoding="utf-8"))
c = json.loads(gen.generate(prof, "sing-box", nodes=NODES)[0])
front = next(o for o in c["outbounds"] if o["tag"] == gen.FRONT)
report("region.exit = JP keeps only Japanese nodes",
       [] if front["outbounds"] and all(("日本" in t or "Tokyo" in t) for t in front["outbounds"]) else [f"front: {front['outbounds']}"])

# --- fail closed: no nodes, or none left after the filters
prof = tomllib.loads((ROOT / "profiles/direct.toml").read_text(encoding="utf-8"))
for name, nodes in (("no provider nodes", None), ("only junk nodes", [n for n in NODES if "流量" in n["name"] or "到期" in n["name"]])):
    try:
        gen.generate(prof, "sing-box", nodes=nodes)
        report(f"{name}: refused", ["a config was made"])
    except gen.ProfileError:
        report(f"{name}: refused", [])

# --- node conversion
cases = {
    "ss with obfs": ({"name": "a", "type": "ss", "server": "192.0.2.1", "port": 1, "cipher": "aes-128-gcm", "password": "p",
                      "plugin": "obfs", "plugin-opts": {"mode": "tls", "host": "h"}},
                     {"type": "shadowsocks", "method": "aes-128-gcm", "plugin": "obfs-local", "plugin_opts": "obfs=tls;obfs-host=h"}),
    "vless reality": ({"name": "b", "type": "vless", "server": "192.0.2.2", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "flow": "xtls-rprx-vision",
                       "tls": True, "servername": "s", "reality-opts": {"public-key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short-id": "01"}},
                      {"type": "vless", "flow": "xtls-rprx-vision",
                       "tls": {"enabled": True, "server_name": "s", "reality": {"enabled": True, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short_id": "01"},
                               "utls": {"enabled": True, "fingerprint": "chrome"}}}),
    "vmess ws": ({"name": "c", "type": "vmess", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "alterId": 0, "cipher": "auto",
                  "network": "ws", "ws-opts": {"path": "/p", "headers": {"Host": "h"}}},
                 {"type": "vmess", "transport": {"type": "ws", "path": "/p", "headers": {"Host": "h"}}}),
    "vmess ws, ?ed= in the path": ({"name": "c2", "type": "vmess", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                    "network": "ws", "ws-opts": {"path": "/p?ed=2048"}},
                                   {"type": "vmess", "transport": {"type": "ws", "path": "/p", "max_early_data": 2048,
                                                                   "early_data_header_name": "Sec-WebSocket-Protocol"}}),
    "vless ws, early data in the path": ({"name": "c3", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                          "network": "ws", "ws-opts": {"path": "/p", "max-early-data": 2048}},
                                         {"type": "vless", "transport": {"type": "ws", "path": "/p", "max_early_data": 2048, "early_data_header_name": None}}),
    "vless ws with v2ray-http-upgrade": ({"name": "c4", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                          "network": "ws", "ws-opts": {"path": "/u", "headers": {"host": "h"}, "v2ray-http-upgrade": True}},
                                         {"type": "vless", "transport": {"type": "httpupgrade", "path": "/u", "host": "h", "headers": None}}),
    "trojan ws: ?ed= among other parameters": ({"name": "c5", "type": "trojan", "server": "192.0.2.3", "port": 443, "password": "p",
                                                "network": "ws", "ws-opts": {"path": "/p?a=1&ed=2048&b=2", "max-early-data": 64}},
                                               {"type": "trojan", "transport": {"type": "ws", "path": "/p?a=1&b=2", "max_early_data": 2048}}),
    "vmess ws: ?ed=0 turns early data off": ({"name": "c6", "type": "vmess", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                              "network": "ws", "ws-opts": {"path": "/p?ed=0", "max-early-data": 2048}},
                                             {"type": "vmess", "transport": {"type": "ws", "path": "/p", "max_early_data": None}}),
    "vmess ws: ?ed= that isn't a number stays in the path": ({"name": "c7", "type": "vmess", "server": "192.0.2.3", "port": 443,
                                                              "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "network": "ws", "ws-opts": {"path": "/p?ed=abc&ed=2048"}},
                                                             {"type": "vmess", "transport": {"type": "ws", "path": "/p?ed=abc&ed=2048", "max_early_data": None}}),
    "vless ws: an early data header name is kept": ({"name": "c8", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                                     "network": "ws", "ws-opts": {"path": "/p", "max-early-data": 2048, "early-data-header-name": "X-Ed"}},
                                                    {"type": "vless", "transport": {"type": "ws", "max_early_data": 2048, "early_data_header_name": "X-Ed"}}),
    "vless httpupgrade: ?ed= comes off the path": ({"name": "c9", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a",
                                                    "network": "ws", "ws-opts": {"path": "/u?ed=2048", "v2ray-http-upgrade": True}},
                                                   {"type": "vless", "transport": {"type": "httpupgrade", "path": "/u", "max_early_data": None}}),
    "vmess ws with TLS: no servername, the Host is the TLS name": ({"name": "c10", "type": "vmess", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "tls": True,
                                                                   "network": "ws", "ws-opts": {"path": "/p", "headers": {"host": "h"}}},
                                                                  {"type": "vmess", "tls": {"server_name": "h"}, "transport": {"headers": {"host": "h"}}}),
    "vless ws with TLS: servername wins over the Host": ({"name": "c11", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "tls": True, "servername": "s",
                                                         "network": "ws", "ws-opts": {"path": "/p", "headers": {"Host": "h"}}},
                                                        {"type": "vless", "tls": {"server_name": "s"}, "transport": {"headers": {"Host": "h"}}}),
    "vless httpupgrade with TLS: no servername, the Host is the TLS name": ({"name": "c12", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "tls": True,
                                                                            "network": "ws", "ws-opts": {"path": "/u", "headers": {"Host": "h"}, "v2ray-http-upgrade": True}},
                                                                           {"type": "vless", "tls": {"server_name": "h"}, "transport": {"type": "httpupgrade", "host": "h"}}),
    "trojan ws: an empty Host, the sni is the Host": ({"name": "c13", "type": "trojan", "server": "192.0.2.3", "port": 443, "password": "p", "sni": "s",
                                                      "network": "ws", "ws-opts": {"path": "/p", "headers": {"X-A": "1", "host": ""}}},
                                                     {"type": "trojan", "tls": {"server_name": "s"}, "transport": {"headers": {"X-A": "1", "Host": "s", "host": None}}}),
    "trojan ws: the Host is not the TLS name": ({"name": "c14", "type": "trojan", "server": "192.0.2.3", "port": 443, "password": "p",
                                                "network": "ws", "ws-opts": {"path": "/p", "headers": {"Host": "h"}}},
                                               {"type": "trojan", "tls": {"server_name": None}, "transport": {"headers": {"Host": "h"}}}),
    "vless ws with TLS: a null Host is no name": ({"name": "c15", "type": "vless", "server": "192.0.2.3", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "tls": True,
                                                  "network": "ws", "ws-opts": {"path": "/p", "headers": {"Host": None}}},
                                                 {"type": "vless", "tls": {"server_name": None}, "transport": {"headers": None}}),
    "trojan httpupgrade: sing-box takes the Host from the sni": ({"name": "c16", "type": "trojan", "server": "192.0.2.3", "port": 443, "password": "p", "sni": "s",
                                                                 "network": "ws", "ws-opts": {"path": "/u", "v2ray-http-upgrade": True}},
                                                                {"type": "trojan", "tls": {"server_name": "s"}, "transport": {"type": "httpupgrade", "headers": None}}),
    "trojan: TLS by default": ({"name": "d", "type": "trojan", "server": "192.0.2.4", "port": 443, "password": "p", "sni": "s"},
                               {"type": "trojan", "tls": {"enabled": True, "server_name": "s"}}),
    "hysteria2 port hopping": ({"name": "e", "type": "hysteria2", "server": "192.0.2.5", "port": 443, "ports": "443,20000-30000",
                                "password": "p", "up": "30 Mbps"},
                               {"type": "hysteria2", "server_ports": ["443:443", "20000:30000"], "up_mbps": 30}),
    "tuic": ({"name": "f", "type": "tuic", "server": "192.0.2.6", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "password": "p", "reduce-rtt": True},
             {"type": "tuic", "zero_rtt_handshake": True, "tls": {"enabled": True, "alpn": ["h3"]}}),
    "tuic: an empty alpn offers none, as in mihomo": ({"name": "f2", "type": "tuic", "server": "192.0.2.6", "port": 443, "uuid": "1b2a3c4d-0000-4000-8000-00000000000a", "password": "p", "alpn": []},
                                                      {"type": "tuic", "tls": {"alpn": None}}),
    "socks5 with udp: false is TCP only": ({"name": "g", "type": "socks5", "server": "192.0.2.7", "port": 1080, "udp": False},
                                           {"type": "socks", "version": "5", "network": "tcp"}),
}
for name, (clash, want) in cases.items():   # None in want: the key must be absent
    got = gen.clash_to_singbox(clash)

    def sub(w, g, path=""):
        out = []
        for k, v in w.items():
            if isinstance(v, dict):
                out += sub(v, g.get(k, {}) if isinstance(g.get(k), dict) else {}, f"{path}{k}.")
            elif g.get(k) != v:
                out.append(f"{path}{k}: {g.get(k)!r}, want {v!r}")
        return out
    problems = sub(want, got)
    if SING_BOX and not problems:
        cfg = {"outbounds": [got], "route": {"final": got["tag"]}}
        err = sing_box_check(json.dumps(cfg))
        if err:
            problems.append(f"sing-box check: {err}")
    report(f"convert {name}", problems)
for name, clash in (("ssr", {"name": "x", "type": "ssr", "server": "192.0.2.9", "port": 1}),
                    ("wireguard", {"name": "y", "type": "wireguard", "server": "192.0.2.9", "port": 1}),
                    ("no server", {"name": "z", "type": "ss", "port": 1})):
    try:
        gen.clash_to_singbox(clash)
        report(f"convert {name}: refused", ["converted"])
    except ValueError:
        report(f"convert {name}: refused", [])

# --- subscriptions
sb_sub = json.dumps({"outbounds": [{"type": "selector", "tag": "s", "outbounds": ["n"]},
                                   {"type": "shadowsocks", "tag": "n", "server": "192.0.2.1", "server_port": 1, "method": "aes-128-gcm", "password": "p"},
                                   {"type": "direct", "tag": "direct"}]})
got = gen.parse_subscription(sb_sub)
report("a sing-box subscription: its nodes, not its groups", [] if [o["tag"] for o in got] == ["n"] else [str(got)])
for name, text in (("share links", "ss://YWVzLTEyOC1nY206cA@192.0.2.1:1#a\nvmess://eyJ2IjoiMiJ9\n"),
                   ("base64 of share links", "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0FAMTkyLjAuMi4xOjEjYQo=")):
    try:
        gen.parse_subscription(text)
        report(f"{name}: a clear error", ["accepted"])
    except gen.ProfileError as e:
        report(f"{name}: a clear error", [] if "Clash" in str(e) else [str(e)])

# --- a hostile subscription: whatever sing-box would refuse is left out with a reason, never written into the config
U = "1b2a3c4d-0000-4000-8000-000000000001"
hostile = [{"name": "c20", "type": "ss", "server": "192.0.2.1", "port": 1, "cipher": "chacha20", "password": "x"},
           {"name": "k2022", "type": "ss", "server": "192.0.2.1", "port": 1, "cipher": "2022-blake3-aes-128-gcm", "password": "short"},
           {"name": "tuic4", "type": "tuic", "server": "192.0.2.1", "port": 1, "token": "t"},
           {"name": "bigport", "type": "trojan", "server": "192.0.2.1", "port": 70000, "password": "x"},
           {"name": "pin", "type": "hysteria2", "server": "192.0.2.1", "port": 1, "password": "x", "skip-cert-verify": True, "fingerprint": "aa"},
           {"name": "biged", "type": "vmess", "server": "192.0.2.1", "port": 1, "uuid": U, "network": "ws", "ws-opts": {"path": "/?ed=99999999999"}},
           {"name": "infed", "type": "vmess", "server": "192.0.2.1", "port": 1, "uuid": U, "network": "ws", "ws-opts": {"max-early-data": float("inf")}},
           {"name": "wsbad", "type": "vmess", "server": "192.0.2.1", "port": 1, "uuid": U, "network": "ws", "ws-opts": "oops"},
           {"name": "direct", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "x"},
           {"name": gen.FRONT, "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "x"},
           {"type": "socks", "tag": 5, "server": "192.0.2.1", "server_port": 1},
           {"type": "socks", "tag": "sb", "server": "192.0.2.1", "server_port": 1, "detour": "proxy", "domain_resolver": "dns-direct"},
           {"name": "hy", "type": "hy2", "server": "192.0.2.1", "port": 443, "password": "x", "up": "1 Gbps", "down": "500 Kbps"},
           {"type": "shadowsocks", "tag": "sb-c20", "server": "192.0.2.1", "server_port": 1, "method": "chacha20", "password": "x"},
           {"type": "vless", "tag": "sb-uuid", "server": "192.0.2.1", "server_port": 1, "uuid": "bad"},
           {"name": "ok", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "x"}]
profile = tomllib.loads((ROOT / "profiles/chain.toml").read_text(encoding="utf-8"))
text, warns, _ = gen.generate(profile, "sing-box", "chain.toml", "en", nodes=hostile)
cfg = json.loads(text)
tags = {o["tag"] for o in cfg["outbounds"]}
hy = next(o for o in cfg["outbounds"] if o["tag"] == "hy")
problems = [t for t in ("c20", "k2022", "tuic4", "bigport", "biged", "infed", "pin", "sb-c20", "sb-uuid") if t in tags]
problems += [] if {"wsbad", "sb", "hy", "ok"} <= tags else ["a usable node was dropped"]
problems += [] if hy.get("up_mbps") == 1000 and "down_mbps" not in hy else [f"bandwidth {hy}"]
problems += [] if "detour" not in next(o for o in cfg["outbounds"] if o["tag"] == "sb") else ["a copied node kept its detour"]
problems += [] if sum("left out" in w for w in warns) == 2 else [f"warnings {warns}"]
if SING_BOX and not problems:
    err = sing_box_check(text)
    problems += [err] if err else []
report("a hostile subscription: refused nodes left out, the rest checks", problems)

print(f"\n{'FAILED' if failed else 'ok'}: {failed} failing")
sys.exit(1 if failed else 0)
