"""Measure the config audit on a generated library of leaky and safe configs.

Leaky samples: each of Airtight's own configs with one, two or three known leaks planted (each leak has the finding id
it must raise). Safe samples: the same configs with changes that must not raise anything (other encrypted resolvers,
extra IP nodes, extra DIRECT rules with no-resolve, a local controller with a long secret...).

Reports and enforces: detection rate >= 99% of planted leaks, false positives <= 1% of safe samples, and the one-click
fix clearing >= 80% of the findings it sees (info notes left out). The library is synthetic: the leaks are the ones
the rules were written for, so this guards against regressions; it does not measure leaks nobody has catalogued.

    python tests/test_corpus.py            # 600 leaky + 300 safe per kind, fixed seed
    python tests/test_corpus.py 5000       # more leaky samples
"""
import copy
import random
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "check"))
import airtight_audit as A  # noqa: E402

N_LEAKY = int(sys.argv[1]) if len(sys.argv) > 1 else 600
N_SAFE = max(300, N_LEAKY // 2)
rnd = random.Random(20261209)


def first_select(c):
    return next(g for g in c["proxy-groups"] if g.get("type") == "select")


def setin(c, path, v):
    d = c
    for k in path[:-1]:
        d = d.setdefault(k, {})
    d[path[-1]] = v
    return c


# ---- mihomo: planted leaks -> the finding each must raise
M_LEAKS = {
    "tun-off": lambda c: setin(c, ["tun", "enable"], False),
    "tun-no-route": lambda c: setin(c, ["tun", "auto-route"], False),
    "tun-loose": lambda c: setin(c, ["tun", "strict-route"], False),
    "dns-not-hijacked": lambda c: setin(c, ["tun", "dns-hijack"], []),
    "dns-off": lambda c: setin(c, ["dns", "enable"], False),
    "dns-not-fakeip": lambda c: setin(c, ["dns", "enhanced-mode"], "redir-host"),
    "dns-system": lambda c: setin(c, ["dns", "nameserver"], ["system"]),
    "dns-plain-direct": lambda c: setin(setin(c, ["dns", "nameserver"], ["8.8.8.8"]), ["dns", "respect-rules"], False),
    "dns-direct": lambda c: setin(c, ["dns", "respect-rules"], False),
    "dns-cn-default": lambda c: setin(c, ["dns", "nameserver"], ["https://223.5.5.5/dns-query"]),
    "dns-fallback": lambda c: setin(c, ["dns", "fallback"], ["https://1.0.0.1/dns-query"]),
    "dns-policy-system": lambda c: setin(c, ["dns", "nameserver-policy"], {"+.example.org": "system"}),
    "dns-listen-open": lambda c: setin(c, ["dns", "listen"], "0.0.0.0:1053"),
    "dot-open": lambda c: c.update(rules=[r for r in c["rules"] if not r.startswith("DST-PORT,853")]) or c,
    "match-direct": lambda c: c.update(rules=[r for r in c["rules"] if not r.startswith("MATCH,")] + ["MATCH,DIRECT"]) or c,
    "no-match": lambda c: c.update(rules=[r for r in c["rules"] if not r.startswith("MATCH,")]) or c,
    "group-direct-auto": lambda c: c["proxy-groups"].append({"name": "auto", "type": "url-test", "proxies": ["DIRECT"],
                                                             "url": "https://www.gstatic.com/generate_204"}) or c,
    "group-direct-select": lambda c: first_select(c).setdefault("proxies", []).append("DIRECT") or c,
    "group-empty-direct": lambda c: c["proxy-groups"].append({"name": "f", "type": "select", "filter": "HK"}) or c,
    "node-domain": lambda c: c.setdefault("proxies", []).append({"name": "d", "type": "ss", "server": "n.example.com",
                                                                  "port": 1, "cipher": "aes-128-gcm", "password": "x"}) or c,
    "landing-udp": lambda c: c.update(rules=[r for r in c["rules"] if not ("NETWORK,UDP" in r.upper() and r.upper().endswith("REJECT"))])
    or c.setdefault("proxies", []).append({"name": "l", "type": "socks5", "server": "198.51.100.9",
                                                                  "port": 1, "dialer-proxy": "x"}) or c,
    "ipv6-on": lambda c: c.update(ipv6=True) or c,
    "controller-open": lambda c: c.update({"external-controller": "0.0.0.0:9090"}) or c.pop("secret", None) or c,
    "controller-no-secret": lambda c: c.update({"external-controller": "127.0.0.1:9090"}) or c.pop("secret", None) or c,
    "controller-weak-secret": lambda c: c.update({"external-controller": "127.0.0.1:9090", "secret": "abc"}) or c,
    "allow-lan": lambda c: c.update({"allow-lan": True, "authentication": ["u:a-long-password"]}) or c,
    "lan-no-auth": lambda c: c.update({"allow-lan": True}) or c.pop("authentication", None) or c,
    "proxy-provider-http": lambda c: c.setdefault("proxy-providers", {}).update(
        sub={"type": "http", "url": "http://sub.example.com/x", "path": "./s.yaml"}) or c,
    "rule-provider-http": lambda c: c.setdefault("rule-providers", {}).update(
        r={"type": "http", "behavior": "domain", "url": "http://r.example.com/x", "path": "./r.yaml"}) or c,
    "geox-url-http": lambda c: c.update({"geox-url": {"geosite": "http://g.example.com/geosite.dat"}}) or c,
    "external-ui-url-http": lambda c: c.update({"external-ui-url": "http://u.example.com/ui.zip"}) or c,
    "skip-cert-verify": lambda c: c.setdefault("proxies", []).append({"name": "t", "type": "trojan", "server": "198.51.100.7",
                                                                       "port": 443, "password": "x", "skip-cert-verify": True}) or c,
    "mode-direct": lambda c: c.update(mode="direct") or c,
    "tun-exclude-public": lambda c: setin(c, ["tun", "route-exclude-address"], ["10.0.0.0/8", "104.16.0.0/12"]),
    "tun-exclude-apps": lambda c: setin(c, ["tun", "exclude-package"], ["com.example.app"]),
    "ip-rule-resolve": lambda c: setin(c, ["dns", "enhanced-mode"], "redir-host") and c["rules"].insert(1, "IP-CIDR,203.0.113.0/24,DIRECT") or c,
}
# planting one leak can bring its neighbours (dns-off also hides dns-* findings): only the planted id is required
M_SAFE = [
    lambda c: setin(c, ["dns", "nameserver"], [rnd.choice(["https://9.9.9.9/dns-query", "tls://1.1.1.1", "quic://dns.adguard-dns.com"])]),
    lambda c: c.setdefault("proxies", []).append({"name": f"ip{rnd.randrange(999)}", "type": "ss",
                                                  "server": f"198.51.100.{rnd.randrange(1, 250)}", "port": 8388,
                                                  "cipher": "aes-128-gcm", "password": "x"}) or c,
    lambda c: c["rules"].insert(1, rnd.choice(["DOMAIN-SUFFIX,example.cn,DIRECT", "IP-CIDR,203.0.113.0/24,DIRECT,no-resolve",
                                               "GEOIP,JP,DIRECT,no-resolve", "DOMAIN,ads.example.com,REJECT"])) or c,
    lambda c: c.update({"external-controller": "127.0.0.1:9090", "secret": "s3cr3t-" + "x" * rnd.randrange(10, 30)}) or c,
    lambda c: c.update({"allow-lan": False}) or c,
    lambda c: setin(c, ["tun", "route-exclude-address"], ["192.168.0.0/16", "fd00::/8"]),
    lambda c: c.setdefault("proxy-providers", {}).update(
        sub={"type": "http", "url": "https://sub.example.com/x", "path": "./s.yaml"}) or c,
    lambda c: setin(c, ["dns", "nameserver-policy"], {"geosite:cn": "https://223.5.5.5/dns-query", "+.lan": "system"}),
    lambda c: c.update({"geox-url": {"geoip": "https://g.example.com/geoip.dat"}}) or c,
    lambda c: c["proxy-groups"].append({"name": "x", "type": "select", "proxies": [p["name"] for p in c.get("proxies", [])] or ["REJECT"]}) or c,
]

# ---- Shadowrocket
def sr_set(key, val):
    def f(t):
        if re.search(rf"(?m)^{re.escape(key)}\s*=", t):
            return re.sub(rf"(?m)^{re.escape(key)}\s*=.*$", f"{key} = {val}", t)
        return t.replace("[General]\n", f"[General]\n{key} = {val}\n", 1)
    return f


S_LEAKS = {
    "sr-udp": lambda t: re.sub(r"(?m)^udp-policy-not-supported-behaviour.*\n", "", t),
    "sr-ipv6": sr_set("ipv6", "true"),
    "sr-dns-system": sr_set("dns-server", "system"),
    "sr-dns-cn": sr_set("dns-server", "https://223.5.5.5/dns-query"),
    "sr-dns-plain": sr_set("dns-server", "8.8.8.8"),
    "sr-final-direct": lambda t: re.sub(r"(?m)^FINAL,[^\n]*", "FINAL,DIRECT", t),
    "sr-dot": lambda t: re.sub(r"(?m)^DST-PORT,853,REJECT\n", "", t),
    "sr-bypass-system": sr_set("bypass-system", "true"),
    "sr-fallback-system": sr_set("fallback-dns-server", "system"),
    "sr-dns-direct-system": sr_set("dns-direct-system", "true"),
    "sr-tun-exclude-public": sr_set("tun-excluded-routes", "10.0.0.0/8,104.16.0.0/12"),
    "sr-skip-proxy-wide": sr_set("skip-proxy", "192.168.0.0/16,*.example.com"),
    "sr-ruleset-http": lambda t: t.replace("[Rule]\n", "[Rule]\nRULE-SET,http://r.example.com/list,DIRECT\n", 1),
    "sr-skip-cert-verify": lambda t: re.sub(r"(?m)^\[Proxy\]\n", "[Proxy]\nT = trojan,198.51.100.7,443,password=x,skip-cert-verify=true\n", t)
    if "[Proxy]" in t else t + "\n[Proxy]\nT = trojan,198.51.100.7,443,password=x,skip-cert-verify=true\n",
}
S_SAFE = [
    sr_set("dns-server", "https://9.9.9.9/dns-query,https://1.1.1.1/dns-query"),
    lambda t: t.replace("[Rule]\n", "[Rule]\nDOMAIN-SUFFIX,example.cn,DIRECT\n", 1),
    lambda t: t.replace("[Rule]\n", "[Rule]\nRULE-SET,https://r.example.com/list,REJECT\n", 1),
    sr_set("skip-proxy", "192.168.0.0/16,10.0.0.0/8,*.local,localhost"),
    sr_set("tun-excluded-routes", "10.0.0.0/8,192.168.0.0/16"),
]


HIDES = {"tun-off": {"tun-no-route", "tun-loose", "dns-not-hijacked", "tun-exclude-public", "tun-exclude-apps"},
         "dns-off": {"dns-not-fakeip", "dns-system", "dns-plain-direct", "dns-direct", "dns-cn-default", "dns-fallback",
                     "dns-listen-open"},
         "no-match": {"match-direct"}, "match-direct": {"no-match"},
         "dns-system": {"dns-plain-direct", "dns-cn-default", "dns-direct"}, "dns-plain-direct": {"dns-cn-default", "dns-direct", "dns-system"},
         "dns-cn-default": {"dns-system", "dns-plain-direct"},
         "controller-open": {"controller-no-secret", "controller-weak-secret"},
         "controller-no-secret": {"controller-open", "controller-weak-secret"},
         "controller-weak-secret": {"controller-open", "controller-no-secret"},
         "allow-lan": {"lan-no-auth"}, "lan-no-auth": {"allow-lan"},
         "sr-dns-system": {"sr-dns-cn", "sr-dns-plain"}, "sr-dns-cn": {"sr-dns-system", "sr-dns-plain"},
         "sr-dns-plain": {"sr-dns-system", "sr-dns-cn"}, "sr-dot": set(), "sr-final-direct": set()}


def extras(names, first):
    """One or two more leaks that don't switch off or replace what another planted leak needs."""
    for _ in range(50):
        pick = [first] + rnd.sample(names, rnd.choice((0, 1, 2)))
        if len(set(pick)) == len(pick) and all(b not in HIDES.get(a, set()) for a in pick for b in pick if a != b):
            return pick
    return [first]


def bad(findings):
    return [f["id"] for f in findings if f["level"] in (A.HIGH, A.MEDIUM, A.LOW)]


def run(kind, bases, leaks, safes, audit_one, fix_one, dup):
    planted = caught = fp = safe_n = 0
    seen = fixed = 0
    misses: dict = {}
    left: dict = {}
    newly: set = set()
    names = sorted(leaks)
    for i in range(N_LEAKY):
        base = bases[i % len(bases)]
        pick = extras(names, names[i % len(names)])
        s = dup(base)
        for k in pick:
            s = leaks[k](s)
        r = audit_one(s)
        got = {f["id"] for f in r}
        for k in set(pick):
            planted += 1
            if k in got:
                caught += 1
            else:
                misses[k] = misses.get(k, 0) + 1
        fx = fix_one(s)
        if fx["new"]:
            newly.update(fx["new"])
        counted = [f for f in r if f["level"] != A.INFO]
        seen += len(counted)
        fixed += len([f for f in counted if f["id"] in fx["fixed"]])
        for f in counted:
            if f["id"] not in fx["fixed"]:
                left[f["id"]] = left.get(f["id"], 0) + 1
    for i in range(N_SAFE):
        s = dup(bases[i % len(bases)])
        for f in rnd.sample(safes, rnd.randint(1, min(3, len(safes)))):
            s = f(s)
        safe_n += 1
        b = bad(audit_one(s))
        if b:
            fp += 1
            if fp <= 3:
                print(f"  false positive in a safe {kind} sample: {b}")
    det, fpr, fxr = caught / planted, fp / safe_n, fixed / max(1, seen)
    print(f"{kind}: {N_LEAKY} leaky samples ({planted} planted leaks, {len(leaks)} kinds), {safe_n} safe samples")
    print(f"  detection {det:.2%}  false positives {fpr:.2%}  one-click fix cleared {fixed}/{seen} = {fxr:.1%}")
    if misses:
        print(f"  missed: {misses}")
    print(f"  left for a person: {dict(sorted(left.items(), key=lambda x: -x[1]))}")
    if newly:
        print(f"  the fix raised new findings: {sorted(newly)}")
    return det >= 0.99 and fpr <= 0.01 and fxr >= 0.80 and not newly


m_bases = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(ROOT.glob("config/**/*.yaml"))]
s_bases = [p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("config/**/*.conf"))]



ok = True
ok &= run("mihomo", m_bases, M_LEAKS, M_SAFE, lambda c: A.audit_mihomo(c, "CN"), lambda c: A.fix_mihomo(c, "CN"), copy.deepcopy)
ok &= run("shadowrocket", s_bases, S_LEAKS, S_SAFE, lambda t: A.audit_shadowrocket(t, "CN"), lambda t: A.fix_shadowrocket(t, "CN"), str)
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
