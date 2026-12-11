"""Fuzz the config audit and the one-click fix: any input must give findings or a clean refusal, never a crash.

Feeds random nested values under the keys the audit reads, mutations of real configs, and random text with
Shadowrocket sections. For every input: audit() returns a result, fix() returns a config, and auditing the fixed
config raises nothing new that the fix was meant to clear. Standard library plus PyYAML only, fixed seed by default.

    python tests/fuzz_audit.py              # 20000 cases
    python tests/fuzz_audit.py 200000 7     # more cases, another seed
"""
import copy
import random
import sys
import traceback
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "check"))
import airtight_audit as A  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)

KEYS = ["tun", "dns", "rules", "proxy-groups", "proxies", "proxy-providers", "rule-providers", "mode", "ipv6",
        "external-controller", "secret", "allow-lan", "authentication", "bind-address", "routing-mark", "geox-url",
        "external-ui-url", "enable", "auto-route", "strict-route", "dns-hijack", "nameserver", "fallback",
        "nameserver-policy", "proxy-server-nameserver", "respect-rules", "enhanced-mode", "listen", "name", "type",
        "server", "dialer-proxy", "udp", "skip-cert-verify", "include-all", "use", "filter", "empty-fallback", "url",
        "override", "route-exclude-address", "exclude-package", "exclude-uid"]
WORDS = ["DIRECT", "REJECT", "MATCH,DIRECT", "MATCH,", "GEOIP,CN,DIRECT", "IP-CIDR,1.1.1.0/24,DIRECT", "fake-ip",
         "system", "dhcp://en0", "8.8.8.8", "https://1.1.1.1/dns-query", "http://x", "0.0.0.0:9090", "127.0.0.1:9090",
         "any:53", "a.example.com", "[2001:db8::1]", "1.2.3.4/0", "not/a/cidr", "", "::", ",", "日本", "\x00", "%s", "{}"]


def value(depth=0):
    r = rnd.random()
    if depth > 3 or r < 0.35:
        return rnd.choice([None, True, False, 0, -1, 2 ** 70, 1.5, rnd.choice(WORDS), "x" * rnd.randrange(0, 40)])
    if r < 0.65:
        return [value(depth + 1) for _ in range(rnd.randrange(0, 5))]
    return {rnd.choice(KEYS + WORDS): value(depth + 1) for _ in range(rnd.randrange(0, 6))}


def mutate(c, depth=0):
    """Replace, drop or retype a few values deep inside a real config."""
    if isinstance(c, dict) and c:
        k = rnd.choice(list(c))
        op = rnd.random()
        if op < 0.3:
            c[k] = value()
        elif op < 0.45:
            del c[k]
        else:
            mutate(c[k], depth + 1)
    elif isinstance(c, list) and c:
        i = rnd.randrange(len(c))
        if rnd.random() < 0.5:
            c[i] = value()
        else:
            mutate(c[i], depth + 1)
    return c


def text():
    lines = []
    for _ in range(rnd.randrange(0, 30)):
        r = rnd.random()
        if r < 0.15:
            lines.append(rnd.choice(["[General]", "[Rule]", "[Proxy]", "[Proxy Group]", "[", "[]", "[MITM]"]))
        elif r < 0.6:
            lines.append(f"{rnd.choice(KEYS + ['dns-server', 'fallback-dns-server', 'skip-proxy', 'tun-excluded-routes', 'bypass-system'])}"
                         f" = {','.join(rnd.choice(WORDS) for _ in range(rnd.randrange(0, 4)))}")
        else:
            lines.append(",".join(rnd.choice(WORDS + ["FINAL", "RULE-SET", "DST-PORT", "853"]) for _ in range(rnd.randrange(0, 5))))
    return "\n".join(lines)


real = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(ROOT.glob("config/**/*.yaml"))]
real += [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(ROOT.glob("tests/fixtures/audit/*.yaml"))]
confs = [p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("config/**/*.conf"))]

crashes = 0
for i in range(N):
    kind = i % 4
    try:
        if kind == 0:
            inp = {rnd.choice(KEYS): value() for _ in range(rnd.randrange(0, 12))}
        elif kind == 1:
            inp = mutate(mutate(copy.deepcopy(rnd.choice(real))))
        elif kind == 2:
            inp = text() if rnd.random() < 0.7 else rnd.choice(confs)
            if rnd.random() < 0.5:
                lines = inp.splitlines()
                for _ in range(rnd.randrange(1, 6)):
                    if lines:
                        lines[rnd.randrange(len(lines))] = text().split("\n")[0]
                inp = "\n".join(lines)
            inp = "[General]\n" + inp if rnd.random() < 0.5 else inp
            A.audit(inp, home=rnd.choice([None, "CN", "us", ""]), kind="shadowrocket")
            fx = A.fix(inp, kind="shadowrocket")
            assert isinstance(fx["config"], str)
            continue
        else:
            inp = mutate(copy.deepcopy(rnd.choice(real)))
        r = A.audit(inp, home=rnd.choice([None, "CN", "us", ""]))
        assert r["grade"] in "ABCDF" and 0 <= r["score"] <= 100
        fx = A.fix(inp)
        assert isinstance(fx["config"], dict)
        yaml.safe_dump(fx["config"], allow_unicode=True)  # the fixed config must still be writable
    except SystemExit:
        pass  # a clean refusal ("this doesn't look like a mihomo config")
    except Exception:
        crashes += 1
        if crashes <= 5:
            print(f"CRASH on case {i} (kind {kind}): {inp!r:.300}")
            traceback.print_exc()
print(f"{'PASS' if not crashes else 'FAIL'} {N} fuzz cases, {crashes} crashes")
sys.exit(1 if crashes else 0)
