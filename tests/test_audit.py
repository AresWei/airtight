"""The audit finds every leak in deliberately leaky configs, and none (high or medium) in Airtight's own.

    python tests/test_audit.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "check"))
import airtight_audit as audit  # noqa: E402

EXPECT = {
    "leaky.yaml": {"tun-off", "dns-not-fakeip", "dns-plain-direct", "dns-cn-default", "dns-fallback", "dot-open",
                   "match-direct", "group-direct-auto", "group-direct-select", "group-empty-direct", "landing-udp",
                   "ipv6-on", "controller-open", "allow-lan", "no-routing-mark", "node-domain", "ip-rule-resolve", "lan-no-auth"},
    "loose-tun.yaml": {"tun-loose", "dns-not-hijacked", "dns-direct", "dot-open", "no-match"},
    "leaky.conf": {"sr-udp", "sr-ipv6", "sr-dns-system", "sr-dns-cn", "sr-dns-plain", "sr-final-direct", "sr-dot",
                   "sr-on-demand", "sr-fallback-system"},
}
failed = 0
for name, want in EXPECT.items():
    r = audit.audit((ROOT / "tests/fixtures/audit" / name).read_text(encoding="utf-8"), home="CN")
    got = {f["id"] for f in r["findings"]}
    ok = got == want and r["grade"] in ("D", "F") if "leaky" in name else got == want
    print(("PASS " if ok else "FAIL ") + f"{name}: grade {r['grade']}" +
          ("" if ok else f"\n  missing {sorted(want - got)}\n  unexpected {sorted(got - want)}"))
    failed += not ok

# A node written as a domain is high risk, and medium once its lookups are encrypted
base = {"tun": {"enable": True, "auto-route": True, "strict-route": True, "dns-hijack": ["any:53"]},
        "proxies": [{"name": "a", "type": "ss", "server": "a.example.com"}, {"name": "b", "type": "ss", "server": "[2001:db8::1]"}]}
for psn, want in ((None, audit.HIGH), (["223.5.5.5"], audit.HIGH), (["https://1.12.12.12/dns-query", "tls://dns.alidns.com"], audit.MEDIUM)):
    c = {**base, "dns": {"proxy-server-nameserver": psn} if psn else {}}
    got = [f["level"] for f in audit.audit_mihomo(c) if f["id"] == "node-domain"]
    ok = got == [want]
    print(("PASS " if ok else "FAIL ") + f"node-domain with proxy-server-nameserver {psn}: {got}")
    failed += not ok
c = {**base, "proxies": [{"name": "ip", "type": "ss", "server": "198.51.100.1"}]}
ok = not [f for f in audit.audit_mihomo(c) if f["id"] == "node-domain"]
print(("PASS " if ok else "FAIL ") + "node-domain: nodes written as IPs are fine")
failed += not ok

# concord-refuses: a rule FlClash 0.9.6+ (Concord) can't read makes it run an empty, all-direct profile
# (tests/test_concord.py compares many more rules with the real core)
cbase = {**base, "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": ["a"]}]}
for rule, want in (("FOO,x,DIRECT", True), ("DST-PORT,70000,REJECT", True), ("AND,((NETWORK,UDP),(DST-PORT,99999)),REJECT", True),
                   ("DSCP,64,DIRECT", True), ("OR,((MATCH,x)),DIRECT", True), ("OR,((MATCH)),DIRECT", True),
                   ("AND,((MATCH),(NETWORK,UDP)),REJECT", True), ("NOT,((FOO,1)),DIRECT", True), ("DST-PORT,80-,DIRECT", True),
                   ("DST-PORT,\u00b2,DIRECT", True), ("DST-PORT," + "9" * 5000 + ",DIRECT", True), ("NETWORK,ICMP,DIRECT", True), ("DOMAIN,example.com", True),
                   ("NOT,((NETWORK,UDP),(DST-PORT,443)),DIRECT", True), ("IP-CIDR,1.1.1.1,DIRECT", True),
                   ("DOMAIN,a.com,NOPE", True), ("RULE-SET,nope,REJECT", True),
                   ("DST-PORT,80/443/1000-2000,DIRECT", False), ("dst-port,443,DIRECT", False), ("MATCH,PROXY", False),
                   ("AND,((NETWORK,UDP),(GEOSITE,category-ai-!cn)),REJECT", False), ("GEOIP,CN,DIRECT,no-resolve", False),
                   ("AND,((DOMAIN-REGEX,^(cdn,img)\\.x$),(NETWORK,TCP)),DIRECT", False), ("DOMAIN,a.com,REJECT-DROP", False)):
    got = [f["level"] for f in audit.audit_mihomo({**cbase, "rules": [rule, "MATCH,PROXY"]}) if f["id"] == "concord-refuses"]
    ok = got == ([audit.HIGH] if want else [])
    print(("PASS " if ok else "FAIL ") + f"concord-refuses {rule[:60]}: {got}")
    failed += not ok

for subs, want in (({"s": ["DST-PORT,80-,DIRECT"]}, True), ({"s": ["SUB-RULE,(NETWORK,TCP),DIRECT"]}, True),
                   ({"a": ["SUB-RULE,(NETWORK,TCP),b"], "b": ["SUB-RULE,(NETWORK,UDP),a"]}, True),
                   ({"s": ["SUB-RULE,(NETWORK,TCP),t"], "t": ["MATCH,DIRECT"]}, False),
                   ({f"s{i}": [f"SUB-RULE,(NETWORK,TCP),s{i + 1}"] for i in range(3000)} | {"s3000": ["MATCH,DIRECT"]}, False),
                   ({f"s{i}": [f"SUB-RULE,(NETWORK,TCP),s{(i + 1) % 3000}"] for i in range(3000)}, True)):
    got = [f["level"] for f in audit.audit_mihomo({**cbase, "sub-rules": subs, "rules": ["MATCH,PROXY"]})
           if f["id"] == "concord-refuses"]
    ok = got == ([audit.HIGH] if want else [])
    print(("PASS " if ok else "FAIL ") + f"concord-refuses sub-rules {str(subs)[:80]}: {got}")
    failed += not ok

own = sorted(ROOT.glob("config/**/*.yaml")) + sorted(ROOT.glob("config/**/*.conf"))
own_failed = 0
for path in own:
    r = audit.audit(path.read_text(encoding="utf-8"), home="CN")
    bad = [f["id"] for f in r["findings"] if f["level"] in (audit.HIGH, audit.MEDIUM, audit.LOW)]
    if bad or r["grade"] != "A":
        print(f"FAIL {path.relative_to(ROOT)}: {r['grade']} {bad}")
        own_failed += 1
if not own_failed:
    print(f"PASS Airtight's own {len(own)} configs: no risks found")
failed += own_failed
sys.exit(1 if failed else 0)
