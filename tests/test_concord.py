"""Every Airtight profile passes `concord -t`, the profile check of the Concord core that FlClash 0.9.6 and later run.

Concord refuses a whole profile over one rule it can't read and runs an empty one that sends everything direct, so
the YAML presets and the override scripts (run on a real subscription) must load with no warning at all, in its
desktop and Android modes. Each line of tests/fixtures/concord-rules.txt must also get the same verdict from Concord
and from the audit's concord-refuses check, accepted or refused, so the audit stays in step with the core.

    CONCORD=/path/to/concord python tests/test_concord.py
"""
import glob
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "check"))
import airtight_audit as audit  # noqa: E402

CONCORD = os.environ.get("CONCORD")
if not CONCORD:
    sys.exit("set CONCORD to the concord executable")
SUB = yaml.safe_load((ROOT / "tests/fixtures/clash-subscription.yaml").read_text(encoding="utf-8"))
RULES = (ROOT / "tests/fixtures/concord-rules.txt").read_text(encoding="utf-8").splitlines()
failed = 0


def check(path: str, *extra: str) -> tuple[int, dict]:
    run = subprocess.run([CONCORD, "-t", "-c", path, *extra], capture_output=True, text=True,
                         env={**os.environ, "HOME": os.path.dirname(path)}, timeout=120)
    try:
        return run.returncode, json.loads(run.stdout or "{}")
    except json.JSONDecodeError:
        return run.returncode, {"error": (run.stdout + run.stderr).strip()}


def profiles():
    for path in sorted(glob.glob(str(ROOT / "config/topologies/*.yaml")) + glob.glob(str(ROOT / "config/zh-CN/topologies/*.yaml"))):
        c = yaml.safe_load(open(path, encoding="utf-8"))
        c["proxies"] = SUB["proxies"] + c.get("proxies", [])
        yield Path(path).relative_to(ROOT), c
    for js in sorted(glob.glob(str(ROOT / "config/scripts/*.js")) + glob.glob(str(ROOT / "config/zh-CN/scripts/*.js"))):
        code = open(js, encoding="utf-8").read() + f"\nprocess.stdout.write(JSON.stringify(main({json.dumps(SUB)})));"
        out = subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True).stdout
        yield Path(js).relative_to(ROOT), json.loads(out)


with tempfile.TemporaryDirectory() as tmp:
    target = os.path.join(tmp, "config.yaml")
    for name, c in profiles():
        yaml.safe_dump(c, open(target, "w", encoding="utf-8"), allow_unicode=True, sort_keys=False)
        for extra in ((), ("--android",)):
            code, out = check(target, *extra)
            ok = code == 0 and out == {"warnings": []}
            print(("PASS " if ok else "FAIL ") + f"{name}{' (android)' if extra else ''}" + ("" if ok else f": {code} {out}"))
            failed += not ok

    # Every rule in the table gets the same verdict from Concord and from the audit
    base = yaml.safe_load(open(ROOT / "config/topologies/full-tunnel.yaml", encoding="utf-8"))
    base["proxies"] = SUB["proxies"]
    base["proxy-groups"] = base["proxy-groups"] + [{"name": "PROXY", "type": "select", "proxies": ["DIRECT"]}]
    base["rule-providers"] = {"ads": {"type": "file", "behavior": "domain", "path": "./ads.yaml"}}
    base["sub-rules"] = {"sub": ["MATCH,DIRECT"]}
    with open(os.path.join(tmp, "ads.yaml"), "w", encoding="utf-8") as f:
        f.write("payload:\n  - ads.example\n")
    names = {p["name"] for p in base["proxies"] + base["proxy-groups"]}
    agree = 0
    for rule in filter(None, RULES):
        yaml.safe_dump({**base, "rules": [rule] + base["rules"]}, open(target, "w", encoding="utf-8"),
                       allow_unicode=True, sort_keys=False)
        code, out = check(target)
        why = audit._concord_refuses(rule, names, {"ads"}, {"sub"})
        if (code != 0) == (why is not None):
            agree += 1
        else:
            print(f"FAIL {rule!r}: concord {'refuses' if code else 'accepts'} {out}, audit {why}")
            failed += 1
    total = len(list(filter(None, RULES)))
    print(("PASS " if agree == total else "FAIL ") + f"{agree} of {total} rules: Concord and the audit agree")

    # sub-rules, through audit_mihomo: targets inside them, rules inside them, and loops between them
    for subs in ({"s": ["SUB-RULE,(NETWORK,TCP),DIRECT", "MATCH,DIRECT"]}, {"s": ["SUB-RULE,(NETWORK,TCP),t"], "t": ["MATCH,DIRECT"]},
                 {"s": ["DST-PORT,80-,DIRECT"]}, {"s": ["DOMAIN,a.com,NOPE"]}, {"s": ["DOMAIN,a.com,PROXY"]},
                 {"a": ["SUB-RULE,(NETWORK,TCP),b"], "b": ["SUB-RULE,(NETWORK,UDP),a"]}, {"a": ["SUB-RULE,(NETWORK,TCP),a"]}):
        conf = {**base, "sub-rules": subs}
        yaml.safe_dump(conf, open(target, "w", encoding="utf-8"), allow_unicode=True, sort_keys=False)
        code, out = check(target)
        flagged = any(f["id"] == "concord-refuses" for f in audit.audit_mihomo(conf))
        ok = (code != 0) == flagged
        print(("PASS " if ok else "FAIL ") + f"sub-rules {subs}: concord {'refuses' if code else 'accepts'}, audit {flagged}")
        failed += not ok

sys.exit(1 if failed else 0)
