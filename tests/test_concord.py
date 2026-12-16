"""Every Airtight profile passes `concord -t`, the profile check of the Concord core that FlClash 0.9.6 and later run.

Concord refuses a whole profile over one rule it can't read and runs an empty one that sends everything direct, so
the YAML presets and the override scripts (run on a real subscription) must load with no warning at all, on desktop
and on Android. The same rules that Concord refuses must also be flagged by the audit's concord-refuses check.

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
REFUSED = ["FOO-BAR,x,DIRECT", "DST-PORT,70000,REJECT", "DSCP,64,DIRECT", "OR,((MATCH,x)),DIRECT",
           "AND,((NETWORK,UDP),(DST-PORT,99999)),REJECT", "NOT,((FOO,1)),DIRECT"]
failed = 0
home = tempfile.mkdtemp()


def check(path: str, *extra: str) -> tuple[int, dict]:
    run = subprocess.run([CONCORD, "-t", "-c", path, *extra], capture_output=True, text=True,
                         env={**os.environ, "HOME": home}, timeout=120)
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

    # The audit flags exactly what Concord refuses; this keeps its rule list in step with the core
    base = yaml.safe_load(open(ROOT / "config/topologies/full-tunnel.yaml", encoding="utf-8"))
    base["proxies"] = SUB["proxies"]
    for rule in REFUSED:
        yaml.safe_dump({**base, "rules": [rule] + base["rules"]}, open(target, "w", encoding="utf-8"),
                       allow_unicode=True, sort_keys=False)
        code, out = check(target)
        flagged = audit._concord_refuses(rule) is not None
        ok = code != 0 and "error" in out and flagged
        print(("PASS " if ok else "FAIL ") + f"refused: {rule}" + ("" if ok else f": concord {code} {out}, audit {flagged}"))
        failed += not ok

sys.exit(1 if failed else 0)
