"""The web generator gives the same files as the command line, and its saved profile reads back the same.

    python tests/test_web_generator.py
"""
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "docs" / "generate")]
import airtight_gen as gen  # noqa: E402
import airtight_web as web  # noqa: E402

failed = 0
profiles = sorted(ROOT.glob("profiles/**/*.toml")) + sorted(ROOT.glob("tests/fixtures/*.toml"))
for path in profiles:
    profile = tomllib.loads(path.read_text(encoding="utf-8"))
    data = json.dumps(profile, ensure_ascii=False)
    back = tomllib.loads(web.to_toml(data))
    problems = [] if back == profile else ["saved profile differs after reading it back"]
    lang = profile.get("lang", "en")
    for target in ("mihomo", "mihomo-js", "shadowrocket"):
        want = gen.generate(profile, target, "airtight.toml", lang)[0]
        got = json.loads(web.run(data, target, lang))
        if not got["ok"] or got["text"] != want:
            problems.append(f"{target}: {got.get('error', 'output differs from the command line')}")
    print(("FAIL " if problems else "PASS ") + path.relative_to(ROOT).as_posix() + "".join(f"\n  {p}" for p in problems))
    failed += bool(problems)

# sing-box: the page hands over the nodes it read from a pasted Clash subscription (js-yaml there, PyYAML here)
nodes = gen.parse_subscription((ROOT / "tests/fixtures/clash-subscription.yaml").read_text(encoding="utf-8"))
for path in profiles:
    profile = tomllib.loads(path.read_text(encoding="utf-8"))
    lang = profile.get("lang", "en")
    for linux in (False, True):
        want = gen.generate(profile, "sing-box", "airtight.toml", lang, nodes=nodes, linux=linux)[0]
        got = json.loads(web.run(json.dumps(profile, ensure_ascii=False), "sing-box", lang, json.dumps(nodes), linux))
        if not got["ok"] or got["text"] != want:
            print(f"FAIL sing-box {path.name} linux={linux}: {got.get('error', 'output differs from the command line')}"); failed += 1
print("PASS sing-box output matches the command line for every profile")
none = json.loads(web.run(json.dumps(tomllib.loads(profiles[0].read_text(encoding="utf-8"))), "sing-box", "en"))
if none["ok"]:
    print("FAIL sing-box with no nodes should return an error"); failed += 1
else:
    print("PASS sing-box with no nodes returns an error")

bad = json.loads(web.run(json.dumps({"front": {"strategy": "nope"}}), "mihomo", "en"))
if bad["ok"] or "strategy" not in bad["error"]:
    print("FAIL an invalid profile should return an error"); failed += 1
else:
    print("PASS an invalid profile returns an error")
sys.exit(1 if failed else 0)
