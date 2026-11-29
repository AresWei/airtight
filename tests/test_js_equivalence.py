"""The mihomo-js override script must mean the same as the YAML output: run it in node and compare field by field."""
import glob, json, subprocess, sys, yaml
DEMO = {"name": "demo-airport", "type": "ss", "server": "198.51.100.1", "port": 8388, "cipher": "aes-128-gcm", "password": "x"}
fail = 0
for js in sorted(glob.glob("config/scripts/*.js") + glob.glob("config/zh-CN/scripts/*.js")):
    name = js.replace("/scripts/", "/topologies/")[:-3]
    want = yaml.safe_load(open(f"{name}.yaml", encoding="utf-8"))
    want["proxies"] = [DEMO] + want.get("proxies", [])
    code = open(js, encoding="utf-8").read() + \
        f"\nprocess.stdout.write(JSON.stringify(main({json.dumps({'proxies': [DEMO], 'dns': {'enable': False}})})));"
    got = json.loads(subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True).stdout)
    if got != want:
        fail = 1
        diff = sorted(k for k in set(got) | set(want) if got.get(k) != want.get(k))
        print(f"FAIL {name}: fields differ {diff}")
    else:
        print(f"PASS {name}")
sys.exit(fail)
