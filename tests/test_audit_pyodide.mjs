// The config audit under Pyodide (the browser's Python), as docs/audit/ runs it: YAML parsed to JSON first.
//   npm install pyodide@314.0.8 js-yaml@5.5.0 && node tests/test_audit_pyodide.mjs
import { loadPyodide } from "pyodide";
import * as yaml from "js-yaml";
import fs from "node:fs";

const py = await loadPyodide();
py.FS.writeFile("/home/pyodide/airtight_audit.py", fs.readFileSync("check/airtight_audit.py", "utf8"));
py.runPython("import airtight_audit");
let failed = 0;
const cases = [
  ["tests/fixtures/audit/leaky.yaml", "F", false],
  ["tests/fixtures/audit/leaky.conf", "F", true],
  ["config/topologies/chain.yaml", "A", false],
  ["config/zh-CN/shadowrocket/relay.conf", "A", true],
];
for (const zh of [false, true]) {
  for (const [file, want, conf] of cases) {
    const text = fs.readFileSync(file, "utf8");
    py.globals.set("_input", conf ? text : JSON.stringify(yaml.load(text)));
    py.globals.set("_conf", conf);
    py.globals.set("_zh", zh);
    const r = JSON.parse(py.runPython(`
import json, airtight_audit as A
A.ZH = _zh
json.dumps(A.audit(_input if _conf else json.loads(_input), "CN"), ensure_ascii=False)`));
    const zhOk = !zh || r.findings.every((f) => /[一-鿿]/.test(f.title));
    const ok = r.grade === want && zhOk;
    console.log(`${ok ? "PASS" : "FAIL"} ${zh ? "zh" : "en"} ${file}: ${r.grade}${zhOk ? "" : " (English text in Chinese results)"}`);
    failed += !ok;
  }
}
process.exit(failed ? 1 : 0);
