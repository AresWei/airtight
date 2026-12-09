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
// the page's one-click fix: fix, write back (YAML through js-yaml, as the page does), audit again
for (const [file, conf] of [["tests/fixtures/audit/leaky.yaml", false], ["tests/fixtures/audit/leaky.conf", true]]) {
  const text = fs.readFileSync(file, "utf8");
  py.globals.set("_input", conf ? text : JSON.stringify(yaml.load(text)));
  py.globals.set("_conf", conf);
  const fx = JSON.parse(py.runPython(`
import json, airtight_audit as A
json.dumps(A.fix(_input if _conf else json.loads(_input), "CN", "shadowrocket" if _conf else "mihomo"), ensure_ascii=False)`));
  const out = conf ? fx.config : yaml.dump(fx.config, { lineWidth: -1, noRefs: true });
  py.globals.set("_input", conf ? out : JSON.stringify(yaml.load(out)));
  const r = JSON.parse(py.runPython(`json.dumps(A.audit(_input if _conf else json.loads(_input), "CN"), ensure_ascii=False)`));
  const high = r.findings.filter((f) => f.level === "high").length;
  const ok = fx.fixed.length >= 8 && high === 0 && fx.new.length === 0;
  console.log(`${ok ? "PASS" : "FAIL"} one-click fix ${file}: fixed ${fx.fixed.length}, left ${fx.manual.join(" ")}, now ${r.grade} with ${high} high`);
  failed += !ok;
}
process.exit(failed ? 1 : 0);
