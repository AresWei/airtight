// The web generator under Pyodide (the browser's Python): every target, both languages, and the saved profile.
//   npm install pyodide@314.0.8 && node tests/test_web_pyodide.mjs
import { loadPyodide } from "pyodide";
import fs from "node:fs";

const py = await loadPyodide();
py.FS.writeFile("/home/pyodide/airtight_gen.py", fs.readFileSync("tools/airtight_gen.py", "utf8"));
py.FS.writeFile("/home/pyodide/airtight_web.py", fs.readFileSync("docs/generate/airtight_web.py", "utf8"));
const web = py.pyimport("airtight_web");
console.log("Python", py.runPython("import sys; sys.version.split()[0]"));

const profile = (lang) => ({
  lang, topology: "web", region: { home: "CN", exit: ["JP"] },
  front: { source: "airport", strategy: "url-test" },
  landing: [{ name: "landing", type: "socks5", server: "203.0.113.50", port: 1080, udp: false, via: "front" }],
  services: { ai: "landing", default: "front" }, check: { probe_via: "ai" },
});
let failed = 0;
for (const lang of ["en", "zh"]) {
  for (const target of ["mihomo", "mihomo-js", "shadowrocket"]) {
    const r = JSON.parse(web.run(JSON.stringify(profile(lang)), target, lang));
    // messages must be in the page language throughout (zh: no English sentence in the warnings)
    const mixed = lang === "zh" && r.warnings.some((w) => /usually|doesn't/.test(w));
    const ok = r.ok && r.text.length > 1000 && !mixed;
    console.log(`${ok ? "PASS" : "FAIL"} ${lang} ${target}${mixed ? " (English text in Chinese warnings)" : ""}`);
    failed += !ok;
  }
}
const toml = web.to_toml(JSON.stringify(profile("en")));
const back = py.runPython(`import tomllib, json; json.dumps(tomllib.loads(${JSON.stringify(toml)}))`);
const same = JSON.stringify(JSON.parse(back)) === JSON.stringify(profile("en"));
console.log(`${same ? "PASS" : "FAIL"} saved profile reads back the same`);
process.exit(failed || !same ? 1 : 0);
