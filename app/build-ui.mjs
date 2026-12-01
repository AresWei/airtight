// Assemble the app's pages in ui-dist/ from the same files the website serves (docs/), so there is one
// source for both. The only differences: Pyodide, js-yaml and the Python sources are shipped inside the
// app instead of loaded from a CDN, and app.js adds what only the app can do.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, "..");
const out = path.join(here, "ui-dist");
const copy = (from, to) => { fs.mkdirSync(path.dirname(to), { recursive: true }); fs.copyFileSync(from, to); };

fs.rmSync(out, { recursive: true, force: true });
for (const f of ["pyodide.js", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"])
  copy(path.join(here, "node_modules/pyodide", f), path.join(out, "vendor/pyodide", f));
copy(path.join(here, "node_modules/js-yaml/dist/browser/js-yaml.umd.min.js"), path.join(out, "vendor/js-yaml.js"));
copy(path.join(here, "node_modules/qrcode-generator/qrcode.js"), path.join(out, "vendor/qrcode.js"));
copy(path.join(root, "tools/airtight_gen.py"), path.join(out, "vendor/src/airtight_gen.py"));
copy(path.join(root, "check/airtight_audit.py"), path.join(out, "vendor/src/airtight_audit.py"));
copy(path.join(root, "docs/generate/airtight_web.py"), path.join(out, "generate/airtight_web.py"));
copy(path.join(here, "ui/app.js"), path.join(out, "vendor/app.js"));
copy(path.join(here, "ui/index.html"), path.join(out, "index.html"));
copy(path.join(here, "ui/protect/index.html"), path.join(out, "protect/index.html"));   // app only: needs the kill switch

const cdn = (pkg) => new RegExp(`<script src="https://cdn\\.jsdelivr\\.net/npm/${pkg}@[^"]+"[^>]*></script>`, "s");
for (const page of ["generate", "audit", "check"]) {
  let html = fs.readFileSync(path.join(root, "docs", page, "index.html"), "utf8");
  html = html
    .replace(cdn("pyodide"), '<script src="../vendor/pyodide/pyodide.js" defer></script>')
    .replace(cdn("js-yaml"), '<script src="../vendor/js-yaml.js" defer></script>')
    .replace("</head>", '<script src="../vendor/qrcode.js"></script>\n<script src="../vendor/app.js"></script>\n</head>');
  if (html.includes('<script src="https://')) throw new Error(`${page}: a CDN script is still referenced`);
  fs.mkdirSync(path.join(out, page), { recursive: true });
  fs.writeFileSync(path.join(out, page, "index.html"), html);
}
console.log("ui-dist ready");
