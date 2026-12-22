// The website's pages as the app ships them (generator, config audit, leak check; built into ui-dist from
// docs/), in Chromium and WebKit, in the light and the dark theme: each follows the system's setting, the
// tokens switch, every piece of text that is shown stays readable (WCAG AA) and nothing keeps a light box in
// the dark, and the generator's QR code keeps a white quiet zone. Screenshots of both themes are saved.
//
//   node tests/ui/pages.mjs [ui-dist folder] [screenshot folder]
// Needs the playwright package and its browsers (npx playwright install chromium webkit).
import { chromium, webkit } from "playwright";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DARK, LIGHT, LIGHT_BY_DESIGN, audit, colours } from "./theme.mjs";

const dist = path.resolve(process.argv[2] || "app/ui-dist");
const shots = path.resolve(process.argv[3] || "ui-shots");
fs.mkdirSync(shots, { recursive: true });

// Pyodide loads its files with fetch, which file: URLs don't allow: serve ui-dist on this machine
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm",
  ".json": "application/json", ".py": "text/plain", ".zip": "application/zip" };
const server = http.createServer((req, res) => {
  const file = path.join(dist, decodeURIComponent(new URL(req.url, "http://x").pathname));
  if (!file.startsWith(dist) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;

let failed = 0, passed = 0;
const check = (desc, ok, extra = "") => {
  if (ok) { passed++; console.log(`  PASS  ${desc}`); }
  else { failed++; console.log(`  FAIL  ${desc}${extra ? ` (${extra})` : ""}`); }
};
const leaky = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures/audit/leaky.yaml"), "utf8");
const clashSub = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../fixtures/clash-subscription.yaml"), "utf8");

// Pyodide normally comes up in a few seconds; on a busy CI runner WebKit has now and then never finished booting it
// (the page sat on "loading" for the whole 90 s, or its WebAssembly crashed: "Out of bounds memory access"), and loading
// the page again in the same browser didn't always help. Then the page is tried again in a new browser, three times at
// most; only the try that came up is judged, and an error of the page's own shows there as well.
class NotBooted extends Error {}
const TRIES = 3;
async function booted(page, ready) {
  try { await page.waitForFunction(ready, null, { timeout: 45000 }); return; } catch {}
  const status = await page.evaluate(() => document.querySelector("#status-text")?.textContent).catch((e) => String(e).split("\n")[0]);
  throw new NotBooted(`Pyodide didn't come up in 45 s (status: ${JSON.stringify(status)})`);
}

// Each page: how to bring it to a state that shows most of what it can, and the panel to compare with the plate
const PAGES = {
  generate: {
    card: "fieldset",
    ready: async (page) => {
      await booted(page, () => !document.querySelector("#result").hidden);
      await page.check("#use-landing");                     // the landing's fields and chips
      await page.waitForTimeout(600);                       // the file is made again, and the app's box with it
      await page.locator("#code").evaluate((el) => { el.closest("details").open = true; });
      await page.click("#app-share");                       // the app's QR code (share_lan is stood in)
      await page.waitForSelector("#app-out svg");
    },
  },
  // sing-box: before a subscription the page asks for one (not as an error); the app downloads it from a link
  // (fetch_subscription is stood in with the fixture), the page reads its nodes, and the app imports the JSON
  singbox: {
    url: "generate", card: "fieldset",
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)",   // the import is offered on macOS
    ready: async (page) => {
      await booted(page, () => !document.querySelector("#result").hidden);
      await page.check('input[name=app][value=singbox]');
      await page.waitForFunction(() => !document.querySelector("#error").hidden && document.querySelector("#error").classList.contains("soft"));
      await page.fill("#sb-url", "https://example.com/sub?token=x");
      await page.click("#sb-fetch");
      await page.waitForFunction(() => !document.querySelector("#result").hidden && document.querySelector("#filename").textContent === "airtight.json");
      await page.click("#app-import");
      await page.waitForFunction(() => /Airtight/.test(document.querySelector("#app-out").textContent));
      await page.locator("#code").evaluate((el) => { el.closest("details").open = true; });
    },
  },
  audit: {
    card: "form",
    ready: async (page) => {
      await booted(page, () => !document.querySelector("#go").disabled);
      await page.fill("#text", leaky);
      await page.click("#go");
      await page.waitForFunction(() => !document.querySelector("#result").hidden && document.querySelectorAll(".finding").length > 0);
    },
  },
  check: {
    card: "form",
    // the checks themselves go out to the internet: show each state the page can be in, as setState would
    ready: (page) => page.evaluate(() => {
      const states = ["pass", "fail", "unknown", "warn", "skip", "wait", "pass"];
      document.querySelectorAll(".check").forEach((row, i) => {
        const s = states[i], id = row.id.slice(4);
        row.querySelector(".state").className = "state " + s;
        row.querySelector(".state").textContent = s;
        document.querySelector("#arc-" + id).setAttribute("class", "arc " + s);
        row.querySelector(".result").innerHTML = `Exit <code>203.0.113.50</code> (JP), <a href="#">open the result</a>`;
      });
      document.querySelector("#verdict").setAttribute("class", "verdict fail");
    }),
  },
};

// The themes don't depend on the language: English at a phone's width and a desktop's, Chinese at a desktop's.
// The generator boots Pyodide and builds a file, so it runs at the desktop width only.
const RUNS = [["en", 380, ["audit", "check"]], ["en", 1000, ["generate", "singbox", "audit", "check"]], ["zh", 1000, ["generate", "singbox", "audit", "check"]]];

for (const [name, type] of [["chromium", chromium], ["webkit", webkit]]) {
  console.log(`== ${name}`);
  for (const [lang, width, pages] of RUNS) {
    for (const pg of pages) {
      const how = PAGES[pg];
      const tag = `${name}-${lang}-${width}-${pg}`;
      for (let attempt = 1, again = true; again; attempt++) {
        again = false;
        const errors = [];
        const browser = await type.launch();
        // reduced motion: the leak check's gauge would be caught mid-transition otherwise
        const ctx = await browser.newContext({ viewport: { width, height: 900 }, locale: lang === "zh" ? "zh-CN" : "en-US", colorScheme: "light", reducedMotion: "reduce", userAgent: how.ua });
        try {
          const page = await ctx.newPage();
          page.on("pageerror", (e) => errors.push(String(e)));
          await page.addInitScript((sub) => {
            const answers = {
              share_lan: { url: "http://192.168.1.20:43117/s/0123456789abcdef/airtight.conf", seconds: 300 },
              publish: "http://127.0.0.1:47810/0123456789abcdef0123456789abcdef/airtight.json",
              fetch_subscription: sub,
            };
            window.__TAURI__ = { core: { invoke: async (cmd) => answers[cmd] ?? null } };
          }, clashSub);
          await page.goto(`${base}/${how.url || pg}/index.html${lang === "zh" ? "?lang=zh" : ""}`);
          await how.ready(page);

          const sels = ["body", how.card];
          const light = await colours(page, sels);
          check(`[${tag}] light: the page keeps its light tokens`, light.body.bg === LIGHT.chamber && light.body.ink === LIGHT.ink && light[how.card].bg === LIGHT.plate, JSON.stringify(light));
          await page.screenshot({ path: path.join(shots, `${tag}-light.png`), fullPage: true });
          const al = await audit(page);
          check(`[${tag}] light: every text shown is readable (AA), ${al.texts} checked`, al.texts > 20 && al.low.length === 0, al.low.slice(0, 6).join("; "));

          await page.emulateMedia({ colorScheme: "dark" });   // the system switches: the page follows at once
          const dark = await colours(page, sels);
          check(`[${tag}] dark: the background, the text and the panels take the dark tokens`,
            dark.body.bg === DARK.chamber && dark.body.ink === DARK.ink && dark[how.card].bg === DARK.plate, JSON.stringify(dark));
          check(`[${tag}] dark: native controls and scrollbars are dark too (color-scheme)`,
            (await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme)).includes("dark"));
          const a = await audit(page, { allowLight: LIGHT_BY_DESIGN });
          check(`[${tag}] dark: every text shown is readable (AA), ${a.texts} checked`, a.texts > 20 && a.low.length === 0, a.low.slice(0, 6).join("; "));
          check(`[${tag}] dark: no box keeps a light background`, a.light.length === 0, a.light.slice(0, 6).join("; "));
          if (pg === "generate") {
            const qr = await page.evaluate(() => {
              const svg = document.querySelector("#app-out svg"), cs = getComputedStyle(svg), path = svg.querySelector("path");
              const pad = parseFloat(cs.paddingTop), inner = svg.getBoundingClientRect().width - 2 * pad;
              const units = svg.viewBox.baseVal.width, px = inner / units;     // CSS pixels per viewBox unit
              // the library draws from its margin (the first M x,y) in squares one cell wide (the first l w,0)
              const [, margin, cell] = /^M([\d.]+),[\d.]+l([\d.]+),0/.exec(path.getAttribute("d")).map(Number);
              return { bg: cs.backgroundColor, fill: svg.querySelector("rect").getAttribute("fill"), dots: path.getAttribute("fill"), inner: Math.round(inner),
                modules: (units - 2 * margin) / cell, quiet: +((pad + margin * px) / (cell * px)).toFixed(2) };
            });
            check(`[${tag}] dark: the QR code stays black on white, in a white quiet zone of at least 4 modules, at the same size`,
              qr.bg === "rgb(255, 255, 255)" && qr.quiet >= 4 && qr.fill === "white" && qr.dots === "black" && qr.inner === 168 && Number.isInteger(qr.modules), JSON.stringify(qr));
          }
          if (pg === "audit") {
            const lv = await page.evaluate(() => [...document.querySelectorAll(".finding")].map((f) => f.className.split(" ")[1]));
            check(`[${tag}] dark: the audit shows findings of more than one level`, new Set(lv).size >= 2, lv.join(" "));
          }
          await page.screenshot({ path: path.join(shots, `${tag}-dark.png`), fullPage: true });
          check(`[${tag}] no script errors`, errors.length === 0, errors.join(" | "));
        } catch (e) {
          again = e instanceof NotBooted && attempt < TRIES;
          if (again) console.log(`  NOTE  [${tag}] ${e.message}, script errors: ${JSON.stringify(errors)}; trying again in a new browser`);
          else check(`[${tag}] every step ran`, false, String(e).split("\n")[0]);
        }
        await browser.close();
      }
    }
  }
}
server.close();
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
