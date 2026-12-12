// The real desktop app, in its own window (Linux: WebKitGTK; Windows: WebView2), driven over WebDriver by
// tauri-driver.
// Unlike tests/ui/protect.mjs, nothing is stood in: the page runs under the app's real Content Security
// Policy and talks to the app's real commands. It never presses a button that would ask for a password or
// change the system; the one switch it flips is the user's own start-at-login entry, turned off again after.
// On Windows the card for services that run as SYSTEM comes from the script's real Services scan, run as the user.
// On a Windows CI runner, where UAC elevates without a prompt, it also runs Doctor (it changes nothing) through the
// app's real elevated path, and checks that it ran from a protected copy whose folder is gone afterwards.
//
//   tauri-driver &   (Windows: msedgedriver --port=4444)   then   node tests/ui/app_window.mjs path/to/airtight [shots]
// No packages needed: WebDriver is plain HTTP.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const app = path.resolve(process.argv[2] || "app/src-tauri/target/debug/airtight");
const shots = path.resolve(process.argv[3] || "ui-shots");
fs.mkdirSync(shots, { recursive: true });
const WD = "http://127.0.0.1:4444";
const win = process.platform === "win32";  // Windows takes no any-tun key (the firewall has no per-interface TUN pin)

let failed = 0, passed = 0;
const check = (desc, ok, extra = "") => {
  if (ok) { passed++; console.log(`  PASS  ${desc}`); }
  else { failed++; console.log(`  FAIL  ${desc}${extra ? ` (${extra})` : ""}`); }
};
const wd = async (method, url, body) => {
  const r = await fetch(WD + url, { method, headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${method} ${url}: ${r.status} ${JSON.stringify(j.value || j).slice(0, 300)}`);
  return j.value;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// tauri-driver may take a moment to listen
for (let i = 0; ; i++) {
  try { await fetch(WD + "/status"); break; } catch { if (i > 50) throw new Error("tauri-driver is not listening"); await sleep(200); }
}
// Linux: tauri-driver in front of WebKit's driver. Windows: Microsoft's Edge WebDriver straight, which drives
// the app's WebView2 (the same capabilities tauri-driver would send, and the driver's own log to read)
const caps = win
  ? { browserName: "webview2", "ms:edgeOptions": { binary: app, args: [], webviewOptions: {} } }
  : { "tauri:options": { application: app } };
const session = await wd("POST", "/session", { capabilities: { alwaysMatch: caps } });
const id = session.sessionId;
const run = (script, args = []) => wd("POST", `/session/${id}/execute/sync`, { script, args });
const waitFor = async (script, what, ms = 15000) => {
  const end = Date.now() + ms;
  for (;;) {
    let v; try { v = await run(script); } catch { v = false; }
    if (v) return v;
    if (Date.now() > end) {
      let at = "?"; try { at = await run("return location.href"); } catch {}
      throw new Error(`timed out waiting for ${what} (the window shows ${at})`);
    }
    await sleep(250);
  }
};
const shot = async (name) => fs.writeFileSync(path.join(shots, name), Buffer.from(await wd("GET", `/session/${id}/screenshot`), "base64"));

try {
  // WebView2 is on about:blank, already "complete", for a moment before it opens the app's page
  await waitFor("return location.protocol !== 'about:' && document.readyState === 'complete' && !!document.body", "the start page");
  const start = await run("return { url: location.href, title: document.title }");
  console.log(`  start page: ${start.url}`);
  check("the app window opens its start page", /\/index\.html$|\/$/.test(new URL(start.url).pathname), start.url);
  await shot("app-window-start.png");

  for (const lang of ["en", "zh"]) {
    // collect script errors and CSP refusals from the moment the page starts
    await run(`location.href = new URL("/protect/index.html?lang=${lang}", location.href).href`);
    await waitFor("return location.pathname.endsWith('/protect/index.html') && document.readyState === 'complete'", "the Protect page");
    await run(`window.__errs = []; addEventListener("error", (e) => __errs.push(String(e.message || e)));
               document.addEventListener("securitypolicyviolation", (e) => __errs.push("CSP " + e.violatedDirective + " " + e.blockedURI));`);
    // the page asks ks_status as it starts; once it has answered, the card is shown or hidden for good
    const st = await waitFor(`const t = document.querySelector("#ks-state").textContent.trim();
      return t ? { state: t, title: document.title, lang: document.documentElement.lang,
        card: !document.querySelector("#pol-card").hidden, anytun: !document.querySelector("#pol-anytun-row").hidden,
        cardTitle: document.querySelector("#pol-title").textContent, lan: document.querySelector("#pol-lan").checked,
        vpn: document.querySelector("#pol-vpn").value, here: document.querySelector("#net-here").textContent,
        selftest: document.querySelector("#ks-selftest").textContent, selftestShown: !document.querySelector("#ks-selftest").hidden } : null`,
      "the kill switch state from the app");
    console.log(`  [${lang}] ${JSON.stringify(st)}`);
    check(`[${lang}] the page script runs under the app's real CSP (it filled in the kill switch state)`, !!st.state);
    check(`[${lang}] the page is in ${lang === "zh" ? "Chinese" : "English"}`, st.lang === (lang === "zh" ? "zh-CN" : "en"));
    check(`[${lang}] the real ks_status says the kill switch is off on this runner`, st.state === (lang === "zh" ? "未开启" : "Off"), st.state);
    check(`[${lang}] the leak test button is named and, with the switch off, hidden`, st.selftest === (lang === "zh" ? "实测泄漏" : "Leak test") && !st.selftestShown, st.selftest);
    check(`[${lang}] the Networks and other VPNs card is shown (the app gave this system's policy keys)`, st.card);
    check(`[${lang}]   … with its title`, st.cardTitle === (lang === "zh" ? "网络与其他 VPN" : "Networks and other VPNs"), st.cardTitle);
    if (win) check(`[${lang}]   … the any-TUN switch, which Windows does not take, is hidden`, !st.anytun);
    else check(`[${lang}]   … the any-TUN switch, a Linux key, is there`, st.anytun);
    check(`[${lang}]   … nothing set yet: trusted networks off, no VPN hosts`, !st.lan && st.vpn === "");
    const spill = await run(`const card = document.querySelector("#pol-card"), r = card.getBoundingClientRect(), out = [];
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) out.push("the page scrolls sideways");
      for (const el of card.querySelectorAll("*")) { const b = el.getBoundingClientRect();
        if (b.width && (b.right > r.right + 1 || b.left < r.left - 1)) out.push(el.tagName + "#" + el.id); }
      return out`);
    check(`[${lang}] nothing spills out of the card in the app's window`, spill.length === 0, spill.join(", "));
    await run(`document.querySelector("#pol-card").scrollIntoView()`);
    await sleep(300);
    await shot(`app-window-protect-${lang}.png`);
    if (win) {
      // the real scan, without a prompt: the card fills in from the script's JSON
      const sv = await waitFor(`const s = document.querySelector("#svc-sum").textContent.trim();
        return s && !document.querySelector("#svc-recheck").disabled ? { shown: !document.querySelector("#svc-card").hidden, sum: s,
          dot: document.querySelector("#svc-dot").className, rows: document.querySelectorAll("#svc-list li").length,
          each: [...document.querySelectorAll("#svc-list li")].map((li) => li.textContent.replace(/[\\s]+/g, " ").trim().slice(0, 90)),
          labelled: [...document.querySelectorAll("#svc-list input")].every((cb) => cb.type === "checkbox" && cb.labels.length === 1),
          title: document.querySelector("#svc-title").textContent } : null`, "the services scan", 60000);
      console.log(`  [${lang}] services: ${JSON.stringify(sv)}`);
      if (lang === "en") {
        const raw = await run(`return window.__TAURI__.core.invoke("ks_services").then((v) => v.services.map((x) => [x.name, x.verdict, x.microsoft, x.defender, x.defenderWhy, x.image]), (e) => String(e))`);
        console.log(`  [en] scan flags: ${JSON.stringify(raw)}`);
        const wd = Array.isArray(raw) && raw.find((x) => x[0] === "WinDefend");
        if (wd) check("[en]   … Microsoft Defender's own service is recognised in the app's scan (signature read)", wd[3] === true, String(wd[4]));
      }
      check(`[${lang}] Windows: the card for services that run as SYSTEM is shown`, sv.shown && sv.title === (lang === "zh" ? "以系统身份运行的后台程序" : "Background programs that run as SYSTEM"), sv.title);
      check(`[${lang}]   … filled in by the real scan, not an error`, !/^(Could not check|没能检查)/.test(sv.sum) && /sealed|amber/.test(sv.dot), sv.sum);
      check(`[${lang}]   … each service a real checkbox with its label`, sv.labelled);
      // a tick is only pending until Apply, which asks for a password: tick, see it pending, undo
      const free = await run(`const cb = [...document.querySelectorAll("#svc-list input")].find((c) => !c.disabled); if (!cb) return false; cb.click();
        return { pending: !document.querySelector("#svc-apply").disabled && document.querySelector("#svc-bar").classList.contains("on") }`);
      if (free) {
        check(`[${lang}]   … a tick waits for Apply`, free.pending);
        await run(`document.querySelector("#svc-undo").click()`);
        check(`[${lang}]   … and Undo takes it back`, await run(`return document.querySelector("#svc-apply").disabled`));
      }
      const sspill = await run(`const card = document.querySelector("#svc-card"), r = card.getBoundingClientRect(), out = [];
        for (const el of card.querySelectorAll("*")) { const b = el.getBoundingClientRect();
          if (b.width && (b.right > r.right + 1 || b.left < r.left - 1)) out.push(el.tagName + "#" + el.id); }
        return out`);
      check(`[${lang}]   … nothing spills out of it`, sspill.length === 0, sspill.join(", "));
      await run(`document.querySelector("#svc-card").scrollIntoView()`);
      await sleep(300);
      await shot(`app-window-services-${lang}.png`);
    } else {
      check(`[${lang}] not Windows: no card for services that run as SYSTEM`, await run(`return document.querySelector("#svc-card").hidden`));
    }
    if (lang === "en") {
      // start at login: the box reads the login entry; flipping it writes and removes the real one
      const entry = () => {
        if (win) {
          try { return execFileSync("reg", ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "Airtight"], { encoding: "utf8" }); }
          catch { return ""; }
        }
        const d = path.join(os.homedir(), ".config", "autostart");
        const f = fs.existsSync(d) ? fs.readdirSync(d).filter((n) => /airtight.*\.desktop$/i.test(n)) : [];
        return f.map((n) => fs.readFileSync(path.join(d, n), "utf8")).join("\n");
      };
      const box = () => run(`const b = document.querySelector("#bg-on"); return { shown: !document.querySelector("#bg-row").hidden, on: b.checked, busy: b.disabled }`);
      let b = await waitFor(`return !document.querySelector("#bg-row").hidden`, "the start-at-login box") && await box();
      check("[en] the start-at-login box is shown and unticked (no login entry on this runner)", b.shown && !b.on && !entry());
      await run(`document.querySelector("#bg-on").click()`);
      await waitFor(`const b = document.querySelector("#bg-on"); return !b.disabled && b.checked`, "start at login to turn on");
      const e = entry();
      check("[en] ticking it makes a real login entry that starts the app in the background", e.includes("--background"), e.trim().split("\n").slice(-3).join(" | "));
      await run(`document.querySelector("#bg-on").click()`);
      await waitFor(`const b = document.querySelector("#bg-on"); return !b.disabled && !b.checked`, "start at login to turn off");
      check("[en] unticking it removes the login entry again", !entry());
    }
    // the 10-second refresh asks ks_status again: wait for one round, and see that nothing broke
    await sleep(11000);
    const errs = await run("return window.__errs");
    check(`[${lang}] no script errors or CSP refusals, also after a refresh round`, errs.length === 0, errs.join(" | "));
  }
  const uac = (v) => { try { return execFileSync("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "/v", v], { encoding: "utf8" }).match(/0x([0-9a-f]+)/i)?.[1]; } catch { return undefined; } };
  if (win && process.env.GITHUB_ACTIONS === "true" && (uac("EnableLUA") === "0" || uac("ConsentPromptBehaviorAdmin") === "0")) {
    // the elevated run reads the app's copy once, runs the checked bytes from Program Files\Airtight Kill Switch\run\<new
    // folder> and writes its output there, never into the app's folder
    const runDir = path.join(process.env.ProgramFiles || "C:\\Program Files", "Airtight Kill Switch", "run");
    const seen = new Set();
    const poll = setInterval(() => { try { for (const d of fs.readdirSync(runDir)) for (const f of fs.readdirSync(path.join(runDir, d))) seen.add(`${d}\\${f}`); } catch {} }, 20);
    await run(`window.__doc = null; window.__TAURI__.core.invoke("ks_run", { action: "doctor", lang: "en", noCoreDirect: false })
      .then((v) => { window.__doc = v; }, (e) => { window.__doc = { err: String(e) }; })`);
    const doc = await waitFor("return window.__doc", "the elevated Doctor", 180000).finally(() => clearInterval(poll));
    console.log(`  elevated Doctor: ok ${doc.ok}, helper ${doc.helper}, seen in ${runDir}: ${[...seen].join(", ") || "nothing"}`);
    check("Windows: an elevated action through the app (Doctor) runs and prints its report", doc.ok && !doc.helper && /== Windows leak check/.test(doc.output || ""), doc.err || String(doc.output).slice(0, 300));
    check("  … from a copy of the checked script in a new folder under Program Files\\Airtight Kill Switch\\run", [...seen].some((s) => /^[0-9a-f]{32}\\airtight-windows\.ps1$/.test(s)), [...seen].join(", "));
    // the copy is gone; the output stays in that folder (for this user to read) until a later run sweeps it
    const ids = [...new Set([...seen].map((s) => s.split("\\")[0]))];
    const left = ids.map((d) => { try { return fs.readdirSync(path.join(runDir, d)).join("+"); } catch { return "gone"; } });
    check("  … and afterwards only its output is left in that folder, which the app read back", ids.length > 0 && left.every((x) => x === "output.txt"), left.join(", "));
  } else if (win) {
    console.log("  SKIP  the elevated Doctor: not on a CI runner where UAC elevates without a prompt");
  }
} catch (e) {
  check("every step ran", false, String(e).split("\n")[0]);
  try { await shot("app-window-failure.png"); } catch {}
} finally {
  await wd("DELETE", `/session/${id}`).catch(() => {});
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
