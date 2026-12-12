// The app's Protect page in real browser engines (Chromium, and WebKit, the engine of the app's window on
// macOS and Linux), with the app's commands answered by a stand-in. It checks what the page shows for each
// kind of system and state, what it sends when the Networks and other VPNs card and the Windows card for
// services that run as SYSTEM are used, that nothing spills out sideways at a phone's width or a desktop's,
// that the dark theme (the system's setting) keeps every text readable, and it saves screenshots to look at.
//
//   node tests/ui/protect.mjs [ui-dist folder] [screenshot folder]
// Needs the playwright package and its browsers (npx playwright install chromium webkit).
import { chromium, webkit } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { DARK, LIGHT_BY_DESIGN, audit, colours } from "./theme.mjs";

const dist = path.resolve(process.argv[2] || "app/ui-dist");
const shots = path.resolve(process.argv[3] || "ui-shots");
fs.mkdirSync(shots, { recursive: true });
const page_url = (lang) => pathToFileURL(path.join(dist, "protect/index.html")).href + `?lang=${lang}`;

let failed = 0, passed = 0;
const check = (desc, ok, extra = "") => {
  if (ok) { passed++; console.log(`  PASS  ${desc}`); }
  else { failed++; console.log(`  FAIL  ${desc}${extra ? ` (${extra})` : ""}`); }
};

// What ks_status answers, per scene
const scenes = {
  // Windows: only trusted-lan and allow-vpn, protection off, nothing set
  windows_off: { on: false, recover: "", policy: {}, networks: [], profile: "", policy_keys: ["trusted-lan", "allow-vpn"],
    selftest: { time: "2026-12-10T07:00:00Z", why: "wake", blocked: 2, out: 0 } },   // left over: not shown while off
  // Linux, protection on, trusted networks on, on a trusted network, another VPN let through
  linux_on: {
    on: true, since: "2026-12-10T08:00:00Z", recover: "sudo airtight down", guard: "", helper: false,
    policy: { "trusted-lan": "on", "allow-vpn": "vpn.example.com 203.0.113.0/24", "any-tun": "on" },
    networks: [{ mac: "aa:bb:cc:dd:ee:01", label: "Home" }, { mac: "aa:bb:cc:dd:ee:02", label: "" }],
    profile: "lan", policy_keys: ["trusted-lan", "any-tun", "allow-vpn", "tun"],
    selftest: { time: "2026-12-10T08:30:00Z", why: "network", blocked: 2, out: 0 }, bg: true,
  },
  // A long list of VPN hosts and a long label, to see that nothing spills out
  macos_long: {
    on: true, since: "2026-12-10T08:00:00Z", recover: "sudo airtight down",
    policy: { "trusted-lan": "on", "allow-vpn": Array.from({ length: 30 }, (_, i) => `vpn${i}.corp-gateway.example.com`).join(" ") },
    networks: [{ mac: "aa:bb:cc:dd:ee:03", label: "A very long network label that someone typed for the office on floor seven" }],
    profile: "nolan", policy_keys: ["trusted-lan", "any-tun", "allow-vpn", "tun"], selftest_leaks: 1, bg_fail: true,
    selftest: { time: "2026-12-10T08:30:00Z", why: "wake", blocked: 1, out: 1 },
  },
  // An app older than the policy file (no keys): the card stays hidden
  no_policy: { on: false, recover: "" },
  // Windows, on, services that run as SYSTEM: one to block, a proxy client's, one with no service SID, one whose
  // name -BlockServices does not take; the policy already names one that is not installed now
  windows_svc: {
    os: "windows", on: true, since: "2026-12-12T01:12:00Z", recover: "", policy: { "block-services": "KeepMe SQLWriter" },
    networks: [], policy_keys: ["trusted-lan", "allow-vpn", "block-services"],
    svc: { systemExempt: true, copy: { guard: false, helper: false, differs: false }, args: [], services: [
      { name: "CoworkVMService", display: "Claude", product: "Claude", image: "C:\\Program Files\\WindowsApps\\Claude_1.0_x64__abc\\cowork-svc.exe", file: "cowork-svc.exe", verdict: "blockable" },
      { name: "clash_verge_service", display: "Clash Verge Service", product: "Clash Verge", image: "C:\\Program Files\\Clash Verge\\resources\\clash-verge-service.exe", file: "clash-verge-service.exe", verdict: "client" },
      { name: "UpdSvc", display: "A very long display name for an updater service that someone wrote", product: "", image: "C:\\x\\updater.exe", file: "updater.exe", verdict: "nosid" },
      { name: "Odd Name", display: "Odd", product: "", image: "C:\\x\\odd.exe", file: "odd.exe", verdict: "name" },
      // another Microsoft product: labelled as signed by Microsoft, and counted like any other (blocked here)
      { name: "SQLWriter", display: "SQL Server VSS Writer", product: "Microsoft SQL Server", image: "C:\\Program Files\\Microsoft SQL Server\\90\\Shared\\sqlwriter.exe", file: "sqlwriter.exe", verdict: "blockable", microsoft: true },
      // Microsoft Defender's own service: listed first by the script here, shown last, not counted
      { name: "WinDefend", display: "Microsoft Defender Antivirus Service", product: "Microsoft® Windows® Operating System", image: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe", file: "MsMpEng.exe", verdict: "blockable", microsoft: true, defender: true },
    ] },
  },
  // Windows, on, with SYSTEM blocked as a whole (-NoCoreDirect): nothing to set
  windows_strict: { os: "windows", on: true, since: "2026-12-12T01:12:00Z", recover: "", policy: {}, networks: [], policy_keys: ["trusted-lan", "allow-vpn", "block-services"],
    svc: { systemExempt: false, copy: { guard: false, helper: false, differs: false }, args: [], services: [
      { name: "CoworkVMService", display: "Claude", product: "Claude", image: "C:\\x\\cowork-svc.exe", file: "cowork-svc.exe", verdict: "blockable" }] } },
  // Windows, off, nothing found
  windows_empty: { os: "windows", on: false, recover: "", policy: {}, networks: [], policy_keys: ["trusted-lan", "allow-vpn", "block-services"],
    svc: { systemExempt: true, copy: { guard: false, helper: false, differs: false }, args: [], services: [] } },
  // Windows, on, the guard runs an older copy of the script (after an update)
  windows_old: { os: "windows", on: true, since: "2026-12-12T01:12:00Z", recover: "", policy: {}, networks: [], policy_keys: ["trusted-lan", "allow-vpn", "block-services"],
    svc: { systemExempt: true, copy: { guard: true, helper: true, differs: true }, args: [], services: [
      { name: "CoworkVMService", display: "Claude", product: "Claude", image: "C:\\x\\cowork-svc.exe", file: "cowork-svc.exe", verdict: "blockable" }] } },
  // Windows, on, only the helper runs a different copy: the warning without the guard's button or note
  windows_old_helper: { os: "windows", on: true, since: "2026-12-12T01:12:00Z", recover: "", policy: {}, networks: [], policy_keys: ["trusted-lan", "allow-vpn", "block-services"],
    svc: { systemExempt: true, copy: { guard: false, helper: true, differs: true }, args: [], services: [
      { name: "CoworkVMService", display: "Claude", product: "Claude", image: "C:\\x\\cowork-svc.exe", file: "cowork-svc.exe", verdict: "blockable" }] } },
};

async function open(browser, scene, lang, width, colorScheme = "light") {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, locale: lang === "zh" ? "zh-CN" : "en-US", colorScheme });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.addInitScript((status) => {
    window.__calls = [];
    window.__status = status;   // a test may change it behind the page's back
    const answer = (cmd, args) => {
      window.__calls.push([cmd, args || {}]);
      if (cmd === "ks_status") return status;
      if (cmd === "ks_policy") {
        // like the script: an empty value or "off" removes the key; the page reads the state back
        status.policy = { ...(status.policy || {}) };
        if (!args.value || args.value === "off") delete status.policy[args.key]; else status.policy[args.key] = args.value;
        return { ok: true, cancelled: false, helper: false, output: "" };
      }
      if (cmd === "ks_services") {
        // like the script's Services: the block list is the policy's block-services and the last Up's -BlockServices
        if (!status.svc) throw "Windows only";
        const policy = (status.policy || {})["block-services"] ? status.policy["block-services"].split(" ") : [];
        const has = (list, n) => list.some((x) => x.toLowerCase() === n.toLowerCase());
        return { v: 1, on: status.on, coreRunning: false, systemExempt: status.svc.systemExempt, copy: { ...status.svc.copy },
          policy, args: status.svc.args, services: status.svc.services.slice().sort((a, b) => !!b.defender - !!a.defender).map((x) => ({ ...x, policy: has(policy, x.name), args: has(status.svc.args, x.name),
            listed: has(policy, x.name) || has(status.svc.args, x.name) })) };
      }
      if (cmd === "ks_run" && args.action === "installguard") { status.svc.copy.differs = false; return { ok: true, cancelled: false, helper: false, output: "" }; }
      if (cmd === "ks_run" && args.action === "selftest") {
        // the script's own last line; a scene can make it a leak
        const out = status.selftest_leaks || 0;
        return { ok: out === 0, cancelled: false, helper: false,
          output: `  [OK]   1.1.1.1:80 blocked\n== Result: ${2 - out} blocked, ${out} got out\n` };
      }
      if (cmd === "ks_run") return { ok: true, cancelled: false, helper: false, output: "" };
      if (cmd === "bg_status") return !!status.bg;
      if (cmd === "bg_set") {
        if (status.bg_fail) throw "access denied";
        status.bg = !!args.on; return status.bg;
      }
      if (cmd === "check_update") return null;
      return null;
    };
    window.__TAURI__ = { core: { invoke: async (cmd, args) => answer(cmd, args) } };
  }, scenes[scene]);
  await page.goto(page_url(lang));
  await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_status"));
  await page.waitForTimeout(150);
  return { ctx, page, errors };
}

const visible = (page, sel) => page.locator(sel).isVisible();
// The system switches to dark in the middle of a scene: the tokens follow, every text shown stays readable and
// no box stays light; then back to light for the rest of the scene
async function darkPass(page, tag, what, shot) {
  // first as it is, in light: every text shown readable there too
  const l = await audit(page);
  check(`[${tag}] light, ${what}: every text shown readable (AA, ${l.texts} checked)`, l.texts > 30 && !l.low.length, l.low.slice(0, 6).join("; "));
  await page.emulateMedia({ colorScheme: "dark" });
  const c = await colours(page, ["body", "section.card"]);
  const a = await audit(page, { allowLight: LIGHT_BY_DESIGN });
  check(`[${tag}] dark, ${what}: the dark tokens`, c.body.bg === DARK.chamber && c.body.ink === DARK.ink && c["section.card"].bg === DARK.plate, JSON.stringify(c));
  check(`[${tag}]   … every text shown readable (AA, ${a.texts} checked), no light box`, a.texts > 30 && !a.low.length && !a.light.length, a.low.concat(a.light).slice(0, 6).join("; "));
  if (shot) await page.screenshot({ path: path.join(shots, shot), fullPage: true });
  await page.emulateMedia({ colorScheme: "light" });
}
const calls = (page, cmd) => page.evaluate((c) => window.__calls.filter((x) => x[0] === c).map((x) => x[1]), cmd);
// Something in the card wider than the card itself, or the page scrolling sideways
const spills = (page, sel = "#pol-card") => page.evaluate((sel) => {
  const card = document.querySelector(sel);
  const out = [];
  if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) out.push("the page scrolls sideways");
  if (card && !card.hidden) {
    const r = card.getBoundingClientRect();
    for (const el of card.querySelectorAll("*")) {
      const b = el.getBoundingClientRect();
      if (b.width && (b.right > r.right + 1 || b.left < r.left - 1)) out.push(`${el.tagName.toLowerCase()}#${el.id || ""}.${el.className || ""}`);
    }
  }
  return out;
}, sel);

for (const [name, type] of [["chromium", chromium], ["webkit", webkit]]) {
  const browser = await type.launch();
  console.log(`== ${name}`);
  for (const lang of ["en", "zh"]) {
    for (const width of [380, 1000]) {
      const tag = `${name}-${lang}-${width}`;
      try {

      // Windows, off
      let { ctx, page, errors } = await open(browser, "windows_off", lang, width);
      check(`[${tag}] Windows: the card is shown`, await visible(page, "#pol-card"));
      check(`[${tag}] off: no leak test button (it only runs with the switch on)`, !(await visible(page, "#ks-selftest")));
      check(`[${tag}] off: no automatic leak test note (an old result says nothing now)`, !(await visible(page, "#ks-auto")));
      check(`[${tag}] Windows: no any-TUN switch (Windows has no such key)`, !(await visible(page, "#pol-anytun-row")));
      check(`[${tag}] Windows: trusted networks off and none listed: the network box is hidden`, !(await visible(page, "#net-box")));
      check(`[${tag}] Windows: the VPN field is empty`, (await page.inputValue("#pol-vpn")) === "");
      await page.locator("#pol-card").screenshot({ path: path.join(shots, `${tag}-windows-off.png`) });
      await page.check("#pol-lan");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_policy"));
      check(`[${tag}] ticking trusted networks sends trusted-lan on`, JSON.stringify((await calls(page, "ks_policy"))[0]) ===
        JSON.stringify({ key: "trusted-lan", value: "on", lang }));
      await page.waitForFunction(() => !document.querySelector("#pol-lan").disabled);
      check(`[${tag}]   … and says it saved`, (await page.textContent("#pol-busy")).length > 0 && await visible(page, "#pol-busy"));
      check(`[${tag}]   … and, read back, the box stays ticked and the network box opens`, (await page.isChecked("#pol-lan")) && await visible(page, "#net-box"));
      await page.fill("#pol-vpn", "  vpn.example.com  ");
      await page.press("#pol-vpn", "Enter");
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "ks_policy").length >= 2);
      check(`[${tag}] Enter in the VPN field saves the trimmed host list`, (await calls(page, "ks_policy"))[1].value === "vpn.example.com"
        && (await calls(page, "ks_policy"))[1].key === "allow-vpn");
      check(`[${tag}] the start-at-login box is shown and, as the system says, unticked`, (await visible(page, "#bg-row")) && !(await page.isChecked("#bg-on")));
      await page.check("#bg-on");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "bg_set") && !document.querySelector("#bg-on").disabled);
      check(`[${tag}] ticking it asks the app to start at login`, JSON.stringify((await calls(page, "bg_set"))[0]) === JSON.stringify({ on: true }));
      check(`[${tag}]   … and the box stays ticked, with no warning`, (await page.isChecked("#bg-on")) && !(await visible(page, "#bg-note")));
      await page.uncheck("#bg-on");
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "bg_set").length >= 2 && !document.querySelector("#bg-on").disabled);
      check(`[${tag}] unticking it turns it off again`, (await calls(page, "bg_set"))[1].on === false && !(await page.isChecked("#bg-on")));
      check(`[${tag}] Windows: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      // Linux, on, trusted network
      ({ ctx, page, errors } = await open(browser, "linux_on", lang, width));
      check(`[${tag}] Linux on: trusted networks ticked`, await page.isChecked("#pol-lan"));
      check(`[${tag}] Linux on: any-TUN switch shown and ticked`, (await visible(page, "#pol-anytun-row")) && await page.isChecked("#pol-anytun"));
      check(`[${tag}] Linux on: both trusted networks listed, the unlabelled one with a dash`,
        (await page.locator("#net-list li").count()) === 2 && (await page.textContent("#net-list li:nth-child(2) span")) === "—");
      check(`[${tag}] Linux on: says which kind of network this is`, (await page.textContent("#net-here")).trim().length > 0);
      check(`[${tag}] Linux on: the VPN field shows the saved hosts`, (await page.inputValue("#pol-vpn")) === "vpn.example.com 203.0.113.0/24");
      check(`[${tag}] Linux on: nothing spills out of the card`, (await spills(page)).length === 0, (await spills(page)).join(", "));
      await page.locator("#pol-card").screenshot({ path: path.join(shots, `${tag}-linux-on.png`) });
      await page.screenshot({ path: path.join(shots, `${tag}-linux-on-page.png`), fullPage: true });
      await page.click("#net-trust");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_run"));
      check(`[${tag}] Trust this network runs trust`, (await calls(page, "ks_run"))[0].action === "trust");
      await page.waitForFunction(() => !document.querySelector("#net-untrust").disabled);
      await page.click("#net-untrust");
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "ks_run").length >= 2);
      check(`[${tag}] Stop trusting runs untrust`, (await calls(page, "ks_run"))[1].action === "untrust");
      await page.waitForFunction(() => !document.querySelector("#pol-anytun").disabled);
      await page.uncheck("#pol-anytun");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_policy"));
      await page.waitForFunction(() => !document.querySelector("#pol-anytun").disabled);
      check(`[${tag}]   … and, read back, it stays unticked`, !(await page.isChecked("#pol-anytun")));
      check(`[${tag}] unticking any TUN sends any-tun off`, (await calls(page, "ks_policy"))[0].key === "any-tun" && (await calls(page, "ks_policy"))[0].value === "off");
      await page.waitForFunction(() => !document.querySelector("#ks-selftest").disabled);
      check(`[${tag}] on: the leak test button is shown`, await visible(page, "#ks-selftest"));
      const auto = await page.textContent("#ks-auto");
      check(`[${tag}] on: the automatic leak test after a network change is shown as passed`, (await visible(page, "#ks-auto")) && /0/.test(auto) && /2/.test(auto) && !(await page.getAttribute("#ks-auto", "class")).includes("warn"), auto);
      check(`[${tag}]   … and names why it ran`, lang === "zh" ? auto.includes("换网络后") : auto.includes("network change"), auto);
      await page.click("#ks-selftest");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_run" && c[1].action === "selftest"));
      await page.waitForFunction(() => !document.querySelector("#ks-selftest").disabled);
      const verdict = await page.textContent("#ks-busy");
      check(`[${tag}] the leak test says it passed, with the count`, (await visible(page, "#ks-busy")) && /2/.test(verdict) && /0/.test(verdict), verdict);
      check(`[${tag}]   … and shows the script's output`, (await page.textContent("#ks-log")).includes("Result: 2 blocked"));
      await page.screenshot({ path: path.join(shots, `${tag}-selftest-pass.png`), fullPage: true });
      check(`[${tag}] Linux on: start at login already on: the box is ticked`, await page.isChecked("#bg-on"));
      check(`[${tag}] Linux on: no script errors`, errors.length === 0, errors.join(" | "));
      // the full self-test's states, as its render() writes them (its steps run real probes, not stood in here)
      await page.evaluate(() => {
        ["established", "violated", "incomplete"].forEach((v, i) => {
          const step = document.querySelector(`#step-${i}`);
          step.querySelector(".badge").className = "badge " + v;
          step.insertAdjacentHTML("beforeend", `<ul><li class="st-pass"><b>Pass</b> · a</li><li class="st-fail"><b>Leak</b> · b</li><li class="st-warn"><b>Notice</b> · c</li></ul>`);
        });
        document.querySelector("#verdict").className = "verdict violated";
        document.querySelector("#v-big").textContent = "Leak";
      });
      await darkPass(page, tag, "on, after a leak test, with the self-test's states", `${tag}-dark-selftest.png`);
      await ctx.close();

      // macOS, long values; the leak test finds a leak here
      ({ ctx, page, errors } = await open(browser, "macos_long", lang, width));
      const autoLeak = await page.textContent("#ks-auto");
      check(`[${tag}] an automatic leak test that found a leak is a warning`, (await visible(page, "#ks-auto")) && (await page.getAttribute("#ks-auto", "class")).includes("warn") && (await page.getAttribute("#ks-auto", "role")) === "alert" && (lang === "zh" ? autoLeak.includes("唤醒后") : autoLeak.includes("wake")), autoLeak);
      await page.click("#ks-selftest");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_run" && c[1].action === "selftest"));
      await page.waitForFunction(() => !document.querySelector("#ks-selftest").disabled);
      const leakText = await page.textContent("#ks-busy");
      check(`[${tag}] a leak found is said plainly, with the count`, (await visible(page, "#ks-busy")) && /1/.test(leakText) && leakText !== (await page.textContent("#ks-log")), leakText);
      check(`[${tag}] long host list and label: nothing spills out of the card`, (await spills(page)).length === 0, (await spills(page)).join(", "));
      await page.locator("#pol-card").screenshot({ path: path.join(shots, `${tag}-macos-long.png`) });
      await page.click("#bg-on");   // click, not check: the box is meant to go back
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "bg_set") && !document.querySelector("#bg-on").disabled);
      check(`[${tag}] start at login refused: the box goes back to unticked and says why`, !(await page.isChecked("#bg-on")) && await visible(page, "#bg-note")
        && (await page.textContent("#bg-note")).includes("access denied"));
      check(`[${tag}] long values: no script errors`, errors.length === 0, errors.join(" | "));
      await darkPass(page, tag, "a leak found (the automatic test's warning)");
      await ctx.close();

      // No policy keys: hidden
      ({ ctx, page, errors } = await open(browser, "no_policy", lang, width));
      check(`[${tag}] no policy keys: the card is hidden`, !(await visible(page, "#pol-card")));
      check(`[${tag}] no policy keys, not Windows: no card for services that run as SYSTEM, and no scan`, !(await visible(page, "#svc-card")) && !(await calls(page, "ks_services")).length);
      check(`[${tag}] no policy keys: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      // Windows: the services that run as SYSTEM
      ({ ctx, page, errors } = await open(browser, "windows_svc", lang, width));
      await page.waitForFunction(() => document.querySelectorAll("#svc-list li").length > 0);
      const zh = lang === "zh";
      const rowSel = (i) => `#svc-list li:nth-child(${i + 1})`;
      check(`[${tag}] Windows: the card is shown, right after the kill switch card`, (await visible(page, "#svc-card")) &&
        await page.evaluate(() => document.querySelector("#svc-card").previousElementSibling.getAttribute("aria-labelledby") === "ks-title"));
      check(`[${tag}]   … one row per service, each a real checkbox with its label, its note tied to it`, await page.evaluate(() =>
        [...document.querySelectorAll("#svc-list li")].length === 6 && [...document.querySelectorAll("#svc-list input")].every((cb) =>
          cb.type === "checkbox" && cb.labels.length === 1 && cb.getAttribute("aria-describedby").split(" ").every((id) => document.getElementById(id))
          && cb.getAttribute("aria-labelledby").split(" ").every((id) => document.getElementById(id)))));
      check(`[${tag}]   … the program's name, then service · file`, (await page.textContent(`${rowSel(0)} .svc-app`)) === "Claude"
        && (await page.textContent(`${rowSel(0)} .svc-id`)) === "CoworkVMService · cowork-svc.exe");
      const sum = await page.textContent("#svc-sum");
      check(`[${tag}]   … the summary counts the one that can still connect, with an amber lamp`, /1/.test(sum) && (await page.getAttribute("#svc-dot", "class")).includes("amber"), sum);
      check(`[${tag}]   … and the kill switch card says so too, linking here`, (await visible(page, "#ks-gap")) && /1/.test(await page.textContent("#ks-gap"))
        && (await page.getAttribute("#ks-gap", "href")) === "#svc-card");
      check(`[${tag}] the proxy client's service: unticked, with an amber note`, !(await page.isChecked(`${rowSel(1)} input`)) && !(await page.isDisabled(`${rowSel(1)} input`))
        && (await page.getAttribute(`${rowSel(1)} .svc-note`, "class")).includes("amber"));
      check(`[${tag}] no service SID and an odd name: can't be ticked, and say why`, (await page.isDisabled(`${rowSel(2)} input`)) && (await page.isDisabled(`${rowSel(3)} input`))
        && (await page.textContent(`${rowSel(2)} .svc-chip`)) === (zh ? "拦不住" : "Can’t block") && (await page.textContent(`${rowSel(3)} .svc-note`)).length > 10);
      const help = await page.textContent("#svc-help");
      check(`[${tag}]   … the one without a SID gets the command that gives it one`, help.includes("sc.exe sidtype UpdSvc unrestricted") && !help.includes("Odd Name") && help.includes("A very long display name"), help);
      // protection is on, so the stricter mode's box is hidden: the copy says how to get to it, not "above"
      const howOn = zh ? "先关闭保护" : "turn protection off";
      check(`[${tag}]   … with protection on, the way to the stricter mode is to turn protection off first`, help.includes(howOn) && !help.includes(zh ? "在上方" : "above")
        && (await page.textContent(`${rowSel(3)} .svc-note`)).includes(howOn));
      check(`[${tag}] Microsoft Defender's own service: last, by its service name, tickable, marked, not counted`, (await page.textContent(`${rowSel(5)} .svc-app`)) === "Microsoft Defender Antivirus Service"
        && !(await page.isDisabled(`${rowSel(5)} input`)) && (await page.textContent(`${rowSel(5)} .svc-chip`)) === "Microsoft Defender" && !(await page.locator(`${rowSel(5)} .svc-signed`).count()));
      check(`[${tag}] another Microsoft product: only a "Signed by Microsoft" label, counted like the rest`, (await page.textContent(`${rowSel(4)} .svc-signed`)) === (zh ? "由 Microsoft 签名" : "Signed by Microsoft")
        && (await page.textContent(`${rowSel(4)} .svc-chip`)) === (zh ? "已拦住" : "Blocked"));
      check(`[${tag}] the card has no link out of the app (the window would leave its pages)`, await page.evaluate(() =>
        [...document.querySelectorAll("#svc-card a")].every((a) => (a.getAttribute("href") || "").startsWith("#"))));
      check(`[${tag}] nothing changed yet: Undo and Apply are off`, (await page.isDisabled("#svc-apply")) && (await page.isDisabled("#svc-undo"))
        && (await page.textContent("#svc-bar-text")) === (zh ? "没有未应用的改动。" : "No changes waiting."));
      check(`[${tag}] the card: nothing spills out`, (await spills(page, "#svc-card")).length === 0, (await spills(page, "#svc-card")).join(", "));
      await page.locator("#svc-card").screenshot({ path: path.join(shots, `${tag}-windows-services.png`) });
      await page.locator("#ks-gap").click();
      check(`[${tag}] the kill switch card's line takes you to the card`, await page.evaluate(() => document.activeElement === document.querySelector("#svc-title")));
      await page.check(`${rowSel(0)} input`);
      check(`[${tag}] ticking one: pending, said in the row and in the bar, Apply on`, (await page.textContent(`${rowSel(0)} .svc-chip`)) === (zh ? "待应用：拦住" : "Pending: block")
        && /1/.test(await page.textContent("#svc-bar-text")) && (await page.getAttribute("#svc-bar", "class")).includes("on") && !(await page.isDisabled("#svc-apply")));
      check(`[${tag}]   … and the summary still says what holds now`, (await page.textContent("#svc-sum")) === sum);
      await page.locator("#svc-card").screenshot({ path: path.join(shots, `${tag}-windows-services-pending.png`) });
      await page.emulateMedia({ colorScheme: "dark" });
      const svcDark = await colours(page, ["#svc-list li", "#svc-bar", "#ks-gap"]);
      check(`[${tag}] dark: the rows, the waiting change's bar and the kill switch card's line take the dark tokens`, svcDark["#svc-list li"].bg === DARK.item
        && svcDark["#svc-bar"].bg === "rgb(27, 42, 70)" && svcDark["#ks-gap"].bg === "rgb(43, 35, 22)" && svcDark["#ks-gap"].ink === "rgb(240, 199, 131)", JSON.stringify(svcDark));
      await darkPass(page, tag, "services that run as SYSTEM, a change waiting", `${tag}-dark-windows-services.png`);
      await page.click("#svc-undo");
      check(`[${tag}] Undo: unticked again, nothing waiting`, !(await page.isChecked(`${rowSel(0)} input`)) && (await page.isDisabled("#svc-apply")));
      await page.check(`${rowSel(0)} input`);
      // the policy changes elsewhere after the scan (the command line, another window): Apply must not undo that
      await page.evaluate(() => { window.__status.policy = { ...window.__status.policy, "block-services": "KeepMe SQLWriter Other" }; });
      await page.click("#svc-apply");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_policy"));
      check(`[${tag}] Apply sends one policy change: the policy as it is now (also names not installed now) plus the tick`,
        JSON.stringify((await calls(page, "ks_policy"))[0]) === JSON.stringify({ key: "block-services", value: "KeepMe SQLWriter Other CoworkVMService", lang }));
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "ks_services").length >= 2 && !document.querySelector("#svc-recheck").disabled);
      check(`[${tag}]   … read back: ticked and blocked, the lamp sealed, the kill switch card's line gone`, (await page.isChecked(`${rowSel(0)} input`))
        && (await page.textContent(`${rowSel(0)} .svc-chip`)) === (zh ? "已拦住" : "Blocked") && (await page.getAttribute("#svc-dot", "class")).includes("sealed")
        && !(await visible(page, "#ks-gap")) && /2/.test(await page.textContent("#svc-sum")));
      check(`[${tag}]   … and the bar says it is applied`, (await page.textContent("#svc-bar-text")) === (zh ? "已应用。" : "Applied."));
      await page.uncheck(`${rowSel(0)} input`);
      check(`[${tag}] unticking a blocked one is pending too`, (await page.textContent(`${rowSel(0)} .svc-chip`)) === (zh ? "待应用：放开" : "Pending: allow"));
      await page.click("#svc-apply");
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "ks_policy").length >= 2);
      check(`[${tag}]   … Apply keeps the rest of the list`, (await calls(page, "ks_policy"))[1].value === "KeepMe SQLWriter Other");
      check(`[${tag}] the card's footer names the Hyper-V caveat in the docs, as text`, (await page.textContent("#svc-vm")).includes(zh ? "docs/zh-CN/windows.md" : "docs/windows.md"));
      check(`[${tag}] Windows services: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      ({ ctx, page, errors } = await open(browser, "windows_strict", lang, width));
      await page.waitForFunction(() => document.querySelector("#svc-sum").textContent.length > 0 && !document.querySelector("#svc-recheck").disabled);
      check(`[${tag}] SYSTEM blocked as a whole: nothing to set, no list, no bar, no line in the kill switch card`, (await page.textContent("#svc-sum")).includes(zh ? "所有系统进程" : "Every SYSTEM process")
        && (await visible(page, "#svc-state-note")) && !(await page.locator("#svc-list li").count()) && !(await visible(page, "#svc-bar")) && !(await visible(page, "#ks-gap")));
      check(`[${tag}]   … and, with protection on, its note does not point "above" to a box that is hidden`, !(await page.textContent("#svc-state-note")).includes(zh ? "在上方" : "above"));
      await page.locator("#svc-card").screenshot({ path: path.join(shots, `${tag}-windows-services-strict.png`) });
      check(`[${tag}] strict: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      ({ ctx, page, errors } = await open(browser, "windows_empty", lang, width));
      await page.waitForFunction(() => document.querySelector("#svc-sum").textContent.length > 0 && !document.querySelector("#svc-recheck").disabled);
      check(`[${tag}] nothing found: says so, with Check again and no bar`, (await page.textContent("#svc-sum")) === (zh ? "没有发现能绕过 kill switch 的第三方程序" : "No third-party program can get around the kill switch")
        && (await visible(page, "#svc-recheck")) && (await visible(page, "#svc-state-note")) && !(await visible(page, "#svc-bar")));
      await page.locator("#svc-card").screenshot({ path: path.join(shots, `${tag}-windows-services-empty.png`) });
      await page.click("#svc-recheck");
      await page.waitForFunction(() => window.__calls.filter((c) => c[0] === "ks_services").length >= 2);
      check(`[${tag}]   … Check again scans again`, true);
      await page.check("#ks-strict");
      check(`[${tag}] off, ticking the stricter mode above: the card says nothing is left to set`, (await page.textContent("#svc-sum")).includes(zh ? "所有系统进程" : "Every SYSTEM process")
        && (await page.textContent("#svc-state-note")).includes(zh ? "上方" : "above"));
      check(`[${tag}] empty: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      ({ ctx, page, errors } = await open(browser, "windows_old", lang, width));
      await page.waitForFunction(() => !document.querySelector("#svc-old").hidden);
      check(`[${tag}] a guard running another copy: the warning, its button and the note`, (await page.textContent("#svc-old")).includes(zh ? "后台守护运行的脚本与本应用不同" : "The guard runs a different copy")
        && (await visible(page, "#svc-reinstall")) && (await visible(page, "#svc-old-note")));
      check(`[${tag}]   … nothing spills out`, (await spills(page, "#svc-card")).length === 0, (await spills(page, "#svc-card")).join(", "));
      await page.locator("#svc-card").screenshot({ path: path.join(shots, `${tag}-windows-services-old.png`) });
      await page.emulateMedia({ colorScheme: "dark" });
      const oldDark = await colours(page, ["#svc-old"]);
      check(`[${tag}] dark: the old guard's warning takes the amber tokens`, oldDark["#svc-old"].bg === "rgb(43, 35, 22)" && oldDark["#svc-old"].ink === "rgb(240, 199, 131)", JSON.stringify(oldDark));
      await darkPass(page, tag, "the old guard's warning");
      await page.click("#svc-reinstall");
      await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_run"));
      check(`[${tag}]   … the button installs the guard again (with the password prompt)`, (await calls(page, "ks_run"))[0].action === "installguard");
      await page.waitForFunction(() => document.querySelector("#svc-old").hidden);
      check(`[${tag}]   … read back: the warning is gone and it says the guard is reinstalled`, (await visible(page, "#svc-old-msg"))
        && (await page.textContent("#svc-old-msg")) === (zh ? "守护已重新安装。" : "The guard is reinstalled."));
      check(`[${tag}] older guard: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      ({ ctx, page, errors } = await open(browser, "windows_old_helper", lang, width));
      await page.waitForFunction(() => !document.querySelector("#svc-old").hidden);
      check(`[${tag}] only the helper runs another copy: the warning names the helper, no Reinstall the guard, no note about the guard`,
        (await page.textContent("#svc-old")).includes("InstallHelper") && !(await visible(page, "#svc-reinstall")) && !(await visible(page, "#svc-old-note")));
      check(`[${tag}] helper copy: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();

      // The confirmation before turning protection on, opened in the dark theme (English at both widths, Chinese at
      // 1000px only: the theme doesn't depend on the language)
      if (lang === "zh" && width === 380) continue;
      ({ ctx, page, errors } = await open(browser, "linux_on", lang, width, "dark"));
      await page.evaluate(() => { window.__status.on = false; });
      await page.click("#ks-down");
      await page.waitForFunction(() => !document.querySelector("#ks-up").hidden && !document.querySelector("#ks-up").disabled);
      await page.click("#ks-up");
      await page.waitForSelector("dialog[open]");
      const dlg = await colours(page, ["dialog"]);
      const a = await audit(page, { root: "dialog", allowLight: LIGHT_BY_DESIGN });
      check(`[${tag}] dark: the confirmation is a dark card and its text is readable`, dlg.dialog.bg === DARK.item && dlg.dialog.ink === DARK.ink
        && a.texts > 3 && a.low.length === 0 && a.light.length === 0, JSON.stringify(dlg) + " " + a.low.concat(a.light).join("; "));
      await page.screenshot({ path: path.join(shots, `${tag}-dark-confirm.png`) });
      check(`[${tag}] dark confirmation: no script errors`, errors.length === 0, errors.join(" | "));
      await ctx.close();
      } catch (e) {
        // a step that could not run counts as a failure; carry on with the next width or language
        check(`[${tag}] every step ran`, false, String(e).split("\n")[0]);
      }
    }
  }
  await browser.close();
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
