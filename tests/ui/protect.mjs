// The app's Protect page in real browser engines (Chromium, and WebKit, the engine of the app's window on
// macOS and Linux), with the app's commands answered by a stand-in. It checks what the page shows for each
// kind of system and state, what it sends when the Networks and other VPNs card is used, that nothing
// spills out sideways at a phone's width or a desktop's, and it saves screenshots to look at.
//
//   node tests/ui/protect.mjs [ui-dist folder] [screenshot folder]
// Needs the playwright package and its browsers (npx playwright install chromium webkit).
import { chromium, webkit } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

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
};

async function open(browser, scene, lang, width) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, locale: lang === "zh" ? "zh-CN" : "en-US" });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await page.addInitScript((status) => {
    window.__calls = [];
    const answer = (cmd, args) => {
      window.__calls.push([cmd, args || {}]);
      if (cmd === "ks_status") return status;
      if (cmd === "ks_policy") {
        // like the script: an empty value or "off" removes the key; the page reads the state back
        status.policy = { ...(status.policy || {}) };
        if (!args.value || args.value === "off") delete status.policy[args.key]; else status.policy[args.key] = args.value;
        return { ok: true, cancelled: false, helper: false, output: "" };
      }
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
const calls = (page, cmd) => page.evaluate((c) => window.__calls.filter((x) => x[0] === c).map((x) => x[1]), cmd);
// Something in the card wider than the card itself, or the page scrolling sideways
const spills = (page) => page.evaluate(() => {
  const card = document.querySelector("#pol-card");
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
});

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
      await ctx.close();

      // No policy keys: hidden
      ({ ctx, page, errors } = await open(browser, "no_policy", lang, width));
      check(`[${tag}] no policy keys: the card is hidden`, !(await visible(page, "#pol-card")));
      check(`[${tag}] no policy keys: no script errors`, errors.length === 0, errors.join(" | "));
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
