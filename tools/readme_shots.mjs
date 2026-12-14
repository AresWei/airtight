// The README's pictures, in English and Chinese: the real Protect page (built from app/ui, its commands answered by
// a stand-in, as in tests/ui/protect.mjs) framed in a window; how the guard keeps the kill switch sealed; what CI
// tests on every push; and the real leak checker (docs/check) after a sealed run and a leaking one, its network
// answered with documentation addresses. Each comes light and dark (the READMEs show the one that matches
// GitHub's theme). All are laid out in HTML and rendered by Chromium at 2x.
//
//   node tools/readme_shots.mjs [ui-dist folder] [images folder]
// Needs the playwright package with Chromium, and the Inter, Noto Sans CJK and JetBrains Mono fonts
// (the readme-shots workflow installs them and commits the result).
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const dist = path.resolve(process.argv[2] || "app/ui-dist");
const out = path.resolve(process.argv[3] || "docs/images");

const C = { chamber: "#E6ECF0", plate: "#F5F8FA", ink: "#13283B", muted: "#586B7B", seam: "#C9D4DC",
  sealed: "#0E7668", amber: "#B7791F", leak: "#BF3926", sealedRgb: "14,122,107", inkRgb: "19,40,59",
  top: "#F3F6F8", win: "#fff", bar: "#FBFCFD", dots: "rgba(19,40,59,.07)", glow: "rgba(14,122,107,.11)", glow2: "rgba(43,99,217,.07)",
  amberRgb: "183,121,31", leakRgb: "210,63,42", card: "#fff", panel: "rgba(255,255,255,.62)", panelLine: "rgba(201,212,220,.9)",
  panelShadow: "0 1px 0 rgba(255,255,255,.8) inset, 0 12px 30px -18px rgba(19,40,59,.25)", soft: "rgba(19,40,59,.06)",
  okCard: "linear-gradient(#fff, #F3FAF8)", badCard: "linear-gradient(#fff, #FDF5F3)" };
// the app's own dark tokens (app/ui/protect/index.html)
const D = { chamber: "#0E1720", plate: "#15212C", ink: "#E3EAF0", muted: "#97A7B5", seam: "#2E3F4D",
  sealed: "#3DBFA8", amber: "#E2A84B", leak: "#F06A55", sealedRgb: "61,191,168", inkRgb: "0,0,0",
  top: "#131F2A", win: "#15212C", bar: "#1B2935", dots: "rgba(227,234,240,.05)", glow: "rgba(61,191,168,.12)", glow2: "rgba(122,162,255,.07)",
  amberRgb: "226,168,75", leakRgb: "240,106,85", card: "#1B2935", panel: "rgba(255,255,255,.028)", panelLine: "rgba(255,255,255,.075)",
  panelShadow: "0 1px 0 rgba(255,255,255,.04) inset, 0 18px 36px -20px rgba(0,0,0,.6)", soft: "rgba(227,234,240,.08)",
  okCard: "linear-gradient(#1B2935, #172E31)", badCard: "linear-gradient(#1B2935, #2E2226)" };
const SANS = `"Inter", "Noto Sans CJK SC", "Noto Sans SC", system-ui, sans-serif`;
const MONO = `"JetBrains Mono", ui-monospace, monospace`;

const T = {
  en: {
    eyebrow: "Desktop app",
    head: "The kill switch<br>that checks itself",
    sub: "Turn protection on, run a leak test, and hear about it the moment anything slips out.",
    feats: ["Leak test from the network card, around the proxy",
      "Puts its own rules back within 5 seconds",
      "Tests again by itself after a network change or a wake",
      "A system notification if anything gets out",
      "Signed in-app updates"],
    gEyebrow: "Guard",
    gHead: "The kill switch keeps itself sealed",
    gSub: "A system service from boot. It works only from the rules you last turned on, with no DNS lookups and no new addresses, so it can only put rules back or tighten them.",
    gRow1: "When the rules change", gRow2: "When the network changes",
    g1: [["Rules removed or widened", "by another app, a script or an update"],
      ["Checked every 5 seconds", "against the saved rule set"],
      ["The same rules put back", "no looser than before"]],
    g2: [["Network change or wake", "new Wi-Fi, lid opened, rules restored"],
      ["Leak test runs by itself", "straight out of the network card"]],
    gPass: ["Nothing got out", "shown on the Protect page"],
    gLeak: ["Something got out", "one system notification"],
    gFoot: "It never turns protection on by itself, and a pause still ends on time.",
    tEyebrow: "How it's tested",
    tHead: "Every push, on real machines",
    tSub: "Each drill runs a real mihomo core behind the real firewall of its system, then tries to get out.",
    tiles: [["3", "systems drilled", "Linux nftables, macOS pf and Windows Firewall"],
      ["20×", "core killed per run", "nothing may get out while it is down"],
      ["≤ 2 s", "median recovery", "after each restart, with the switch still on"],
      ["2", "published attacks replayed", "TunnelVision (CVE-2024-3661) and TunnelCrack LocalNet"],
      ["53", "config audit checks", "every planted leak found in 5,000 leaky configs per format"],
      ["20,000", "fuzzed configs per run", "none may crash the audit or its one-click fix"]],
    tFoot: "Also on every push: the app and the web pages in Chromium and WebKit, light and dark, and in the real app window on Linux and Windows. Before release: the installers on hosted macOS and Windows. Every night: 200 kills.",
    win: "Airtight",
    cEyebrow: "Leak check",
    cHead: "Proof, not<br>a promise",
    cSub: "Open it on the device you want to test, with the proxy on. Seven checks run in your browser, and each one shows what it found.",
    cKey: ["Sealed: every check ran and passed", "Leaking: at least one way out", "Unclear: a check could not run"],
    cFoot: "Safari on iPhone included<br>nothing to install · nothing uploaded",
  },
  zh: {
    eyebrow: "桌面应用",
    head: "会自己检查的<br>kill switch",
    sub: "一键开启防护、实测泄漏；一旦有流量漏出，马上告诉你。",
    feats: ["绕开代理，直接从网卡实测泄漏",
      "规则被删或被改，5 秒内自己恢复",
      "换网络、唤醒后自动再测一次",
      "有流量漏出时弹系统通知",
      "签名的应用内更新"],
    gEyebrow: "守护",
    gHead: "kill switch 自己保持密封",
    gSub: "开机即运行的系统服务。它只用你上次开启的那套规则，不查 DNS，不加新地址，所以只会恢复或收紧，不会放宽。",
    gRow1: "规则被改时", gRow2: "网络变化时",
    g1: [["规则被删或被放宽", "别的程序、脚本或系统更新"],
      ["每 5 秒检查一次", "与保存的规则逐条比对"],
      ["恢复同一套规则", "不会比原来更宽"]],
    g2: [["网络变化或唤醒后", "新 Wi-Fi、开盖、规则刚恢复"],
      ["自动跑一遍实测", "直接从网卡往外连"]],
    gPass: ["0 次漏出", "显示在保护页上"],
    gLeak: ["有流量漏出", "弹一次系统通知"],
    gFoot: "它不会自行开启防护；暂停到时也一定会结束。",
    tEyebrow: "如何验证",
    tHead: "每次推送，都在真机环境里实战",
    tSub: "每场演练都让真实的 mihomo 内核跑在系统自己的防火墙后面，然后想方设法往外漏。",
    tiles: [["3", "个系统实战演练", "Linux nftables、macOS pf、Windows 防火墙"],
      ["20×", "每次连续杀内核", "内核停着时什么都不许漏出去"],
      ["≤ 2 秒", "恢复时间中位数", "每次重启后，kill switch 全程开着"],
      ["2", "种已公开的攻击", "TunnelVision（CVE-2024-3661）与 TunnelCrack LocalNet"],
      ["53", "项配置体检", "每种格式 5000 份埋了泄漏的配置全部查出"],
      ["2 万", "份模糊测试配置", "每次运行都不许让体检或一键修复崩溃"]],
    tFoot: "每次推送还会在 Chromium、WebKit 中以亮色、深色检查应用和网页，并在 Linux、Windows 的真实应用窗口里检查；发布前在托管的 macOS 和 Windows 上安装真实安装包，每晚再杀 200 次内核。",
    win: "Airtight",
    cEyebrow: "泄漏检测",
    cHead: "不靠承诺，<br>拿结果说话",
    cSub: "在要检测的设备上打开，开着代理即可。七项检测都在浏览器里完成，每一项都给出查到的证据。",
    cKey: ["密封：每一项都跑完并通过", "有泄漏：至少有一条路漏了出去", "待确认：有检测没能跑完"],
    cFoot: "iPhone 的 Safari 也能用 · 无需安装<br>不上传任何数据",
  },
};

const icon = {
  check: `<svg viewBox="0 0 20 20" width="20" height="20"><circle cx="10" cy="10" r="10" fill="${C.sealed}" opacity=".12"/><path d="M5.8 10.3l2.7 2.7 5.7-6" fill="none" stroke="${C.sealed}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  arrow: `<svg viewBox="0 0 48 16" width="48" height="16"><path d="M2 8h40" stroke="${C.seam}" stroke-width="2" stroke-linecap="round"/><path d="M36 3l6 5-6 5" fill="none" stroke="${C.muted}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  // little line icons for the guard's steps, drawn on a 24 grid
  shield: `<path d="M12 3l7 3v5c0 4.4-3 8.3-7 9.5C8 19.3 5 15.4 5 11V6l7-3z"/><path d="M9.5 12.5l2 2 3.5-4"/>`,
  broken: `<path d="M12 3l7 3v5c0 4.4-3 8.3-7 9.5C8 19.3 5 15.4 5 11V6l7-3z"/><path d="M12 7.5l-1.5 4 3 1-1.5 4"/>`,
  clock: `<circle cx="12" cy="12" r="8"/><path d="M12 8v4.5l3 1.8"/>`,
  wifi: `<path d="M4.5 10a11 11 0 0115 0"/><path d="M7.5 13a6.5 6.5 0 019 0"/><circle cx="12" cy="16.5" r="1.3"/>`,
  probe: `<circle cx="10.5" cy="10.5" r="5.5"/><path d="M15 15l4.5 4.5"/>`,
  bell: `<path d="M7 16V11a5 5 0 0110 0v5l1.5 2h-13L7 16z"/><path d="M10.5 20.5a1.6 1.6 0 003 0"/>`,
  lock: `<rect x="6" y="11" width="12" height="9" rx="2"/><path d="M9 11V8.5a3 3 0 016 0V11"/>`,
};
const ico = (name, color, bg) => `<span class="ico" style="background:${bg};color:${color}"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icon[name]}</svg></span>`;

const base = (w, h, lang, c = C) => `<!doctype html><html lang="${lang === "zh" ? "zh-CN" : "en"}"><head><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; }
  html, body { width: ${w}px; height: ${h}px; }
  body { font-family: ${SANS}; color: ${c.ink}; -webkit-font-smoothing: antialiased; font-feature-settings: "ss01", "cv11";
    background:
      radial-gradient(900px 520px at 88% 18%, ${c.glow}, transparent 62%),
      radial-gradient(700px 480px at 4% 104%, ${c.glow2}, transparent 60%),
      linear-gradient(160deg, ${c.top} 0%, ${c.chamber} 100%);
    position: relative; overflow: hidden; }
  body::before { content: ""; position: absolute; inset: 0; pointer-events: none;
    background-image: radial-gradient(${c.dots} 1px, transparent 1.2px); background-size: 22px 22px;
    -webkit-mask-image: linear-gradient(180deg, rgba(0,0,0,.9), rgba(0,0,0,.15)); }
  .eyebrow { display: inline-flex; align-items: center; gap: 8px; font: 600 12.5px/1 ${SANS}; letter-spacing: .14em;
    text-transform: uppercase; color: ${c.sealed}; background: rgba(${c.sealedRgb},.09); border: 1px solid rgba(${c.sealedRgb},.2);
    padding: 7px 11px 7px 9px; border-radius: 999px; }
  .eyebrow i { width: 7px; height: 7px; border-radius: 50%; background: ${c.sealed}; box-shadow: 0 0 0 3px rgba(${c.sealedRgb},.2); }
  h1 { font-weight: 750; letter-spacing: -.025em; text-wrap: balance; }
  p, small, .why, li span { text-wrap: pretty; }
  .ico { display: inline-grid; place-items: center; width: 40px; height: 40px; border-radius: 11px; flex: none; }
</style>`;

// The Protect page itself, switched on, after a leak test
async function protectShot(browser, lang, dark) {
  const ctx = await browser.newContext({ viewport: { width: 700, height: 900 }, deviceScaleFactor: 2,
    locale: lang === "zh" ? "zh-CN" : "en-US", timezoneId: "UTC", colorScheme: dark ? "dark" : "light" });
  const page = await ctx.newPage();
  const status = { on: true, since: "2026-12-11T08:00:00Z", recover: "sudo airtight down", helper: false,
    guard: { time: "2026-12-11T09:41:55Z", ok: true, action: "none", detail: lang === "zh" ? "规则完好" : "rules intact" },
    policy: { "trusted-lan": "on" }, networks: [{ mac: "aa:bb:cc:dd:ee:01", label: lang === "zh" ? "家里" : "Home" }],
    profile: "lan", policy_keys: ["trusted-lan", "any-tun", "allow-vpn", "tun"],
    selftest: { time: "2026-12-11T09:30:00Z", why: "network", blocked: 2, out: 0 }, bg: true };
  await page.addInitScript((s) => {
    window.__calls = [];
    const answer = (cmd, args) => {
      window.__calls.push([cmd, args || {}]);
      if (cmd === "ks_status") return s;
      if (cmd === "ks_run" && args.action === "selftest")
        return { ok: true, cancelled: false, helper: false,
          output: "== Leak self-test: TCP straight out of wlan0, around the TUN\n  [OK]   1.1.1.1:80 blocked\n  [OK]   1.0.0.1:80 blocked\n== Result: 2 blocked, 0 got out\n" };
      if (cmd === "ks_run") return { ok: true, cancelled: false, helper: false, output: "" };
      if (cmd === "bg_status") return !!s.bg;
      return null;
    };
    window.__TAURI__ = { core: { invoke: async (cmd, args) => answer(cmd, args) } };
  }, status);
  await page.goto(pathToFileURL(path.join(dist, "protect/index.html")).href + `?lang=${lang}`);
  await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_status"));
  await page.waitForFunction(() => !document.querySelector("#ks-selftest").disabled && !document.querySelector("#ks-selftest").hidden);
  await page.click("#ks-selftest");
  await page.waitForFunction(() => window.__calls.some((c) => c[0] === "ks_run") && !document.querySelector("#ks-selftest").disabled);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(200);
  const png = await page.screenshot({ fullPage: true });
  await ctx.close();
  return png.toString("base64");
}

function hero(t, lang, shot, c = C) {
  const check = icon.check.replaceAll(C.sealed, c.sealed);
  return base(1280, 720, lang, c) + `<style>
  .left { position: absolute; left: 76px; top: 0; bottom: 0; width: 448px; display: flex; flex-direction: column; justify-content: center; }
  h1 { font-size: ${lang === "zh" ? 50 : 50}px; line-height: 1.08; margin: 22px 0 18px; }
  .sub { font-size: 18px; line-height: 1.55; color: ${c.muted}; max-width: 420px; }
  ul { list-style: none; padding: 0; margin: 30px 0 0; display: grid; gap: 13px; }
  li { display: flex; gap: 12px; align-items: center; font-size: 15.5px; line-height: 1.35; font-weight: 500; }
  li svg { flex: none; }
  .win { position: absolute; left: 572px; top: 58px; width: 636px; height: 640px; border-radius: 16px; overflow: hidden;
    background: ${c.win}; border: 1px solid ${c === C ? "rgba(19,40,59,.10)" : c.seam};
    box-shadow: 0 44px 90px -24px rgba(${c.inkRgb},.34), 0 14px 30px -10px rgba(${c.inkRgb},.16), 0 0 0 6px ${c === C ? "rgba(255,255,255,.35)" : "rgba(255,255,255,.03)"}; }
  .bar { height: 42px; display: flex; align-items: center; gap: 8px; padding: 0 16px; border-bottom: 1px solid ${c.seam};
    background: linear-gradient(${c.bar}, ${c.plate}); position: relative; }
  .bar b { width: 12px; height: 12px; border-radius: 50%; }
  .bar span { position: absolute; left: 0; right: 0; text-align: center; font: 600 13px/42px ${SANS}; color: ${c.muted}; letter-spacing: .01em; }
  .view { position: absolute; top: 42px; left: 0; right: 0; bottom: 0; overflow: hidden; background: ${c.chamber}; }
  .view img { width: 700px; display: block; transform: scale(${636 / 700}); transform-origin: 0 0; }
  .view::after { content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 120px;
    background: linear-gradient(${c.chamber}00, ${c.chamber} 88%); }
  .glow { position: absolute; left: 600px; top: 600px; width: 580px; height: 120px; border-radius: 50%;
    background: rgba(${c.inkRgb},${c === C ? .18 : .5}); filter: blur(40px); }
</style></head><body>
  <div class="left">
    <div><span class="eyebrow"><i></i>${t.eyebrow}</span></div>
    <h1>${t.head}</h1>
    <p class="sub">${t.sub}</p>
    <ul>${t.feats.map((f) => `<li>${check}<span>${f}</span></li>`).join("")}</ul>
  </div>
  <div class="glow"></div>
  <div class="win">
    <div class="bar"><b style="background:#FF5F57"></b><b style="background:#FEBC2E"></b><b style="background:#28C840"></b><span>${t.win}</span></div>
    <div class="view"><img src="data:image/png;base64,${shot}"></div>
  </div>
</body></html>`;
}

function guard(t, lang, c = C) {
  const node = ([a, b], name, color = c.ink, bg = c.soft, cls = "") =>
    `<div class="node ${cls}">${ico(name, color, bg)}<div><strong>${a}</strong><small>${b}</small></div></div>`;
  const arrow = icon.arrow.replace(C.seam, c.seam).replace(C.muted, c.muted);
  return base(1280, 720, lang, c) + `<style>
  .wrap { position: absolute; inset: 56px 72px; display: flex; flex-direction: column; }
  h1 { font-size: 38px; line-height: 1.15; margin: 18px 0 10px; }
  .sub { font-size: 16.5px; line-height: 1.55; color: ${c.muted}; max-width: 860px; }
  .rows { margin-top: 30px; display: grid; gap: 18px; }
  .row { display: grid; gap: 14px;
    background: ${c.panel}; border: 1px solid ${c.panelLine}; border-radius: 18px; padding: 20px 22px;
    box-shadow: ${c.panelShadow}; }
  .lab { font: 600 12.5px/1.35 ${SANS}; letter-spacing: .1em; text-transform: uppercase; color: ${c.muted}; }
  .flow { display: grid; grid-template-columns: 1fr 48px 1fr 48px 1fr; align-items: center; gap: 10px; }
  .flow > * { min-width: 0; }
  .split .node { width: auto; }
  .node { display: flex; align-items: center; gap: 12px; background: ${c.card}; border: 1px solid ${c.seam}; border-radius: 14px;
    padding: 13px 16px; box-shadow: 0 6px 16px -12px rgba(${c.inkRgb},.35); }
  .node strong { display: block; font-size: 15px; font-weight: 650; line-height: 1.3; }
  .node small { display: block; font-size: 12.5px; color: ${c.muted}; margin-top: 3px; line-height: 1.35; }
  .split { display: grid; gap: 10px; }
  .split .node { padding: 10px 16px; }
  .ok { border-color: rgba(${c.sealedRgb},.35); background: ${c.okCard}; }
  .bad { border-color: rgba(${c.leakRgb},.32); background: ${c.badCard}; }
  .fork { width: 48px; height: 132px; flex: none; }
  .foot { margin-top: 26px; display: flex; align-items: center; gap: 12px; font-size: 15px; color: ${c.ink}; font-weight: 500; }
</style></head><body><div class="wrap">
  <div><span class="eyebrow"><i></i>${t.gEyebrow}</span></div>
  <h1>${t.gHead}</h1>
  <p class="sub">${t.gSub}</p>
  <div class="rows">
    <div class="row"><div class="lab">${t.gRow1}</div><div class="flow">
      ${node(t.g1[0], "broken", c.amber, `rgba(${c.amberRgb},.13)`)}${arrow}
      ${node(t.g1[1], "clock")}${arrow}
      ${node(t.g1[2], "shield", c.sealed, `rgba(${c.sealedRgb},.13)`, "ok")}
    </div></div>
    <div class="row"><div class="lab">${t.gRow2}</div><div class="flow">
      ${node(t.g2[0], "wifi")}${arrow}
      ${node(t.g2[1], "probe")}
      <svg class="fork" viewBox="0 0 48 132"><path d="M2 66h12c6 0 8-4 8-10V41c0-6 3-10 9-10h11M22 72v19c0 6 3 10 9 10h11" fill="none" stroke="${c.seam}" stroke-width="2" stroke-linecap="round"/><path d="M37 26l6 5-6 5M37 96l6 5-6 5" fill="none" stroke="${c.muted}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <div class="split">${node(t.gPass, "shield", c.sealed, `rgba(${c.sealedRgb},.13)`, "ok")}${node(t.gLeak, "bell", c.leak, `rgba(${c.leakRgb},.12)`, "bad")}</div>
    </div></div>
  </div>
  <div class="foot">${ico("lock", c.sealed, `rgba(${c.sealedRgb},.13)`)}<span>${t.gFoot}</span></div>
</div></body></html>`;
}

function tested(t, lang, c = C) {
  return base(1280, 640, lang, c) + `<style>
  .wrap { position: absolute; inset: 56px 72px; display: flex; flex-direction: column; }
  h1 { font-size: 38px; line-height: 1.15; margin: 18px 0 10px; }
  .sub { font-size: 16.5px; line-height: 1.55; color: ${c.muted}; max-width: 860px; }
  .grid { margin-top: 30px; display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
  .tile { background: ${c.panel}; border: 1px solid ${c.panelLine}; border-radius: 18px; padding: 20px 22px 18px;
    box-shadow: ${c.panelShadow}; position: relative; overflow: hidden; }
  .tile::before { content: ""; position: absolute; left: 22px; top: 0; width: 34px; height: 3px; border-radius: 0 0 3px 3px; background: ${c.sealed}; }
  .num { font: 700 40px/1 ${SANS}; letter-spacing: -.03em; color: ${c.ink}; font-variant-numeric: tabular-nums; }
  .what { margin-top: 10px; font-size: 15.5px; font-weight: 650; }
  .why { margin-top: 5px; font-size: 13px; line-height: 1.45; color: ${c.muted}; }
  .foot { margin-top: auto; font-size: 14px; line-height: 1.55; color: ${c.muted};
    border-top: 1px solid ${c.seam}; padding-top: 16px; }
</style></head><body><div class="wrap">
  <div><span class="eyebrow"><i></i>${t.tEyebrow}</span></div>
  <h1>${t.tHead}</h1>
  <p class="sub">${t.tSub}</p>
  <div class="grid">${t.tiles.map(([n, a, b]) => `<div class="tile"><div class="num">${n}</div><div class="what">${a}</div><div class="why">${b}</div></div>`).join("")}</div>
  <p class="foot">${t.tFoot}</p>
</div></body></html>`;
}

// The leak checker (docs/check) after a full run. Every address is a documentation one: the exit 203.0.113.50
// (TEST-NET-3) in the US, a resolver 198.51.100.53 (TEST-NET-2); no IPv6, and WebRTC shows only an mDNS name.
// With leak: the same setup with two holes in it, UDP leaving from the home line (192.0.2.44, TEST-NET-1, in
// China) and a resolver of the home provider (192.0.2.53), as a split-tunnel or a DNS leak would show.
async function checkerShot(browser, lang, dark, leak = false) {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, locale: "en-US",
    timezoneId: "America/Los_Angeles", colorScheme: dark ? "dark" : "light" });
  const exit = "203.0.113.50", home = "192.0.2.44";
  await ctx.route("**/*", (route) => {
    const u = new URL(route.request().url());
    const json = (o) => route.fulfill({ status: 200, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(o) });
    const text = (t) => route.fulfill({ status: 200, contentType: "text/plain", headers: { "access-control-allow-origin": "*" }, body: t });
    if (u.protocol === "file:") return route.continue();
    if (u.host === "api.ipify.org") return json({ ip: exit });
    if (u.host === "ipv4.icanhazip.com") return text(exit + "\n");
    if (u.host === "api6.ipify.org") return route.abort("addressunreachable");
    if (u.host === "ipinfo.io") return json(
      u.pathname.includes("198.51.100.53") ? { ip: "198.51.100.53", country: "US", org: "AS13335 Cloudflare, Inc.", timezone: "America/Los_Angeles" }
      : u.pathname.includes("192.0.2.53") ? { ip: "192.0.2.53", country: "CN", org: "AS64501 Example Broadband", timezone: "Asia/Shanghai" }
      : u.pathname.includes(home) ? { ip: home, country: "CN", org: "AS64501 Example Broadband", timezone: "Asia/Shanghai" }
      : { ip: exit, country: "US", org: "AS64500 Example Residential", timezone: "America/Los_Angeles" });
    if (u.host === "bash.ws" && u.pathname === "/id") return text("4f1c2a9b7d");
    if (u.host === "bash.ws" && u.pathname.startsWith("/dnsleak/test/")) return json([
      { ip: exit, country: "US", country_name: "United States", asn: "AS64500 Example Residential", type: "ip" },
      leak ? { ip: "192.0.2.53", country: "CN", country_name: "China", asn: "AS64501 Example Broadband", type: "dns" }
           : { ip: "198.51.100.53", country: "US", country_name: "United States", asn: "AS13335 Cloudflare", type: "dns" }]);
    if (u.host.endsWith(".bash.ws")) return route.fulfill({ status: 204, body: "" });
    return route.abort();
  });
  // STUN answers with the exit (UDP leaves where TCP does); the only local candidate is an mDNS name
  await ctx.addInitScript((ip) => {
    window.RTCPeerConnection = class {
      constructor() { this.onicecandidate = null; }
      createDataChannel() { return {}; }
      async createOffer() { return { type: "offer", sdp: "" }; }
      async setLocalDescription() {
        const c = (s) => setTimeout(() => this.onicecandidate && this.onicecandidate({ candidate: s && { candidate: s } }), 30);
        c("candidate:1 1 udp 2122260223 5b1f0c2e-7a3d-4e8b-9c1a-2f6d8e4b0a17.local 50431 typ host");
        c(`candidate:2 1 udp 1686052607 ${ip} 50431 typ srflx raddr 0.0.0.0 rport 0`);
        setTimeout(() => this.onicecandidate && this.onicecandidate({ candidate: null }), 80);
      }
      close() {}
    };
  }, leak ? home : exit);
  const page = await ctx.newPage();
  await page.goto(pathToFileURL(path.resolve("docs/check/index.html")).href + (lang === "zh" ? "?lang=zh" : ""));
  const r = await page.evaluate(() => window.airtightCheck({ home: "CN", expect: "203.0.113.50", rounds: 12 }));
  if (r.verdict !== (leak ? "fail" : "pass")) throw new Error(`checker: ${JSON.stringify(r)}`);
  // an iPhone shows the page in its system font: Inter stands in for it (the runner has neither SF nor Segoe)
  await page.addStyleTag({ content: `body, button, label, .verdict, .tally { font-family: ${SANS} !important; }` });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(700);   // the ring's arcs finish their transition
  // the first screen (the question and the ring), and one row of the evidence under it
  const top = await page.screenshot({ clip: { x: 0, y: 0, width: 390, height: 600 } });
  const row = await page.locator(leak ? "#row-dns" : "#row-udp").screenshot();
  await ctx.close();
  return { top: top.toString("base64"), row: row.toString("base64") };
}

// The leak checker's two answers, each on its own phone with a row of its evidence under the ring: the two phones
// stand apart, and each row stays within its own phone's width, so the two results never read as one
function checkerHero(t, lang, ok, bad, c = C) {
  const dark = c !== C;
  // a phone W wide at (x, y): the page's first screen, fading out under the ring
  const phone = (x, y, W, shot) => {
    const k = W / 392;
    return `<div class="phone" style="left:${x}px;top:${y}px;width:${W}px;height:${760 * k}px;border-radius:${58 * k}px;padding:${12 * k}px">
      <div class="screen" style="border-radius:${47 * k}px">
        <div class="status" style="height:${46 * k}px;padding:${4 * k}px ${30 * k}px 0 ${34 * k}px;font-size:${15 * k}px"><span>9:41</span>
          <span class="bars" style="zoom:${k}"><i style="height:5px"></i><i style="height:7.5px"></i><i style="height:10px"></i><i style="height:12px"></i><span class="batt"><b></b></span></span></div>
        <div class="island" style="top:${11 * k}px;width:${108 * k}px;height:${31 * k}px;margin-left:${-54 * k}px"></div>
        <img src="data:image/png;base64,${shot.top}" style="width:${368 * k}px;margin-top:${46 * k}px">
      </div></div>`;
  };
  const proof = (cls, x, y, shot, w) => `<div class="proof ${cls}" style="left:${x}px;top:${y}px;width:${w}px"><img src="data:image/png;base64,${shot.row}"></div>`;
  return base(1280, 720, lang, c) + `<style>
  .left { position: absolute; left: 72px; top: 0; bottom: 0; width: 364px; display: flex; flex-direction: column; justify-content: center; }
  h1 { font-size: 50px; line-height: 1.08; margin: 22px 0 18px; }
  .sub { font-size: 18px; line-height: 1.55; color: ${c.muted}; }
  .key { margin-top: 30px; display: grid; gap: 11px; font-size: 15.5px; font-weight: 500; line-height: 1.35; }
  .key div { display: flex; align-items: center; gap: 12px; }
  .key i { width: 22px; height: 6px; border-radius: 3px; flex: none; }
  .foot { margin-top: 28px; font: 500 13px/1.6 ${MONO}; color: ${c.muted}; letter-spacing: .01em; }
  .phone { position: absolute; background: ${dark ? "#2A3742" : "#1B2732"};
    box-shadow: 0 0 0 1.5px ${dark ? "rgba(255,255,255,.10)" : "rgba(19,40,59,.25)"}, 0 50px 100px -30px rgba(${c.inkRgb},${dark ? .7 : .45}),
      0 18px 40px -16px rgba(${c.inkRgb},${dark ? .5 : .25}), inset 0 0 0 2px rgba(255,255,255,.06); }
  .screen { position: relative; width: 100%; height: 100%; overflow: hidden; background: ${c.chamber}; }
  .screen img { display: block; }
  .screen::after { content: ""; position: absolute; left: 0; right: 0; top: 69%; bottom: 0;
    background: linear-gradient(${c.chamber}00, ${c.chamber} 11%); }
  .status { position: absolute; left: 0; right: 0; top: 0; display: flex; align-items: center; justify-content: space-between;
    font-weight: 600; line-height: 1; color: ${c.ink}; background: ${c.chamber}; z-index: 1; }
  .island { position: absolute; left: 50%; border-radius: 20px; background: #05090D; z-index: 2; }
  .bars { display: flex; gap: 5px; align-items: center; }
  .bars i { display: block; width: 3.5px; border-radius: 1px; background: ${c.ink}; }
  .batt { width: 25px; height: 12px; border-radius: 3.5px; border: 1.2px solid ${c.ink}; opacity: .9; padding: 1.5px; margin-left: 4px; }
  .batt b { display: block; height: 100%; width: 72%; border-radius: 1.5px; background: ${c.ink}; }
  /* a row of the page's own results, lifted out at reading size */
  .proof { position: absolute; border-radius: 16px; overflow: hidden; background: ${c.plate};
    box-shadow: 0 0 0 1px ${dark ? "rgba(255,255,255,.09)" : "rgba(19,40,59,.10)"}, 0 30px 60px -22px rgba(${c.inkRgb},${dark ? .75 : .4}),
      0 10px 22px -10px rgba(${c.inkRgb},${dark ? .5 : .2}); }
  .proof img { display: block; width: 100%; margin-top: -1px; }
  .proof::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; }
  .proof.ok::before { background: ${c.sealed}; }
  .proof.bad::before { background: ${c.leak}; }
  .glow { position: absolute; border-radius: 50%; filter: blur(60px); }
</style></head><body>
  <div class="left">
    <div><span class="eyebrow"><i></i>${t.cEyebrow}</span></div>
    <h1>${t.cHead}</h1>
    <p class="sub">${t.cSub}</p>
    <div class="key">
      <div><i style="background:${c.sealed}"></i>${t.cKey[0]}</div>
      <div><i style="background:${c.leak}"></i>${t.cKey[1]}</div>
      <div><i style="background:${c.amber}"></i>${t.cKey[2]}</div>
    </div>
    <p class="foot">${t.cFoot}</p>
  </div>
  <div class="glow" style="left:490px;top:230px;width:300px;height:300px;background:rgba(${dark ? "240,106,85" : "191,57,38"},${dark ? .13 : .09})"></div>
  <div class="glow" style="left:850px;top:180px;width:360px;height:360px;background:rgba(${c.sealedRgb},${dark ? .2 : .15})"></div>
  ${phone(484, 112, 324, bad)}
  ${phone(848, 22, 372, ok)}
  ${proof("bad", 502, 548, bad, 288)}
  ${proof("ok", 870, 534, ok, 328)}
</body></html>`;
}

// The banner at the top of both READMEs (also the repository's social preview): the name, the promise, and the
// leak check's answer with its seven checks, as the checker page names them
function social() {
  const c = D;
  const rows = [["Single exit", "one IP"], ["Expected exit", "= landing"], ["UDP exit", "= TCP exit"], ["WebRTC local address", "hidden"],
    ["IPv6", "no exit"], ["DNS resolver", "abroad"], ["Time zone and language", "match"]];
  const tick = `<svg viewBox="0 0 20 20" width="20" height="20"><circle cx="10" cy="10" r="10" fill="${c.sealed}" opacity=".16"/><path d="M5.8 10.3l2.7 2.7 5.7-6" fill="none" stroke="${c.sealed}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  const R = 34, L = 2 * Math.PI * R, seg = L / 7;
  const arcs = rows.map((_, i) => `<circle cx="44" cy="44" r="${R}" fill="none" stroke="${c.sealed}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${seg - 9} ${L}" stroke-dashoffset="${-(i * seg + 4.5)}" transform="rotate(-90 44 44)"/>`).join("");
  return base(1280, 640, "en", c) + `<style>
  body { background: radial-gradient(900px 560px at 86% 30%, rgba(61,191,168,.13), transparent 62%), linear-gradient(160deg, #0F1A24 0%, #0A1118 100%); }
  .left { position: absolute; left: 84px; top: 0; bottom: 0; width: 680px; display: flex; flex-direction: column; justify-content: center; }
  .over { display: flex; align-items: center; gap: 14px; font: 500 14px/1 ${MONO}; letter-spacing: .16em; color: ${c.sealed}; }
  .over::before { content: ""; width: 34px; height: 2px; background: ${c.sealed}; }
  h1 { font-size: 124px; line-height: 1; letter-spacing: -.045em; font-weight: 800; margin: 26px 0 26px -5px; color: #F4F7F9; }
  h1 b { color: ${c.sealed}; }
  .tag { font-size: 33px; line-height: 1.22; font-weight: 650; letter-spacing: -.015em; color: #F4F7F9; }
  .tag span { color: ${c.muted}; }
  .sub { margin-top: 20px; font-size: 19px; line-height: 1.5; color: ${c.muted}; max-width: 560px; }
  .chips { margin-top: 34px; display: flex; gap: 10px; }
  .chips span { white-space: nowrap; font: 500 13.5px/1 ${MONO}; color: #C6D2DC; border: 1px solid ${c.seam}; border-radius: 999px; padding: 9px 13px; background: rgba(255,255,255,.02); }
  .url { margin-top: 26px; font: 500 13.5px/1 ${MONO}; color: #6F8292; }
  .card { position: absolute; left: 800px; top: 62px; width: 396px; border-radius: 22px; padding: 26px 28px 20px;
    background: linear-gradient(180deg, #17242F, #131E28); border: 1px solid rgba(255,255,255,.08);
    box-shadow: 0 50px 100px -30px rgba(0,0,0,.75), 0 0 0 6px rgba(255,255,255,.02); }
  .head { display: flex; align-items: center; gap: 20px; padding-bottom: 20px; border-bottom: 1px solid rgba(255,255,255,.07); }
  .head small { display: block; font: 500 11.5px/1 ${MONO}; letter-spacing: .16em; color: ${c.muted}; }
  .head strong { display: block; font-size: 38px; line-height: 1.1; letter-spacing: -.02em; color: ${c.sealed}; margin: 7px 0 4px; }
  .head em { font-style: normal; font-size: 14px; color: ${c.muted}; }
  .row { display: flex; align-items: center; gap: 13px; height: 48px; border-bottom: 1px solid rgba(255,255,255,.055); font-size: 16px; font-weight: 550; color: ${c.ink}; }
  .row:last-child { border-bottom: 0; }
  .row code { margin-left: auto; font: 500 12.5px/1 ${MONO}; color: ${c.muted}; }
</style></head><body>
  <div class="left">
    <div class="over">OPEN SOURCE · MIT</div>
    <h1>Airtight<b>.</b></h1>
    <p class="tag">Your proxy can crash.<br><span>Your real IP still stays home.</span></p>
    <p class="sub">A leak-proof layer for Clash / mihomo, sing-box and Shadowrocket: configs, an OS-level kill switch, and a leak checker that proves it.</p>
    <div class="chips"><span>mihomo</span><span>sing-box</span><span>Clash Verge Rev</span><span>Shadowrocket</span><span>Win · macOS · Linux</span></div>
    <p class="url">github.com/AresWei/airtight</p>
  </div>
  <div class="card">
    <div class="head"><svg viewBox="0 0 88 88" width="88" height="88">${arcs}<path d="M31 45l9 9 18-19" fill="none" stroke="${c.sealed}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <div><small>LEAK CHECK</small><strong>Sealed</strong><em>7 of 7 passed</em></div></div>
    ${rows.map(([a, b]) => `<div class="row">${tick}<span>${a}</span><code>${b}</code></div>`).join("")}
  </div>
</body></html>`;
}

async function render(browser, html, w, h, file) {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2 });
  const page = await ctx.newPage();
  await page.setContent(html, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  // nothing may run past the picture's edge
  const over = await page.evaluate(() => [...document.querySelectorAll("body *")].filter((e) => !e.closest(".view, .phone, .glow")).filter((e) => {
    const r = e.getBoundingClientRect(); return r.width && (r.right > innerWidth + 0.5 || r.bottom > innerHeight + 0.5);
  }).map((e) => e.className || e.tagName));
  if (over.length) throw new Error(`${file}: runs past the edge: ${over.join(", ")}`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  await page.screenshot({ path: file });
  await ctx.close();
  console.log(`wrote ${path.relative(process.cwd(), file)}`);
}

const browser = await chromium.launch();
await render(browser, social(), 1280, 640, path.join(out, "social-preview.png"));
if (process.env.ONLY === "social") { await browser.close(); process.exit(0); }
for (const lang of ["en", "zh"]) {
  const t = T[lang];
  await render(browser, hero(t, lang, await protectShot(browser, lang, false)), 1280, 720, path.join(out, lang, "app-protect.png"));
  await render(browser, hero(t, lang, await protectShot(browser, lang, true), D), 1280, 720, path.join(out, lang, "app-protect-dark.png"));
  for (const dark of [false, true]) {
    const shots = [await checkerShot(browser, lang, dark), await checkerShot(browser, lang, dark, true)];
    await render(browser, checkerHero(t, lang, ...shots, dark ? D : C), 1280, 720, path.join(out, lang, `checker-result${dark ? "-dark" : ""}.png`));
  }
  await render(browser, guard(t, lang), 1280, 720, path.join(out, lang, "guard.png"));
  await render(browser, guard(t, lang, D), 1280, 720, path.join(out, lang, "guard-dark.png"));
  await render(browser, tested(t, lang), 1280, 640, path.join(out, lang, "tested.png"));
  await render(browser, tested(t, lang, D), 1280, 640, path.join(out, lang, "tested-dark.png"));
}
await browser.close();
