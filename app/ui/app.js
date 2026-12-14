// Runs only inside the desktop app (app/build-ui.mjs adds it to each page).
// It points the pages at the copies shipped in the app, opens outside links in the browser, and adds
// one-click import: configs are handed to proxy apps from this computer, never through a server.
(() => {
  window.AIRTIGHT_APP = { pyodide: "../vendor/pyodide/", src: "../vendor/src/" };
  const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);
  const zh = new URLSearchParams(location.search).get("lang") === "zh";
  const t = (en, cn) => (zh ? cn : en);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  // The pages link to each other as folders ("../check/?lang=zh"); in the app, name the file.
  // Web links open in the browser, so the app window never leaves its own pages.
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("a[href]");
    if (!a) return;
    const href = a.getAttribute("href");
    if (/^https?:/i.test(href)) { e.preventDefault(); invoke("open_link", { url: a.href }); return; }
    const m = /^(\.\.\/(?:generate|audit|check)\/)(\?.*)?$/.exec(href);
    if (m) { e.preventDefault(); location.href = m[1] + "index.html" + (m[2] || ""); }
  });

  // -- one-click import (generator page) --
  const CLIENTS = {
    flclash: { name: "FlClash", scheme: "flclash" },
    verge: { name: "Clash Verge Rev", scheme: "clash-verge" },
    party: { name: "Clash Party", scheme: "mihomo" },
    mihomo: { name: "mihomo", scheme: null },
  };
  // sing-box's apps (Android, Apple) import a remote profile, which they refresh from this computer
  const singboxLink = (url) => `sing-box://import-remote-profile?url=${encodeURIComponent(url)}#Airtight`;
  const css = document.createElement("style");
  css.textContent = `
    #app-actions { margin-top: 16px; padding: 14px 16px; background: var(--item, #fff); border: 1px solid var(--seam); border-radius: 12px; display: grid; gap: 10px; }
    #app-actions h3 { margin: 0; font-size: 15px; }
    #app-actions p { margin: 0; font-size: 13px; color: var(--muted); }
    #app-actions .go { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    #app-actions code { font: 12px var(--mono); word-break: break-all; }
    #app-actions .qr { display: grid; grid-template-columns: auto 1fr; gap: 14px; align-items: center; }
    #app-actions .qr svg { width: 168px; height: 168px; display: block; }
    #app-actions .warn { color: var(--direct-text, #8F5E18); }
    @media (max-width: 460px) { #app-actions .qr { grid-template-columns: 1fr; } }
    /* dark theme: the code stays dark on white (its own margin is only 2px, the light box was its quiet zone),
       in a white frame of about four modules, the code itself the same size */
    @media (prefers-color-scheme: dark) { #app-actions .qr svg { width: 208px; height: 208px; padding: 20px; background: #fff; border-radius: 8px; } }`;
  document.head.append(css);

  let last = null, shareTimer = 0;
  document.addEventListener("airtight:generated", (e) => {
    last = e.detail; render();
    if (!last) return;   // the self-test on the Protect page starts from this setup
    const p = last.profile, land = p.landing && p.landing[0];
    localStorage.setItem("airtight.home", p.region.home);
    localStorage.setItem("airtight.expect", land && /^[0-9.]+$/.test(land.server) ? land.server : (p.region.exit || []).length === 1 ? p.region.exit[0] : "");
  });
  document.addEventListener("DOMContentLoaded", () => {
    // the Protect page (kill switch and self-test) exists only in the app: link it from every page
    const ls = document.getElementById("lang-switch");
    if (ls && !document.querySelector('a[data-page="protect"]')) {
      const a = document.createElement("a");
      a.href = "../protect/index.html" + (zh ? "?lang=zh" : "");
      a.textContent = t("Protect", "保护与自检");
      ls.parentNode.insertBefore(a, ls);
      if (ls.parentNode.classList.contains("lang")) ls.parentNode.insertBefore(document.createTextNode(" · "), ls);
    }
    // A one-click import needs a config that stands on its own, so the app defaults to the full file
    const fine = document.getElementById("fine");   // everything ships inside the app: no CDN here
    if (fine) fine.innerHTML = fine.innerHTML.replace(/ \(from jsDelivr\)|（来自 jsDelivr）| Both load from jsDelivr\.|，二者都来自 jsDelivr/g, "")
                                             .replace(/in your browser|在你的浏览器里/, (m) => (/in/.test(m) ? "inside this app" : "在本应用内"));
    const yaml = document.querySelector('input[name=kind][value=yaml]');
    if (yaml) { yaml.checked = true; yaml.dispatchEvent(new Event("input", { bubbles: true })); }
    // sing-box: the app can download the subscription itself (a web page cannot: providers send no CORS headers)
    const sb = document.getElementById("sb-sub");
    if (sb) {
      const row = document.createElement("div");
      row.className = "sb-file";
      row.innerHTML = `<input type="url" id="sb-url" spellcheck="false" placeholder="${t("Or your Clash subscription link: https://…", "或填写 Clash 订阅链接：https://…")}" style="flex:1;min-width:220px">
        <button type="button" class="secondary" id="sb-fetch">${t("Download", "下载")}</button><span id="sb-fetch-out"></span>`;
      sb.closest("label").after(row);
      document.getElementById("sb-fetch").onclick = async () => {
        const out = document.getElementById("sb-fetch-out"), url = document.getElementById("sb-url").value.trim();
        if (!url) return;
        out.textContent = t("Downloading…", "正在下载…");
        try {
          sb.value = await invoke("fetch_subscription", { url });
          out.textContent = "";
          sb.dispatchEvent(new Event("input", { bubbles: true }));
        } catch (err) {
          const e = String(err), code = /^http-(\d+)$/.exec(e);
          const why = e === "bad-url" ? t("not a web address", "不是网址") : e === "too-large" ? t("over 16 MB", "超过 16 MB")
                    : code ? t(`the server answered ${code[1]}`, `服务器返回 ${code[1]}`) : e;
          out.textContent = t(`Could not download it (${why}). Open the link in a browser and paste what it shows.`,
                              `下载失败（${why}）。请在浏览器里打开这个链接，把显示的内容粘贴进来。`);
        }
      };
    }
  });

  function render(note) {
    const box = document.getElementById("app-actions");
    if (!box) return;
    clearInterval(shareTimer);
    if (!last) { box.hidden = true; return; }
    box.hidden = false;
    if (last.app === "shadowrocket") {
      box.innerHTML = `<h3>${t("Send to your iPhone", "发送到 iPhone")}</h3>
        <p>${t("Shows a QR code for a phone on the same Wi-Fi. The link works once the phone is on this network, for five minutes, and is served by this computer only.",
               "显示一个二维码，供同一 Wi-Fi 下的手机扫描。链接由这台电脑提供，五分钟后失效。")}</p>
        <p class="warn">${t("On the local network the file is not encrypted. On a shared or public Wi-Fi, download it and send it with AirDrop instead.",
                           "文件在局域网内是明文传输的。在公共或多人共用的 Wi-Fi 下，请改为下载后用隔空投送发送。")}</p>
        <div class="go"><button type="button" class="primary" id="app-share">${t("Show the QR code", "显示二维码")}</button></div>
        <div id="app-out"></div>`;
      document.getElementById("app-share").onclick = share;
      return;
    }
    if (last.app === "singbox") {
      // sing-box's own desktop app is for macOS only; elsewhere it runs from the command line
      const ks = t("The Protect page finds the config of a sing-box run from the command line. With the sing-box app, turn on the kill switch from Terminal with the downloaded file: <code>sudo ./airtight.sh up --config airtight.json</code>.",
                   "「保护与自检」页能找到命令行运行的 sing-box 的配置。使用 sing-box App 时，请在终端里用下载的文件开启 kill switch：<code>sudo ./airtight.sh up --config airtight.json</code>。");
      box.innerHTML = /Macintosh|Mac OS X/.test(navigator.userAgent)
        ? `<h3>${t("One-click import", "一键导入")}</h3>
          <p>${t("The sing-box app gets the config from this computer (127.0.0.1) and refreshes it from here while this app is open. Nothing is uploaded.",
                 "sing-box App 从这台电脑（127.0.0.1）获取配置，本应用打开时会从这里更新。不会上传任何内容。")}</p>
          <p>${ks}</p>
          <div class="go"><button type="button" class="primary" id="app-import">${t("Import into sing-box", "导入 sing-box")}</button></div>
          <div id="app-out">${note || ""}</div>`
        : `<h3>${t("Run it", "运行")}</h3>
          <p>${t("sing-box has no desktop app for this system: download the file above and run it from the command line, as the steps below say. The Protect page then finds its config.",
                 "sing-box 在这个系统上没有桌面 App：请下载上面的文件，按下面的步骤用命令行运行。之后「保护与自检」页就能找到它的配置。")}</p>`;
      const b = document.getElementById("app-import");
      if (b) b.onclick = importSingbox;
      return;
    }
    const c = CLIENTS[last.app] || CLIENTS.mihomo;
    if (last.target !== "mihomo") {
      box.innerHTML = `<h3>${t("One-click import", "一键导入")}</h3>
        <p>${t("Choose “Full config file” above to import in one click. An override script has to be pasted into the app by hand.",
               "在上面选择「完整配置文件」即可一键导入。覆写脚本只能手动粘贴到 App 里。")}</p>`;
      return;
    }
    const hasSub = !!(last.profile.front && last.profile.front.subscription);
    box.innerHTML = `<h3>${t("One-click import", "一键导入")}</h3>
      <p>${c.scheme
        ? t(`${c.name} gets the config from this computer (127.0.0.1). Nothing is uploaded, and your subscription link and landing password stay here.`,
            `${c.name} 从这台电脑（127.0.0.1）获取配置。不会上传任何内容，订阅链接和落地密码都留在本机。`)
        : t("Add this address as a profile in your mihomo client. It is served by this computer only.",
            "把这个地址作为配置添加到你的 mihomo 客户端。它只由这台电脑提供。")}</p>
      ${hasSub ? "" : `<p class="warn">${t("Add your subscription link above first: without it the config has no provider nodes.", "请先在上面填写订阅链接：没有它，配置里没有机场节点。")}</p>`}
      <div class="go"><button type="button" class="primary" id="app-import"${hasSub ? "" : " disabled"}>${
        c.scheme ? t(`Import into ${c.name}`, `导入 ${c.name}`) : t("Get the address", "获取地址")}</button></div>
      <div id="app-out">${note || ""}</div>`;
    document.getElementById("app-import").onclick = () => importTo(c);
  }

  async function importTo(c) {
    const out = document.getElementById("app-out");
    try {
      const url = await invoke("publish", { name: "airtight.yaml", text: last.text });
      if (c.scheme) {
        await invoke("open_link", { url: `${c.scheme}://install-config?url=${encodeURIComponent(url)}&name=Airtight` });
        out.innerHTML = `<p>${t(`${c.name} should now offer to add the profile “Airtight”. Select it, turn on TUN, then run the leak check. Keep this app open when ${c.name} updates the profile; change your answers here and import again to update it.`,
                                `${c.name} 现在应该会提示添加配置「Airtight」。选中它，开启 TUN，然后运行泄漏检测。${c.name} 更新这份配置时需要本应用处于打开状态；在这里修改答案后重新导入即可更新。`)}</p>
          <p>${t("Nothing happened? Add this address in the app by hand:", "没有反应？请在 App 里手动添加这个地址：")}<br><code>${esc(url)}</code></p>`;
      } else {
        out.innerHTML = `<p><code>${esc(url)}</code></p>`;
      }
    } catch (err) {
      out.innerHTML = `<p class="warn">${esc(err)}</p>`;
    }
  }

  async function importSingbox() {
    const out = document.getElementById("app-out");
    try {
      const url = await invoke("publish", { name: "airtight.json", text: last.text });
      await invoke("open_link", { url: singboxLink(url) });
      out.innerHTML = `<p>${t("sing-box should now offer to add the profile “Airtight”. Select it and start, then run the leak check. Change your answers here and import again to update it.",
                              "sing-box 现在应该会提示添加配置「Airtight」。选中后启动，然后运行泄漏检测。在这里修改答案后重新导入即可更新。")}</p>
        <p>${t("Nothing happened? In sing-box, add a remote profile with this address:", "没有反应？请在 sing-box 里用这个地址添加远程配置：")}<br><code>${esc(url)}</code></p>`;
    } catch (err) {
      out.innerHTML = `<p class="warn">${esc(err)}</p>`;
    }
  }

  async function share() {
    const out = document.getElementById("app-out");
    try {
      const s = await invoke("share_lan", { name: "airtight.conf", text: last.text });
      const qr = qrcode(0, "M");
      qr.addData("shadowrocket://config/add/" + s.url);
      qr.make();
      let left = s.seconds;
      const clock = () => `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
      out.innerHTML = `<div class="qr">${qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true })}
        <div><p>${t("Scan with the iPhone’s Camera and open the link in Shadowrocket. Then Config → tap the new config → Use Config.",
                    "用 iPhone 的相机扫描，在 Shadowrocket 中打开。然后到「配置」页点新配置 →「使用配置」。")}</p>
        <p>${t("Or in Shadowrocket: Config → + → paste this address:", "或在 Shadowrocket 中：配置 → + → 粘贴这个地址：")}<br><code>${esc(s.url)}</code></p>
        <p>${t("Stops working in", "剩余有效时间")} <b id="app-left">${clock()}</b></p></div></div>`;
      shareTimer = setInterval(() => {
        left -= 1;
        const el = document.getElementById("app-left");
        if (left <= 0 || !el) { clearInterval(shareTimer); if (el) out.innerHTML = `<p>${t("The link has expired. Show a new code to try again.", "链接已失效。需要时请重新显示二维码。")}</p>`; return; }
        el.textContent = clock();
      }, 1000);
    } catch (err) {
      const msg = String(err) === "tun"
        ? t("The proxy’s TUN is on, so this computer’s Wi-Fi address can’t be found. Turn TUN off for a moment, or download the file and use AirDrop.",
            "代理的 TUN 开着，无法确定这台电脑的 Wi-Fi 地址。请暂时关闭 TUN，或下载文件后用隔空投送发送。")
        : String(err) === "no-lan"
          ? t("This computer is not on a local network a phone could reach. Download the file and use AirDrop instead.",
              "这台电脑不在手机能访问的局域网里。请下载文件后用隔空投送发送。")
          : String(err);
      out.innerHTML = `<p class="warn">${esc(msg)}</p>`;
    }
  }
})();
