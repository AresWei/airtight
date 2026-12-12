// Checks for the pages' light and dark themes, shared by tests/ui/protect.mjs and tests/ui/pages.mjs.
// Every page sets its colours as tokens on :root and overrides them under prefers-color-scheme: dark.

// The dark palette (Main.dc.html in the approved design), as browsers report computed colours
export const DARK = { chamber: "rgb(14, 23, 32)", plate: "rgb(21, 33, 44)", item: "rgb(27, 41, 53)", ink: "rgb(227, 234, 240)" };
export const LIGHT = { chamber: "rgb(230, 236, 240)", plate: "rgb(245, 248, 250)", item: "rgb(255, 255, 255)", ink: "rgb(19, 40, 59)" };

// Computed background and text colour of the first element matching each selector
export const colours = (page, sels) => page.evaluate((sels) => Object.fromEntries(sels.map((s) => {
  const el = document.querySelector(s);
  if (!el) return [s, null];
  const cs = getComputedStyle(el);
  return [s, { bg: cs.backgroundColor, ink: cs.color }];
})), sels);

// In the page: the contrast of every piece of text that is shown against what is behind it (the backgrounds
// of its ancestors blended down to an opaque one), of every empty field's placeholder against the field,
// and every box with a light background of its own, colour or gradient. Text in a disabled control or under
// opacity is left out, as WCAG does. Returns what falls short of AA: 4.5:1, or 3:1 for large text (24px, or
// 18.66px bold). A colour it can't read counts as too low, and a background image (url) as light.
// Gaps: WebKit reports the element's own colour for ::placeholder, so placeholders are only really checked
// in Chromium; a gradient behind text is checked as a light box, not for the text's contrast on it.
export const audit = (page, { root = "body", allowLight = [] } = {}) => page.evaluate(({ root, allowLight }) => {
  const rgba = (c) => {
    const m = /rgba?\(([^)]+)\)/.exec(c || "");
    if (!m) return null;
    const p = m[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
  };
  const over = (top, under) => [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3])).concat(1);
  const lum = (c) => {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
  };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const behind = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const c = rgba(getComputedStyle(e).backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] === 1) break; }
    }
    let bg = [255, 255, 255, 1];
    for (const c of layers.reverse()) bg = over(c, bg);
    return bg;
  };
  const faded = (el) => {
    for (let e = el; e; e = e.parentElement) {
      if (Number(getComputedStyle(e).opacity) < 1) return true;
      if (e.matches && e.matches(":disabled")) return true;
    }
    return false;
  };
  const shown = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const name = (el) => el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (typeof el.className === "string" && el.className ? "." + el.className.trim().split(/\s+/).join(".") : "");
  const base = document.querySelector(root);
  const low = [], light = [];
  let texts = 0;
  for (const el of [base, ...base.querySelectorAll("*")]) {
    if (!shown(el) || ["SCRIPT", "STYLE", "OPTION"].includes(el.tagName)) continue;
    const cs = getComputedStyle(el);
    // a box of its own that is light (fine where it is meant to be: listed by the caller)
    const own = rgba(cs.backgroundColor);
    const allowed = allowLight.some((s) => el.matches(s));
    if (own && own[3] > 0.5 && lum(own) > 0.45 && !allowed) light.push(name(el) + " " + cs.backgroundColor);
    if (cs.backgroundImage !== "none" && !allowed) {
      const stops = (cs.backgroundImage.match(/rgba?\([^)]+\)/g) || []).map(rgba);
      if (/url\(/.test(cs.backgroundImage) || stops.some((c) => c[3] > 0.5 && lum(c) > 0.45)) light.push(name(el) + " " + cs.backgroundImage.slice(0, 80));
    }
    if (["INPUT", "TEXTAREA"].includes(el.tagName) && el.placeholder && !el.value && !faded(el)) {
      const ph = rgba(getComputedStyle(el, "::placeholder").color), bg = behind(el);
      const r = ph ? ratio(ph[3] < 1 ? over(ph, bg) : ph, bg) : 0;
      if (r < 4.5) low.push(`${name(el)}::placeholder ${r.toFixed(2)} < 4.5`);
    }
    const hasText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())
      || (["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName) && el.value);
    if (!hasText || faded(el)) continue;
    texts++;
    const svgText = el instanceof SVGElement;
    let fg = rgba(svgText ? cs.fill : cs.color);
    if (!fg) { low.push(`${name(el)} colour not readable: ${svgText ? cs.fill : cs.color}`); continue; }
    const bg = behind(el);
    if (fg[3] < 1) fg = over(fg, bg);
    const size = parseFloat(cs.fontSize), bold = Number(cs.fontWeight) >= 700;
    const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
    const r = ratio(fg, bg);
    if (r < need) low.push(`${name(el)} ${r.toFixed(2)} < ${need} (${svgText ? cs.fill : cs.color} on rgb(${bg.slice(0, 3).map(Math.round).join(", ")}))`);
  }
  return { texts, low, light };
}, { root, allowLight });

// What is meant to be light in the dark theme: the primary buttons and chosen chips (ink on light),
// and the QR code with its quiet zone
export const LIGHT_BY_DESIGN = ["button.primary", "button.danger", ".chip[aria-pressed=true]", ".seg input:checked + span",
  ".stop.end", "#app-actions .qr svg", "#app-actions .qr svg *", "#opts button"];
