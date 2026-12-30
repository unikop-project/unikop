// ------------------------------------------------------------------ screenshot mode (0.4.8)
// The «Трафик» page is what gets sent to support, and it names the owner's devices and the sites they
// open. In this mode the text on screen has addresses, domains and device names swapped for stable
// stand-ins (the same site is «host2.com» everywhere, so the picture still makes sense), and fields
// are blurred. Nothing changes on the router; the originals come back when the mode is turned off.
const SHOT_KEY = "unikop.shot";
// IPv4 (with a /mask), IPv6 (a hex letter or «::» in it — 22:24:05 is a time), domains whose last part
// is not a file's extension.
const SHOT_IP4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:\/\d{1,2})?\b/g;
// 0.4.8: empty groups too, so 2001:db8::1 is one address and not «IPv6-1:1»
// Not after a digit and «.»: the tail of «203.0.113.9:443:» is no IPv6; after «-» or «addr.» it is.
// An IPv4 tail (64:ff9b::1.2.3.4) is part of the address: masked before IPv4, as one.
const SHOT_IP6 = /(?<![0-9a-z:])(?<!\d\.)(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})/gi;
const SHOT_MAC = /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi;
// 0.7.1: names in any letters (пример.рф was left readable), «_» too (my_nas.lan). The Cyrillic zones by name:
// any two words with a dot and no space between them would pass for a site.
const SHOT_HOST = /(?<![\p{L}\p{N}_])(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?\.)+(xn--[a-z0-9-]{2,30}|[a-z]{2,24}|рф|рус|дети|онлайн|сайт|орг|ком|москва|укр|бел|срб|мкд|бг|мон|қаз)(?![\p{L}\p{N}_])/giu;
const SHOT_NOT_TLD = new Set(["json", "js", "conf", "gz", "tgz", "tar", "html", "css", "txt", "log", "db", "srs", "yaml", "yml", "service", "timer", "png", "svg", "lst", "broken"]);
// 0.7.1: md, sh, py and zip are zones as well (999.md): only the files the panel itself names stay as they are
const SHOT_FILE = /^(?:README(?:\.en)?\.md|CHANGELOG\.md|install\.sh|unikop-[\w.-]+\.zip)$/i;
// back: stand-in → original, so a copy the panel makes of masked text (a crumb, a menu item) is masked
// from the original again and comes back right when the mode is off.
const shot = { on: false, seen: new Map(), back: new Map(), kinds: {}, nodes: new Map(), els: new Map(), obs: null, names: null, namesRe: null, unRe: null, unDev: "" };
function shotToken(kind, value, make) {
  const key = kind + "\n" + value.toLowerCase();
  if (!shot.seen.has(key)) {
    shot.kinds[kind] = (shot.kinds[kind] || 0) + 1;
    const t = make(shot.kinds[kind]);
    shot.seen.set(key, t); shot.back.set(t, value);
  }
  return shot.seen.get(key);
}
const shotEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Device names as whole words: a device «TV» leaves «TVbox» alone. Built again only when the list changes.
function shotNamesRe() {
  const list = typeof clientsCache !== "undefined" && clientsCache ? clientsCache : [];
  if (shot.names !== list) {
    shot.names = list;
    const names = [...new Set(list.map((c) => c && c.name).filter((n) => n && n.length > 1))].sort((a, b) => b.length - a.length);
    shot.namesRe = names.length ? new RegExp("(?<![\\p{L}\\p{N}])(?:" + names.map(shotEsc).join("|") + ")(?![\\p{L}\\p{N}])", "gu") : null;
  }
  return shot.namesRe;
}
function shotUnmask(text) {
  if (!shot.back.size) return text;
  const dev = shotEsc(T("Устройство "));
  if (!shot.unRe || shot.unDev !== dev) {
    shot.unDev = dev;
    shot.unRe = new RegExp("\\bhost\\d+\\.[\\p{L}\\p{N}-]*[\\p{L}\\p{N}]|\\bIP-\\d+(?:/\\d{1,2})?|\\bIPv6-\\d+|\\bMAC-\\d+|" + dev + "\\d+", "gu");
  }
  return text.replace(shot.unRe, (m) => shot.back.has(m) ? shot.back.get(m) : m);
}
function shotMask(text) {
  let t = text;
  const re = shotNamesRe();
  if (re) t = t.replace(re, (n) => shotToken("dev", n, (i) => T("Устройство ") + i));
  t = t.replace(SHOT_MAC, (m) => shotToken("mac", m, (i) => "MAC-" + i));
  // an address has «::» or all eight groups: a time (22:24:05) or «host:port:» has neither
  t = t.replace(SHOT_IP6, (m) => m.includes("::") || m.split(":").length === 8 ? shotToken("ip6", m, (i) => "IPv6-" + i) : m);
  t = t.replace(SHOT_IP4, (m) => shotToken("ip", m, (i) => "IP-" + i + (m.includes("/") ? m.slice(m.indexOf("/")) : "")));
  t = t.replace(SHOT_HOST, (m, tld) => SHOT_NOT_TLD.has(tld.toLowerCase()) || SHOT_FILE.test(m) || /^\d+(\.\d+)+$/.test(m) || shot.back.has(m) ? m
    : shotToken("host", m, (i) => "host" + i + "." + tld.toLowerCase()));
  return t;
}
function shotNode(n) {
  if (n.nodeType !== 3 || !n.nodeValue || !n.nodeValue.trim()) return;
  const p = n.parentElement;
  // 0.4.8: never a textarea's text — it is the field's value until edited, and a masked value would be
  // saved to the router. Fields are blurred instead.
  if (!p || p.closest("script,style,textarea,[data-no-mask]")) return;
  const brk = p.closest("[data-shot]");
  if (brk) { shotWhole(brk); return; }
  const known = shot.nodes.get(n);
  const orig = known && known.masked === n.nodeValue ? known.orig : shotUnmask(n.nodeValue);
  const masked = shotMask(orig);
  if (masked === orig) return;
  shot.nodes.set(n, { orig, masked });
  if (masked !== n.nodeValue) n.nodeValue = masked;
}
// A name drawn in pieces (breakable: «github.<wbr>com») is masked as one: its pieces give way to one text.
function shotWhole(el) {
  if (shot.els.has(el)) return;
  const masked = shotMask(el.dataset.shot);
  if (masked === el.dataset.shot) return;
  shot.els.set(el, [...el.childNodes]);
  el.replaceChildren(masked);
}
// Rows the panel redraws leave their old nodes behind: forget them now and then.
function shotPrune() {
  if (shot.nodes.size > 3000) for (const n of shot.nodes.keys()) if (!n.isConnected) shot.nodes.delete(n);
  if (shot.els.size > 1000) for (const n of shot.els.keys()) if (!n.isConnected) shot.els.delete(n);
}
function shotWalk(root) {
  if (root.nodeType === 3) { shotNode(root); return; }
  // collected first: masking a whole name swaps nodes under the walker
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT), list = [];
  for (let n = w.nextNode(); n; n = w.nextNode()) list.push(n);
  list.forEach(shotNode);
}
function shotSet(on) {
  shot.on = on;
  document.documentElement.classList.toggle("shot", on);
  try { if (on) sessionStorage.setItem(SHOT_KEY, "1"); else sessionStorage.removeItem(SHOT_KEY); } catch (_) { /* private mode */ }
  if (on) {
    shotWalk(document.body);
    if (!shot.obs) shot.obs = new MutationObserver((list) => {
      if (!shot.on) return;
      for (const m of list) {
        if (m.type === "characterData") shotNode(m.target);
        else m.addedNodes.forEach(shotWalk);
      }
      shotPrune();
    });
    shot.obs.observe(document.body, { childList: true, subtree: true, characterData: true });
  } else {
    if (shot.obs) shot.obs.disconnect();
    for (const [n, v] of shot.nodes) if (n.isConnected && n.nodeValue === v.masked) n.nodeValue = v.orig;
    for (const [el, kids] of shot.els) if (el.isConnected) el.replaceChildren(...kids);
    shot.nodes.clear(); shot.els.clear();
  }
  if (typeof renderTop !== "function" || !S.cfg) return;
  // 0.8.5: the button is drawn again: it keeps the focus it was pressed with (Alt+Shift+S leaves the focus where it is)
  const act = document.activeElement, had = act && act.dataset.focusKey === "shot";
  renderTop();
  if (had) focusKey("shot");
}
// 0.4.8: told to a screen reader, not in a toast: a toast would be in the screenshot itself
const shotToggle = () => { shotSet(!shot.on); announce(shot.on ? T("Режим скриншота: адреса, сайты и устройства скрыты. Выключить — Alt+Shift+S.") : T("Режим скриншота выключен.")); };
function shotButton() {
  return h("button", { class: "btn small" + (shot.on ? " shot-on" : " ghost shot-off"), type: "button", "data-focus-key": "shot", "aria-pressed": String(shot.on),
    title: T("Скрыть адреса, сайты и устройства для скриншота (Alt+Shift+S)"), onclick: shotToggle },
    // the name is the visible word (voice control says what it sees); on a phone the word is hidden, not dropped
    icon("eye"), shot.on ? T("Скриншот") : h("span", { class: "hide-sm-inline" }, T("Для скриншота")),
    shot.on ? null : h("span", { class: "visually-hidden show-sm-inline" }, T("Для скриншота")));
}
document.addEventListener("keydown", (e) => {
  if (e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === "KeyS") { e.preventDefault(); shotToggle(); }
});
try { if (sessionStorage.getItem(SHOT_KEY)) setTimeout(() => shotSet(true)); } catch (_) { /* private mode */ }
