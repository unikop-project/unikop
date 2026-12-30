<script>
"use strict";
// ------------------------------------------------------------------ language (ru / en)
// settings.language in the config decides; localStorage only keeps the first paint in the same language.
const LANGS = { ru: "Русский", en: "English" };
let LANG = (() => { try { const l = localStorage.getItem("unikop.lang"); return LANGS[l] ? l : "ru"; } catch (_) { return "ru"; } })();
let EN = null;
const enStrings = () => EN || (EN = JSON.parse(document.getElementById("en-strings").textContent));
// 0.4.6: a Russian panel comes without the English dictionary; English fetches it first (no reload:
// a draft and the page stay as they are). Without it the panel keeps the language it has.
async function loadWords(lang) {
  if (lang !== "en" || Object.keys(enStrings()).length) return true;
  let en = null;
  try { en = await api("strings"); } catch (_) { return false; }
  if (!en || typeof en !== "object" || !Object.keys(en).length) return false;
  EN = en;
  return true;
}
async function useLang(lang) {
  if (!(await loadWords(lang))) return false;
  setLang(lang);
  return true;
}
const T = (s) => { if (LANG !== "en") return s; const en = enStrings(); return Object.prototype.hasOwnProperty.call(en, s) ? en[s] : s; };
// Russian has three plural forms, English two: plural(5, "изменение", "изменения", "изменений").
// 0.4.6: one number, not «2 проблемы (3 ошибки)»: the errors, the unit the «Соединения» tab and the
// menu count too; the summary still groups them by cause below.
const errorTotal = (list) => Math.max(list.length, list.reduce((a, p) => a + (p.rows ? p.rows.length : 0), 0));
const problemCount = (list) => plural(errorTotal(list), "ошибка", "ошибки", "ошибок");
function plural(n, one, few, many) {
  // 0.4.8: English rules only for English words: without the dictionary (not loaded yet) the words are Russian
  if (LANG === "en" && T(many) !== many) return n + " " + (n === 1 ? T(one) : T(many));
  const m10 = n % 10, m100 = n % 100;
  return n + " " + (m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many);
}
function setLang(lang) {
  LANG = LANGS[lang] ? lang : "ru";
  try { localStorage.setItem("unikop.lang", LANG); } catch (_) { /* private mode */ }
  document.documentElement.lang = LANG;
  // 0.4.6: the page's fixed labels follow the language chosen in the config, not only the first paint's
  document.querySelector(".skip-link").textContent = T("Перейти к содержимому");
  document.getElementById("nav").setAttribute("aria-label", T("Разделы"));
}
setLang(LANG);
// 0.5.0: the panel's pages live in the address (#servers): «#content» would be taken for a page and
// lead to the overview. The link moves the focus instead, and the page stays.
document.querySelector(".skip-link").addEventListener("click", (e) => {
  e.preventDefault();
  const c = document.getElementById("content");
  c.focus(); c.scrollIntoView({ block: "start" });
});
document.querySelector("#content .loading").textContent = T("Загрузка…");
// ------------------------------------------------------------------ tiny DOM helper (textContent only: no HTML injection)
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
// replaceChildren() would print null and false as text; h() skips them, and so does this.
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const ICONS = {
  up: "M4 10l4-4 4 4", down: "M4 6l4 4 4-4", top: "M4 3h8M4 11l4-4 4 4", close: "M4 4l8 8M12 4l-8 8",
  copy: "M6 6h7v7H6zM3 10V3h7", check: "M3.5 8.5l3 3 6-7",
  trash: "M2.5 4.5h11M6.5 4.5V2.5h3v2M4 4.5l.7 9h6.6l.7-9M6.8 7v4.5M9.2 7v4.5",
  refresh: "M13 8a5 5 0 1 1-1.6-3.7M13.2 2.3v2.6h-2.6",
  warn: "M8 2.2l6.3 11.3H1.7zM8 6.6v3.1M8 11.7v.1",
  chev: "M6 4l4 4-4 4",
  more: "M3.2 8h.01M8 8h.01M12.8 8h.01",
  help: "M8 14.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM6.2 6.3a1.9 1.9 0 1 1 2.7 1.7c-.6.3-.9.7-.9 1.3v.2M8 11.4v.1",
  eye: "M1.5 8s2.4-4.5 6.5-4.5S14.5 8 14.5 8s-2.4 4.5-6.5 4.5S1.5 8 1.5 8zM8 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM2.5 13.5l11-11",
};
const chevIcon = (open) => { const i = icon("chev"); i.setAttribute("class", "icon chev-i" + (open ? " open" : "")); return i; };
const caretIcon = (open) => { const i = icon("chev"); i.setAttribute("class", "icon caret-i" + (open ? " open" : "")); return i; };
function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg"), path = document.createElementNS(NS, "path");
  svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("class", "icon"); svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", ICONS[name]); svg.append(path);
  return svg;
}
const $ = (id) => document.getElementById(id);
const clone = (x) => JSON.parse(JSON.stringify(x));
const textLines = (t) => String(t || "").split("\n").map((s) => s.trim()).filter(Boolean);
const condLines = (t) => textLines(t).filter((l) => !/^(#|\/\/)/.test(l));
// The visible one of the elements with this key: phone and desktop layouts can both carry it.
const byFocusKey = (key) => {
  const all = [...document.querySelectorAll('[data-focus-key="' + CSS.escape(key) + '"]')].filter((el) => !el.closest("[inert]"));
  return all.find((el) => el.offsetParent || el.getClientRects().length) || null;
};
// 0.5.0: the control is gone (a discarded draft takes «Применить» with it) and the focus fell to the
// page: it goes to the page's heading, not to the start of the document
// 0.8.5: under an open card, to the card's heading («Вернуть» in a toast, a server taken out of a section)
const focusTitle = () => { const a = document.activeElement, card = topDrawer(); if (!a || a === document.body) (card ? card.querySelector("header h3") : $("title")).focus({ preventScroll: true }); };
// 0.5.7: the focus the panel moves back by itself (after a check, a drawer closed, a list redrawn) does not
// scroll the page under a finger or a mouse when it goes back to the control just pressed, or to the
// page's heading: Safari does not focus a tapped button and a table row takes no focus at all, so the
// panel's focus() went to a button the reader had scrolled away from (or to the heading) and the page
// jumped there. Focus sent elsewhere (a result, a card on another page) still brings it into view, and
// on the keyboard every focus does.
// The control pressed is taken from the click, not the touch: a finger that scrolls the page touches
// whatever is under it, and only a tap clicks.
let pressedKey = null;
addEventListener("click", (e) => { const k = e.target.closest && e.target.closest("[data-focus-key]"); pressedKey = k ? k.dataset.focusKey : null; }, true);
const focusEl = (el, quiet) => {
  const pointer = document.documentElement.dataset.input !== "key";
  quiet = el.id === "title" || !!quiet || (pointer && !!pressedKey && el.dataset.focusKey === pressedKey);
  el.focus(quiet ? { preventScroll: true } : undefined);
};
const focusKey = (key) => setTimeout(() => { const el = byFocusKey(key); if (el) focusEl(el); else focusTitle(); });
// A button busy with its request: aria-disabled, not disabled, so the focus stays on it (a disabled
// button drops the focus to <body>); a click on it while busy goes nowhere. hold() is false when it
// already is busy; the label, when given, stands in while it runs (icons stay).
function hold(b, label) {
  if (!b || b.getAttribute("aria-busy") === "true") return false;
  b.setAttribute("aria-disabled", "true"); b.setAttribute("aria-busy", "true");
  if (label) { const t = [...b.childNodes].reverse().find((n) => n.nodeType === 3); b._was = t ? t.textContent : b.textContent; if (t) t.textContent = label; else b.textContent = label; }
  return true;
}
function release(b) {
  if (!b) return;
  b.removeAttribute("aria-disabled"); b.removeAttribute("aria-busy");
  if (b._was !== undefined) { const t = [...b.childNodes].reverse().find((n) => n.nodeType === 3); if (t) t.textContent = b._was; b._was = undefined; }
}
document.addEventListener("click", (e) => { const b = e.target.closest && e.target.closest('[aria-busy="true"],button[aria-disabled="true"]'); if (b) { e.preventDefault(); e.stopImmediatePropagation(); } }, true);
// 0.5.0: a button that waits on a request (its own or another's): aria-disabled, not disabled, so the one
// just pressed keeps the focus; the click above goes nowhere meanwhile.
const waitAttr = (on) => (on ? { "aria-disabled": "true" } : {});
// Text selected on the page: a timer does not repaint under it (the reader is copying a name or a line).
const selecting = () => !!String(window.getSelection() || "");
// For a card that a later load paints (the update card waits for /api/update): asks again for a second.
const focusSoon = (key, n = 12) => setTimeout(() => { const el = byFocusKey(key); if (el) focusEl(el); else if (n > 0) focusSoon(key, n - 1); }, 100);

// ------------------------------------------------------------------ API
// A message the reader can act on, for answers that are not ours (nginx pages, a dropped network).
function httpMessage(status) {
  if (!status) return T("Нет связи с роутером. Проверьте сеть и повторите.");
  if (status === 401 || status === 403) return T("Сессия UniFi истекла — обновите страницу и войдите снова");
  if (status === 404) return T("Роутер не знает адрес панели (HTTP 404). Включите её снова по SSH: unikop web enable");
  if (status === 413) return T("Запрос слишком большой (HTTP 413)");
  if (status >= 502 && status <= 504) return T("Служба панели не отвечает (HTTP ") + status + T("). Перезапустите её по SSH: systemctl restart unikop-api");
  // 0.4.6: with the next step, as for the other codes
  return T("Ошибка сервера (HTTP ") + status + T("). Попробуйте ещё раз; если повторяется — журнал панели по SSH: journalctl -u unikop-api -n 50");
}
function apiError(status, message, stage) {
  const e = new Error(message || httpMessage(status));
  e.status = status;
  e.stage = stage || null;  // "apply": the check passed and the core was tried
  return e;
}
// 0.5.9: whether the router answers at all. The header kept its green «Работает» after the network was gone:
// every open page asks for the state now and then, and sooner when some request got no answer. Only this
// question decides, asked twice: several requests lost in one blip of Wi-Fi are not an outage.
const BEAT_MS = 30000, BEAT_OFF_MS = 10000, BEAT_AGAIN_MS = 3000;
let beatTimer = 0, beatAt = 0, beating = false, linkMisses = 0;
function beatIn(ms) { clearTimeout(beatTimer); beatAt = Date.now() + ms; beatTimer = setTimeout(beat, ms); }
const beatSoon = (ms) => { if (!beating && beatAt > Date.now() + ms) beatIn(ms); };
// an apply, a service command or an update of unikop stops answers on purpose and says so itself
const linkExcused = () => !S.cfg || S.busy || S.svcBusy || S.acBusy || !!(S.upd && S.upd.waiting);
async function beat() {
  if (document.hidden || beating || linkExcused()) { beatIn(BEAT_MS); return; }
  beating = true;
  const was = S.status;
  let st = null;
  try { st = await api("status", { timeout: 15000, beat: true }); } catch (_) { /* counted by api() */ }
  // the next one is set before what follows from this one: a request hanging there does not stop the asking
  beating = false;
  beatIn(S.offline ? BEAT_OFF_MS : linkMisses ? BEAT_AGAIN_MS : BEAT_MS);
  if (!st || S.status !== was || linkExcused()) return;  // something newer came meanwhile
  S.status = st;
  await acTurn(was.apply_check || null, st.apply_check);
  await takeSaved(st);
  // 0.7.1: «Временно напрямую» ran out (or was set from the chat): the note about it goes or comes with it
  if ((st.direct_until || null) !== (was.direct_until || null)) renderSoon();
  if (st.service !== was.service) { await Promise.all([loadRuntime(), loadConnlog()]); renderSoon(); }
  // the pages that do not ask for the journal themselves: the counts in the header and the menu would go stale
  else if (st.service === "active" && !["overview", "monitor"].includes(S.page)) await loadConnlog();
  refreshTop(); refreshNav();
  if (renderOwed) renderSoon();
}
// 0.8.5: config.json saved in another tab, on a phone or over SSH was not seen until the page was opened again, and the
// first edit here was refused. Without a draft or a card open the page takes it over by itself: the reader stays on the
// same section (its place in the list may be another one now), and nothing moves under the eyes.
let revSeen = null;  // what still differed after a load: not asked again on every beat
let unrun = null;  // the revision taken over while it did not run
async function takeSaved(st) {
  // …and once more when what was only saved by then runs
  const news = () => (st.revision !== S.revision || (!st.config_changed && S.applied !== S.saved) ? [st.revision, S.revision, st.config_changed].join() : null);
  const inHand = () => !calmPage() || typing() || !!DD.pop, calm = () => !dirty() && !inHand();
  // 0.8.5: an edit over SSH looked as if it worked. Said when it does not run a beat later either: an «Применить»
  // elsewhere saves first and runs after, and this banner's button would undo it
  if (unrun && calm()) {
    const same = unrun === st.revision && st.config_changed && pendingOnRouter();
    unrun = null;
    if (same && (!S.notice || S.notice.kind === "ok")) { S.notice = { kind: "warn", title: T("Сохранённые правки не запущены"), pending: true }; renderSoon(); }
  }
  if (!st.revision || !news() || news() === revSeen || !calm()) return;
  let drawn;
  // 0.8.5: the reader may have started typing, or opened something, while the router was answering: the field drawn again lost it
  try { await loadRuntime(); if (!calm()) return; drawn = S.cfg.sections.slice(); await loadKeeping(inHand); } catch (_) { return; }  // the next beat asks again
  if (heldFor) return;  // …and once they are done
  revSeen = news();
  unrun = pendingOnRouter() ? S.revision : null;
  if (S.notice && S.notice.pending && !unrun) S.notice = null;
  if (inHand()) { renderOwed = true; return; }
  const act = document.activeElement, rows = [...document.querySelectorAll("#content tr[data-i]")];
  const row = act && act.closest("#content tr[data-i]") || rows.find((r) => r.getBoundingClientRect().top >= 0);
  const sec = row && drawn[+row.dataset.i], nth = row ? [...row.querySelectorAll(FOCUSABLE)].indexOf(act) : -1, top = row && row.getBoundingClientRect().top;
  render();
  const now = sec && document.querySelector('#content tr[data-i="' + S.cfg.sections.indexOf(sec) + '"]');
  if (!now) return;
  const el = now.querySelectorAll(FOCUSABLE)[nth];
  if (el) el.focus({ preventScroll: true });
  if (window.scrollY > 0) window.scrollBy(0, now.getBoundingClientRect().top - top);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) beatIn(1000); });  // a phone waking up needs a moment for its network
function linkMissed(status, beaten) {
  if (linkExcused()) return;
  if (!beaten) { if (!S.offline) beatSoon(1500); return; }
  if (++linkMisses < 2 || (S.offline && S.offline.status === status)) return;
  S.offline = { status, since: (S.offline && S.offline.since) || S.linkAt || Date.now() / 1000 };
  announce(serviceInfo().label);
  renderSoon();
}
function linkBack() {
  linkMisses = 0; S.linkAt = Date.now() / 1000;
  if (!S.offline) return;
  S.offline = null;
  announce(T("Связь с роутером восстановлена"));
  renderSoon();
  // what the page could not load while there was no answer
  if (S.cfg) Promise.all([loadRuntime(), loadConnlog()]).then(renderSoon);
}
// The page drawn again for news the reader did not ask for: at once, or, while they are in the middle of
// something, once they are done (a card closed, the next tick). The header says it meanwhile.
let renderOwed = false;
const typing = () => { const a = document.activeElement; return !!a && a.matches("#content input,#content textarea,#content select"); };
function renderSoon() {
  if (!render.page) return;
  if (calmPage() && !typing()) { render(); return; }
  renderOwed = true; refreshTop();
}
const retryLink = (key) => S.offline && S.offline.status === 401
  ? h("button", { class: "btn small primary", type: "button", "data-focus-key": key, onclick: () => location.reload() }, T("Обновить страницу"))
  : h("button", { class: "btn small primary", type: "button", "data-focus-key": key, onclick: async (e) => {
    const b = e.currentTarget;
    if (!hold(b, T("Проверяю…"))) return;
    try { await api("status", { timeout: 15000 }); } catch (_) { /* the card stays */ }
    release(b);
    if (!S.offline) focusKey(S.page === "overview" ? "svc" : "");  // the button is gone with its card
  } }, T("Повторить"));
// 0.8.5: the router's time and this device's are two clocks: a computer an hour ahead read working tunnels as
// lost and hid new errors. What the router stamped is compared with its own time, taken from its answers;
// what this browser stamps itself (S.linkAt, S.lastApply, the countdowns) stays on Date.now().
let clockOff = 0;
const nowSec = () => Date.now() / 1000 + clockOff;
function clockFrom(date, asked) {
  const now = Date.now(), off = (Date.parse(date) - now) / 1000;
  // an answer long on its way (a phone asleep meanwhile) says nothing; a few seconds are the way here
  if (now - asked < 5000 && Math.abs(off - clockOff) > 2) clockOff = Math.abs(off) < 5 ? 0 : off;
}
async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: { "X-Unikop-Lang": LANG }, credentials: "same-origin" };
  if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    init.headers["Content-Type"] = "application/json";
  }
  if (opts.raw !== undefined) {  // a file as it is (update/upload)
    init.body = opts.raw;
    init.headers["Content-Type"] = "application/octet-stream";
  }
  Object.assign(init.headers, opts.headers || {});
  // A router that never answers must not leave a button «Выполняется…» for ever: past the nginx read
  // timeout (120 s) the request is given up. Uploads go as long as they take.
  const ctl = opts.raw === undefined ? new AbortController() : null;
  const timer = ctl ? setTimeout(() => ctl.abort(), opts.timeout || 130000) : 0;
  if (ctl) init.signal = ctl.signal;
  let res, text;
  // 0.7.1: the ping before a change has a limit too, an upload's as well: one without an answer held the button for ever
  const pingCtl = ctl || new AbortController(), pingTimer = ctl ? 0 : setTimeout(() => pingCtl.abort(), 15000);
  try {
    if (init.method !== "GET") {
      // UniFi hands out the session's CSRF token on responses; take a fresh one right before a change.
      const ping = await fetch("api/ping", { credentials: "same-origin", cache: "no-store", signal: pingCtl.signal });
      clearTimeout(pingTimer);
      const fresh = ping.headers.get("X-Csrf-Token");
      if (fresh) S.csrf = fresh;
      init.headers["X-UNIKOP-Request"] = "1";
      if (S.csrf) init.headers["X-Csrf-Token"] = S.csrf;  // compared by UniFi's auth.conf and by us
    }
    const asked = Date.now();
    res = await fetch("api/" + path, init);
    if (res.ok) clockFrom(res.headers.get("Date"), asked);
    text = await res.text();
  } catch (_) { if (init.method === "GET") linkMissed(0, opts.beat); throw apiError(0); } finally { clearTimeout(timer); clearTimeout(pingTimer); }
  const token = res.headers.get("X-Csrf-Token");
  if (token) S.csrf = token;
  let data = null;
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = null; /* an HTML page from nginx */ }
  // 0.5.9: a page instead of our answer, with HTTP 200, is UniFi's login page: the session is over
  const loggedOut = res.status === 401 || (res.status === 403 && !(data && data.error)) || (res.ok && data === null && /^\s*</.test(text));
  if (loggedOut) linkMissed(401, opts.beat);
  else if (data === null && res.status >= 502 && res.status <= 504) linkMissed(res.status, opts.beat);
  else linkBack();
  if (loggedOut) throw apiError(401);
  if (!res.ok) throw apiError(res.status, data && data.error, data && data.stage);
  return data || {};
}

// One live node outside #content: a render replaces the page, and a region inserted with its text is
// not reliably read. Results that do not take the focus are said here.
function announce(text) {
  const el = document.getElementById("sr-status");
  if (!el) return;
  el.textContent = "";
  setTimeout(() => { el.textContent = text; }, 60);
}
// 0.5.0: a number ticking inside a live region is read out on every tick: shown to the eye only; the
// reader hears the value it started at, and what announce() says at the steps that matter.
const ticking = (b) => { b.setAttribute("aria-hidden", "true"); return [b, h("span", { class: "visually-hidden" }, b.textContent)]; };
const TOAST_KINDS = { ok: "ok", warn: "warn", err: "err" };
// action: {label, run}: the toast waits longer and offers to take the step back.
function toast(msg, kind = "", action = null) {
  // action.key: a toast about one thing (a server) goes once that thing is opened
  // action.draft: a way back into the draft as it is now. 0.5.0: once the draft is replaced («Сбросить все»,
  // a reload, «Применить») such a toast goes: its «Вернуть» put a deleted section in twice.
  const el = h("div", { class: "toast " + kind, role: kind === "err" ? "alert" : null, "data-toast": action && action.key || null },
    h("span", { class: "dot " + (TOAST_KINDS[kind] || ""), "aria-hidden": "true" }), h("span", {}, msg),
    action ? h("button", { class: "btn small", type: "button", onclick: () => { el.remove(); action.run(); setTimeout(focusTitle); } }, action.label) : null,
    kind === "err" ? h("button", { class: "btn small ghost icon-only", type: "button", "aria-label": T("Скрыть сообщение"), onclick: () => { el.remove(); focusTitle(); } }, icon("close")) : null);
  // Two at most: a third pushes the oldest out instead of stacking over the page.
  const box = $("toasts");
  if (action && action.draft) { el._cfg = S.cfg; el._whole = action.whole; }  // 0.8.5: whole — a draft with its base (draftBack): good over any configuration
  while (box.children.length >= 2) box.firstElementChild.remove();
  box.append(el);
  // 0.4.6: an error stays until it is closed (it was gone in 9 s, while the reader looked elsewhere);
  // the others wait while the pointer or the focus is on them (WCAG 2.2.1).
  if (kind === "err") return;
  let left = action ? 12000 : 4500, since = Date.now(), timer = setTimeout(() => el.remove(), left);
  const pause = () => { if (!timer) return; clearTimeout(timer); timer = null; left -= Date.now() - since; };
  const resume = () => { if (timer || el.matches(":hover") || el.contains(document.activeElement)) return; since = Date.now(); timer = setTimeout(() => el.remove(), Math.max(left, 1500)); };
  el.addEventListener("pointerenter", pause); el.addEventListener("focusin", pause);
  el.addEventListener("pointerleave", resume); el.addEventListener("focusout", () => setTimeout(resume, 0));
}
function dropStaleUndo() { [...$("toasts").children].forEach((t) => { if (t._cfg && t._cfg !== S.cfg) t.remove(); }); }
function dropToasts(key) { document.querySelectorAll("#toasts [data-toast]").forEach((t) => { if (t.dataset.toast === key) t.remove(); }); }
// A command to run on the router, with a copy button: the reader is in a browser, the fix is in SSH.
function cmd(text) {
  const btn = h("button", { class: "btn small ghost icon-only", type: "button", title: T("Скопировать"), "aria-label": T("Скопировать команду") + ": " + text,
    onclick: async () => {
      try { await navigator.clipboard.writeText(text); }
      catch (_) {
        const r = document.createRange(); r.selectNodeContents(code); const s = getSelection(); s.removeAllRanges(); s.addRange(r);
        announce(T("Команда выделена — скопируйте её вручную")); return;
      }
      announce(T("Скопировано"));
      fill(btn, icon("check")); setTimeout(() => fill(btn, icon("copy")), 1500);
    } }, icon("copy"));
  const code = h("code", {}, text);
  return h("span", { class: "cmd" }, code, btn);
}
// The README chapter for a topic, in the panel's language: [Russian anchor, English anchor].
const HELP = {
  traffic: ['панель', "panel"], journal: ['панель', "panel"], failures: ['если-интернет-или-прокси-отваливаются', "when-the-internet-or-a-proxy-goes-down"],
  setup: ['настройка', "setup"], how: ['как-работает', "how-it-works"], srcip: ['ip-устройств', "device-ips"],
  embed: ['встраивание-в-интерфейс-unifi', "embedding-into-the-unifi-interface"], cores: ['ядра', "cores"],
  groups: ['urltest-и-fallback', "urltest-and-fallback"], ipv6: ['dns-и-ipv6', "dns-and-ipv6"],
};
const README = (key) => "https://github.com/unikop-project/unikop/blob/HEAD/" + (LANG === "en" ? "README.en.md#" + HELP[key][1] : "README.md#" + HELP[key][0]);
// The short answer, in place; the README chapter for the rest.
const HELP_TEXT = {
  ipv6: "Туннель между UniFi и unikop несёт только IPv4. Если в сети включён IPv6, устройства открывают по нему YouTube, Google и сайты за Cloudflare напрямую — секции, блокировки и DNS через sing-box этот трафик не видят. Выключите IPv6 для сетей, которые направлены в unikop.",
  traffic: "Роутер раз в 10 секунд смотрит открытые соединения и складывает их по устройствам и минутам; график — средняя скорость за 5 минут, «сейчас» — последний замер. Мини-графики в таблице в одном масштабе. Соединение короче 10 секунд может не попасть в цифры.",
  journal: "Открытые соединения — от sing-box сейчас, закрытые — замеченные роутером (последние 1000), ошибки — из журнала sing-box (последние 300). Попытки торрентов без ответа в список не входят. Строка раскрывается: время, сообщение, куда отправлено. Устройство у ошибки сервера определяется по соединениям к тому же адресу.",
  failures: "Ошибки за 15 минут, собранные по причине: ошибки одного сервера — одна проблема, сбои DNS — одна, остальные — по адресу. Красное — повторяется или задевает несколько сайтов и устройств, жёлтое — разовый сбой. Торренты — отдельной строкой: большинство адресов, к которым они обращаются, не отвечает, и это не сбой.",
  setup: "Точка входа — WireGuard VPN Client в UniFi. Скачайте её .conf, загрузите в Settings → VPN → VPN Client и в Policy Engine направьте нужные устройства или сети в этот клиент.",
  how: "Каждое соединение проверяется по секциям сверху вниз; первая подходящая решает, куда его отправить. Что не подошло ни в одну — идёт напрямую. Поэтому частные случаи (YouTube) ставят выше общих (RU Blocked).",
  srcip: "Без «Сохранять IP устройств» UniFi подменяет адреса устройств адресом туннеля, и условия по устройствам не срабатывают. Кнопка «Проверить и включить» сначала проверяет роутер: включается, только если адреса устройств доходят.",
  embed: "Добавляет карточку «Unikop» в Settings → VPN интерфейса UniFi. Файлы UniFi не меняются: nginx отдаёт изменённые копии. После обновления UniFi встраивание повторяется само.",
  cores: "Ядро — программа sing-box, которая ведёт трафик. Официальная сборка 1.13 проверена на UniFi; для AmneziaWG и xhttp рядом с ней сам запускается sing-box-forkop. sing-box-extended 1.14 умеет всё это сам, одним процессом, и работает в отдельном сетевом пространстве шлюза.",
  groups: "Вручную — работает выбранный сервер. Самый быстрый (URLTest) — раз в несколько минут меряет задержку и берёт лучший. По приоритету (Fallback) — первый сервер, который отвечает, сверху вниз; порядок задаёте вы.",
};
let helpOpen = null;
function helpLink(key, topic) {
  const id = "help-" + key + "-" + (++helpSeq);
  const pop = h("div", { class: "help-pop", id, role: "note", hidden: true },
    h("p", {}, T(HELP_TEXT[key])), h("a", { href: README(key), target: "_blank", rel: "noopener" }, T("Подробнее в README") + " ↗"));
  const btn = h("button", { class: "btn small ghost icon-only", type: "button", title: T("Справка"), "aria-label": T("Справка") + ": " + topic, "aria-expanded": "false", "aria-controls": id, "data-focus-key": "help:" + key,
    onclick: (e) => {
      e.preventDefault(); e.stopPropagation();
      const show = pop.hidden;
      if (helpOpen && helpOpen !== pop) closeHelp();
      pop.hidden = !show; btn.setAttribute("aria-expanded", String(show)); helpOpen = show ? pop : null;
      // 0.4.6: it opens from the icon's left edge; near the right side of a phone it ran off the screen
      // and widened the page. Moved left just enough to stay inside.
      if (show) {
        pop.style.left = "";
        const over = pop.getBoundingClientRect().right - (document.documentElement.clientWidth - 8);
        if (over > 0) pop.style.left = -Math.min(over, btn.getBoundingClientRect().left - 8) + "px";
      }
    } }, icon("help"));
  pop._btn = btn;
  return h("span", { class: "help", onclick: (e) => e.stopPropagation() }, btn, pop);
}
let helpSeq = 0;
function closeHelp() { if (!helpOpen) return; helpOpen.hidden = true; helpOpen._btn.setAttribute("aria-expanded", "false"); helpOpen = null; }
document.addEventListener("click", (e) => { if (helpOpen && !e.target.closest(".help")) closeHelp(); });
// A name in quotes of the current language: «Секция» / "Section".
const q = (name) => T("«") + name + T("»");
// Backend and network errors in plain words, with the original text kept for «Подробности».
function plainError(msg) {
  const m = String(msg || "");
  // 0.8.5: a refused «Применить» names the section, the list and its reason («сервер не ответил вовремя»): the rules
  // below took it for a network error and hid all of it
  if (/применение отменено|apply cancelled/.test(m)) return { text: m, raw: null };
  const rules = [
    // 0.5.11: before the network rules below: «адрес недоступен с роутера» did not say that it is Telegram
    [/нет связи с Telegram|cannot reach Telegram/i, T("Нет связи с Telegram: роутер не достучался ни напрямую, ни через серверы секций. Проверьте страницу «Серверы» или задайте свой адрес Bot API (внизу карточки).")],
    // 0.5.9: the core on the router itself, not a server out there
    [/Clash API.*(refused|reset|unreachable|disconnected|closed|timed? ?out)/i, T("Ядро не отвечает: служба unikop запускается или упала.")],
    [/Tunnel connection failed|Connection refused|timed? ?out|Name or service not known|getaddrinfo|Network is unreachable|No route to host|urlopen error/i,
      T("Роутер не достучался до сервера: адрес недоступен с роутера или закрыт сетью.")],
    [/CERTIFICATE_VERIFY_FAILED|SSL|certificate/i, T("Сертификат сервера не прошёл проверку.")],
    [/HTTP Error (\d+)/i, (x) => T("Сервер ответил ошибкой HTTP ") + x[1] + "."],
    [/Job for unikop|systemctl \S+ unikop\.service|start-limit|exit-code|Main process exited/i, T("Служба unikop не запустилась с новой конфигурацией.")],
  ];
  for (const [re, text] of rules) {
    const x = m.match(re);
    if (x) return { text: typeof text === "function" ? text(x) : text, raw: m };
  }
  return { text: m, raw: null };
}
// The plain text, and the original under a disclosure when it differs.
function errorText(msg, extra) {
  let p = plainError(msg);
  if (!p.raw) { const n = noteParts(msg); if (n.raw) p = { text: n.lead, raw: String(msg) }; }
  return [h("div", {}, p.text), extra || null, p.raw ? h("details", { class: "raw" }, h("summary", {}, T("Подробности")), h("code", {}, p.raw)) : null];
}
// 0.4.7 (F9): a note from the router reads consequence first. Its technical cause (a missing command,
// a refused netlink rule, the router's own HTTPS_PROXY) becomes plain words, the original goes under
// «Подробности». Notes without such a cause stay as they are.
const NOTE_CAUSES = [
  [/HTTPS_PROXY/, () => T("прокси в системе роутера не пропустил запрос")],
  [/не найдена команда|command \S+ not found/i, () => T("на роутере нет нужной системной программы")],
  [/RTNETLINK|\bip6? (?:-\d )?(?:rule|route|link|netns|addr)\b|ip6?tables|\bnft\b/i, () => T("роутер не принял сетевое правило")],
];
function noteParts(msg) {
  const m = String(msg || "");
  for (const [re, cause] of NOTE_CAUSES) {
    const i = m.search(re);
    if (i < 0) continue;
    const cut = m.lastIndexOf(": ", i);  // the colon that introduces the cause
    return { lead: (cut > 0 ? m.slice(0, cut) + ": " : "") + cause() + ".", raw: cut > 0 ? m.slice(cut + 2) : m };
  }
  return { lead: m, raw: null };
}
function noteView(msg) {
  const p = noteParts(msg);
  return p.raw ? [p.lead, " ", h("details", { class: "raw inline" }, h("summary", {}, T("Подробности")), h("code", {}, p.raw))] : p.lead;
}

// ------------------------------------------------------------------ state
const S = { saved: null, cfg: null, status: null, runtime: null, lists: [], page: "overview", busy: false, filter: "", secFilter: "", notice: null, connSort: { k: "start", dir: -1 }, connState: "all", connWindow: "15", connGroup: "none", connDev: "", connSrv: "", connOnly: "", chartMode: "dir", connlog: null, monPaused: false, monView: "devices", devSort: { k: "total", dir: -1 }, devFilter: "", devShow: "all", devForget: { ask: false, busy: false }, clients: null, subErr: {} };
const dirty = () => S.cfg && JSON.stringify(S.cfg) !== S.saved;
const ST = () => S.cfg.settings;
// Sections carry a hidden id from the last load, so the change list can tell a renamed section from a new one.
let uidSeq = 0;
const tagUid = (o, uid) => { Object.defineProperty(o, "_uid", { value: uid === undefined ? ++uidSeq : uid, configurable: true }); return o; };
function tagSections() { S.cfg.sections.forEach((s, i) => tagUid(s, "saved:" + i)); }

async function load() {
  let st = await api("state");
  const lang = st.config.settings && st.config.settings.language;
  // The list notes come in the language the request asked for: ask again in the saved one.
  if (lang && lang !== LANG && await useLang(lang)) st = await api("state");
  const had = { cfg: S.cfg, base: S.saved, rev: S.revision };  // as it is now, edits made while the router was answering included
  heldFor = null;  // 0.8.5: older than this answer
  S.saved = JSON.stringify(st.config);
  S.revision = st.revision || null;  // sent back with a save: the router refuses it if config.json changed since
  S.applied = st.applied ? JSON.stringify(st.applied) : null;
  S.cfgError = st.config_error || null;  // 0.7.1: config.json cannot be read; st.config is then what runs
  S.cfg = clone(st.config);
  tagSections();
  S.status = st.status;
  S.version = st.version;
  S.build = st.build || null;  // a dev build: {channel, commit, date}
  S.lists = st.lists || [];
  S.listSources = st.list_sources || {};
  S.core = st.core || { current: null, available: [] };
  acSet(S.status.apply_check); acWatch();
  return had;
}

// ------------------------------------------------------------------ the draft survives a reload
// Kept in this browser only, next to the configuration it was made from: a draft of an older
// configuration is not offered. The servers' details (links, subscription URLs and HWID, WireGuard
// keys, outbound JSON) are not written out in the clear: those already on the router are stored as
// references to the saved configuration, filled back in on restore. A draft that holds new ones stays
// in sessionStorage only — it survives a reload of this tab, not closing it.
const DRAFT_KEY = "unikop.draft";
const CONN_PLAIN = new Set(["type", "name", "tag", "enabled"]);
const REF = "\u0000base:";
function hashText(t) {  // cyrb53: a fingerprint of the saved configuration, not a secret
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < t.length; i++) { const c = t.charCodeAt(i); h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677); }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}
// Every string inside the servers (the shared list's and the sections' own), and the URLs of their own rule sets (a private one can
// carry a token), in order; `fn` may replace it (the return value).
function mapConnStrings(cfg, fn) {
  const walk = (v, key) => {
    if (typeof v === "string") return CONN_PLAIN.has(key) ? v : fn(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === "object") { const o = {}; Object.keys(v).forEach((k) => { o[k] = walk(v[k], k); }); return o; }
    return v;
  };
  const rsUrls = (sec) => (Array.isArray(sec.rule_sets) ? { rule_sets: sec.rule_sets.map((rs) => (rs && typeof rs.url === "string" ? Object.assign({}, rs, { url: fn(rs.url) }) : rs)) } : {});
  const servers = Array.isArray(cfg.servers) ? { servers: cfg.servers.map((c) => walk(c, "")) } : {};
  return Object.assign({}, cfg, servers, { sections: (cfg.sections || []).map((sec) => Object.assign({}, sec, { connections: (sec.connections || []).map((c) => walk(c, "")) }, rsUrls(sec))) });
}
function baseStrings() {
  const list = [];
  try { mapConnStrings(JSON.parse(S.saved || "{}"), (v) => { list.push(v); return v; }); } catch (_) { /* no saved configuration */ }
  return list;
}
function redactDraft(cfg) {
  const base = baseStrings(), at = new Map();
  base.forEach((v, i) => { if (!at.has(v)) at.set(v, i); });
  let fresh = false;
  const out = mapConnStrings(cfg, (v) => {
    if (at.has(v)) return REF + at.get(v);
    if (v) fresh = true;
    return v;
  });
  return { cfg: out, fresh };
}
function unredactDraft(cfg) {
  const base = baseStrings();
  return mapConnStrings(cfg, (v) => (v.startsWith(REF) ? base[+v.slice(REF.length)] : v));
}
// 0.7.1: what this tab wrote. Only that goes when the draft is empty: a tab with no edits wiped the draft of
// the tab beside it, and closing «Есть черновик» wiped the one on offer.
let draftMine = null;
function dropDraft() {
  draftMine = null;
  try { localStorage.removeItem(DRAFT_KEY); } catch (_) { /* nothing kept */ }
  try { sessionStorage.removeItem(DRAFT_KEY); } catch (_) { /* nothing kept */ }
}
function dropMine() {
  for (const store of [localStorage, sessionStorage]) if (draftMine !== null && store.getItem(DRAFT_KEY) === draftMine) store.removeItem(DRAFT_KEY);
  draftMine = null;
}
function keepDraft() {
  try {
    if (!dirty()) {
      // an edit made and taken back while the offer is on screen: the offered one is what is kept again
      const offer = draftMine !== null && S.notice && S.notice.draft && S.notice.draft.data;
      dropMine();
      if (offer) (offer.own ? sessionStorage : localStorage).setItem(DRAFT_KEY, offer.text);
      return;
    }
    const r = redactDraft(S.cfg);
    const text = JSON.stringify({ base: hashText(S.saved || ""), cfg: r.cfg, uids: S.cfg.sections.map((s) => s._uid) });
    dropMine();
    if (r.fresh) sessionStorage.setItem(DRAFT_KEY, text);
    else {
      localStorage.setItem(DRAFT_KEY, text);
      sessionStorage.removeItem(DRAFT_KEY);
    }
    draftMine = text;
  } catch (_) { /* private mode or full storage: the draft lives in this tab only */ }
}
function storedDraft() {
  try {
    const own = sessionStorage.getItem(DRAFT_KEY), text = own || localStorage.getItem(DRAFT_KEY);
    const d = JSON.parse(text || "null");
    if (d && d.base === hashText(S.saved || "")) {
      d.text = text; d.own = !!own; d.saved = S.saved;
      d.cfg = unredactDraft(d.cfg);
      if (JSON.stringify(d.cfg) !== S.saved) return d;
    }
    dropDraft();
  } catch (_) { /* nothing kept */ }
  return null;
}
function restoreDraft(d) {
  const n = changes().length, was = S.cfg, base = S.saved;
  d.cfg.sections.forEach((s, i) => tagUid(s, String(d.uids[i] || "").startsWith("saved:") ? d.uids[i] : undefined));
  S.notice = null; rebase(d.cfg, d.saved); render();  // 0.8.5: the router's may have moved on while the offer stood there
  // 0.7.1: edits made while the offer stood there give way to it: said, with the way back
  if (n) toast(T("Сброшено: ") + plural(n, "правка", "правки", "правок") + ".", "", { label: T("Вернуть"), draft: true, whole: true, run: () => draftBack(was, base) });
}

async function loadConnlog() {
  try { S.connlog = await api("connlog"); } catch (e) {
    // 0.5.9: no answer at all (the link says so itself) does not turn the known problems into none
    if (e.status || !S.connlog || S.connlog.error) S.connlog = { error: e.message };
  }
  if (render.page) refreshTop();  // 0.5.9: the header counts its problems too
}
async function loadClients() {
  try { S.clients = await api("clients?hours=6"); } catch (e) { S.clients = { error: e.message }; }
}
async function loadRuntime() {
  // The 6-hour history (minute points) only where it is drawn, and not more often than it changes.
  const now = Date.now();
  let hist = null;
  if ((S.page === "overview" || S.page === "sections") && !(S.historyAt > now - 55000)) {
    S.historyAt = now;
    // 0.5.6: beside the runtime, not before it — the first paint of «Обзор» waits for both (go)
    hist = api("history?hours=6").then((x) => { S.history = x; }, () => { S.history = null; });
  }
  if (S.status && S.status.service !== "active") S.runtime = null;
  else { try { S.runtime = await api("runtime"); } catch (e) { S.runtime = { error: e.message }; if (/Clash API/.test(e.message)) beatSoon(0); } }  // 0.5.9: did the core fall? asked right away
  await hist;
}

// The section an error is about: the server names it as 'name', «name» or name/connection.
function sectionInMessage(msg) {
  const names = S.cfg.sections.map((s) => s.name).sort((a, b) => b.length - a.length);
  return names.find((n) => ["'" + n + "'", "«" + n + "»", "\"" + n + "\"", n + "/"].some((x) => msg.includes(x))) || null;
}

// What would ship broken without an error: said before the restart, each with a way to the section.
// Only what this draft brings: problems the running configuration already had stay as chips on
// «Секции» and do not stop every apply.
function problemsOf(cfg) {
  const was = S.cfg, out = [];
  S.cfg = cfg;
  try { cfg.sections.forEach((s, i) => sectionProblems(s, i).forEach((p) => out.push(Object.assign({ section: s }, p)))); }
  finally { S.cfg = was; }
  return out;
}
function preflight() {
  const before = new Set(problemsOf(JSON.parse(S.saved)).map((p) => p.section.name + "|" + p.key));
  return problemsOf(S.cfg).filter((p) => !before.has(p.section.name + "|" + p.key));
}
// The draft's sections back on the uids of a new baseline, matched by their saved names.
function retag(oldBase) {
  const old = JSON.parse(oldBase).sections, now = JSON.parse(S.saved).sections, used = new Set();
  S.cfg.sections.forEach((s) => {
    const u = String(s._uid || "");
    const name = u.startsWith("saved:") && old[+u.slice(6)] ? old[+u.slice(6)].name : null;
    const j = name === null ? -1 : now.findIndex((x, k) => x.name === name && !used.has(k));
    if (j >= 0) { used.add(j); tagUid(s, "saved:" + j); } else tagUid(s);
  });
}
// The router keeps saved edits that do not run (a failed apply, a change over SSH): put the running
// configuration back in config.json and keep those edits here as the draft, with their change list.
async function runningBack(draft = S.cfg, base = S.saved) {
  await api("config", { method: "PUT", body: { config: JSON.parse(S.applied), base: S.revision } });
  await load();
  S.cfg = draft; retag(base);
}
// 0.7.1: config.json with a typo of a hand edit. It read as «Сохранённые правки не запущены» over an empty
// panel, whose «Применить» wiped every section. Said on every page until the file is mended or replaced on
// purpose; nothing else is saved over it (here and on the router, which keeps a copy: config.json.broken).
async function replaceBroken(btn) {
  if (!hold(btn)) return;
  try {
    await api("config", { method: "PUT", body: { config: JSON.parse(S.saved), base: S.revision, replace_broken: true } });
    await loadKeeping();
    if (!S.cfgError) toast(T("Файл настроек заменён, прежний — в config.json.broken"), "ok");
  } catch (e) { toast(plainError(e.message).text, "err"); }
  release(btn); render();
}
function cfgErrorBanner() {
  if (!S.cfgError) return null;
  const recheck = async (e) => {
    if (!hold(e.currentTarget)) return;
    try { await loadKeeping(); if (S.cfgError) toast(T("Файл по-прежнему не читается"), "warn"); } catch (err) { toast(plainError(err.message).text, "err"); }
    render(); if (S.cfgError) focusKey("cfg-error");
  };
  return h("div", { class: "banner err", role: "alert", tabindex: "-1", "data-focus-key": "cfg-error" },
    h("div", { class: "grow" }, h("div", { class: "title" }, T("Файл настроек config.json не читается")),
      h("div", {}, h("code", {}, S.cfgError)),
      h("div", {}, S.applied ? T("В файле ошибка, обычно опечатка после правки по SSH. Панель показывает работающую конфигурацию; сохранить и применить пока ничего нельзя. Исправьте файл или замените его работающей конфигурацией — прежний файл останется рядом, в config.json.broken.")
        : T("В файле ошибка, обычно опечатка после правки по SSH, а работающей конфигурации ещё нет: панель показывает пустую, сохранить и применить пока ничего нельзя. Исправьте файл или начните с пустой — прежний файл останется рядом, в config.json.broken.")),
      h("div", { class: "toolbar wrap" },
        h("button", { class: "btn primary small", type: "button", "data-focus-key": "cfg-recheck", onclick: recheck }, T("Исправил, проверить снова")),
        h("button", { class: "btn small", type: "button", "data-focus-key": "cfg-replace", onclick: (e) => replaceBroken(e.currentTarget) }, S.applied ? T("Заменить работающей") : T("Начать с пустой")))));
}
const pendingOnRouter = () => !!(S.applied && S.status && S.status.config_changed && S.applied !== S.saved);
async function saveAndApply(force, back) {
  if (S.busy) return;
  if (S.cfgError) {  // 0.7.1: it would replace a file nobody has read; the draft stays
    showChanges(false); render(); focusKey("cfg-error");
    return;
  }
  // Known to fail before it starts: say so and offer the fix, instead of a restart that cannot work.
  if (coreMissing()) {
    showChanges(false);
    S.notice = { kind: "err", title: T("«Применить» не удастся: файл ядра не установлен"), core: true };
    render(); focusKey("notice");
    return;
  }
  // 0.7.1: only an address this draft brings: one saved before stays as it was, marked in «Настройки»
  const bad = force !== true && ST().latency_test_url !== (JSON.parse(S.saved).settings || {}).latency_test_url && testUrlBad(ST().latency_test_url);
  if (bad) {
    showChanges(false);
    S.notice = { kind: "err", title: T("Не применено: адрес проверки задержки не подходит"), lines: [bad] };
    go("settings"); focusSoon("latency-url-own");
    return;
  }
  const pre = force === true ? [] : preflight();
  if (pre.length) {
    showChanges(false);
    S.notice = { kind: "warn", title: plural(pre.length, "предупреждение", "предупреждения", "предупреждений") + T(" перед применением"), preflight: pre };
    render(); focusKey("notice");
    return;
  }
  // Apply restarts sing-box: said while it happens, not only on the button.
  S.busy = true; showChanges(false);
  // The servers that will be checked are listed already, so the result does not push the page down.
  S.notice = { kind: "", title: T("Применяю…"), lines: [T("Служба unikop перезапускается: открытые соединения прервутся на пару секунд.")] };
  const ahead = probeTargets();
  if (ahead.length) { ahead.forEach((r) => { r.delays = null; r.after = true; }); S.notice.probe = ahead; }
  render();
  announce(T("Применяю…") + " " + S.notice.lines[0]);  // 0.5.0: the new banner alone was not read out
  // 0.4.6: the colours sections had on screen are written down with the config. 0.7.1: with the one sent,
  // not in the draft: after a refused apply they stayed there as a draft of «0 изменений».
  const draft = S.cfg, base = S.saved, baseRev = S.revision, send = clone(draft);
  ensureColors(send);
  let res;
  // 0.7.1: the draft as it goes out: the page is not shut while the router works, and what is edited meanwhile stays
  const sent = { json: JSON.stringify(S.cfg), uids: S.cfg.sections.map((s) => s._uid) };
  try {
    // One step on the router: it checks that config.json is still the one this draft was made from,
    // saves the draft and applies it; a failed apply leaves config.json as it was.
    sending = true;
    res = await api("apply", { method: "POST", body: { config: send, base: S.revision } });
    sending = false;
  } catch (e) {
    sending = false;
    await applyFailed(e, draft, base, baseRev, sent);
    S.busy = false; dropHeld(); render(); focusKey("notice");
    return;
  }
  // Applied. Reading the new state is a separate thing: its failure is not a failed apply.
  const at = T("Применено в ") + fmtClock(Date.now() / 1000);
  let had = null;
  try {
    had = await load(); keepSince(had, sent); await loadRuntime();
    refreshNotify(); // 0.6.0: the Telegram bot's own way out comes with an «Применить»
    const live = S.status.service === "active";
    const warnings = res.warnings || [];
    // Success reads as success: the caveats get their own block under it, not the banner's colour.
    // 0.4.6: the heading counts the notes below it: a green «служба работает» over two amber blocks
    // left the reader asking whether it worked.
    // 0.5.9: after «Вернуть и применить» — what was asked for, not one more «Применено»
    const ran = (back ? T("Прежняя конфигурация возвращена в ") + fmtClock(Date.now() / 1000) : at) + T(" — служба работает") + (warnings.length ? ", " + plural(warnings.length, "замечание", "замечания", "замечаний") : "");
    S.notice = { kind: live ? "ok" : "err", title: live ? ran : T("Сохранено в ") + fmtClock(Date.now() / 1000),
      lines: applySummary(res), warnings, snapshot: live ? res.snapshot : null, snapshotAt: Date.now() / 1000 };
    rememberApply(live && res.revision === S.revision ? res.snapshot : null);  // 0.8.5: another one's «Применить» may have come in between
    if (live) probeServers(S.notice);
  } catch (e) {
    if (!had) { ensureColors(S.cfg); S.saved = JSON.stringify(send); retagSent(S.cfg, sent); S.revision = res.revision || S.revision; }  // what the router now holds
    S.notice = { kind: "warn", title: at, lines: [T("Конфигурация применена, но состояние роутера не загрузилось: ") + plainError(e.message).text], reload: true, warnings: res.warnings || [] };
    // 0.4.7: exactly when the apply broke the way to the panel — the check's countdown is still shown
    if (res.apply_check && S.status) { acSet(res.apply_check); acWatch(); }
  }
  S.busy = false; render();
  focusKey("notice");
  return true;
}
// 0.7.1: the draft the router took is the saved configuration now: its sections by their place in it (a
// renamed one is not found by its old name), those added since are new.
function retagSent(cfg, sent) {
  cfg.sections.forEach((s) => { const j = sent.uids.indexOf(s._uid); tagUid(s, j < 0 ? undefined : "saved:" + j); });
}
// What was edited while «Применить» ran stays the draft, and a card open meanwhile keeps the objects it
// works on: it wrote its section in a second time.
function keepSince(had, sent) {
  const edited = JSON.stringify(had.cfg) !== sent.json;
  if (!edited && !topDrawer()) return;
  const { sections: was, ...wasRest } = JSON.parse(sent.json), { sections: now, ...nowRest } = JSON.parse(S.saved);
  [...$("toasts").children].forEach((t) => { if (t._cfg) t.remove(); });  // a deleted section's «Вернуть» holds its old number
  S.cfg = had.cfg;
  retagSent(S.cfg, sent);
  S.cfg.sections.forEach((s) => { const j = /^saved:/.test(s._uid) ? +s._uid.slice(6) : -1; if (now[j]) adopt(s, was[j], now[j]); });
  adopt(S.cfg, wasRest, nowRest);
  heldFor = edited ? null : { saved: S.saved, rev: S.revision, clean: JSON.stringify(S.cfg) };
}
// The defaults the router filled in while saving go into what nobody has touched since, in place;
// otherwise they would read as the owner's edits.
function adopt(mine, was, now) {
  const obj = (v) => v && typeof v === "object", same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  for (const k of new Set([...Object.keys(was), ...Object.keys(now)])) {
    const a = mine[k], b = was[k], c = now[k];
    if (same(b, c)) continue;
    if (obj(a) && obj(b) && obj(c) && (Array.isArray(a) ? same(a, b) && Array.isArray(c) && a.length === c.length : !Array.isArray(b) && !Array.isArray(c))) adopt(a, b, c);
    else if (same(a, b)) { if (c === undefined) delete mine[k]; else mine[k] = c; }
  }
}
// 0.8.5: the same but for the colours, the default and the empty values the router writes in itself
const lean = (v) => (Array.isArray(v) ? v.map(lean) : !v || typeof v !== "object" ? v : Object.fromEntries(Object.keys(v).sort()
  .filter((k) => k !== "color" && !(k === "tolerance" && v[k] === 50)).map((k) => [k, lean(v[k])]).filter(([, x]) => (x && typeof x === "object" ? Object.keys(x).length : x || x === 0))));
const alike = (a, b) => JSON.stringify(lean(a)) === JSON.stringify(lean(b));
const canon = (v) => JSON.stringify(v, (_, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
// 0.8.5: a draft and a newer configuration of the router (another tab, a phone, SSH, a rollback) put together. The draft
// lay over the new one whole: the others' changes stood in «Черновик» as this user's, and «Применить» took them back.
// Three ways: mine — the draft, was — the configuration it was made on, now — the router's. What is untouched here comes
// from now, what is untouched there stays mine; lists and lines of text take the changes of both. Changed on both
// sides: mine stays, «Черновик» shows it against now, and its name is in `clash`. Pure, for the tests: gives back
// cfg, at (where in mine a thing was, −1: it came from now), uids, renamed (as renamedServers), clash and ports (of the
// entry points whose own one is taken on the router).
function mergeDraft(mine, was, now, renamed = new Map()) {
  const all = [mine, was, now].map(clone), things = new Map(), clash = new Set(), need = new Set();
  const eq = (a, b) => canon(a) === canon(b), refKeys = ["dns_detour_section", "lists_via_section"];
  // One mark instead of its name for what is the same thing in the three, also when it was renamed: a section here is
  // known by its number, a server by the note of its rename, one renamed there by all the rest being the same.
  const mark = (kind, key, from, refs) => {
    const [xs, ys, zs] = all.map((c) => c[kind] || []), list = ys.map((y) => [undefined, y]), left = new Set(zs);
    const look = (fn) => new Map([...xs, ...ys, ...zs].map((o) => [o, fn(o)]));
    const whole = look((o) => JSON.stringify(lean(Object.assign({}, o, { [key]: 0 }))));
    const parts = look((o) => new Set(o.link || o.url ? [o.link || o.url] : condLines([o.destinations].concat(o.all_traffic_devices || []).join("\n")).map((l) => l.replace(/\s+#.*$/, "")).concat(o.lists || [], (o.rule_sets || []).map((r) => r.url))));
    const named = (a, b) => a[key] === b[key], same = (a, b) => whole.get(a) === whole.get(b);
    // how much of the addresses (a server: the link) is the same; near: more than half of them, or nothing
    const size = (o) => parts.get(o).size, share = (a, b) => [...parts.get(a)].filter((v) => parts.get(b).has(v)).length * 2 / (size(a) + size(b) || 1);
    const near = (a, b) => { const n = share(a, b); return n > 0.5 ? n + (named(a, b) ? 0.25 : 0) + (same(a, b) ? 0.2 : 0) : 0; };
    const pair = (k, ok) => list.forEach((t) => { const z = t[k] && !t[2] && [...left].find((z) => ok(t[k], z)); if (z) { t[2] = z; left.delete(z); } });
    // 0.8.5: untouched; renamed (the old name may be another one's by now); edited, maybe renamed too; the name alone
    pair(1, (y, z) => named(y, z) && same(y, z)); const open = [...left];
    // it kept its name and some of its addresses, and is not more like another one: that with more of them is a copy, or was split off
    pair(1, (y, z) => named(y, z) && (share(y, z) || (kind === "sections" && !size(y) && !size(z))) && !ys.some((o) => o !== y && (near(o, z) > near(y, z) || (same(o, z) && !same(y, z)))));
    list.filter((t) => !t[2]).flatMap((t) => [...left].map((z) => [near(t[1], z), t, z])).filter(([n]) => n).sort((a, b) => b[0] - a[0]).forEach(([, t, z]) => { if (!t[2] && left.delete(z)) t[2] = z; });
    pair(1, same); pair(1, named);
    // …and two of them may be it, or it is another one: under the old name with other addresses, and not only they; much like it
    const rest = (o) => JSON.stringify(lean(Object.assign({}, o, { destinations: 0, lists: 0, rule_sets: 0 })));
    const other = (y, z) => !same(y, z) && (!named(y, z) ? share(y, z) < 1 : kind === "sections" && size(y) && size(z) && !near(y, z) && rest(y) !== rest(z));
    const unsure = new Set(list.filter(([, y, z]) => open.includes(z) && (other(y, z) || open.some((o) => o !== z && (near(y, o) || (same(y, o) && !size(y)) || (named(y, o) && (!same(y, z) || share(y, o))))))));
    xs.forEach((x, i) => { const t = list[from(mine[kind][i], ys)]; if (t && !t[0]) t[0] = x; else list.push([x]); });
    pair(0, (x, z) => named(x, z) && same(x, z));  // added on both sides, word for word: one thing
    left.forEach((z) => list.push([undefined, undefined, z]));
    const marks = [new Map(), new Map(), new Map()];
    list.forEach((sides, i) => {
      const m = "\u0001" + kind + i;
      things.set(m, { kind, sides, names: sides.map((o) => o && o[key]), at: xs.indexOf(sides[0]), saved: zs.indexOf(sides[2]), unsure: unsure.has(sides) });
      sides.forEach((o, k) => { if (o) { marks[k].set(o[key], m); o[key] = m; } });
    });
    all.forEach((c, k) => refs(c, marks[k]));
  };
  const serverRefs = (c, to) => {
    const nodes = new Map([...to].filter(([, m]) => !(c.servers || []).some((x) => x.name === m && x.type === "subscription")));
    (c.sections || []).forEach((s) => renameServerRefs(s, to, nodes));
  };
  const entryRefs = (c, to) => (c.sections || []).forEach((s) => { if (s.entries) s.entries = s.entries.map((x) => to.get(x) || x); });
  const sectionRefs = (c, to) => refKeys.forEach((k) => { if (c.settings && to.has(c.settings[k])) c.settings[k] = to.get(c.settings[k]); });
  mark("servers", "name", (x, ys) => { const old = renamed.get(x.name) || ([...renamed.values()].includes(x.name) ? null : x.name); return ys.findIndex((y) => y.name === old); }, serverRefs);
  mark("entries", "id", (x, ys) => ys.findIndex((y) => y.id === x.id), entryRefs);
  mark("sections", "name", (x) => (/^saved:/.test(x._uid) ? +x._uid.slice(6) : -1), sectionRefs);
  // 0.8.5: the lists of entry points that are empty because those were deleted, and the section switched off with it (keepEntries)
  const orphans = new Set();
  things.forEach(({ kind, sides: [x, y, z] }) => [[x, all[0]], [z, all[2]]].forEach(([s, c]) => {
    if (kind === "sections" && s && s.entries && y && (y.entries || []).length && s.enabled === false && y.entries.every((id) => !(c.entries || []).some((e) => e.id === id))) orphans.add(s.entries);
  }));

  const pick = (k, x, y, z, what) => {
    if (eq(x, y) || eq(x, z)) return z;
    if (eq(y, z)) return x;
    const text = k === "destinations" || k === "static_hosts";
    if (text || (Array.isArray(x) && Array.isArray(z) && k !== "dns_servers" && k !== "bootstrap_dns")) {  // those two are one choice
      const [a, b, c] = [x, y, z].map((v) => (text ? (v ? String(v).split("\n") : []) : v || [])), l = list(a, b, c, k === "connections" && what);
      const some = (v) => condLines(v.join("\n")).length > 0;
      // 0.8.5: no devices means everybody: «для всех» here and one more device there came out as «only that one»
      const apart = ["devices", "entries", "dns_devices"].includes(k) && some(a) !== some(c) && !orphans.has(some(a) ? z : x);
      // each took away the other's last one: with no devices the section would catch everybody's traffic
      const none = some(a) && some(c) && !some(l) && k !== "static_hosts";
      if (!apart && !none) return text ? l.join("\n") : l;
    }
    if (k !== "color") clash.add(what);
    return x;
  };
  const fields = (x, y, z, what) => {
    const out = {};
    for (const k of new Set([...Object.keys(z), ...Object.keys(x)])) { const v = pick(k, x[k], y[k], z[k], what(k)); if (v !== undefined) out[k] = v; }
    return out;
  };
  // In the router's order with mine woven in after their neighbours, or the other way round when they were moved here.
  // A device with its name («192.168.0.20 # ТВ») is known by its address.
  // 0.8.5: order: whose name goes into clash when both sides moved things
  const list = (x, y, z, order, both = (a, b, c) => (eq(a, b) ? c : a)) => {
    const keyed = (l) => { const n = new Map(); return new Map(l.map((v) => { const k = v && typeof v === "object" ? v.id || v.name || v.url || canon(v) : String(v).replace(/(\S)\s+#.*$/, "$1"), i = n.get(k) || 0; n.set(k, i + 1); return [i ? k + "\u0001" + i : k, v]; })); };
    const [mx, my, mz] = [x, y, z].map(keyed), common = (a, b) => [...a.keys()].filter((k) => b.has(k)).join("\n");
    const gone = (k) => { const t = things.get(k); return eq(mx.get(k), my.get(k)) && !(t && t.names[0] !== t.names[1]); };  // deleted there, as it was here
    const stays = (k) => (need.has(k) && things.has(k)) || (mx.has(k) ? mz.has(k) || !my.has(k) || !gone(k) : !my.has(k));
    const moved = (m) => common(m, my) !== common(my, m);
    if (order && moved(mx) && moved(mz) && common(mx, mz) !== common(mz, mx)) clash.add(order);
    const [first, other] = (moved(mx) ? [mx, mz] : [mz, mx]).map((m) => [...m.keys()].filter(stays));
    other.forEach((k, i) => { if (!first.includes(k)) first.splice(i ? first.indexOf(other[i - 1]) + 1 : 0, 0, k); });
    return first.map((k) => (!mx.has(k) ? mz.get(k) : !mz.has(k) ? mx.get(k) : both(mx.get(k), my.has(k) ? my.get(k) : mx.get(k), mz.get(k))));
  };
  // What the result points at stays, whoever deleted it: a section or a server gone from under it stops «Применить».
  const thing = (kind) => (x, y, z) => {
    if (x.type !== z.type && !eq(x, y) && !eq(y, z)) { clash.add(x.name); return x; }
    const r = fields(x, y, z, () => x.id || x.name);
    if (kind !== "sections") return r;
    // 0.8.5: two edits, each narrow by itself, may add up to a section that takes everybody's traffic: the last address removed
    // here, the last list there, and «порты 443» is left alone; blocked here for one device, for everybody there. It is then as it is here
    const wide = (s) => s.enabled !== false && (s.all_traffic || (hasPorts(s) && !hasAddresses(s))), has = (s, k) => (s[k] || []).length > 0;
    const sites = wide(r) && ![x, z].some((s) => wide(s) && (s.action === r.action || r.action === "bypass") && (!s.schedule || r.schedule) && ["devices", "entries"].every((k) => has(r, k) || !has(s, k)));
    // …or switched on here while its only entry point was deleted there (keepEntries switches it off)
    const entry = r.enabled !== false && !has(r, "entries") && (orphans.has(x.entries) || orphans.has(z.entries)) && ![x, z].some((s) => s.enabled !== false && !has(s, "entries"));
    if (sites || entry) {
      ["enabled", "destinations", "lists", "rule_sets", "ports", "devices", "entries", "all_traffic"].forEach((k) => { if (k in x) r[k] = x[k]; else delete r[k]; });
      clash.add(x.name);
    }
    return r;
  };
  const put = (kind, value) => all.forEach((c) => { if (all[0][kind] || all[2][kind]) c[kind] = value; });
  const merge = (kind) => {
    const l = list(...all.map((c) => c[kind] || []), kind === "sections" && T("Порядок секций"), thing(kind));
    if (kind === "entries") {
      if (!l.length) l.push(...(all[0].entries || []));  // each deleted the other's last one: there must be one
      // 0.8.5: a tunnel has its address by the place in this list, and UniFi has the .conf of those on the router: they
      // stay where they are, one added here goes after them
      const place = new Map((all[2].entries || []).map((e, i) => [e.id, i])), at = (e) => (place.has(e.id) ? place.get(e.id) : place.size);
      l.sort((a, b) => at(a) - at(b));
    }
    put(kind, l); return l;
  };
  const settings = fields(...all.map((c) => c.settings || {}), (k) => T(SETTING_LABELS[k] || k));
  refKeys.forEach((k) => need.add(settings[k]));
  const sections = merge("sections");
  sections.forEach((s) => { (s.connections || []).forEach((c) => need.add(c.name)); (s.entries || []).forEach((x) => need.add(x)); });
  const servers = merge("servers"), entries = merge("entries");
  put("settings", settings);
  const cfg = fields(...all, (k) => k);

  // The names again: the router's, or the one given here; one the router has for something else gets a number.
  const back = new Map(), kept = { servers: servers.map((c) => c.name), entries: entries.map((e) => e.id), sections: sections.map((s) => s.name) };
  things.forEach(({ kind, sides: [x, y, z], names, unsure }, m) => {
    back.set(m, names[0] || names[2] || names[1]);
    if (kept[kind].includes(m) ? x && y && (!z || new Set(names).size === 3) : y && z && (!eq(y, z) || names[1] !== names[2])) clash.add(m);
    if (unsure && x && !(eq(x, y) && names[0] === names[1])) clash.add(m);  // 0.8.5: edited here, and it may be another one there
  });
  for (const [kind, marks] of Object.entries(kept)) {
    const own = (m) => { const { sides: [x, y, z], names } = things.get(m); return !!x && (!z || (!!y && names[0] !== names[1])); }, used = new Set();
    marks.filter((m) => !own(m)).forEach((m) => { const n = things.get(m).names[2]; back.set(m, n); used.add(n); });
    marks.filter(own).forEach((m) => {
      const n = things.get(m).names[0];
      let free = n;
      for (let i = 2; used.has(free); i++) free = kind === "entries" ? n.slice(0, 13) + "-" + i : n + " " + i;
      back.set(m, free); used.add(free);
    });
  }
  const theirs = (e) => { const z = things.get(e.id).sides[2]; return !!z && z.port === e.port; }, ports = new Map(entries.filter(theirs).map((e) => [e.port, e])), bumped = [];
  entries.filter((e) => !theirs(e)).forEach((e) => {
    const was = e.port;
    while (ports.has(e.port)) e.port++;
    if (e.port !== was && things.get(e.id).sides[1]) bumped.push([was, ports.get(was), e]);  // 0.8.5: UniFi's VPN Client knows it by the port; a new one is not there yet
    ports.set(e.port, e);
  });
  const say = [...clash].map((m) => { const t = things.get(m); return t && t.kind === "entries" ? (t.sides[0] || t.sides[2]).name || back.get(m) : back.get(m) || m; });
  serverRefs(cfg, back); entryRefs(cfg, back); sectionRefs(cfg, back);
  servers.forEach((c) => { c.name = back.get(c.name); }); entries.forEach((e) => { e.id = back.get(e.id); }); sections.forEach((s) => { s.name = back.get(s.name); });
  const of = (kind) => kept[kind].map((m) => things.get(m));
  return { cfg, at: { sections: of("sections").map((t) => t.at), servers: of("servers").map((t) => t.at), entries: of("entries").map((t) => t.at) },
    uids: of("sections").map((t) => (t.saved < 0 ? undefined : "saved:" + t.saved)), clash: say,
    ports: bumped.map(([port, by, e]) => ({ port, by: by.name || by.id, name: e.name || e.id, now: e.port })),
    renamed: new Map(kept.servers.filter((m) => things.get(m).saved >= 0 && back.get(m) !== things.get(m).names[2]).map((m) => [back.get(m), things.get(m).names[2]])) };
}
// The draft goes over to what the router has now (S.saved) from the configuration it was made on; its objects stay the
// same ones, the page and its fields hold them. say: where to tell what was changed on both sides.
let lostSent = null;  // {cfg, base, json, uids}: what an «Применить» without an answer sent; the router has it — the draft is made on that
function rebase(draft, base, say = (t) => toast(t, "warn")) {
  S.cfg = draft;
  if (base !== S.saved) {
    let renamed = renamedServers.get(draft);
    if (lostSent && lostSent.cfg === draft && lostSent.base === base && alike(JSON.parse(lostSent.json), JSON.parse(S.saved))) {
      retagSent(draft, lostSent); base = lostSent.json; renamed = undefined;
    }
    const m = mergeDraft(draft, JSON.parse(base), JSON.parse(S.saved), renamed);
    const into = (o, v) => { if (!o) return v; Object.keys(o).forEach((k) => delete o[k]); return Object.assign(o, v); };
    const picked = draft.sections.filter((s) => S.secSel && S.secSel.has(s._uid));
    for (const k of Object.keys(m.at)) if (draft[k] && m.cfg[k]) { const old = draft[k].splice(0); draft[k].push(...m.cfg[k].map((v, i) => into(old[m.at[k][i]], v))); m.cfg[k] = draft[k]; }
    if (m.cfg.settings) m.cfg.settings = into(draft.settings, m.cfg.settings);
    into(draft, m.cfg).sections.forEach((s, i) => tagUid(s, m.uids[i]));
    renamedServers.set(draft, m.renamed);
    if (S.secSel) { S.secSel.clear(); picked.forEach((s) => { if (draft.sections.includes(s)) S.secSel.add(s._uid); }); }
    if (S.notice && S.notice.preflight) S.notice = null;  // its buttons open the sections as they were
    [...$("toasts").children].forEach((t) => { if (t._cfg && !t._whole) t.remove(); });  // a deleted section's «Вернуть» holds its old number
    if (m.clash.length) say(T("Изменено и на роутере, и в черновике: ") + m.clash.join(", ") + T(". В черновике остался ваш вариант."));
    m.ports.forEach((p) => say(T("Порт ") + p.port + T(" на роутере уже занят точкой входа ") + q(p.by) + T(": в черновике у ") + q(p.name) + T(" теперь порт ") + p.now + T(". Укажите его и в VPN Client.")));
  }
  if (dirty() && !topDrawer() && !changes().length) { S.cfg = JSON.parse(S.saved); tagSections(); }  // down to the colours: nothing is left to apply
  [...$("toasts").children].forEach((t) => { if (t._whole) t._cfg = S.cfg; });
}
// The way back stays at hand for a while after an apply: the overview offers it for 15 minutes, also
// after a reload (kept in this tab).
// 0.8.5: and only while the router has what that apply wrote: a phone's «Применить» after it was undone too, without a
// word. The language and the core are switched at once and stay as they are now (openConfig).
const UNDO_KEY = "unikop.lastApply", UNDO_MIN = 15;
const wrote = () => { const { core, settings, ...c } = JSON.parse(S.saved); return hashText(canon([c, Object.assign({}, settings, { language: 0 })])); };
const undoable = () => !!S.lastApply && S.lastApply.of === wrote();
function rememberApply(snapshot) {
  S.lastApply = snapshot ? { snapshot, at: Date.now() / 1000, of: wrote() } : null;
  try { if (S.lastApply) sessionStorage.setItem(UNDO_KEY, JSON.stringify(S.lastApply)); else sessionStorage.removeItem(UNDO_KEY); } catch (_) { /* private mode */ }
}
function recentApply() {
  if (S.lastApply === undefined) { try { S.lastApply = JSON.parse(sessionStorage.getItem(UNDO_KEY) || "null"); } catch (_) { S.lastApply = null; } }
  const a = S.lastApply;
  return a && Date.now() / 1000 - a.at < UNDO_MIN * 60 && undoable() ? a : null;
}
// «Вернуть как было» does what it says: asked once, then the config that ran before is applied again.
// Opening it as a draft (to look first) stays one click away.
function undoButton(snapshot, at, key = "undo-apply") {
  if (S.undoAsk !== key + snapshot) {
    return h("button", { class: "btn small", type: "button", "data-focus-key": key, onclick: () => { S.undoAsk = key + snapshot; render(); focusKey(key + "-yes"); } }, icon("undo"), T("Вернуть как было"));
  }
  const cancel = () => { S.undoAsk = null; render(); focusKey(key); };
  return h("div", { class: "svc-ask undo-ask", role: "group", "aria-label": T("Вернуть как было?") },
    h("p", {}, h("b", {}, T("Вернуть конфигурацию, работавшую до ") + fmtClock(at) + "?"), " ", T("Служба перезапустится, открытые соединения прервутся на пару секунд."),
      dirty() ? " " + T("Черновик сбросится: ") + plural(changes().length, "изменение", "изменения", "изменений") + "." : null),
    h("div", { class: "toolbar wrap" },
      h("button", { class: "btn primary small", type: "button", "data-focus-key": key + "-yes", onclick: () => { S.undoAsk = null; openSnapshot(snapshot, at, true); } }, icon("undo"), T("Вернуть и применить")),
      h("button", { class: "btn small", type: "button", onclick: () => { S.undoAsk = null; openSnapshot(snapshot, at); } }, T("Сначала посмотреть изменения")),
      h("button", { class: "btn small", type: "button", onclick: cancel }, T("Отмена"))));
}
async function applyFailed(e, draft, base, baseRev, sent) {
  S.cfg = draft;
  if (e.status === 409) {  // changed elsewhere: load what is there now, keep this draft on top of it
    const said = [];
    let left = true;
    try {
      await load(); keepOn({ cfg: draft, base, rev: baseRev }, topDrawer(), (t) => said.push(t)); left = dirty();
    } catch (_) { Object.assign(S, { cfg: draft, saved: base, revision: baseRev }); }
    S.notice = { kind: "warn", title: T("Не применено: конфигурацию изменили в другом месте"),  // 0.8.5: after load(): the other tab may have switched the language
      lines: left ? [T("После того как вы начали правки, конфигурацию на роутере сохранили из другой вкладки или по SSH. Ваши правки остались в черновике — откройте «Черновик», проверьте список изменений относительно новой конфигурации и примените снова."), ...said]
        : [T("На роутере уже сохранено то же самое: правок в черновике не осталось.")] };
    return;
  }
  if (e.status === 0 || e.status >= 500) {  // the answer was lost: ask the router what runs now
    try {
      const had = await load();
      if (S.revision !== baseRev && !S.status.config_changed && alike(JSON.parse(sent.json), JSON.parse(S.saved))) {  // config.json moved on and is what runs (0.8.5: this draft, not another tab's)
        keepSince(had, sent);
        S.notice = { kind: "warn", title: T("Связь прервалась, но конфигурация применена"), lines: [T("Роутер работает с новой конфигурацией. Проверьте «Трафик», что всё идёт как ожидалось.")] };
        return;
      }
      // 0.8.5: the draft stays on what it was made on: saved but not running yet, it may still be put back
      Object.assign(S, { saved: base, revision: baseRev });
    } catch (_) { /* what is here is the one from before */ }
    S.cfg = draft; lostSent = Object.assign({ cfg: draft, base }, sent);
    S.notice = { kind: "err", title: T("Результат неизвестен: нет ответа от роутера"), lines: [T("Правки остались в черновике. Обновите состояние, прежде чем применять снова.")], reload: true, warnings: [e.message] };
    return;
  }
  if (e.status === 401) {  // 0.8.5: nothing was checked, the panel was signed out: it said «не прошла проверку»
    S.notice = { kind: "err", title: T("Не сохранено: нужно снова войти в UniFi"), lines: [e.message, T("Правки остались в черновике.")] };
    return;
  }
  // The router said no: the draft did not pass the check, or the core did not run it and the previous
  // config is running again. config.json is as it was; the edits stay the draft.
  let kept = false;
  try {
    await load();
    if (pendingOnRouter()) { await runningBack(draft, base); kept = true; }  // an older router left the failed one saved
    else { keepOn({ cfg: draft, base, rev: baseRev }, topDrawer()); kept = dirty(); }
  } catch (_) { S.cfg = draft; }
  const checked = e.stage === "apply";  // the core was tried (and the previous config runs again)
  S.notice = { kind: "err", title: checked ? T("Не применено: работает прежняя конфигурация") : T("Не сохранено: конфигурация не прошла проверку"),
    lines: kept ? [T("Правки остались в черновике: исправьте и примените снова или сбросьте их.")] : [],
    warnings: [e.message], section: sectionInMessage(e.message), applyErr: checked };
  const sec = S.cfg.sections.find((x) => x.name === S.notice.section);
  S.notice.secWas = sec ? JSON.stringify(sec) : null;  // 0.5.9: once it is changed, the refusal is not about it
}
async function reloadState() {
  try {
    await loadKeeping();  // 0.7.1: the draft stays, as the banner with this button says
    await loadRuntime(); S.notice = null;
  } catch (e) { toast(plainError(e.message).text, "err"); }
  render();
}

// What «Применено» promises, from what runs: the service, how many servers came, what each group picked.
function applySummary(res) {
  const si = serviceInfo();
  if (S.status.service !== "active") return [T("Конфигурация сохранена, но служба не работает: ") + si.label.toLowerCase() + "."];
  const on = S.cfg.sections.filter((s) => s.enabled !== false).length;
  const nodes = Object.values(S.status.subscriptions || {}).reduce((a, s) => a + s.nodes, 0);
  const lines = [[plural(on, "секция включена", "секции включены", "секций включено"),
    plural(res.entries || S.cfg.entries.length, "точка входа", "точки входа", "точек входа"),
    nodes ? plural(nodes, "сервер из подписок", "сервера из подписок", "серверов из подписок") : null].filter(Boolean).join(" · ")];
  return lines;  // each section's servers follow as the probe list (probeServers)
}

// After an apply every section's servers are probed at once, so the banner says which of them work:
// answering first, fastest on top, then the silent ones. One row per section, servers deduplicated
// across its groups (a selector over an auto-select holds the same servers twice).
function probeTargets() {
  const groups = (S.runtime && S.runtime.groups) || [];
  const isGroup = new Set(groups.map((g) => g.tag)), by = new Map();
  for (const g of groups) {
    if (!by.has(g.section)) by.set(g.section, { section: g.section, groups: [], tags: [] });
    const row = by.get(g.section);
    row.groups.push(g);
    for (const m of g.members) if (!isGroup.has(m.tag) && m.tag !== "direct" && !row.tags.includes(m.tag)) row.tags.push(m.tag);
  }
  return [...by.values()].filter((r) => r.tags.length);
}
function leafNow(section) {
  const groups = (S.runtime && S.runtime.groups) || [];
  const top = groups.find((g) => g.tag === "s:" + section) || groups.find((g) => g.section === section);
  let t = top && top.now;
  for (let i = 0; i < 4 && t; i++) {
    const sub = groups.find((g) => g.tag === t);
    if (!sub) break;
    t = sub.now;
  }
  return t;
}
async function probeServers(n) {
  const rows = probeTargets();
  if (!rows.length) return;
  rows.forEach((r) => { r.delays = null; });
  n.probe = rows;
  if (S.notice === n) render();
  await Promise.all(rows.map(async (r) => {
    const d = {};
    for (const g of r.groups) {
      try { Object.assign(d, await api("groups/" + encodeURIComponent(g.tag) + "/test", { method: "POST", body: {} })); }
      catch (e) { r.error = plainError(e.message).text; }
    }
    r.delays = d;
    if (S.notice === n) render();
  }));
  try { await loadRuntime(); } catch (_) { /* the delays are already in hand */ }
  if (S.notice === n) render();
}
// The group that picks `tag` inside a section. 0.8.5: the one that is on it: a group of «По приоритету» lists the servers
// of its auto-selects too, and stands before them.
function groupOf(section, tag) {
  const groups = ((S.runtime && S.runtime.groups) || []).filter((g) => g.section === section);
  return groups.find((g) => g.now === tag) || groups.find((g) => g.members.some((m) => m.tag === tag)) || null;
}
// 0.8.5: a group's servers for a count: «самый быстрый» of a step is none, its servers stand after it.
function serversOf(g) {
  const has = new Set(g.members.map((m) => m.tag));
  return g.members.filter((m) => { const sub = /^ut:/.test(m.tag) && S.runtime.groups.find((x) => x.tag === m.tag); return !sub || !sub.members.every((x) => has.has(x.tag)); });
}
// A silent current server is said with what happens next and a way to act now: a choosing group
// re-tests and moves to an answering one; a manual choice is switched to the fastest answering one.
async function switchNow(n, r, g, best) {
  r.switching = true; render();
  try {
    if (g.type === "selector") await api("groups/" + encodeURIComponent(g.tag) + "/select", { method: "POST", body: { name: best } });
    else Object.assign(r.delays, await api("groups/" + encodeURIComponent(g.tag) + "/test", { method: "POST", body: {} }));
    await loadRuntime();
  } catch (e) { toast(plainError(e.message).text, "err"); }
  r.switching = false;
  if (S.notice === n) render();
}
// A probed section whose current server is silent while another answers: the one thing to act on.
function probeAlert(r) {
  if (!r.delays) return null;
  const now = leafNow(r.section), fastest = (tags) => tags.map((t) => ({ t, d: r.delays[t] || 0 })).filter((x) => x.d).sort((a, b) => a.d - b.d)[0];
  if (!now || !r.tags.includes(now) || r.delays[now]) return null;
  const g = groupOf(r.section, now);
  if (!g) return null;
  // 0.7.1: «По приоритету» goes to the first that answers in the owner's order, not to the fastest one. 0.8.5: an
  // auto-select chooses among its own servers; with none of them answering, a group of «По приоритету» gives way
  const by = S.runtime.groups.find((x) => x.section === r.section && x.type === "fallback");
  const own = g.type === "fallback" ? null : fastest(g.members.map((m) => m.tag)), best = own || (by ? firstUp(by, fastest) : null);
  return best ? { g, now, best, moves: !own } : null;
}
function firstUp(g, fastest) {
  for (const m of g.members) {
    if (m.tag === "direct") return null;
    const sub = S.runtime.groups.find((x) => x.tag === m.tag);  // «Самый быстрый» as a step of the order
    const best = fastest(sub ? sub.members.map((x) => x.tag) : [m.tag]);
    if (best) return best;
  }
  return null;
}
// The banner's first line after «Применить» when a current server is silent: what is wrong, and the fix.
function probeLead(n) {
  return (n.probe || []).map((r) => {
    const a = probeAlert(r);
    if (!a) return null;
    const label = (t) => memberLabel({ section: r.section }, t);
    return h("div", { class: "probe-next" },
      h("span", { class: "grow" }, h("b", {}, r.section + ": "), a.g.type === "selector"
        ? label(a.now) + T(" выбран вручную и не отвечает. Отвечает ") + label(a.best.t) + " (" + a.best.d + T(" мс") + ")."
        : T("сейчас выбран ") + label(a.now) + T(", но он не отвечает. Секция сама перейдёт на ") + label(a.best.t) + T(" при следующей проверке.")),
      // 0.7.1: by priority the router moves by itself; the button only measured again
      a.moves ? null : h("button", { class: "btn small primary", type: "button", ...waitAttr(r.switching), onclick: () => switchNow(n, r, a.g, a.best.t) },
        r.switching ? T("Переключаю…") : T("Переключить на ") + label(a.best.t)),
      h("button", { class: "btn small", type: "button", ...waitAttr(r.switching), onclick: () => probeServers(n) }, T("Проверить снова")));
  });
}
function probeView(n) {
  const LIMIT = 15;
  return h("div", { class: "probe" }, n.probe.map((r) => {
    const now = leafNow(r.section), checking = !r.delays;
    const list = r.tags.map((t) => ({ t, d: checking ? 0 : r.delays[t] || 0 }));
    if (!checking) list.sort((a, b) => (!a.d - !b.d) || a.d - b.d);
    const ok = list.filter((x) => x.d).length, shown = list.slice(0, LIMIT);
    const label = (t) => memberLabel({ section: r.section }, t);
    return h("div", { class: "probe-group" },
      h("div", { class: "probe-head" }, r.section,
        h("span", { class: "muted" }, r.after ? T(" · проверю после перезапуска") : checking ? T(" · проверяю серверы…") : " · " + (ok === 1 ? T("отвечает ") : T("отвечают ")) + ok + T(" из ") + list.length)),
      h("ul", { "aria-busy": checking ? "true" : null }, shown.map((x) => h("li", { class: checking ? "wait" : x.d ? "" : "dead" },
        h("span", { class: "dot " + (checking ? "idle" : x.d ? "ok" : "err"), "aria-hidden": "true" }),
        h("span", { class: "name" }, label(x.t)),
        x.t === now ? h("span", { class: "now" }, T("сейчас")) : null,
        h("span", { class: "ms" }, checking ? "…" : x.d ? x.d + T(" мс") : T("не отвечает"))))),
      list.length > LIMIT ? h("div", { class: "muted small" }, T("и ещё ") + (list.length - LIMIT)) : null,
      r.error ? h("div", { class: "muted small" }, r.error) : null);
  }));
}

// A config that ran before an apply, opened as the draft: its change list is the way back, and
// «Применить» runs it. The draft it replaces can come back while the toast is up.
async function openSnapshot(id, at, apply) {
  let cfg;
  try { cfg = (await api("snapshots/" + encodeURIComponent(id))).config; } catch (e) { toast(plainError(e.message).text, "err"); return; }
  openConfig(cfg, T("Конфигурация, работавшая до ") + fmtTime(at) + T(", открыта как черновик: проверьте изменения и нажмите «Применить»."), apply && undoable());  // 0.8.5: another one's «Применить» came meanwhile: look first
}
// A whole configuration as the draft: a snapshot from the router or a file saved earlier (0.4.6).
function openConfig(cfg, opened, apply) {
  const was = S.cfg, base = S.saved, saved = JSON.parse(base), used = new Set();
  const lost = changes().length;
  cfg.settings = Object.assign({}, cfg.settings);
  if ((S.cfg.settings || {}).language !== undefined) cfg.settings.language = S.cfg.settings.language; else delete cfg.settings.language;
  if ("core" in S.cfg) cfg.core = S.cfg.core; else delete cfg.core;  // switched at once, never part of a draft
  S.cfg = cfg;
  S.cfg.sections.forEach((s) => {
    const j = saved.sections.findIndex((x, k) => x.name === s.name && !used.has(k));
    if (j >= 0) { used.add(j); tagUid(s, "saved:" + j); } else tagUid(s);
  });
  S.notice = null; render();
  if (!dirty()) {
    if (lost) { S.cfg = was; render(); }  // 0.7.1: nothing to open, so nothing to lose the draft to
    toast(T("Эта конфигурация уже работает: менять нечего.")); return;
  }
  if (apply) {  // it ran before: no preflight between the owner and the way back
    // 0.7.1: the edits not applied yet went without a word; they were made on top of what is undone here
    saveAndApply(true, true).then((ok) => { if (lost) toast(ok ? T("Черновик сброшен. Если вернуть его, в нём будет и то, что вы сейчас отменили.") : T("Черновик сброшен."), "",
      { label: T("Вернуть правки"), draft: true, run: () => { if (!ok) return draftBack(was, base); S.cfg = was; retag(base); render(); } }); });
    return;
  }
  showChanges(true);
  toast(opened, "",
    { label: T("Отменить"), draft: true, whole: true, run: () => draftBack(was, base) });
}

// 0.8.5: the draft that was, back from its toast. Its sections are numbered by the saved configuration of then
// (base): one changed meanwhile in another tab, the numbers pointed past the new one and every page broke.
function draftBack(was, base) {
  rebase(was, base);
  render();
}
// Throws the draft away (asked first in the change list), with a way back while the toast is up.
function discard() {
  const n = changes().length, was = S.cfg, base = S.saved;
  S.cfg = JSON.parse(base); tagSections(); showChanges(false);
  if (S.notice && S.notice.preflight) S.notice = null;
  render();
  toast(T("Сброшено: ") + plural(n, "правка", "правки", "правок") + ".", "", { label: T("Вернуть"), draft: true, whole: true, run: () => draftBack(was, base) });
  focusKey("apply");
}

// ------------------------------------------------------------------ what changed since the last save
const SETTING_LABELS = {
  dns_mode: "DNS устройств", dns_devices: "DNS только для устройств", fakeip: "FakeIP", dns_fallback: "При сбое DNS", dns_servers: "DNS-серверы", bootstrap_dns: "Bootstrap DNS", dns_strategy: "Стратегия DNS", dns_detour_section: "DNS через секцию",
  static_hosts: "Статические записи", on_failure: "Если сервер не отвечает", disable_quic: "QUIC", bittorrent_direct: "BitTorrent",
  private_direct: "Локальные адреса", preserve_source_ip: "Сохранять IP устройств", excluded_devices: "Исключённые устройства",
  update_interval: "Обновление списков", lists_via_section: "Скачивать через секцию", latency_test_url: "Адрес проверки задержки", log_level: "Уровень логов",
};
function sectionChange(s) {
  if (!S.saved) return null;
  const saved = JSON.parse(S.saved).sections;
  const i = String(s._uid || "").startsWith("saved:") ? +s._uid.slice(6) : -1;
  if (i < 0) return "new";
  // the colour is bookkeeping (written by «Применить»), not a change the owner made
  const bare = (x) => JSON.stringify(Object.assign({}, x, { color: undefined }));
  return bare(saved[i]) === bare(s) ? null : "changed";
}
// What exactly changed in a section, in a few words: «выключена», «+ сервер Test», «− список Реклама».
const SECTION_FIELDS = { destinations: "свои адреса", ports: "порты", devices: "устройства", all_traffic_devices: "весь трафик устройств",
  urltest: "выбор серверов", fallback: "приоритет серверов", entries: "точки входа", all_traffic: "весь трафик точек входа", rule_sets: "наборы правил", schedule: "расписание", tls_fragment: "обход DPI" };
function sectionDiff(was, now) {
  const out = [], same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  if (was.name !== now.name) out.push(T("название: ") + was.name + " → " + now.name);
  if ((was.enabled !== false) !== (now.enabled !== false)) out.push(now.enabled === false ? T("выключена") : T("включена"));
  if (was.action !== now.action) out.push(T("действие: ") + T(ACTIONS[now.action] || now.action).toLowerCase());
  const byName = (xs) => new Map((xs || []).map((c) => [c.name, c]));
  const a = byName(was.connections), b = byName(now.connections);
  for (const [n, c] of b) if (!a.has(n)) out.push("+ " + T("сервер ") + n);
  for (const n of a.keys()) if (!b.has(n)) out.push("− " + T("сервер ") + n);
  for (const [n, c] of b) if (a.has(n) && !same(a.get(n), c)) out.push(T("сервер ") + n + T(" изменён"));
  if (a.size === b.size && [...a.keys()].join("\n") !== [...b.keys()].join("\n") && [...a.keys()].every((n) => b.has(n))) out.push(T("порядок серверов"));
  const la = new Set(was.lists || []), lb = new Set(now.lists || []);
  for (const l of lb) if (!la.has(l)) out.push("+ " + T("список ") + listTitle(l));
  for (const l of la) if (!lb.has(l)) out.push("− " + T("список ") + listTitle(l));
  const lines = (v) => String(v || "").split("\n").map((x) => x.trim()).filter((x) => x && !x.startsWith("#"));
  if (!same(was.destinations || "", now.destinations || "")) {
    const da = new Set(lines(was.destinations)), db = new Set(lines(now.destinations));
    const add = [...db].filter((x) => !da.has(x)).length, del = [...da].filter((x) => !db.has(x)).length;
    out.push(T("свои адреса") + (add || del ? ": " + [add ? "+" + add : "", del ? "−" + del : ""].filter(Boolean).join(" ") : T(" изменены")));
  }
  const known = new Set(["name", "enabled", "action", "connections", "lists", "destinations", "color"]);  // 0.7.1: the colour is no change of the owner's
  const keys = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((k) => !known.has(k) && k !== "_uid" && !same(was[k], now[k]));
  if (keys.length) out.push(keys.map((k) => T(SECTION_FIELDS[k] || k)).join(", ") + (keys.length === 1 ? T(" — изменено") : T(" — изменены")));
  return out;
}
// 0.7.1: entry points that are gone leave the sections, too. No entry points means «все», so a section that worked
// only through those is switched off: with an empty list it would catch (or block) everybody's traffic.
function keepEntries(sections, entries) {
  const ids = new Set(entries.map((e) => e.id)), off = [];
  sections.forEach((s) => {
    const left = (s.entries || []).filter((x) => ids.has(x));
    if (left.length === (s.entries || []).length) return;
    s.entries = left;
    if (!left.length && s.enabled !== false) { s.enabled = false; off.push(s.name); }
  });
  return off;
}
const offText = (off) => (off.length ? " " + T("Выключено, иначе ловило бы трафик всех точек входа: ") + firstN(off.map(q), 3) + "." : "");
// 0.7.1: a renamed server keeps its place in a section: in its list and in the filters of «Самый быстрый» and
// «По приоритету», which name servers too (with the old name there an excluded server was used again).
// Maps old → new, applied at once; a subscription's own name is in no filter.
function renameServerRefs(s, names, inFilters = names) {
  (s.connections || []).forEach((c) => { if (c.type === "server" && names.has(c.name)) c.name = names.get(c.name); });
  [(s.urltest || {}).filter, ...((s.fallback || {}).groups || [])].forEach((f) => ["include", "exclude", "order"].forEach((k) => {
    if (f && Array.isArray(f[k])) f[k] = f[k].map((x) => (inFilters.has(x) ? inFilters.get(x) : x));
  }));
}
// The names servers renamed in this draft have in the saved configuration (new → saved), for «Вернуть».
const renamedServers = new WeakMap();  // draft → Map
function noteRename(was, now) {
  const m = renamedServers.get(S.cfg) || new Map(), first = m.has(was) ? m.get(was) : was;
  m.delete(was);
  if (now !== first) m.set(now, first);
  renamedServers.set(S.cfg, m);
}
// Each change can be taken back on its own (undo), back to how it is saved.
function changes() {
  if (!dirty()) return [];
  const saved = JSON.parse(S.saved), out = [];
  const cur = S.cfg.sections;
  const refKeys = ["dns_detour_section", "lists_via_section"];
  cur.forEach((s, i) => {
    const kind = sectionChange(s);
    if (kind === "new") out.push({ text: T("Новая секция ") + q(s.name), open: () => editSection(s), key: "sec:" + i, undoLabel: T("Убрать"), undo: () => {
      cur.splice(cur.indexOf(s), 1);
      for (const k of refKeys) if (ST()[k] === s.name) ST()[k] = saved.settings[k] || "";
    } });
    else if (kind) out.push({ text: T("Изменена секция ") + q(s.name), detail: sectionDiff(saved.sections[+s._uid.slice(6)], s), open: () => editSection(s), key: "sec:" + i, undo: () => {
      const was = saved.sections[+s._uid.slice(6)];
      for (const k of refKeys) if (ST()[k] === s.name && s.name !== was.name) ST()[k] = was.name;
      cur[cur.indexOf(s)] = tagUid(clone(was), s._uid);
    } });
  });
  const kept = new Set(cur.map((s) => s._uid));
  // A deleted section can come back until the draft is applied: at its old place, as it was saved.
  saved.sections.forEach((s, i) => { if (!kept.has("saved:" + i)) out.push({ text: T("Удалена секция ") + q(s.name), undo: () => {
    const at = cur.findIndex((x) => String(x._uid).startsWith("saved:") && +x._uid.slice(6) > i);
    cur.splice(at < 0 ? cur.length : at, 0, tagUid(clone(s), "saved:" + i));
    for (const k of refKeys) if (saved.settings[k] === s.name && !ST()[k]) ST()[k] = s.name;
  } }); });
  const order = cur.filter((s) => String(s._uid).startsWith("saved:")).map((s) => +s._uid.slice(6));
  if (order.some((v, i) => i && v < order[i - 1])) out.push({ text: T("Изменён порядок секций"), undo: () => {
    // Saved sections back in their saved order; new ones keep their places.
    const slots = cur.map((s, i) => (String(s._uid).startsWith("saved:") ? i : -1)).filter((i) => i >= 0);
    const sorted = slots.map((i) => cur[i]).sort((a, b) => +a._uid.slice(6) - +b._uid.slice(6));
    slots.forEach((i, k) => { cur[i] = sorted[k]; });
  } });
  if (JSON.stringify(saved.entries) !== JSON.stringify(S.cfg.entries)) {
    // 0.7.1: what changed is said: UniFi's VPN Client knows an entry point by its port
    const a = new Map((saved.entries || []).map((e) => [e.id, e])), b = new Map((S.cfg.entries || []).map((e) => [e.id, e])), called = (e) => e.name || e.id;
    const detail = [...[...b.values()].filter((e) => !a.has(e.id)).map((e) => "+ " + called(e)), ...[...a.values()].filter((e) => !b.has(e.id)).map((e) => "− " + called(e)),
      ...[...b.values()].filter((e) => a.has(e.id) && a.get(e.id).port !== e.port).map((e) => called(e) + ": " + T("порт ") + a.get(e.id).port + " → " + e.port)];
    out.push({ text: T("Точки входа"), detail, go: "entries", undo: () => {
      S.cfg.entries = clone(saved.entries);
      const off = keepEntries(cur, S.cfg.entries);
      if (off.length) toast(offText(off).trim(), "warn");
    } });
  }
  const keys = Object.keys(Object.assign({}, saved.settings, ST())).filter((k) => k !== "language" && JSON.stringify(saved.settings[k]) !== JSON.stringify(ST()[k]));
  const val = (v) => (v === undefined || v === "" ? T("по умолчанию") : v === true ? T("вкл.") : v === false ? T("выкл.") : typeof v === "object" ? null : String(v));
  if (keys.length) out.push({ text: T("Настройки"), detail: keys.map((k) => {
    const a = val(saved.settings[k]), b = val(ST()[k]), label = T(SETTING_LABELS[k] || k);
    return a !== null && b !== null && (a + b).length < 48 ? label + ": " + a + " → " + b : label;
  }), go: "settings", undo: () => {
    keys.forEach((k) => { if (k in saved.settings) ST()[k] = clone(saved.settings[k]); else delete ST()[k]; });
  } });
  const sa = saved.servers || [], sb = S.cfg.servers || [];
  if (JSON.stringify(sa) !== JSON.stringify(sb)) {
    const a = new Map(sa.map((c) => [c.name, c])), b = new Map(sb.map((c) => [c.name, c]));
    const detail = [...[...b.keys()].filter((n) => !a.has(n)).map((n) => "+ " + n), ...[...a.keys()].filter((n) => !b.has(n)).map((n) => "− " + n),
      ...[...b.keys()].filter((n) => a.has(n) && JSON.stringify(a.get(n)) !== JSON.stringify(b.get(n))).map((n) => n + T(" изменён"))];
    out.push({ text: T("Серверы"), detail, go: "servers", undo: () => {
      S.cfg.servers = clone(sa);
      // 0.7.1: a renamed server goes back to its saved name in the sections as well, unless another one took that name.
      const ren = renamedServers.get(S.cfg) || new Map(), back = new Map([...ren].filter(([n, was]) => a.has(was) && b.has(n) && (!b.has(was) || ren.has(was))));
      const nodes = new Map([...back].filter(([, was]) => a.get(was).type !== "subscription"));
      cur.forEach((s) => renameServerRefs(s, back, nodes));
      renamedServers.delete(S.cfg);
      // A section cannot keep a reference to a server that is gone with the undo.
      cur.forEach((s) => { if (s.connections) s.connections = s.connections.filter((c) => c.type !== "server" || a.has(c.name)); });
    } });
  }
  const rest = Object.keys(saved).filter((k) => !["sections", "entries", "settings", "servers"].includes(k) && JSON.stringify(saved[k]) !== JSON.stringify(S.cfg[k]));
  if (rest.length) out.push({ text: rest.join(", ") });
  return out;
}
let changesOpen = false, askDiscard = false;
function showChanges(open) {
  changesOpen = open;
  if (!open) askDiscard = false;
  // The header button, or the bottom bar's one where the header hides it (phone, UniFi frame).
  const btns = [...document.querySelectorAll("[data-focus-key=changes]")];
  const btn = btns.find((b) => b.offsetParent && !b.closest("[inert]")) || null;
  btns.forEach((b) => b.setAttribute("aria-expanded", String(open && b === btn)));
  document.querySelectorAll(".changes-pop").forEach((p) => p.remove());
  if (!open || !btn) return;
  const list = changes();
  const again = () => { render(); if (changes().length) { showChanges(true); } else focusKey("apply"); };
  const row = (c, i) => {
    const what = [h("span", { class: "change-what" }, c.text), c.detail && c.detail.length ? h("span", { class: "change-detail" }, c.detail.join(" · ")) : null];
    const main = c.open || c.go
      ? h("button", { type: "button", class: "grow", onclick: () => { showChanges(false); if (c.go) go(c.go); else { if (S.page !== "sections") go("sections"); c.open(); } } }, what)
      : h("span", { class: "grow" }, what);
    return h("div", { class: "change" }, main, c.undo ? h("button", { type: "button", class: "btn small", "data-focus-key": "undo:" + i,
      "aria-label": (c.undoLabel || T("Вернуть")) + ": " + c.text, onclick: () => { c.undo(); again(); focusKey("undo:" + Math.max(0, i - 1)); } }, c.undoLabel || T("Вернуть")) : null);
  };
  // Discarding everything is asked here first, away from the primary button.
  const foot = askDiscard
    ? h("div", { class: "changes-foot ask", role: "alert" }, h("span", { class: "grow" }, T("Сбросить ") + plural(list.length, "правку", "правки", "правок") + "?"),
        h("button", { class: "btn small danger", type: "button", "data-focus-key": "discard-yes", onclick: discard }, T("Сбросить")),
        h("button", { class: "btn small", type: "button", onclick: () => { askDiscard = false; showChanges(true); focusKey("discard"); } }, T("Отмена")))
    : h("div", { class: "changes-foot" }, h("span", { class: "grow hint" }, T("«Применить» перезапустит службу unikop: соединения прервутся на пару секунд.")),
        h("button", { class: "btn small ghost danger", type: "button", "data-focus-key": "discard", onclick: () => { askDiscard = true; showChanges(true); focusKey("discard-yes"); } }, T("Сбросить все")));
  const pop = h("div", { class: "changes-pop" + (btn.closest("#savebar") ? " up" : ""), id: "changes-pop" },
    h("div", { class: "changes-rows" }, list.map(row)), foot);  // a long list scrolls, the foot stays
  btn.parentNode.append(pop);
}
document.addEventListener("click", (e) => { if (changesOpen && e.target.isConnected && !e.target.closest(".changes")) showChanges(false); });

// ------------------------------------------------------------------ labels
const ACTIONS = { connection: "Через сервер", bypass: "Напрямую", block: "Блокировать" };
const CONN_TYPES = { link: "Ссылка", wireguard: "WireGuard / AmneziaWG", subscription: "Подписка", json: "JSON sing-box" };
// «Russia inside · itdoginfo (podkop)»: the same name exists in more than one source
const listTitle = (id) => {
  const l = S.lists.find((x) => x.id === id);
  if (!l) return id;
  const src = l.source && l.source !== "forkop" && (S.listSources || {})[l.source];
  return src ? l.title + " · " + src.title : l.title;
};
// The connection's format, «VLESS · REALITY · TCP · Vision»: the same rules as unikop/formats.py.
const F_PROTO = { vless: "VLESS", vmess: "VMess", trojan: "Trojan", shadowsocks: "Shadowsocks", ss: "Shadowsocks", hysteria2: "Hysteria2", hy2: "Hysteria2",
  hysteria: "Hysteria", tuic: "TUIC", anytls: "AnyTLS", wireguard: "WireGuard", amneziawg: "AmneziaWG", socks: "SOCKS", socks5: "SOCKS", http: "HTTP",
  ssh: "SSH", shadowtls: "ShadowTLS", naive: "NaiveProxy", tor: "Tor" };
const F_TRANSPORT = { tcp: "TCP", raw: "TCP", ws: "WS", websocket: "WS", grpc: "gRPC", gun: "gRPC", http: "H2", h2: "H2", httpupgrade: "HTTPUpgrade",
  xhttp: "xhttp", splithttp: "xhttp", quic: "QUIC", kcp: "mKCP" };
function streamFormat(proto, security, transport, flow) {
  const t = String(transport || "tcp").trim().toLowerCase();
  return [F_PROTO[proto], { reality: "REALITY", tls: "TLS", xtls: "TLS" }[String(security || "").trim().toLowerCase()] || "",
    F_TRANSPORT[t] || t.toUpperCase().slice(0, 16), /vision/i.test(flow || "") ? "Vision" : ""].filter(Boolean).join(" · ");
}
function b64text(x) { try { x = String(x).trim().replace(/-/g, "+").replace(/_/g, "/"); return atob(x + "=".repeat((4 - x.length % 4) % 4)); } catch (_) { return ""; } }
const ssFormat = (method) => (/^2022-/i.test(method || "") ? "SS2022" : "Shadowsocks");
function linkFormat(link) {
  try {
    link = String(link || "").trim();
    const scheme = link.includes("://") ? link.split("://")[0].toLowerCase() : "";
    if (scheme === "vmess") { const v = JSON.parse(b64text(link.slice(8)) || "{}"); return streamFormat("vmess", v.tls === "none" ? "" : v.tls, v.net); }
    const u = new URL(link.replace(/^[a-z0-9]+:\/\//i, "http://"));
    const q = {}; u.searchParams.forEach((v, k) => { if (!(k.toLowerCase() in q)) q[k.toLowerCase()] = v; });
    if (scheme === "vless" || scheme === "trojan") {
      const sec = q.security || (scheme === "trojan" ? "tls" : "");
      return streamFormat(scheme, sec === "none" ? "" : sec, q.type || q.net, q.flow);
    }
    if (scheme === "ss") {
      const user = decodeURIComponent(u.username || "");
      let method = user.includes(":") ? user.split(":")[0] : b64text(user).split(":")[0];
      if (!method && !link.includes("@")) method = b64text(link.slice(5).split("#")[0]).split(":")[0];
      return ssFormat(method);
    }
    return F_PROTO[scheme] || scheme.toUpperCase().slice(0, 16);
  } catch (_) { return ""; }
}
function wgFormat(conf) {
  conf = String(conf || "");
  if (!/^\s*(S[1-4]|H[1-4]|I[1-5]|Jc|Jmin|Jmax|HeaderProtectionKey)\s*=/im.test(conf)) return "WireGuard";
  const two = /^\s*(S[34]|I[1-5])\s*=/im.test(conf) || /^\s*H[1-4]\s*=\s*\d+\s*-\s*\d+/im.test(conf);
  return two ? "AmneziaWG 2.0" : "AmneziaWG";
}
function outboundFormat(ob) {
  ob = ob || {};
  const t = String(ob.type || "").toLowerCase();
  if (t === "wireguard" || t === "amneziawg") return t === "amneziawg" || ob.amnezia ? "AmneziaWG" : "WireGuard";
  if (t === "shadowsocks") return ssFormat(ob.method);
  if (t === "vless" || t === "vmess" || t === "trojan") {
    const tls = ob.tls || {};
    return streamFormat(t, tls.reality && tls.reality.enabled ? "reality" : tls.enabled ? "tls" : "", (ob.transport || {}).type, ob.flow);
  }
  return F_PROTO[t] || t.toUpperCase().slice(0, 16);
}
// A connection's formats: one for a link, WireGuard or JSON; a subscription's most common ones.
function connFormats(s, c) {
  c = resolveConn(c);
  if (c.type === "missing") return [];
  if (c.type === "link") return [linkFormat(c.link)].filter(Boolean);
  if (c.type === "wireguard") return [wgFormat(c.conf)];
  if (c.type === "json") return [outboundFormat(c.outbound)].filter(Boolean);
  const info = (S.status.subscriptions || {})[subKey(s, c)];
  const f = Object.entries((info && info.formats) || {});
  return f.slice(0, 3).map(([k, n]) => (f.length > 1 ? k + " ×" + n : k)).concat(f.length > 3 ? [T("ещё ") + (f.length - 3)] : []);
}
function linkSummary(link) {
  try {
    const u = new URL(String(link).replace(/^[a-z0-9]+:\/\//i, "http://"));
    if (/^vmess:/i.test(link)) { const v = JSON.parse(b64text(link.slice(8)) || "{}"); return (v.add || "?") + (v.port ? ":" + v.port : ""); }
    return u.hostname + (u.port ? ":" + u.port : "");
  } catch (_) { return T("ссылка"); }
}
function wgSummary(conf) {
  return (String(conf).match(/^\s*Endpoint\s*=\s*(\S+)/im) || [])[1] || "?";
}
// A section's reference to the shared list stands for that server; one that is gone reads as missing.
const sharedServer = (name) => (S.cfg.servers || []).find((x) => x.name === name);
function resolveConn(c) {
  if (!c || c.type !== "server") return c;
  return Object.assign({}, sharedServer(c.name) || { type: "missing", name: c.name }, { shared: true });
}
// The router caches a subscription per section, a shared one once (the same keys as unikop/generator.py).
function subKey(s, c, sectionName) { return c.shared || c.type === "server" ? ":servers/" + c.name : (sectionName || s.name) + "/" + c.name; }
// Sections that use a shared server, by name.
const serverUsers = (name) => S.cfg.sections.filter((s) => (s.connections || []).some((c) => c.type === "server" && c.name === name));
function connSummary(s, c) {
  c = resolveConn(c);
  if (c.type === "missing") return T("нет в «Серверах»");
  if (c.type === "link") return linkSummary(c.link || "");
  if (c.type === "wireguard") return wgSummary(c.conf || "");
  if (c.type === "json") return T("JSON sing-box") + ((c.outbound || {}).server ? " · " + c.outbound.server + (c.outbound.server_port ? ":" + c.outbound.server_port : "") : "");
  const info = (S.status.subscriptions || {})[subKey(s, c)];
  return T("подписка · ") + (info && info.updated ? (plural(info.nodes, "сервер", "сервера", "серверов") + " · " + fmtAgo(info.updated)) : savedSubscription(c) ? T("серверы ещё не загружены") : subPendingText(c));
}
const MODES = { urltest: "Самый быстрый", fallback: "По приоритету", selector: "Вручную" };
function routeSummary(s) {
  // 0.4.8: the bypass that splits TLS says so wherever the section is named: it is slower, and looked for
  if (s.action !== "connection") return T(ACTIONS[s.action]) + (s.action === "bypass" && s.tls_fragment ? " · " + T("обход DPI") : "");
  const names = (s.connections || []).map((c) => c.name);
  if (!names.length) return T("сервер не выбран");
  const mode = s.fallback && s.fallback.enabled ? T(MODES.fallback) : s.urltest && s.urltest.enabled ? T(MODES.urltest) : names.length > 1 ? T(MODES.selector) : "";
  return (names.length <= 2 ? names.join(", ") : names.slice(0, 2).join(", ") + " +" + (names.length - 2)) + (mode ? " · " + mode.toLowerCase() : "");
}
// Where a section sends traffic is an ordinary choice, not a health state: neutral chips told apart by an icon;
// red and amber stay for things that are wrong.
const ACTION_ICON = { connection: "globe", direct: "direct", block: "block" };
const actionChip = (s, text) => h("span", { class: "chip act" }, icon(ACTION_ICON[s.action] || "direct"), longName(text == null ? routeSummary(s) : text));
const hasPorts = (s) => !!String(s.ports || "").trim();
const hasAddresses = (s) => !!((s.lists || []).length || condLines(s.destinations).length || (s.rule_sets || []).length);
// 0.8.5: «Только для устройств» is not one: it narrows the others, and alone makes no rule (generator.py)
const hasConditions = (s) => !!(s.all_traffic || hasAddresses(s) || hasPorts(s) || (s.all_traffic_devices || []).length);
const usesDevices = (s) => (s.devices || []).length || (s.all_traffic_devices || []).length;
function condSummary(s) {
  const parts = [];
  if (s.all_traffic) parts.push(T("весь трафик точек входа"));
  (s.lists || []).forEach((l) => parts.push(listTitle(l)));
  const d = condLines(s.destinations).length; if (d) parts.push(plural(d, "своя запись", "своих записи", "своих записей"));
  if ((s.rule_sets || []).length) parts.push(plural(s.rule_sets.length, "набор правил", "набора правил", "наборов правил"));
  // 0.8.5: ports narrow the addresses, not «Весь трафик»
  if (hasPorts(s) && !s.all_traffic) parts.push(T("порты ") + s.ports);
  if ((s.devices || []).length) parts.push(T("только ") + plural(s.devices.length, "устройство", "устройства", "устройств"));
  if ((s.all_traffic_devices || []).length) parts.push((hasPorts(s) ? T("плюс весь трафик ") : T("весь трафик ")) + plural(s.all_traffic_devices.length, "устройства", "устройств", "устройств"));
  return parts.join(" · ") || T("нет условий");
}
// Which sections above catch this one's lists, domains and rule sets first. Only a section above without
// port, device or entry limits catches all of them; one with "all traffic" catches everything, whatever its ports.
function coverage(s, above) {
  const items = {}, by = {};
  for (const l of s.lists || []) items["l:" + l] = 1;
  for (const d of condLines(s.destinations)) items["d:" + d.toLowerCase()] = 1;
  for (const r of s.rule_sets || []) if (r.url) items["r:" + r.url] = 1;
  for (const j of above) {
    if (j.schedule && JSON.stringify(j.schedule) !== JSON.stringify(s.schedule)) continue;  // 0.7.1: outside its hours it catches nothing
    if (j.enabled === false || (hasPorts(j) && !j.all_traffic) || (j.devices || []).length || (j.entries || []).length) continue;
    if (j.all_traffic) { for (const k in items) by[k] = by[k] || j.name; if (!s.all_traffic_devices || !s.all_traffic_devices.length) return { by, all: j.name }; continue; }
    for (const l of j.lists || []) {
      const meta = S.lists.find((x) => x.id === l);
      for (const id of [l, ...(meta ? meta.parts : [])]) if (items["l:" + id] && !by["l:" + id]) by["l:" + id] = j.name;
    }
    for (const d of condLines(j.destinations)) if (items["d:" + d.toLowerCase()] && !by["d:" + d.toLowerCase()]) by["d:" + d.toLowerCase()] = j.name;
    for (const r of j.rule_sets || []) if (items["r:" + r.url] && !by["r:" + r.url]) by["r:" + r.url] = j.name;
  }
  const keys = Object.keys(items);
  const full = keys.length && !s.all_traffic && !usesDevices(s) && keys.every((k) => by[k]);
  return { by, all: full ? by[keys[0]] : null };
}
// Six hours of one-minute delays in 160 px: grouped into 48 slots, the band is each slot's range and
// the line its median, so a jittery server reads as a band, not as noise. Red marks: no answer.
function sparkline(points) {
  const ns = "http://www.w3.org/2000/svg", W = 160, H = 28, N = 48;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "spark"); svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  if (!points || points.length < 2) return svg;
  const t0 = points[0][0], t1 = points[points.length - 1][0] || t0 + 1;
  const vals = points.map((p) => p[2]).filter((v) => v);
  const max = Math.max(50, ...vals) * 1.15;
  const slots = Array.from({ length: N }, () => ({ v: [], miss: false }));
  for (const [t, , v] of points) {
    const sl = slots[Math.min(N - 1, Math.floor(((t - t0) / Math.max(1, t1 - t0)) * N))];
    if (v) sl.v.push(v); else sl.miss = true;
  }
  const x = (i) => ((i + 0.5) / N) * W, y = (v) => H - 2 - (v / max) * (H - 4);
  let line = "", top = [], bottom = [], gaps = "", pen = false, misses = 0;
  const flush = () => {
    if (top.length > 1) { const b = document.createElementNS(ns, "path"); b.setAttribute("class", "band"); b.setAttribute("d", "M" + top.join("L") + "L" + bottom.reverse().join("L") + "Z"); svg.append(b); }
    top = []; bottom = [];
  };
  slots.forEach((sl, i) => {
    if (sl.miss) { gaps += "M" + x(i).toFixed(1) + " 1V" + (H - 1); misses++; }
    if (!sl.v.length) { pen = false; flush(); return; }
    const sorted = sl.v.slice().sort((p, q) => p - q), med = sorted[Math.floor(sorted.length / 2)];
    line += (pen ? "L" : "M") + x(i).toFixed(1) + " " + y(med).toFixed(1); pen = true;
    top.push(x(i).toFixed(1) + " " + y(sorted[sorted.length - 1]).toFixed(1)); bottom.push(x(i).toFixed(1) + " " + y(sorted[0]).toFixed(1));
  });
  flush();
  const a = document.createElementNS(ns, "path"); a.setAttribute("d", line); svg.append(a);
  if (gaps) { const g = document.createElementNS(ns, "path"); g.setAttribute("class", "gap"); g.setAttribute("d", gaps); svg.append(g); }
  const title = document.createElementNS(ns, "title");
  title.textContent = vals.length ? T("мин ") + Math.min(...vals) + T(" мс, макс ") + Math.max(...vals) + T(" мс за 6 ч") : T("нет данных");
  svg.dataset.miss = misses;
  svg.append(title);
  return svg;
}
const locale = () => (LANG === "en" ? "en-GB" : "ru-RU");
// Formatters are built once per language and kept: a new Intl object per call was a third of the time
// the Traffic page spent repainting its table every 3 s. (Same output as toLocale*String with these options.)
const INTL = new Map();
const intl = (Kind, key, opts) => {
  const k = LANG + ":" + key;
  let f = INTL.get(k);
  if (!f) INTL.set(k, f = new Kind(locale(), opts));
  return f;
};
const DM = { day: "2-digit", month: "2-digit" }, HM = { hour: "2-digit", minute: "2-digit" };
const fmtDate = (d, key, opts) => intl(Intl.DateTimeFormat, key, opts).format(d);
const fmtTime = (ts) => fmtDate(new Date(ts * 1000), "dm hm", { ...DM, ...HM });
const fmtClock = (ts) => fmtDate(new Date(ts * 1000), "hm", HM);
// Numbers with d decimals in the reader's own format: «1,5 МБ» in Russian, «1.5 MB» in English.
const fmtNum = (v, d) => intl(Intl.NumberFormat, "n" + d, { minimumFractionDigits: d, maximumFractionDigits: d }).format(v);
const fmtDec = (v) => fmtNum(v, 1);
const fmtBytes = (b) => { b = +b || 0; const u = [T("Б"), T("КБ"), T("МБ"), T("ГБ"), T("ТБ")]; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return (i ? fmtDec(b) : Math.round(b)) + "\u00a0" + u[i]; };
const fmtAgo = (ts) => { if (!ts) return T("никогда"); const s = Math.max(0, nowSec() - ts); if (s < 90) return T("только что"); if (s < 5400) return Math.round(s / 60) + T(" мин назад"); if (s < 129600) return Math.round(s / 3600) + T(" ч назад"); return Math.round(s / 86400) + T(" д назад"); };
const entryName = (inb) => { const id = String(inb || "").replace(/^.*\bin-/, ""); const e = S.cfg.entries.find((x) => x.id === id); return e ? (e.name || e.id) : inb; };
// sing-box tags back into the panel's words: "fo:ut:Секция" → the section, "Секция/NL" → NL.
// Tags come from the running service: they are read against the config that runs, not the draft, so a
// section renamed in the draft (not applied yet) does not turn its history into «секции больше нет».
let runningNames = { key: null, names: [] };
function runningSectionNames() {
  const key = S.applied || S.saved || "";
  if (runningNames.key !== key) {
    let names = [];
    try { names = (JSON.parse(key).sections || []).map((x) => x.name); } catch (_) { names = S.cfg.sections.map((x) => x.name); }
    runningNames = { key, names: names.sort((a, b) => b.length - a.length) };
  }
  return runningNames.names;
}
// 0.7.1: the draft's section behind a running name: the one that was saved under it, renamed since or not;
// a new one only when it took the name.
function sectionByRunning(name) {
  const at = name ? savedPlaces().get(name) : 0, uid = (s) => String(s._uid || "");
  return (at && S.cfg.sections.find((s) => uid(s) === "saved:" + (at - 1)))
    || S.cfg.sections.find((s) => s.name === name && !(at && uid(s).startsWith("saved:"))) || null;
}
function tagSection(tag) {
  const t = String(tag || "").replace(/^fo:/, "").replace(/^(ut|fb|s):/, "");
  return runningSectionNames().find((n) => t === n || t.startsWith(n + "/")) || null;
}
// 0.8.5: «Самый быстрый» of one group of «По приоритету»: "ut:<section>/<group>"
const groupName = (tag) => (/^ut:[^/]*\/([^]+)$/.exec(String(tag || "")) || [])[1] || "";
function tagLabel(tag) {
  if (tag === "direct") return T("Напрямую");
  if (tag === "block") return T("Блокировать");
  const sec = tagSection(tag), t = String(tag || "").replace(/^fo:/, "");
  if (sec && t.startsWith(sec + "/")) return t.slice(sec.length + 1);
  if (/^ut:/.test(t)) return T(MODES.urltest) + (groupName(t) ? " (" + groupName(t) + ")" : "");
  if (/^fb:/.test(t)) return T(MODES.fallback);
  // A server of a section that is gone (renamed or deleted since): its own name, said as such.
  if (!sec && /^[^/]+\/./.test(t)) return t.slice(t.indexOf("/") + 1) + T(" (секции больше нет)");
  return sec || t;
}
// 0.8.5: a WireGuard server two sections share bears the other one's name: cut by this one's length it read «а/Дом»
const memberLabel = (g, t) => (t.startsWith(g.section + "/") ? t.slice(g.section.length + 1) : tagLabel(t));

// What the core service is doing and what to do about it: one wording for the header and the overview.
// The chosen core's file is missing: the service may still run on the old process, but the next
// restart or «Применить» fails. Said wherever the service state is, not only on the core's card.
const coreMissing = () => { const c = S.core && (S.core.available || []).find((x) => x.name === S.core.current); return c && !c.installed ? c : null; };
const CORE_MB = { extended: 35 };
// 0.7.1: over a slow line the download outlives the request: nginx gives up after 120 s with a 504, which
// read as a dead panel service and advised the restart that kills the download. The router is asked how it
// goes instead, until it says the work is over.
const CORE_POLL_MS = 5000, CORE_WAIT_MS = 45 * 60000;
async function postCore(name) {
  try { return await api("core", { method: "POST", body: { name } }); }
  catch (e) {
    if (e.status && !(e.status >= 502 && e.status <= 504)) throw e;
    let c;
    try { c = (await api("state")).core; } catch (_) { throw e; }  // the panel service is really gone, or the network
    S.coreBusy = true;
    const mine = S.notice = { kind: "", title: T("Ядро ещё скачивается"), lines: [T("Связь медленная, загрузка идёт на роутере. Подождите и ничего не перезапускайте: перезапуск её оборвёт.")] };
    if (c.busy) render();
    try {
      for (const until = Date.now() + CORE_WAIT_MS; c.busy && Date.now() < until;) {
        await new Promise((r) => setTimeout(r, CORE_POLL_MS));
        try { c = (await api("state")).core; } catch (_) { /* asked again */ }
      }
      if (c.failed) throw new Error(c.failed);
      if (!c.busy && c.current === name && (c.available || []).some((x) => x.name === name && x.installed)) return { warnings: [] };
      throw new Error(T("Ядро не установилось. Попробуйте ещё раз или по SSH: unikop core ensure"));
    } finally { S.coreBusy = false; if (S.notice === mine) S.notice = null; }
  }
}
async function installCore(btn) {
  const c = coreMissing();
  if (!c) return;
  if (btn) hold(btn, T("Устанавливаю…"));
  try {
    const r = await postCore(c.name);
    (r.warnings || []).forEach((w) => toast(w, "warn"));
    // The router applies what is saved; a draft stays a draft.
    await loadKeeping();
    await loadRuntime();
    if (S.notice && S.notice.core) S.notice = null;
    toast(T("Ядро установлено"), "ok");
  } catch (e) { toast(plainError(e.message).text, "err"); }
  render();
}
const installCoreButton = (cls) => h("button", { class: "btn small " + (cls || ""), type: "button", "data-focus-key": "core-install", ...waitAttr(S.coreBusy), onclick: (e) => installCore(e.currentTarget) },
  T("Установить ядро") + T(" (~%s МБ)").replace("%s", CORE_MB[(coreMissing() || {}).name] || 12));
function serviceInfo() {
  const st = S.status || {}, u = st.unit || {};
  if (S.offline) return { dot: "err", label: S.offline.status === 401 ? T("Сессия UniFi истекла") : S.offline.status ? T("Панель на роутере не отвечает") : T("Нет связи с роутером"), offline: true,
    detail: S.offline.status ? httpMessage(S.offline.status) : T("Проверьте сеть. Панель сама проверяет связь каждые 10 секунд.") };
  switch (st.service) {
    case "active": return coreMissing()
      ? { dot: "warn", label: T("Работает, но ядро не установлено"), detail: T("Служба работает на уже запущенном процессе; следующий «Применить» или перезапуск не удастся."), install: true }
      : { dot: "ok", label: T("Работает") };
    case "activating": case "reloading": return { dot: "warn", label: T("Запускается…") };
    case "deactivating": return { dot: "warn", label: T("Останавливается…") };
    case "failed": {
      const why = { "exit-code": T("Служба завершилась с ошибкой") + (u.exit && u.exit !== "0" ? T(" (код ") + u.exit + ")" : ""),
        signal: T("Служба остановлена сигналом"), "core-dump": T("Служба аварийно завершилась"), timeout: T("Служба не запустилась вовремя"),
        "start-limit-hit": T("слишком много перезапусков подряд") }[u.result] || u.result || "";
      // 0.4.8: the reason is on «Логи», a tap away; SSH only as the other way
      return { dot: "err", label: T("Служба упала"), detail: (why ? why + ". " : "") + T("Пока служба не работает, секции не применяются: устройства из правила UniFi идут напрямую, а при включённом Kill Switch остаются без интернета. Причина — в логах."), logs: true, apply: true };
    }
    case "inactive":
      if (st.stopped_by_user) return { dot: "warn", label: T("Остановлена из панели"), start: true };
      return st.applied_at
        ? { dot: "err", label: T("Служба остановлена"), detail: T("«Применить» запустит её снова, или по SSH:"), cmd: "systemctl start unikop", apply: true }
        : { dot: "idle", label: T("Служба ещё не запускалась"), detail: T("Создайте секции и нажмите «Применить».") };  // 0.4.6: the usual first state, not an error
    default: return { dot: "err", label: T("Состояние службы неизвестно"), detail: T("systemctl не ответил. Проверьте по SSH:"), cmd: "systemctl status unikop" };
  }
}

// ------------------------------------------------------------------ chrome
const PAGES = [
  ["overview", "Обзор"], ["monitor", "Трафик", () => (S.connlog && !S.connlog.error ? errorTotal(problems()) : 0), () => (problems().some((x) => x.sev === "high") ? "bad" : "warn")],
  "-", ["sections", "Секции", () => S.cfg.sections.length], ["servers", "Серверы", () => (S.cfg.servers || []).length], ["entries", "Точки входа", () => S.cfg.entries.length],
  // 0.4.6: the guide beside the entry points it connects, not among the tools
  ["setup", "Подключение к UniFi"], ["settings", "Настройки"],
  "-", ["logs", "Логи"], ["debug", "Отладка"],
];
const pageTitle = () => T((PAGES.find((p) => p[0] === S.page) || [, ""])[1]);

// On a phone the menu is a tab bar at the bottom, under the thumb: the four pages of daily use and
// «Ещё», which opens the rest above it. The bar stays put while the page scrolls.
// Arrow keys inside a role=menu / role=tablist: the expected keyboard model for both.
function menuArrows(e) {
  const items = [...e.currentTarget.querySelectorAll('[role="menuitem"],[role="tab"]')].filter((el) => !el.disabled);
  const i = items.indexOf(document.activeElement);
  const fwd = e.key === "ArrowDown" || e.key === "ArrowRight", back = e.key === "ArrowUp" || e.key === "ArrowLeft";
  let n = -1;
  if (fwd) n = (i + 1) % items.length; else if (back) n = (i - 1 + items.length) % items.length;
  else if (e.key === "Home") n = 0; else if (e.key === "End") n = items.length - 1;
  if (n < 0 || !items.length) return;
  e.preventDefault(); items[n].focus();
  if (items[n].getAttribute("role") === "tab") items[n].click();
}
// 0.4.6: as many pages on the strip as fit; «Ещё» takes the rest in this order, the tools first.
// The phone's tab bar has room for four and «Ещё»: the pages that are never moved out first.
const NAV_OUT_ORDER = ["debug", "logs", "setup", "entries", "settings", "servers", "sections"];
const TAB_MAIN = ["overview", "monitor", "sections", "servers"];
const phoneBar = () => matchMedia("(max-width:600px)").matches && !document.body.classList.contains("embed");
let navMoreOpen = false, navOut = [], navFitKey = "";
function renderNav() {
  const more = PAGES.filter((p) => p !== "-" && navOut.includes(p[0]));
  const inMore = more.find((p) => p[0] === S.page);
  // Links, so a page opens in a new tab too; a plain click stays in the panel.
  const follow = (page) => (e) => { if (e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return; e.preventDefault(); navMoreOpen = false; go(page); };
  fill($("nav"), ...PAGES.map((p) => p === "-" ? h("hr") :
    h("a", { href: "#" + p[0], "aria-current": S.page === p[0] ? "page" : null, "data-page": p[0], "data-focus-key": "nav:" + p[0], class: "nav-i " + (navOut.includes(p[0]) ? "tab-more" : "tab-main"), onclick: follow(p[0]) },
      icon(NAV_ICON[p[0]]), h("span", { class: "nav-l" }, T(p[1])), p[2] ? navCount(p) : null)),
    // 0.5.6: the menu items keep the keyboard's place through a re-render; aria-controls only names a menu that is there
    h("button", { class: "nav-i nav-more-btn", type: "button", "aria-expanded": String(navMoreOpen), "aria-controls": navMoreOpen ? "nav-more" : null, "aria-current": inMore ? "page" : null, "data-focus-key": "nav-more",
      onclick: () => { navMoreOpen = !navMoreOpen; renderNav(); if (navMoreOpen) { const f = document.querySelector("#nav-more .nav-i"); if (f) f.focus(); } } },
      icon("more"), h("span", { class: "nav-l" }, T("Ещё"))),
    navMoreOpen ? h("div", { class: "nav-more", id: "nav-more", role: "menu", onkeydown: menuArrows }, more.map((p) =>
      h("a", { role: "menuitem", tabindex: "-1", class: "nav-i", href: "#" + p[0], "aria-current": S.page === p[0] ? "page" : null, "data-focus-key": "navm:" + p[0], onclick: follow(p[0]) },
        icon(NAV_ICON[p[0]]), h("span", {}, T(p[1]))))) : null);
  const cur = $("nav").querySelector("[aria-current]");
  if (cur && document.querySelector(".side").scrollWidth > document.querySelector(".side").clientWidth) cur.scrollIntoView({ block: "nearest", inline: "nearest" });
  navFit(); navEdge();
}
// A count beside a menu item; «Трафик» counts the problems of the last 15 minutes (the summary's unit) and hides at zero.
function navCount(p) {
  const n = p[2]();
  // the colour of the worst one: red only for what repeats or hits several sites, as on «Обзоре»
  const cls = typeof p[3] === "function" ? (n ? p[3]() : "") : p[3];
  return h("span", { class: "count" + (cls ? " " + cls : ""), hidden: p[3] && !n, title: p[3] ? T("Ошибки за 15 минут") : null, "aria-label": p[3] && n ? T("ошибок за 15 минут: ") + n : null }, n || (p[3] ? "" : n));
}
// On a phone the menu is a scrolling strip: fade its right edge while more items wait there.
// Strips of tabs that scroll sideways on a phone fade at the edge while more waits there.
// 0.4.6: tables that scroll sideways too, and a strip follows the keyboard focus (it stayed off-screen).
const STRIPS = ".settings-toc, .log-tools .seg, .table-wrap";
// 0.4.6: all sizes read first, then the classes set, once per frame: called in the middle of render() it
// forced a layout there that the rest of render() threw away (a third of a render on «Трафике»).
// 0.5.6: render() measures at its very end instead (now): a strip it built lacked its fade for a frame.
let stripFrame = 0;
function stripEdges(now) {
  const measure = () => {
    const els = [...document.querySelectorAll(STRIPS)];
    const more = els.map((el) => el.scrollWidth - el.scrollLeft - el.clientWidth > 4);
    els.forEach((el, i) => el.classList.toggle("more", more[i]));
  };
  if (now) { cancelAnimationFrame(stripFrame); stripFrame = 0; measure(); return; }
  if (stripFrame) return;
  stripFrame = requestAnimationFrame(() => { stripFrame = 0; measure(); });
}
document.addEventListener("scroll", (e) => { if (e.target.matches && e.target.matches(STRIPS)) stripEdges(); }, true);
addEventListener("resize", () => stripEdges());
document.addEventListener("focusin", (e) => {
  const strip = e.target.closest && e.target.closest(STRIPS);
  if (strip && strip.scrollWidth > strip.clientWidth) e.target.scrollIntoView({ inline: "nearest", block: "nearest" });
});
// The full strip first; if it would scroll sideways, pages go to «Ещё» one by one (NAV_OUT_ORDER) until
// it fits. Measured again only when the strip's width or its labels changed, not on every render;
// counts are left room for instead of measured, so a page does not come and go with an error count.
const NAV_COUNT_ROOM = 32;
function navFit() {
  if (!S.cfg) return;  // nothing drawn yet: the first render() measures
  const b = document.body, side = document.querySelector(".side"), nav = $("nav");
  const items = [...nav.querySelectorAll(":scope > a.nav-i")];
  let out;
  if (phoneBar()) {
    out = PAGES.filter((p) => p !== "-" && !TAB_MAIN.includes(p[0])).map((p) => p[0]);
    navFitKey = "";
  } else if (getComputedStyle(side).display !== "flex") {
    out = [];  // the menu down the side on a wide screen: everything is there
    navFitKey = "";
  } else {
    const key = () => side.clientWidth + "|" + LANG + "|" + items.map((a) => a.dataset.page).join();
    if (key() === navFitKey) return;
    const set = (n) => {
      const o = NAV_OUT_ORDER.slice(0, n);
      b.classList.toggle("nav-tight", n > 0);
      items.forEach((a) => a.classList.toggle("tab-more", o.includes(a.dataset.page)));
      return o;
    };
    const fits = () => {
      if (side.scrollWidth > side.clientWidth + 1) return false;
      const end = side.getBoundingClientRect().right - parseFloat(getComputedStyle(side).paddingRight);
      const last = Math.max(0, ...[...nav.children].filter((e) => e.id !== "nav-more" && e.getClientRects().length).map((e) => e.getBoundingClientRect().right));
      return last + NAV_COUNT_ROOM <= end + 1;
    };
    out = set(0);
    // «Логи» and «Отладка» leave together: «Ещё» for a single page is no shorter than the page itself
    for (let n = 2; !fits() && n <= NAV_OUT_ORDER.length; n++) out = set(n);
    navFitKey = key();
  }
  b.classList.toggle("nav-tight", !phoneBar() && out.length > 0);
  if (out.join() !== navOut.join()) {
    navOut = out;
    // The menu is rebuilt: the focus inside it stays on the same page, or goes to «Ещё»
    const at = navMoreOpen && document.activeElement && document.activeElement.closest("#nav-more") ? document.activeElement.getAttribute("href") : null;
    if (!navOut.length) navMoreOpen = false;
    renderNav();
    if (at) { const el = document.querySelector('#nav-more [href="' + at + '"]') || document.querySelector(".nav-more-btn"); if (el) el.focus(); }
  }
}
// The header beside the strip (UniFi frame above 900 px) changes width from page to page: measured after it
if (window.ResizeObserver) new ResizeObserver(() => navFit()).observe(document.querySelector(".side"));
function navEdge() {
  const side = document.querySelector(".side");
  side.classList.toggle("more", side.scrollWidth - side.scrollLeft - side.clientWidth > 4);
}
document.querySelector(".side").addEventListener("scroll", navEdge, { passive: true });
document.addEventListener("click", (e) => { if (navMoreOpen && !e.target.closest(".nav-more,.nav-more-btn")) { navMoreOpen = false; renderNav(); } });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && navMoreOpen) { navMoreOpen = false; renderNav(); const b = document.querySelector(".nav-more-btn"); if (b) b.focus(); } });
window.addEventListener("resize", () => { navFit(); navEdge(); });
// The labels' font arrives after the first measure: wider text, measured again.
if (document.fonts) document.fonts.ready.then(() => { navFitKey = ""; navFit(); });

// One verb for the one action. The draft's count opens its list; discarding lives in that list.
const MAC = /Mac|iPhone|iPad/.test(navigator.platform || "");
const kbd = (keys) => h("kbd", { class: "hide-sm", "aria-hidden": "true" }, keys);
// Without the core file an apply cannot start: the button says what it will do first.
const applyButton = (cls, label, quiet) => coreMissing() && !S.busy
  ? h("button", { class: "btn " + (quiet ? "" : "primary ") + cls, type: "button", "data-focus-key": "apply",
    title: T("Файл ядра не установлен: сначала он скачается, затем правки применятся"),
    onclick: async (e) => { await installCore(e.currentTarget); if (!coreMissing()) saveAndApply(); } }, T("Установить ядро и применить"))
  : h("button", { class: "btn " + (quiet ? "" : "primary ") + cls, type: "button", onclick: () => saveAndApply(), ...waitAttr(S.busy), "data-focus-key": "apply",
  title: T("Применить: служба unikop перезапустится"), "aria-keyshortcuts": "Control+S" },
  S.busy ? T("Применяю…") : label || T("Применить"), S.busy ? null : kbd(MAC ? "⌘S" : "Ctrl+S"));
const changesButton = (cls, n) => h("span", { class: "changes " + cls }, h("button", { class: "btn draft-btn", type: "button", "data-focus-key": "changes", "aria-expanded": "false", "aria-controls": "changes-pop",
  onclick: () => showChanges(!changesOpen) }, h("span", { class: "dot warn", "aria-hidden": "true" }), T("Черновик: ") + plural(n, "изменение", "изменения", "изменений"), caretIcon(changesOpen)));
// 0.4.6: a text field changes the draft as it is typed into, but the page redraws only on its «change»
// (focus leaving it): until then «Применить» did not appear. Now it does with the first letter.
let topFrame = 0, topShown = 0;
document.addEventListener("input", (e) => {
  if (!S.cfg || topFrame || !e.target.closest || !e.target.closest("#content")) return;
  topFrame = requestAnimationFrame(() => {
    topFrame = 0;
    if (changes().length === topShown) return;
    renderTop();
    const bar = $("savebar"), a = document.activeElement;
    if (bar.hidden || !a || !a.closest("#content")) return;
    const over = a.getBoundingClientRect().bottom + 8 - bar.getBoundingClientRect().top;
    if (over > 0) scrollBy(0, over);  // the bar that just appeared is over the field being typed into
  });
});
// 0.5.9: «Работает» in green stood over «Работает · 2 проблемы» of «Обзор»: the same count, a way to it.
function topState() {
  const si = serviceInfo(), n = si.dot === "ok" ? issueCount() : 0;
  return { dot: n ? "warn" : si.dot, label: si.label, n };
}
let topKey = "", topRest = "";
const topSig = (t) => [t.dot, t.label, t.n].join("|");
const topRestSig = () => [S.page, !!S.status.config_changed, !!S.status.applied_at].join("|");
const topStateNode = (si) => {
  const dot = h("span", { class: "dot " + si.dot, "aria-hidden": "true" });
  return si.n ? h("button", { class: "state link-btn", type: "button", "data-focus-key": "top-state", onclick: () => go("overview") }, dot,
      h("span", {}, h("span", { class: "hide-sm" }, si.label + " · "), plural(si.n, "проблема", "проблемы", "проблем")))
    : h("span", { class: "state" }, dot, si.label);
};
// The header alone, when what it says changed: only the state in it, the draft's list stays open as it is.
function refreshTop() {
  if (go.settling || !S.cfg || !S.status || !render.page) return;  // the page that is coming draws its own
  const si = topState(), same = topRest === topRestSig();
  if (same && topKey === topSig(si)) return;
  const node = $("top-actions").querySelector(".state"), had = document.activeElement === node;
  if (same && (node || S.page === "overview") && !document.body.classList.contains("embed")) {
    topKey = topSig(si);
    if (node) { const next = topStateNode(si); node.replaceWith(next); if (had) focusEl(next.matches("button") ? next : $("title")); }
    return;
  }
  if (changesOpen) { renderOwed = true; return; }
  const a = document.activeElement, key = a && a.closest("#top-actions,#savebar") && a.dataset.focusKey;
  renderTop();
  if (key) focusKey(key);
}
// The menu's count of failures, in place.
function refreshNav() {
  const nc = document.querySelector('.nav [data-page="monitor"] .count');
  if (nc) nc.replaceWith(navCount(PAGES.find((x) => x[0] === "monitor")));
}
function renderTop() {
  const si = topState();
  topKey = topSig(si); topRest = topRestSig();
  // «Обзор» opens with the service card, which says the same and more: the header does not repeat it.
  const kids = S.page === "overview" ? [] : [topStateNode(si)];
  const n = topShown = changes().length;
  if (n) {
    kids.push(changesButton("on-bar", n), applyButton("on-bar"));
  } else if (S.status && !S.cfgError && (S.status.config_changed || !S.status.applied_at) && S.cfg.sections.length) {
    // Saved on the router but not running: offered, but on a page that only shows traffic it does not
    // outshine the content.
    kids.push(applyButton("", S.page === "monitor" ? T("Применить сохранённое") : null, S.page === "monitor"));
  }
  // 0.4.6: inside UniFi below 900 px the header is a row of its own: holding only «● Работает», it is
  // left out (the menu above and the page say the rest); a problem or a button brings it back.
  // 0.4.8: the screenshot button does not count, unless the mode is on (then it says so).
  const quiet = si.dot === "ok" && kids.length <= 1 && !n && !shot.on;
  kids.push(shotButton());  // 0.4.8: hide addresses, sites and devices for a screenshot
  fill($("top-actions"), ...kids);
  document.body.classList.toggle("top-quiet", quiet);
  // The same actions at the bottom, where the header scrolled away (UniFi frame, phone).
  const bar = $("savebar");
  bar.hidden = !n;
  document.body.classList.toggle("has-savebar", !!n);
  if (n) fill(bar, changesButton("", n), applyButton(""));
  // Toasts stand above the bar instead of covering it.
  document.documentElement.style.setProperty("--savebar-h", n ? bar.offsetHeight + "px" : "0px");
  if (changesOpen && n) showChanges(true); else { changesOpen = false; askDiscard = false; }
  // The sticky header's height, for tables whose heading sticks under it.
  const top = $("title").parentElement;
  document.documentElement.style.setProperty("--top-h", getComputedStyle(top).position === "sticky" ? top.offsetHeight + "px" : "0px");
  $("title").textContent = pageTitle();
  document.title = "unikop · " + pageTitle();
}

function noticeBanner() {
  const n = S.notice;
  if (!n || (S.offline && n.kind === "ok")) return null;  // not «служба работает» over a router that does not answer
  // 0.8.5: an answer that takes the notice away takes its button too: the focus goes to the page's heading. blur():
  // render() would give it to whatever control stands in that place now
  const leave = (run) => (e) => { e.currentTarget.blur(); S.notice = null; run(); focusTitle(); };
  const close = h("button", { class: "btn small ghost icon-only", type: "button", "aria-label": T("Скрыть сообщение"), onclick: leave(render) }, icon("close"));
  const sec = n.section && S.cfg.sections.find((s) => s.name === n.section);
  const open = (s, step, err) => () => { if (S.page !== "sections") go("sections"); editSection(s, null, undefined, step, { err }); };
  const btn = (label, onclick, cls) => h("button", { class: "btn small" + (cls ? " " + cls : ""), type: "button", onclick }, label);
  const back = n.snapshot && !S.busy && undoable();
  let body = [];
  if (n.mini) {
    // 0.5.9: read once on the page it came to; on the next pages one line, and what needs an action
    return h("div", { class: "banner mini " + n.kind, role: "status", tabindex: "-1", "data-focus-key": "notice" },
      h("div", { class: "grow" }, h("div", { class: "title" }, n.title), n.probe ? probeLead(n) : null),
      h("div", { class: "banner-acts" }, h("button", { class: "btn link-btn", type: "button", "data-focus-key": "notice-more", onclick: () => { n.mini = false; render(); focusKey("notice"); } }, T("Подробнее")), close));
  }
  if (n.draft) {
    body = [h("div", {}, T("Правки из прошлого раза не применены: ") + plural(n.draft.count, "изменение", "изменения", "изменений") + T(". Они хранятся только в этом браузере.")),
      h("div", { class: "toolbar" }, btn(T("Восстановить"), leave(() => restoreDraft(n.draft.data)), "primary"),
        btn(T("Удалить черновик"), leave(() => { dropDraft(); render(); })))];
  } else if (n.pending) {
    body = [h("div", {}, T("На роутере сохранена конфигурация, которая не запущена: правка по SSH или неудачное применение. Работает прежняя.")),
      h("div", { class: "toolbar" }, btn(T("Применить"), () => { S.notice = null; saveAndApply(); }, "primary"),
        btn(T("Вернуть работающую, правки — в черновик"), async () => {
          try { await runningBack(); S.notice = null; } catch (e) { toast(plainError(e.message).text, "err"); }
          render(); focusKey("changes");
        }))];
  } else if (n.core) {
    body = [h("div", {}, T("Без файла ядра служба не перезапустится. Установите его — правки останутся в черновике, затем нажмите «Применить».")),
      h("div", { class: "toolbar" }, installCoreButton("primary"), btn(T("Отмена"), leave(render)))];
  } else if (n.preflight) {
    // These came with this draft: going back to fix them is the first choice.
    body = [h("ul", { class: "pre" }, n.preflight.map((p) => h("li", {}, h("b", {}, p.section.name), ": ", p.text, " ",
        p.fix ? btn(p.fix.label, leave(() => { p.fix.run(); render(); })) : btn(T("Открыть"), open(p.section, p.tab))))),
      h("div", { class: "toolbar" }, btn(T("Вернуться к правке"), () => { S.notice = null; render(); focusKey("changes"); }, "primary"), btn(T("Применить"), () => saveAndApply(true)))];
  } else {
    // The worst thing first: a silent current server, then the summary, the servers, the notes.
    body = [n.probe ? probeLead(n) : null,
      (n.lines || []).map((l) => h("div", { class: n.kind === "ok" ? "muted" : null }, l)),
      n.probe ? probeView(n) : null,
      n.warnings && n.warnings.length ? h("div", { class: n.kind === "ok" ? "attn" : null },
        n.kind === "ok" ? h("div", { class: "attn-h" }, T("Обратите внимание")) : null,
        h("ul", { class: "notes" }, n.warnings.map((w) => {
          // a note that names one of the servers gets the way to it
          const srv = (S.cfg.servers || []).find((c) => w.includes("«" + c.name + "»"));
          return h("li", {}, n.kind === "err" ? errorText(w) : noteView(w),
            srv ? [" ", h("button", { class: "btn link-btn", type: "button", onclick: () => { if (S.page !== "servers") go("servers"); editSharedServer(srv, render); } }, T("Открыть сервер"))] : null);
        }))) : null,
      n.applyErr ? h("div", { class: "hint" }, T("Почему не запустилось — в журнале:"), " ", cmd("journalctl -u unikop -n 50")) : null,
      sec || n.applyErr || n.reload || back ? h("div", { class: "toolbar" },
        back ? undoButton(n.snapshot, n.snapshotAt) : null,
        sec ? btn(T("Открыть секцию ") + q(sec.name), open(sec, undefined, n.kind === "err" && n.secWas === JSON.stringify(sec) ? n.warnings[0] : null)) : null,
        n.reload ? btn(T("Обновить состояние"), reloadState, "primary") : null,
        n.applyErr ? btn(T("Применить"), () => saveAndApply(true)) : null) : null];
  }
  // An apply that worked reads as success: a silent server or a caveat is one amber block inside it,
  // not the colour of the whole result.
  const kind = n.kind;
  return h("div", { class: "banner " + kind, role: kind === "err" ? "alert" : "status", tabindex: "-1", "data-focus-key": "notice" },
    h("div", { class: "grow" }, h("div", { class: "title" }, n.title), body), h("div", { class: "banner-acts" }, S.busy ? null : close));
}

// ------------------------------------------------------------------ the check after «Применить» (0.4.7)
// The router checks its way out after an apply; one that took it away goes back by itself after a
// minute and a half unless the owner keeps it. The panel follows while the check runs.
const AC_LIVE = new Set(["checking", "failed"]);
let acTimer = null, acTick = null, acSaid = null;
const acState = () => (S.status && S.status.apply_check) || null;
// The router says how many seconds are left: a phone whose clock is off still counts the right time.
function acSet(ac) {
  if (ac && ac.left != null) ac.until = Date.now() / 1000 + ac.left;
  // 0.5.9: a new object: an answer asked for before this is older than it (beat)
  if (S.status) S.status = Object.assign({}, S.status, { apply_check: ac || null });
}
const acLeft = (ac) => Math.max(0, Math.round((ac.until || ac.deadline || 0) - Date.now() / 1000));
function acWatch() {
  const ac = acState();
  if (!ac || !AC_LIVE.has(ac.state)) { clearInterval(acTimer); clearInterval(acTick); acTimer = acTick = null; acSaid = null; return; }
  if (!acTick) acTick = setInterval(() => {
    const el = $("ac-left"), a = acState();
    if (!el || !a) return;
    const left = acLeft(a);
    el.textContent = left;
    // what is left is said at a few steps, not each second, in the minute and a half to choose
    if (a.state === "failed" && [60, 30, 10].includes(left) && acSaid !== left) {
      acSaid = left; announce(T("Прежняя конфигурация вернётся через ") + left + T(" с"));
    }
  }, 1000);
  if (acTimer) return;
  acTimer = setInterval(async () => {
    let r;
    try { r = await api("applycheck"); } catch (_) { return; }  // the tunnel the apply broke: try again
    if (!S.acBusy) await acTurn(acState(), r.apply_check);
  }, 3000);
}
// The check moved on, seen by its own poll or (0.5.9) first by the question about the state: an apply from
// another tab or a phone waking up. Whoever sees it first shows it.
async function acTurn(was, now) {
  was = was || {};
  acSet(now);
  if (!now || (now.state === was.state && now.id === was.id)) { acWatch(); return; }
  if (now.state === "rolled_back") { try { await loadKeeping(); await loadRuntime(); } catch (_) { /* shown on the next refresh */ } }
  acWatch(); render();
  // the choice to make: the banner takes the focus once, its buttons are a Tab away
  // (not out of a field being typed in: the banner is an alert and is read out anyway)
  if (now.state === "failed" && !(document.activeElement && document.activeElement.matches("input,textarea,select,[contenteditable]"))) focusKey("notice-ac");
}
// 0.7.1: a state asked for outside beat(): a turn of the check it brings is shown too, not swallowed.
async function setStatus(st, was = S.status) {
  S.status = st;
  await acTurn((was && was.apply_check) || null, st.apply_check);
}
// The router's configuration read again under a draft (or a card open on it), which stays on top of it.
// 0.8.5: only what was edited here goes on top. The old draft whole over the new revision made another device's change
// an edit of this one, and one «Применить» took it back without a word.
async function loadKeeping(also) { const had = await load(); keepOn(had, topDrawer() || sending || (also && also())); }
// While a card is open (it works on the objects it was opened on) or an «Применить» is under way, all three stay the
// old ones, the draft, its configuration and the revision: an «Применить» meanwhile is refused, not wrong.
let sending = false, heldFor = null;  // {saved, rev}: the router's newer one, waiting for that; clean: the draft untouched since, if known
function keepOn({ cfg, base, rev }, wait, say) {
  if (wait && base !== S.saved) { heldFor = { saved: S.saved, rev: S.revision }; Object.assign(S, { cfg, saved: base, revision: rev }); }
  else rebase(cfg, base, say);
}
function dropHeld() {
  if (!heldFor || topDrawer() || sending) return;
  const { saved, rev, clean } = heldFor, cfg = S.cfg, base = S.saved;
  heldFor = null;
  Object.assign(S, { saved, revision: rev });
  if (JSON.stringify(cfg) === clean) { S.cfg = JSON.parse(saved); tagSections(); } else rebase(cfg, base);
  render();
}
async function acAction(what) {
  S.acBusy = what; render();
  try { acSet((await api("applycheck/" + what, { method: "POST", body: {} })).apply_check); if (what === "rollback") { await loadKeeping(); await loadRuntime(); } }
  catch (e) { toast(plainError(e.message).text, "err"); }
  S.acBusy = null; acWatch(); render(); focusKey("notice-ac");
}
function acWhat(ac) {
  const f = ac.failed || [];
  return f.includes("core") && f.includes("dns") ? T("пропал интернет через ядро и перестал отвечать DNS устройств")
    : f.includes("dns") ? T("перестал отвечать DNS устройств") : T("пропал интернет через ядро");
}
function applyCheckBanner() {
  const ac = acState();
  if (!ac || S.acHide === ac.id || S.busy) return null;
  const btn = (label, onclick, cls, key) => h("button", { class: "btn small" + (cls ? " " + cls : ""), type: "button", "data-focus-key": key || null, ...waitAttr(S.acBusy), onclick }, label);
  const banner = (kind, title, ...body) => h("div", { class: "banner " + kind, role: kind === "err" ? "alert" : "status", tabindex: "-1", "data-focus-key": "notice-ac" },
    h("div", { class: "grow" }, h("div", { class: "title" }, title), body),
    AC_LIVE.has(ac.state) ? null : h("div", { class: "banner-acts" }, h("button", { class: "btn small ghost icon-only", type: "button", "aria-label": T("Скрыть сообщение"), onclick: () => { S.acHide = ac.id; render(); } }, icon("close"))));
  if (ac.state === "checking") {
    return h("div", { class: "ac-checking muted small", role: "status" }, T("Проверяю, что после применения интернет работает…"));
  }
  if (ac.state === "failed") {
    const left = acLeft(ac);
    return banner("err", T("После применения ") + acWhat(ac),
      h("div", {}, T("Роутер сам в сети — значит, дело в новой конфигурации. Через "), ...ticking(h("b", { id: "ac-left" }, String(left))),
        T(" с вернётся прежняя, если не оставить новую.")),
      h("div", { class: "toolbar wrap" },
        btn(S.acBusy === "rollback" ? T("Возвращаю…") : T("Вернуть сейчас"), () => acAction("rollback"), "primary", "ac-rollback"),
        btn(T("Оставить новую"), () => acAction("keep"), null, "ac-keep")));
  }
  if (ac.state === "rolled_back") {
    return banner("warn", ac.by === "owner" ? T("Прежняя конфигурация возвращена") : T("Прежняя конфигурация возвращена сама: после применения ") + acWhat(ac),
      h("div", {}, T("Правки не потеряны: их можно открыть как черновик, исправить и применить снова.")),
      ac.bad ? h("div", { class: "toolbar" }, btn(T("Открыть правки снова"), () => { S.acHide = ac.id; openSnapshot(ac.bad, ac.back_at || ac.at); }, null, "ac-reopen")) : null);
  }
  if (ac.state === "rollback_failed") {
    return banner("err", T("Не удалось вернуть прежнюю конфигурацию"), h("div", {}, errorText(ac.error || "")),
      h("div", { class: "hint" }, T("Почему — в журнале:"), " ", cmd("journalctl -u unikop -n 50")));
  }
  return null;
}

// A re-render replaces the page under the keyboard: the focused control comes back, found by its
// data-focus-key or, without one, by its place among its card's controls (0.5.6: the card's, not the
// page's — a banner coming in above moved the count onto the neighbouring switch), with the caret where it was.
const FOCUSABLE = "button,input,select,textarea,a[href],[tabindex]";
function render() {
  if (go.settling) return;  // 0.5.6: a page waiting for its data is painted once, by go(), not piece by piece
  const act = document.activeElement;
  const root = act && act !== document.body && act.closest("#content,#top-actions,#savebar,#nav");
  let key = null, nth = -1, cardAt = -1, caret = null;
  if (root) {
    key = act.dataset.focusKey || null;
    if (!key && root.id === "content") {
      const box = act.closest(".card");
      cardAt = box ? [...root.querySelectorAll(".card")].indexOf(box) : -1;
      nth = [...(box || root).querySelectorAll(FOCUSABLE)].indexOf(act);
    }
    try { if (typeof act.selectionStart === "number") caret = [act.selectionStart, act.selectionEnd, act.selectionDirection]; } catch (_) { /* a checkbox */ }
  }
  renderNav(); renderTop();
  dropStaleUndo();
  if (!VIEWS[S.page]) S.page = "overview";
  // The result of «Применить» appears above the page: a reader scrolled down keeps what was under the cursor.
  const bannerH = () => { const f = $("content").firstElementChild; return f && f.classList.contains("banner") ? f.offsetHeight : 0; };
  const samePage = render.page === S.page, wasH = bannerH();
  fill($("content"), cfgErrorBanner(), noticeBanner(), applyCheckBanner(), ...[].concat(VIEWS[S.page]()), pageFoot());
  render.page = S.page; renderOwed = false;
  if (S.undoAsk && !$("content").querySelector(".undo-ask")) S.undoAsk = null;  // 0.8.5: the question went with its button: the page is calm again
  const dh = bannerH() - wasH;
  if (samePage && dh && window.scrollY > 0) window.scrollBy(0, dh);
  keepDraft();
  // 0.5.6: what render() builds is complete before the browser paints it, nothing added a frame later
  if (S.page === "settings") settingsToc();
  if (root && !act.isConnected && !topDrawer()) {
    const box = cardAt >= 0 ? $("content").querySelectorAll(".card")[cardAt] : $("content");
    const el = key ? byFocusKey(key) : nth >= 0 && box ? box.querySelectorAll(FOCUSABLE)[nth] : null;
    if (el && (el.disabled || el.getAttribute("aria-busy") === "true")) render.waiting = key;  // a button shut while its request runs: back when it opens
    else if (el) {
      el.focus({ preventScroll: true });
      if (caret && el.value !== undefined && typeof el.setSelectionRange === "function") try { el.setSelectionRange(...caret); } catch (_) { /* not a text field */ }
    }
  } else if (render.waiting && (!act || act === document.body) && !topDrawer()) {
    const el = byFocusKey(render.waiting);
    if (!el) render.waiting = null;
    else if (!el.disabled && el.getAttribute("aria-busy") !== "true") { render.waiting = null; el.focus({ preventScroll: true }); }
  } else if (root) render.waiting = null;
  stripEdges(true);  // last, once: all of render()'s changes are in, a single layout reads the widths
  scrollToWant();
}

let monitorTimer = null;
const safeDecode = (x) => { try { return decodeURIComponent(x); } catch (_) { return x; } };
// Every page, settings tab and card is a step in the browser's history, so «Назад» (and the phone's back
// gesture) steps back inside the panel. replace: the step came from the history itself, or from boot.
// 0.5.6: what the new page shows is asked first, and its first paint waits for the answers up to SETTLE_MS
// (at boot, with only «Загрузка…» on screen, up to SETTLE_BOOT_MS): a router answering in time gives one
// paint with the data instead of placeholders replaced a moment later and everything below them moving.
// A slower one: the placeholders as before, the data when it comes.
const SETTLE_MS = 400, SETTLE_BOOT_MS = 1500;
// 0.5.7: a reload (the panel itself after an update of unikop, F5) comes back where the reader was. The
// page is drawn once the router's data is in, too late for the browser's own restoring: it stayed at the top.
try { history.scrollRestoration = "manual"; } catch (_) { /* an old browser restores by itself */ }
const SCROLL_KEY = "unikop.scroll";
// The address as it came: go() rewrites #sections/<name> to #sections before the first paint.
const BOOT_HASH = location.hash;
addEventListener("pagehide", () => {
  try { sessionStorage.setItem(SCROLL_KEY, JSON.stringify({ hash: location.hash, y: Math.round(window.scrollY) })); } catch (_) { /* private mode */ }
});
// A slow router paints placeholders first, a shorter page: the place is kept and reached by the renders
// that follow, for 5 s or until the reader scrolls, presses, types or goes to another page.
let scrollWant = null;
function restoreScroll() {
  let v = null;
  try { v = JSON.parse(sessionStorage.getItem(SCROLL_KEY) || "null"); sessionStorage.removeItem(SCROLL_KEY); } catch (_) { return; }
  if (!v || v.hash !== BOOT_HASH || !(v.y > 0)) return;
  scrollWant = { y: v.y, until: Date.now() + 5000 };
  const stop = () => { scrollWant = null; ["wheel", "touchstart", "pointerdown", "keydown", "popstate"].forEach((t) => removeEventListener(t, stop, true)); };
  ["wheel", "touchstart", "pointerdown", "keydown", "popstate"].forEach((t) => addEventListener(t, stop, { capture: true, passive: true }));
  scrollToWant();
}
function scrollToWant() {
  if (!scrollWant) return;
  if (Date.now() > scrollWant.until) { scrollWant = null; return; }
  window.scrollTo(0, scrollWant.y);
  if (Math.abs(window.scrollY - scrollWant.y) < 2) scrollWant = null;
}
// The address of the page shown now (and of its view or tab).
const pageHash = () => S.page === "monitor" ? monHash() : S.page === "settings" && S.setTab === "system" ? "#settings/system" : "#" + S.page;
// Repaints the reader did not ask for wait while they are in the middle of something on the page.
const calmPage = () => !topDrawer() && !changesOpen && !navMoreOpen && !helpOpen && !S.undoAsk && !String(window.getSelection() || "");
function go(page, replace, also) {
  if (render.page) scrollWant = null;  // the place kept from before a reload is the first page's only
  // a step the reader took (a menu link, a link on the page): the focus goes to the new page's heading
  const acted = document.activeElement && document.activeElement !== document.body;
  const ready = [].concat(also || []);
  let full = String(page || "");
  page = full.split(/[/?]/)[0];
  if (!VIEWS[page]) { page = "overview"; full = "overview"; }  // #tunnels and other old or mistyped addresses
  if (page === "monitor") applyMonHash(full);
  if (page !== S.page) draftsDrop();
  if (page !== S.page && S.notice && S.notice.kind === "ok" && !S.busy) S.notice.mini = true;
  S.page = page;
  if (page === "settings") S.setTab = full === "settings/system" ? "system" : "routing";  // before closeDrawer: pageHash() names the tab
  closeDrawer(true);  // the cards' step is rewritten to the new page (closeDrawer), which takes it
  if (monitorTimer) { clearInterval(monitorTimer); monitorTimer = null; }
  if (page === "monitor" || page === "overview") {
    if (page === "monitor") {
      ready.push(Promise.all([loadRuntime(), loadClients(), loadConnlog()]).then(() => S.page === "monitor" && render()), loadDeviceNames());
      // Connections every 3 s; the per-device numbers change every 10 s on the router, so every third tick.
      let n = 0, inFlight = false, fails = 0, skip = 0;
      monitorTimer = setInterval(() => {
        // a slow router: the next tick waits for the last one instead of piling requests up
        if (document.hidden || S.monPaused || inFlight) return;
        // 0.5.0: the router not answering: asked again after 6, 12, 24, then every 48 s, not every 3
        if (skip > 0) { skip--; return; }
        n++; inFlight = true;
        // The journal on both views: the summary of failures stands above either.
        const third = n % 3 === 0;
        Promise.all([loadRuntime(), third ? loadConnlog() : null, third && S.monView === "devices" ? loadClients() : null])
          .then(() => {
            // the journal's failure counts only on the tick that asked it: an old one does not hold the live list back
            const bad = (S.runtime && S.runtime.error) || (third && S.connlog && S.connlog.error);
            fails = bad ? fails + 1 : 0; skip = bad ? Math.min(2 ** fails, 16) - 1 : 0;
            if (S.page === "monitor" && !selecting()) paintMonitor();
            if (third) loadDeviceNames();
          }).finally(() => { inFlight = false; });
      }, 3000);
    } else {
      // The overview's «Сбоев за 15 минут нет» is a claim: checked on open and every 30 s, and not
      // repainted under an open card or the draft's list.
      ready.push(Promise.all([loadRuntime(), loadConnlog()]).then(() => S.page === "overview" && render()), loadDeviceNames());
      // Not under an open help either, nor while text on the page is selected (a reader copying a name).
      const calm = calmPage;
      monitorTimer = setInterval(() => {
        if (document.hidden || !calm()) return;
        Promise.all([loadRuntime(), loadConnlog()]).then(() => S.page === "overview" && calm() && render());
      }, 30000);
    }
  }
  if (page === "settings") {
    // 0.5.6: what was shown stays until the new answer replaces it — no «Проверяю…» and «Загружаю…» on every visit
    ready.push(loadUpdate().then(() => S.page === "settings" && render()), loadLists());
    ready.push(refreshTab());
  }
  // 0.5.9: the menu's count of failures on a page opened by its address: without this it came only after
  // «Обзор», «Трафик» or «Серверы». Only the menu is drawn again, nothing on the page.
  if (!S.connlog && !["monitor", "overview", "servers"].includes(page) && S.status && S.status.service === "active") loadConnlog().then(renderNav);
  if (page === "logs") { S.logs.ask = false; monitorTimer = logsPoll(); ready.push(loadLogs().then(() => S.page === "logs" && render())); }
  // 0.4.6: with the journal too, for the errors beside each server
  if (page === "servers" && S.status && S.status.service === "active") ready.push(Promise.all([loadRuntime(), loadConnlog()]).then(() => S.page === "servers" && !topDrawer() && render()));
  // 0.8.5: without wg an entry point is known to work by its traffic alone (tunnelCell)
  if (page === "entries" && S.status && S.status.service === "active" && !S.status.tunnels_known) ready.push(loadRuntime().then(() => S.page === "entries" && calmPage() && render()));
  if (page === "setup") {
    // 0.5.6: the step the guide opens on is the first one not done — known only with the runtime
    S.setupStep = null; S.setupPicked = false; monitorTimer = setupPoll();
    ready.push(loadRuntime().then(() => { if (S.page !== "setup") return; if (!S.setupPicked) S.setupStep = null; render(); }));
  }
  const want = pageHash();
  history[replace || location.hash === want ? "replaceState" : "pushState"](null, "", want);
  const seq = go.seq = (go.seq || 0) + 1;
  go.settling = false;
  const paint = () => {
    if (go.seq !== seq) return;  // another step came meanwhile: its paint, not this one
    go.settling = false;
    const first = !render.page;
    render();
    if (first) restoreScroll();
    // #sections/<name> opens that section's card.
    const sec = page === "sections" && /^sections\/(.+)$/.exec(full);
    if (sec) { const s = S.cfg.sections.find((x) => x.name === safeDecode(sec[1])); if (s) editSection(s); }
    // 0.5.6: the heading whatever the re-render kept: the menu link has a focus key of its own now
    if (acted && !topDrawer()) $("title").focus({ preventScroll: true });
  };
  const wait = ready.filter(Boolean);
  if (!wait.length) { paint(); return; }
  renderNav();  // the menu answers the click at once; the page follows with its data
  go.settling = true;
  const ms = render.page ? SETTLE_MS : SETTLE_BOOT_MS;
  Promise.race([Promise.all(wait.map((p) => Promise.resolve(p).catch(() => null))), new Promise((r) => setTimeout(r, ms))]).then(paint);
}
