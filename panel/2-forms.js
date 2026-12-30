
// ------------------------------------------------------------------ drawers (stacked: section, its connection, a picker)
// Only the top drawer takes input; the page and the drawers below wait behind it.
function syncInert() {
  const open = [...document.querySelectorAll(".drawer")];
  document.querySelector(".app").inert = open.length > 0;
  $("savebar").inert = open.length > 0;
  open.forEach((d, i) => { d.inert = i < open.length - 1; });
  document.body.classList.toggle("drawer-open", open.length > 0);
}
// Focus goes back where the drawer was opened from. A save re-renders the page, so the opener may be a
// new element by then: data-focus-key finds its successor.
// 0.5.7: a card opened by a tap or a click gives the focus back without scrolling: the list may have
// moved meanwhile, the page stays where the reader left it.
function focusBack(el, quiet) {
  if (!el || el === document.body) return;
  const key = el.dataset && el.dataset.focusKey;
  setTimeout(() => {
    const target = el.isConnected ? el : key ? document.querySelector('[data-focus-key="' + CSS.escape(key) + '"]') : null;
    if (target && !target.closest("[inert]")) focusEl(target, quiet);
  });
}
const topDrawer = () => [...document.querySelectorAll(".drawer")].pop() || null;
function closeDrawer(all) {
  const open = [...document.querySelectorAll(".drawer")];
  const top = all ? open : open.slice(-1);
  for (const d of top) { d.remove(); if (d._shade) d._shade.remove(); }
  // The card's step in the history goes with it: closed from the panel, the panel steps back itself.
  if (!all && top.length && top[0]._hist && history.state && history.state.drawer === top[0]._hist) { drawerPops++; history.back(); }
  // 0.5.6: and a card without an address of its own whose step the history is on — closed for another
  // page (go), its step stayed behind the new one and «Назад» stopped on it once for nothing
  else if ((top.some((d) => d._hash) || (all && top.some((d) => d._hist && history.state && history.state.drawer === d._hist))) && S.page) history.replaceState(null, "", pageHash());
  syncInert();
  if (!all && top.length) focusBack(top[0]._opener, top[0]._byPointer);
  if (heldFor) setTimeout(dropHeld);
  if (renderOwed && !all) setTimeout(() => { if (renderOwed && calmPage()) renderSoon(); });  // 0.5.9: news that waited for the card
}
let drawerPops = 0, drawerHist = 0;
// «Назад» while a card is open: the browser has already left its step. A card with unsaved edits gets
// its step back and asks, as Esc does; any other closes.
function backOutOfDrawer(d) {
  if (d._dirty && d._dirty()) { history.pushState({ drawer: d._hist }, "", d._hash ? "#" + d._hash : location.href); askClose(d); return; }
  d._hist = 0;  // its step is gone: closing must not step back once more
  cancelDrawer(d);
}
// Closed by the reader without «Готово»: the drawer may want to say what was left undone.
function cancelDrawer(d) {
  d = d || topDrawer();
  closeDrawer();
  if (d && d._onCancel) d._onCancel();
}
// Esc, a click beside the drawer or its × close it; with unsaved edits the footer asks first.
function askClose(d) {
  d = d || topDrawer();
  if (!d) return;
  const foot = d.querySelector("footer");
  if (foot._asking) return foot._restore();
  if (!d._dirty || !d._dirty()) return cancelDrawer(d);
  const kept = [...foot.childNodes];
  foot._asking = true;
  foot.classList.add("asking");  // the question on a line of its own, the buttons wrap below it
  foot._restore = () => { foot._asking = false; foot.classList.remove("asking"); fill(foot, kept); (d.querySelector(".body [aria-invalid=true]") || d.querySelector(".body input,.body textarea,.body select") || d).focus(); };
  const stay = h("button", { class: "btn", type: "button", onclick: foot._restore }, T("Продолжить правку"));
  fill(foot, h("span", { class: "confirm-text", role: "alert" }, T("Изменения в этой панели не сохранятся.")),
    h("div", { class: "toolbar" }, stay, h("button", { class: "btn danger", type: "button", onclick: () => cancelDrawer(d) }, T("Закрыть без сохранения"))));
  stay.focus();
}

// Errors stay next to their cause: under the field (aria-invalid, focus moves there) or, when no field
// is to blame, in a strip above the drawer's buttons. A toast would cover those buttons and fade.
class FieldError extends Error { constructor(key, message) { super(message); this.field = key; } }
// Not an error but a question: shown in amber above the buttons, with the two ways forward as buttons.
class Question extends Error { constructor(message, actions) { super(message); this.actions = actions; } }
function clearErrors(root) {
  root.querySelectorAll(".field-error,.form-error,.form-warn").forEach((e) => e.remove());
  root.querySelectorAll("[aria-invalid],[data-error-id]").forEach((el) => unmarkError(el));
}
// An error of the router under its field: aria-invalid, and the message the field's description.
function markField(input, text) {
  unmarkError(input);
  const id = "err" + (++fieldSeq), msg = h("div", { class: "field-error", id }, text);
  (input.closest(".field") || input.parentNode).append(msg);
  input.setAttribute("aria-invalid", "true"); input.dataset.errorId = id;
  input.setAttribute("aria-describedby", [input.getAttribute("aria-describedby"), id].filter(Boolean).join(" "));
  input.addEventListener("input", () => unmarkError(input), { once: true });
}
// 0.5.0: a field of Settings that saves on its own button: what was typed stays through the redraws of
// its card (a busy button, a failed save redrew it empty: a token from @BotFather copied again), and the
// router's refusal of it stands under it, not only in a toast. Forgotten once saved (draftDone).
const drafts = {}, draftErrs = {};
function draftInput(key, saved, attrs) {
  const el = h("input", Object.assign({}, attrs, { "data-focus-key": key, value: key in drafts ? drafts[key] : saved || "" }));
  el.addEventListener("input", () => { drafts[key] = el.value; delete draftErrs[key]; });
  if (draftErrs[key]) setTimeout(() => { if (el.isConnected) markField(el, draftErrs[key]); });
  return el;
}
const draftDone = (...keys) => keys.forEach((k) => { delete drafts[k]; delete draftErrs[k]; });
// another page: what was typed and not saved is dropped (back on Settings it would pass for the router's value)
const draftsDrop = () => draftDone(...Object.keys(drafts), ...Object.keys(draftErrs));
// the refusal of a save: under the field it names (or the first given), which takes the focus
function draftFail(text, keys, pick) {
  const k = (pick && keys.find(pick)) || keys[0];
  draftErrs[k] = text;
  focusKey(k);
}
function unmarkError(el) {
  el.removeAttribute("aria-invalid");
  const id = el.dataset.errorId;
  if (!id) return;
  const rest = (el.getAttribute("aria-describedby") || "").split(" ").filter((x) => x && x !== id);
  if (rest.length) el.setAttribute("aria-describedby", rest.join(" ")); else el.removeAttribute("aria-describedby");
  delete el.dataset.errorId;
  const msg = document.getElementById(id); if (msg) msg.remove();
}
function showError(drawerEl, e) {
  const body = drawerEl.querySelector(".body");
  clearErrors(drawerEl);
  if (e.actions) {
    const box = h("div", { class: "form-warn", role: "alert" }, h("div", {}, e.message),
      h("div", { class: "toolbar wrap" }, e.actions.map(([label, run, primary]) => h("button", { class: "btn small" + (primary ? " primary" : ""), type: "button", onclick: run }, label))));
    drawerEl.querySelector("footer").before(box);
    box.querySelector("button").focus();
    return;
  }
  const target = e.field && body.querySelector('[data-field="' + CSS.escape(e.field) + '"]');
  if (!target) {
    drawerEl.querySelector("footer").before(h("div", { class: "form-error", role: "alert" }, errorText(e.message)));
    return;
  }
  const id = "err" + (++fieldSeq);
  const msg = h("div", { class: "field-error", id }, e.message);
  const ctl = target.matches("input,select,textarea,button") ? target : target.querySelector("input,select,textarea,button") || target;
  const det = target.closest("details");
  if (det) det.open = true;
  const holder = target.closest(".field");
  if (holder) holder.append(msg); else target.after(msg);
  if (!ctl.matches("button")) ctl.setAttribute("aria-invalid", "true");
  ctl.dataset.errorId = id;
  ctl.setAttribute("aria-describedby", [ctl.getAttribute("aria-describedby"), id].filter(Boolean).join(" "));
  if (!ctl.matches("button")) ctl.addEventListener("input", () => unmarkError(ctl), { once: true });
  ctl.focus();
}

let drawerSeq = 0;
function drawer(title, body, { onSave, onDelete, onDuplicate, onCancel, isDirty, saveLabel = T("Готово"), level = 1, wide = false, readOnly = false, hash = null, draft = false } = {}) {
  if (readOnly) onSave = () => true;  // nothing to keep: Ctrl+Enter and «Закрыть» just close
  const opener = document.activeElement;
  if (level === 1) closeDrawer(true);
  const z = 10 + level * 10;
  const shade = h("div", { class: "drawer-shade", style: "z-index:" + z, onclick: () => askClose(el) });
  const bodyEl = h("div", { class: "body" }, body);
  const save = async () => {
    clearErrors(el);
    // 0.7.1: only this card is closed: cancelled while its check ran, it took down the card opened after it
    try { if ((await onSave()) !== false && topDrawer() === el) { closeDrawer(); if (level === 1) render(); return true; } }
    catch (e) { showError(el, e); }
    return false;
  };
  // On a phone the side actions shrink to icons, so the footer stays one row with «Готово» on the right.
  const side = (cls, ico, label, onclick) => h("button", { class: "btn side-act " + cls, type: "button", title: label, "aria-label": label, onclick }, icon(ico), h("span", { class: "lbl", "aria-hidden": "true" }, label));
  // 0.4.6: «Готово» keeps the edit in the draft; said where it is pressed, not only in the page header
  const foot = h("footer", { class: draft ? "has-hint" : null },
    draft ? h("p", { class: "drawer-hint muted small" }, T("«Готово» сохранит правку в черновик, заработает она после «Применить».")) : null,
    h("div", { class: "toolbar" },
      onDelete ? side("danger", "trash", T("Удалить"), () => { onDelete(); closeDrawer(); if (level === 1) render(); setTimeout(focusTitle); }) : null,
      onDuplicate ? side("", "copy", T("Дублировать"), onDuplicate) : null),
    h("div", { class: "toolbar end" }, readOnly ? h("button", { class: "btn", type: "button", onclick: save }, T("Закрыть")) : [
      h("button", { class: "btn", type: "button", onclick: () => cancelDrawer(el) }, T("Отмена")),
      h("button", { class: "btn primary", type: "button", title: "Ctrl+Enter", "aria-keyshortcuts": "Control+Enter", onclick: save }, saveLabel)]));
  const hid = "drawer-title-" + (++drawerSeq);
  // A step over another card covers it exactly (no clipped strip of the parent) and names where it came from.
  const parent = level > 1 ? topDrawer() : null;
  const crumb = parent && parent.querySelector("header h3") ? h("div", { class: "drawer-crumb" }, parent.querySelector("header h3").textContent, " ›") : null;
  const heading = h("h3", { id: hid, tabindex: "-1" }, title);
  const el = h("div", { class: "drawer" + (level > 1 ? " l2" : "") + (wide ? " wide" : ""), style: "z-index:" + (z + 1) + (parent ? ";min-width:min(" + parent.offsetWidth + "px,100vw)" : ""), role: "dialog", "aria-modal": "true", "aria-labelledby": hid, tabindex: "-1" },
    h("header", {}, h("div", { class: "drawer-title" }, crumb, heading), h("button", { class: "btn ghost", type: "button", onclick: () => askClose(el), "aria-label": T("Закрыть") }, icon("close"))),
    bodyEl, foot);
  el._opener = opener; el._byPointer = document.documentElement.dataset.input !== "key"; el._shade = shade; el._dirty = isDirty; el._save = save; el._onCancel = onCancel; el._hash = hash;
  // A step in the history, so «Назад» closes the card; #sections/<name>: a reload or a link opens the same card.
  el._hist = ++drawerHist;
  history.pushState({ drawer: el._hist }, "", hash ? "#" + hash : location.href);
  // Tab stays inside the dialog: from the last control back to the first, and the other way.
  el.addEventListener("keydown", (e) => {
    if (e.key !== "Tab") return;
    const all = [...el.querySelectorAll(FOCUSABLE)].filter((x) => !x.disabled && x.tabIndex >= 0 && x.offsetParent !== null && !x.closest("[inert]"));
    if (!all.length) return;
    const first = all[0], last = all[all.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === el)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
  document.body.append(shade, el);
  syncInert();
  // Callers fill the body after this returns. A new item starts in its first field; an existing one starts
  // on the heading, so a stray keystroke does not overwrite its name.
  setTimeout(() => {
    if (!el.isConnected) return;
    const first = onDelete || readOnly ? null : el.querySelector(".body input:not([type=hidden]):not([type=checkbox]):not([type=radio]),.body select,.body textarea");
    (first || heading).focus();
  });
  return bodyEl;
}

// The last way of input: the drawer heading's focus ring is for the keyboard only.
document.addEventListener("pointerdown", () => { document.documentElement.dataset.input = "pointer"; }, true);
document.addEventListener("keydown", (e) => { if (!e.ctrlKey && !e.metaKey) document.documentElement.dataset.input = "key"; }, true);

// 0.8.5: a field that redraws its page when left is left by pressing something else: the button was replaced
// under the pointer and its click never came, «Применить» included. The redraw waits for the release, on the
// keyboard for the focus to come to the next control.
let pressed = false;
const redraws = [];
function afterPress(redraw) {
  if (pressed) { redraws.push(redraw); return; }
  setTimeout(() => {
    const a = document.activeElement;
    // a phone's own picker goes with its select
    if (a && a.tagName === "SELECT" && !ddFine()) a.addEventListener("blur", () => afterPress(redraw), { once: true });
    else if (calmPage()) redraw(); else renderSoon();  // the press opened a help or a card: once it is closed
  });
}
addEventListener("mousedown", () => { pressed = true; }, true);
// a press may end without a mouseup: in the browser's own menu or a drag
["mouseup", "contextmenu", "dragend"].forEach((ev) => addEventListener(ev, () => { pressed = false; redraws.splice(0).forEach(afterPress); }, true));

// ------------------------------------------------------------------ form helpers, bound to an object
let fieldSeq = 0;
function field(label, control, hint) {
  const id = "f" + (++fieldSeq);
  const lab = h("label", { id: id + "-l" }, label);
  const hintEl = hint ? h("div", { class: "hint", id: id + "-h" }, hint) : null;
  const ctl = control && control.nodeType === 1 ? control : null;
  const inputs = !ctl ? [] : ctl.matches("input,select,textarea") ? [ctl] : [...ctl.querySelectorAll("input,select,textarea")];
  if (ctl && ctl.dataset.single) {  // a control with its own unit select: the number carries the label
    inputs[0].id = inputs[0].id || id;
    lab.htmlFor = inputs[0].id;
    if (hintEl) inputs[0].setAttribute("aria-describedby", hintEl.id);
  } else if (inputs.length === 1 && !inputs[0].closest("label")) {  // one control: an ordinary label
    inputs[0].id = inputs[0].id || id;
    lab.htmlFor = inputs[0].id;
    if (hintEl) inputs[0].setAttribute("aria-describedby", hintEl.id);
  } else if (ctl) {  // several controls or a custom one: a named group
    if (!ctl.getAttribute("role")) ctl.setAttribute("role", "group");
    ctl.setAttribute("aria-labelledby", lab.id);
    if (hintEl) ctl.setAttribute("aria-describedby", hintEl.id);
  }
  return h("div", { class: "field" }, lab, control, hintEl);
}
function select(value, options, attrs = {}) {
  return h("select", attrs, options.map((o) => h("option", { value: o.v, selected: o.v === value ? "selected" : null }, o.t)));
}
// Selects open a list in UniFi's style instead of the browser's menu: the native element stays where it is
// (labels, values, change events and focus keep working) and only its menu is replaced. Phones keep their picker.
const DD = { sel: null, pop: null, i: -1, raf: 0, n: 0 };
const ddFine = () => !matchMedia("(pointer: coarse)").matches;
function ddClose(refocus) {
  if (!DD.pop) return;
  cancelAnimationFrame(DD.raf);
  const s = DD.sel, pop = DD.pop;
  DD.pop = DD.sel = null;  // before remove(): removing the focused list fires its focusout, which closes again
  pop.remove();
  if (s) { s.removeAttribute("aria-expanded"); if (refocus && s.isConnected) s.focus({ preventScroll: true }); }
}
function ddPick(i) {
  // 0.8.5: by its value: the page may have been drawn again under the open list, with other sections in it
  const s = DD.sel, o = s && [...s.options].find((x) => x.value === DD.vals[i]);
  ddClose(true);
  if (!o || o.disabled || o.selected) return;
  s.value = o.value;
  s.dispatchEvent(new Event("input", { bubbles: true }));
  s.dispatchEvent(new Event("change", { bubbles: true }));
}
function ddMove(i) {
  const items = DD.pop.children;
  if (!items[i]) return;
  if (items[DD.i]) items[DD.i].classList.remove("active");
  DD.i = i;
  items[i].classList.add("active");
  DD.pop.setAttribute("aria-activedescendant", items[i].id);
  items[i].scrollIntoView({ block: "nearest" });
}
function ddStep(d) {  // the next option that can be chosen, from the active one
  const items = DD.pop.children;
  for (let i = DD.i + d; i >= 0 && i < items.length; i += d) if (!items[i].classList.contains("off")) return ddMove(i);
}
function ddPlace() {
  let s = DD.sel;
  if (!s.isConnected) {  // the page was painted again: follow the same select, or close
    const key = s.getAttribute("data-focus-key"), lab = s.getAttribute("aria-label");
    const next = key ? document.querySelector('select[data-focus-key="' + CSS.escape(key) + '"]')
      : lab ? document.querySelector('select[aria-label="' + CSS.escape(lab) + '"]') : null;
    if (!next) return ddClose(false);
    DD.sel = s = next;
    s.setAttribute("aria-expanded", "true");
  }
  const r = s.getBoundingClientRect(), p = DD.pop;
  // follows the select while it scrolls; when nothing moved, no style is written (no forced layout per frame)
  const at = [r.left, r.top, r.width, innerWidth, innerHeight].join();
  if (at === DD.at) { DD.raf = requestAnimationFrame(ddPlace); return; }
  DD.at = at;
  const below = innerHeight - r.bottom - 12, above = r.top - 12;
  const up = below < Math.min(p.scrollHeight, 200) && above > below;
  p.style.minWidth = r.width + "px";
  p.style.maxHeight = Math.max(120, Math.min(320, up ? above : below)) + "px";
  p.style.left = Math.max(8, Math.min(r.left, innerWidth - p.offsetWidth - 8)) + "px";
  p.style.top = (up ? r.top - 4 - p.offsetHeight : r.bottom + 4) + "px";
  DD.raf = requestAnimationFrame(ddPlace);
}
function ddOpen(s) {
  ddClose(false);
  DD.at = null;
  const id = "dd-" + (++DD.n);
  const name = s.getAttribute("aria-label") || (s.labels && s.labels[0] ? s.labels[0].textContent : null);
  const pop = h("div", { class: "dd-pop", role: "listbox", tabindex: "-1", id, "aria-label": name },
    [...s.options].map((o, i) => h("div", { class: "dd-opt" + (o.disabled ? " off" : ""), role: "option", id: id + "-" + i,
      "aria-selected": String(i === s.selectedIndex), "aria-disabled": o.disabled ? "true" : null,
      onmousedown: (e) => e.preventDefault(), onclick: () => { if (!o.disabled) ddPick(i); },
      onmousemove: () => { if (DD.i !== i && !o.disabled) ddMove(i); } }, icon("check"), h("span", {}, o.textContent))));
  pop.addEventListener("keydown", (e) => {
    const k = e.key, items = pop.children;
    if (k === "ArrowDown" || k === "ArrowUp") ddStep(k === "ArrowDown" ? 1 : -1);
    else if (k === "Home" || k === "End") { DD.i = k === "Home" ? -1 : items.length; ddStep(k === "Home" ? 1 : -1); }
    else if (k === "PageDown" || k === "PageUp") { for (let n = 0; n < 8; n++) ddStep(k === "PageDown" ? 1 : -1); }
    else if (k === "Enter" || k === " ") ddPick(DD.i);
    else if (k === "Escape" || k === "Tab") ddClose(true);
    else if (k.length === 1 && !e.ctrlKey && !e.metaKey) {  // jump to the next option starting with the letter
      const c = k.toLowerCase(), n = items.length;
      for (let j = 1; j <= n; j++) {
        const i = (DD.i + j) % n;
        if (!items[i].classList.contains("off") && items[i].textContent.trim().toLowerCase().startsWith(c)) { ddMove(i); break; }
      }
    } else return;
    e.preventDefault(); e.stopPropagation();
  });
  pop.addEventListener("focusout", (e) => { if (!pop.contains(e.relatedTarget)) ddClose(false); });
  document.body.append(pop);
  DD.sel = s; DD.pop = pop; DD.i = -1; DD.vals = [...s.options].map((o) => o.value);
  s.setAttribute("aria-expanded", "true");
  ddPlace();
  ddMove(Math.max(0, s.selectedIndex));
  pop.focus({ preventScroll: true });
}
document.addEventListener("mousedown", (e) => {
  const s = e.target.closest && e.target.closest("select");
  if (!s || s.multiple || s.size > 1 || s.disabled || e.button !== 0 || !ddFine()) return;
  e.preventDefault();
  if (DD.sel === s) return ddClose(true);
  s.focus({ preventScroll: true });
  ddOpen(s);
}, true);
document.addEventListener("keydown", (e) => {
  const s = e.target;
  if (s.tagName !== "SELECT" || s.multiple || DD.sel || !ddFine() || e.ctrlKey || e.metaKey) return;
  if (e.key === " " || e.key === "Enter" || e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "F4") {
    e.preventDefault(); e.stopPropagation(); ddOpen(s);
  }
}, true);
function toggle(checked, onchange, { name = null, inLabel = false, disabled = false, key = null } = {}) {
  return h(inLabel ? "span" : "label", { class: "switch", onclick: inLabel ? null : (e) => e.stopPropagation() },
    h("input", { type: "checkbox", checked, disabled, "aria-label": name, "data-focus-key": key, onchange: (e) => onchange(e.target.checked) }), h("span", { "aria-hidden": "true" }));
}
const bText = (o, k, attrs = {}) => h("input", Object.assign({ type: "text", value: o[k] ?? "", oninput: (e) => { o[k] = e.target.value; } }, attrs));
const bArea = (o, k, attrs = {}) => h("textarea", Object.assign({ spellcheck: "false", oninput: (e) => { o[k] = e.target.value; } }, attrs), o[k] || "");
const bList = (o, k, attrs = {}) => h("textarea", Object.assign({ spellcheck: "false", oninput: (e) => { o[k] = textLines(e.target.value); } }, attrs), (o[k] || []).join("\n"));
const bSelect = (o, k, options, after) => select(o[k], options, { "data-focus-key": "set:" + k, onchange: (e) => { o[k] = e.target.value; if (after) after(); } });
const bCheck = (o, k, label, after) => h("label", { class: "checks mb-12" }, toggle(!!o[k], (v) => { o[k] = v; if (after) after(); }, { inLabel: true, key: "set:" + k }), label);
// Addresses the latency check may ask: the same choice podkop offers. Each answers 204 or a tiny page.
const TEST_URLS = [["https://www.gstatic.com/generate_204", "Google"], ["https://cp.cloudflare.com/generate_204", "Cloudflare"],
  ["https://captive.apple.com", "Apple"], ["https://connectivity-check.ubuntu.com", "Ubuntu"]];
// 0.7.1: without https:// every check fails, direct too, and no dead server is left; for http:// the core asks
// gstatic instead. The first is put right as it is left, the rest is refused.
const testUrlFix = (v) => { v = String(v || "").trim(); return v && !v.includes("://") ? "https://" + v.replace(/^\/+/, "") : v; };
const testUrlBad = (v) => { v = testUrlFix(v); return v && !/^https:\/\/(\[[0-9a-f:.]+\]|[a-z0-9_.-]+)(:\d+)?([/?#]\S*)?$/i.test(v)
  ? T("Нужен адрес с https:// и именем сайта латиницей, например https://cp.cloudflare.com/generate_204. По http:// ядро проверяет другой сайт.") : null; };
// A preset or a custom address. inherit: the text of the empty value («как в настройках»), or null when
// a value is required.
function testUrlField(o, k, { inherit = null, focusKey: fk = null, after = null, field: key = null } = {}) {
  const known = (v) => TEST_URLS.some(([u]) => u === v);
  let custom = !!o[k] && !known(o[k]);
  const was = o[k] || "";
  const box = h("div", { class: "url-preset" });
  const say = (el) => { const bad = testUrlBad(o[k]); if (bad) markField(el, bad); };
  const draw = () => {
    const opts = (inherit ? [{ v: "", t: inherit }] : []).concat(TEST_URLS.map(([u, n]) => ({ v: u, t: n + " — " + u.replace(/^https:\/\//, "") })),
      [{ v: "*", t: T("Свой адрес…") }]);
    const pick = select(custom ? "*" : (o[k] || (inherit ? "" : TEST_URLS[0][0])), opts, { "data-focus-key": fk, "aria-label": T("Адрес проверки"),
      onchange: (e) => {
        if (e.target.value === "*") { custom = true; draw(); const i = box.querySelector("input"); if (i) i.focus(); return; }
        custom = false; o[k] = e.target.value; draw(); if (after) after();
      } });
    const own = custom ? h("input", { type: "url", value: known(o[k]) ? "" : (o[k] || ""), placeholder: "https://…", "aria-label": T("Свой адрес проверки"),
      "data-field": key, "data-focus-key": fk && fk + "-own",
      oninput: (e) => { o[k] = e.target.value.trim(); },
      onblur: (e) => { const v = testUrlFix(o[k]); if (v !== (o[k] || "")) { o[k] = v; e.target.value = v; } if (after && (v !== was || known(v))) afterPress(after); else say(e.target); } }) : null;
    fill(box, pick, own);
    if (own) setTimeout(() => { if (own.isConnected) say(own); });
  };
  draw();
  return box;
}
// A whole number in a range; the object keeps a number, an empty field keeps nothing (the default).
function bNumber(o, k, { min, max, placeholder, field: key } = {}) {
  return h("input", { type: "number", inputmode: "numeric", min, max, step: 1, value: o[k] ?? "", placeholder, "data-field": key,
    oninput: (e) => { if (e.target.value === "") delete o[k]; else o[k] = Math.round(+e.target.value); } });
}
// Go durations ("3m", "1h30m") as a number and a unit. A value the pair cannot show stays a text field.
const DUR_UNITS = [["s", "с", 1], ["m", "мин", 60], ["h", "ч", 3600]];
function parseDuration(v) {
  const t = String(v || "").trim();
  if (!t) return null;
  const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/gy; let total = 0, x, pos = 0;
  const mult = { ns: 1e-9, us: 1e-6, "µs": 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 };
  while ((x = re.exec(t))) { total += +x[1] * mult[x[2]]; pos = re.lastIndex; }
  return pos === t.length ? total : NaN;
}
function durationInput(o, k, def, key) {
  const secs = parseDuration(o[k]), defSecs = parseDuration(def);
  const show = secs === null ? defSecs : secs;
  if (secs !== null && !(Number.isInteger(secs) && secs > 0)) return bText(o, k, { placeholder: def, "data-field": key });
  const unit = [...DUR_UNITS].reverse().find(([, , m]) => show % m === 0) || DUR_UNITS[0];
  const num = h("input", { type: "number", inputmode: "numeric", min: 1, step: 1, "data-field": key,
    value: secs === null ? "" : secs / unit[2], oninput: () => sync() });  // empty = the default, said under the field
  const sel = select(unit[0], DUR_UNITS.map(([v, t]) => ({ v, t: T(t) })), { "aria-label": T("Единица"), onchange: () => sync() });
  const sync = () => { o[k] = num.value === "" ? "" : Math.round(+num.value) + sel.value; };
  return h("div", { class: "unit", "data-single": "1" }, num, sel);
}
const durationOk = (v) => !String(v || "").trim() || parseDuration(v) > 0;
function card(title, desc, action, body, { level = 2, help = null } = {}) {
  return h("div", { class: "card" },
    // The «?» stands beside the heading, not in it: the heading's name stays the title alone.
    h("div", { class: "card-head" }, h("div", {}, help ? h("div", { class: "card-title" }, h("h" + level, {}, title), help) : h("h" + level, {}, title), desc ? h("p", {}, desc) : null), action || null),
    body && body.tagName === "TABLE" ? h("div", { class: "table-wrap" }, body) : body);
}
function move(list, i, d, after) { const j = i + d; if (j < 0 || j >= list.length) return; [list[i], list[j]] = [list[j], list[i]]; (after || render)(); }
let orderFocus = null;  // which arrow to focus after the list re-renders
function orderButtons(list, i, after, name) {
  const what = name ? ": " + name : "";
  const press = (d) => () => { orderFocus = { list, i: i + d, d }; move(list, i, d, after); };
  const up = h("button", { type: "button", title: T("Выше"), "aria-label": T("Выше") + what, disabled: i === 0, onclick: press(-1) }, icon("up"));
  const down = h("button", { type: "button", title: T("Ниже"), "aria-label": T("Ниже") + what, disabled: i === list.length - 1, onclick: press(1) }, icon("down"));
  if (orderFocus && orderFocus.list === list && orderFocus.i === i) {
    const want = orderFocus.d < 0 ? up : down;
    orderFocus = null;
    setTimeout(() => (want.disabled ? (want === up ? down : up) : want).focus());
  }
  return h("span", { class: "order", onclick: (e) => e.stopPropagation() }, up, down);
}
const rowLink = (text, onclick, key, onkeydown) => h("button", { type: "button", class: "row-link", "data-focus-key": key, onkeydown, onclick: (e) => { e.stopPropagation(); onclick(); } }, longName(text));
function secret(o, k, placeholder, key, after) {
  const inp = h("input", { type: "password", value: o[k] || "", placeholder, autocomplete: "off", spellcheck: "false", "data-field": key, oninput: (e) => { o[k] = e.target.value; if (after) after(e); } });
  return h("div", { class: "secret" }, inp, h("button", { class: "btn small", type: "button", "aria-pressed": "false", onclick: (e) => {
    const show = inp.type === "password"; inp.type = show ? "text" : "password";
    e.currentTarget.textContent = show ? T("Скрыть") : T("Показать"); e.currentTarget.setAttribute("aria-pressed", String(show));
  } }, T("Показать")));
}
// A warning with a way out, inside a form.
const note = (text, ...actions) => h("div", { class: "note", role: "note" }, h("div", {}, text), actions.length ? h("div", { class: "toolbar wrap" }, actions) : null);
// «Сохранять IP устройств» is turned on only once the router shows it works: for 20 seconds the router
// lets the devices' own addresses through and looks at what arrives. The SSH command stays for the curious.
// 0.4.8: the switch stays on while the check runs; switching it off meanwhile (srcipOff) wins over the verdict.
let srcipBusy = false, srcipOff = false;
async function srcipRun(after) {
  // switched on again while it runs: the running check decides again
  if (srcipBusy) { srcipOff = false; announce(T("Проверка уже идёт")); if (after) after(); return; }
  srcipBusy = true; srcipOff = false;
  // The check takes 20 s while the owner goes to a device: the instruction and a countdown stay on
  // screen until it ends (not a toast that fades), and the pressed button says it is busy.
  const btn = document.activeElement && document.activeElement.tagName === "BUTTON" ? document.activeElement : null;
  if (btn) hold(btn, T("Проверяю…"));
  const left = h("b", {}, "20");
  const live = h("div", { class: "toast", role: "status", "data-toast": "srcip" }, h("span", { class: "dot", "aria-hidden": "true" }),
    h("span", {}, T("Проверяю адреса устройств, осталось "), ...ticking(left), T(" с. Откройте пару сайтов на устройстве из правила Policy Engine.")));
  $("toasts").append(live);
  const t0 = Date.now(), tick = setInterval(() => { left.textContent = Math.max(0, 20 - Math.round((Date.now() - t0) / 1000)); }, 1000);
  try {
    const r = await api("srcip/check", { method: "POST", body: { wait: 20 } });
    if (r.verdict === "preserved" && srcipOff) announce(T("Адреса устройств доходят, но переключатель выключен — оставляю выключенным."));
    else if (r.verdict === "preserved") {
      ST().preserve_source_ip = true;
      toast(T("Адреса устройств доходят (") + r.sources.slice(0, 3).map((x) => x[0]).join(", ") + T("): «Сохранять IP устройств» включится после «Применить»."), "ok",
        { label: T("Применить"), draft: true, run: () => { render(); focusKey("apply"); } });
    } else if (r.verdict === "masqueraded") toast(T("Все соединения пришли с адреса туннеля: UniFi подменяет адреса иначе, включать бесполезно. Условия по устройствам здесь не сработают."), "err");
    else if (r.verdict === "no-entry") toast(T("VPN Client UniFi, подключённый к точке входа, не найден: сначала пройдите «Подключение к UniFi»."), "warn");
    else toast(T("Новых соединений через точку входа не было. Откройте сайт на устройстве из правила и проверьте снова."), "warn");
  } catch (e) { toast(plainError(e.message).text, "err"); }
  clearInterval(tick); live.remove();
  if (btn && btn.isConnected) release(btn);
  srcipBusy = false;
  if (after) after(); else render();
}
const srcipSsh = () => h("details", { class: "ssh-fold" }, h("summary", {}, T("То же по SSH")), h("div", {}, cmd("unikop srcip check")));
// Device conditions match the device's own address, which only reaches sing-box with this setting on.
// The full note only once the section picks devices; before that one quiet line says the condition.
function srcipNote(after, w) {
  if (ST().preserve_source_ip) return null;
  if (w && !usesDevices(w)) return h("p", { class: "hint muted" }, T("Условия по устройствам работают только с «Сохранять IP устройств» — сейчас выключено."), " ",
    h("button", { class: "btn link-btn", type: "button", onclick: () => srcipRun(after) }, T("Проверить и включить")));
  return note([T("Условия по устройствам не сработают: выключено «Сохранять IP устройств», и служба видит у всех один адрес туннеля."), srcipSsh()],
    h("button", { class: "btn small", type: "button", onclick: () => srcipRun(after) }, T("Проверить и включить")));
}

// UniFi clients, for the device pickers: same origin when the panel runs inside UniFi.
// 0.7.1: asked again after 5 minutes, and by every opening of the picker (fresh): in a tab open for days a new
// TV never came, and an address DHCP gave to another device kept the old name. No answer: the list it had.
const CLIENTS_MS = 5 * 60000;
let clientsCache = null, clientsAt = 0, namesSent = "";
async function unifiClients(fresh) {
  if (clientsCache && !fresh && Date.now() - clientsAt < CLIENTS_MS) return clientsCache;
  try { return await askClients(); } catch (e) { if (clientsCache) return clientsCache; throw e; }
}
async function askClients() {
  let res;
  // Outside UniFi this address may never answer: give up after a few seconds rather than wait forever.
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl && setTimeout(() => ctl.abort(), 6000);
  try { res = await fetch("/proxy/network/api/s/default/stat/sta", { credentials: "same-origin", signal: ctl ? ctl.signal : undefined }); }
  catch (_) { throw new Error(T("UniFi не отдал список клиентов: нет связи")); }
  finally { if (timer) clearTimeout(timer); }
  if (!res.ok) throw new Error(T("UniFi не отдал список клиентов (HTTP ") + res.status + ")");
  const data = (await res.json()).data || [];
  clientsAt = Date.now();
  const list = data.filter((c) => c.ip).map((c) => ({ ip: c.ip, name: c.name || c.hostname || c.oui || c.mac, fixed: !!c.use_fixedip, mac: c.mac || "", vendor: c.oui || "" }))
    .sort((a, b) => a.name.localeCompare(b.name, locale()));
  if (JSON.stringify(list) !== JSON.stringify(clientsCache)) clientsCache = list;
  // 0.5.0: the router knows devices only by IP; the weekly summary in Telegram says their names
  const names = {};
  clientsCache.forEach((c) => { if (c.name) names[c.ip] = c.name; });
  const text = JSON.stringify(names);
  if (text !== namesSent) { namesSent = text; api("notify/names", { method: "POST", body: { names } }).catch(() => { namesSent = ""; }); }
  return clientsCache;
}
// A checklist in a drawer above: pick from what the router knows instead of typing it from memory.
function picker(title, intro, items, chosen, onPick) {
  const q = h("input", { type: "search", placeholder: T("Поиск"), "aria-label": T("Поиск"), class: "lists-search" });
  const box = h("div", { class: "checks col tall" }, items.map((it) =>
    h("label", { "data-q": (it.label + " " + (it.extra || "")).toLowerCase() }, h("input", { type: "checkbox", value: it.value, checked: chosen.has(it.value) }), it.label,
      it.extra ? h("span", { class: "muted mono" }, " " + it.extra) : null, it.chip || null)));
  q.addEventListener("input", () => { const t = q.value.trim().toLowerCase(); box.querySelectorAll("label").forEach((l) => { l.hidden = !!t && !l.dataset.q.includes(t); }); });
  const initial = [...chosen].sort().join("\n");
  const picked = () => [...box.querySelectorAll("input:checked")].map((i) => i.value);
  drawer(title, [intro ? h("p", { class: "muted mt-0" }, intro) : null, items.length > 12 ? q : null, box], {
    level: (document.querySelectorAll(".drawer").length || 0) + 1, saveLabel: T("Выбрать"),
    isDirty: () => picked().sort().join("\n") !== initial,
    onSave: () => onPick(picked()),
  });
}
function devicesField(o, k, label, hint, key, changed = () => {}) {
  const ta = bList(o, k, { class: "ta-3", oninput: (e) => { o[k] = textLines(e.target.value); changed(); }, placeholder: T("напр. 192.168.0.20 # Apple TV") + "\n192.168.10.0/24", "data-field": key });
  const pick = async (ev) => {
    const btn = ev.currentTarget;
    let clients;
    if (!hold(btn)) return;
    try { clients = await unifiClients(true); } catch (e) { toast(plainError(e.message).text, "err"); release(btn); return; }
    release(btn);
    const chosen = new Set((o[k] || []).map((v) => v.split("#")[0].trim()));
    picker(T("Клиенты UniFi"), T("Условие работает по IP-адресу: закрепите адрес устройства в UniFi (Fixed IP), иначе он может смениться."),
      clients.map((c) => ({ value: c.ip, label: c.name, extra: c.ip, chip: c.fixed ? null : h("span", { class: "chip", title: T("Адрес может смениться: закрепите его в UniFi (Fixed IP)") }, "DHCP") })),
      chosen, (ips) => {
        const keep = (o[k] || []).filter((v) => !clients.some((c) => c.ip === v.split("#")[0].trim()));
        o[k] = [...keep, ...ips.map((ip) => ip + " # " + clients.find((x) => x.ip === ip).name)];
        ta.value = o[k].join("\n"); changed();
      });
  };
  return field(label, h("div", { class: "dev-list" }, ta, h("button", { class: "btn small mt-6", type: "button", onclick: pick }, T("Выбрать из клиентов UniFi"))), hint);
}
