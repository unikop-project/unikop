// ------------------------------------------------------------------ server editor (a server of «Серверы»)
// ------------------------------------------------------------------ connection editor (a section's own, or the shared list's)
// A name from the subscription's address when none is given: sub.provider.net → provider.
function nameFromUrl(url) {
  try {
    const parts = new URL(url).hostname.split(".").filter((p) => !/^(www|sub|subs|api|panel|vpn)$/i.test(p));
    return (parts.length > 1 ? parts[parts.length - 2] : parts[0] || "").slice(0, 40);
  } catch (_) { return ""; }
}
// What a provider hands out is often not a server link: a subscription's address, its base64 body or
// several links at once. Said as the text is pasted, with the way out.
// 0.4.7: «Add to Happ» / «Open in v2RayTun» links carry the subscription's https address (as links.app_link_url).
const APP_LINK_RE = /^(happ|v2raytun|incy|hiddify|streisand|karing|v2rayng|v2box|clash|clashmeta|clashx|sing-box|foxray|shadowrocket):\/\//i;
function appLinkUrl(text) {
  const t = String(text || "").trim(), m = t.match(APP_LINK_RE);
  if (!m) return null;
  const rest = t.slice(m[0].length);
  if (/^crypt\d*\//i.test(rest)) return { error: T("Зашифрованная ссылка Happ: адрес подписки в ней не прочитать. Возьмите у провайдера обычную ссылку https://") };
  let u = null;
  try { u = new URL(t); } catch (_) { /* the address is looked for in the text below */ }
  const dec = (x) => { try { return decodeURIComponent(x); } catch (_) { return x; } };
  // the fragment as typed: URL() percent-encodes a Cyrillic one, and the address must lose it as it stands
  const hi = t.indexOf("#"), frag = hi >= 0 ? t.slice(hi + 1) : "", name = dec(frag);
  // 0.7.1: an address right after the verb is the subscription's, whatever url= of its own it carries (a converter)
  if (u && !/https?(:\/\/|%3A%2F%2F)/i.test(rest.split("?")[0])) for (const k of ["url", "config", "remote", "sub", "link"]) {
    const v = u.searchParams.get(k);
    if (v && /^https?:\/\//i.test(v)) return { url: v.trim(), name };
  }
  const f = rest.search(/https?(:\/\/|%3A%2F%2F)/i);
  if (f < 0) return { error: T("В ссылке нет адреса подписки: возьмите у провайдера ссылку https://") };
  let url = rest.slice(f);
  if (/^https?%3A%2F%2F/i.test(url)) url = dec(url);
  if (frag && url.endsWith("#" + frag)) url = url.slice(0, -frag.length - 1);
  return { url: url.trim(), name };
}
function linkKind(text) {
  const t = String(text || "").trim();
  if (APP_LINK_RE.test(t)) return "app";
  if (/^https?:\/\//i.test(t) && !/\s/.test(t)) return "url";
  const lines = t.split(/\s+/).filter((x) => x.includes("://"));
  if (lines.length > 1) return "many";
  if (!t.includes("://") && t.length > 40 && /^[A-Za-z0-9+/=_-]+$/.test(t.replace(/\s/g, ""))) return "base64";
  return "";
}
function editConnection(w, orig, type, paint, st, keepName, carry) {
  const isNew = !orig;
  const c = clone(orig || Object.assign({ type, name: keepName || "" }, carry || {}));
  // A link and a .conf are checked as soon as they are pasted; a subscription is downloaded on «Проверить».
  // A saved server opens on its last state, not on «вставьте ссылку».
  const known = !isNew && c.type !== "subscription" && st && st.shared ? sharedServerState(orig) : null;
  const idleText = known ? stateText(known)
    : c.type === "link" ? (isNew ? T("Ссылка проверится сама, как только вы её вставите.") : T("«Проверить» разберёт сохранённую ссылку снова.")) : c.type === "wireguard" ? (isNew ? T("Конфиг проверится сам, как только вы его вставите.") : T("«Проверить» разберёт сохранённый конфиг снова."))
    : c.type === "json" ? T("Нажмите «Проверить», чтобы разобрать JSON.") : T("Нажмите «Проверить»: роутер скачает подписку и покажет её серверы.");
  const preview = h("div", { class: "preview idle", role: "status" }, idleText);
  const say = (ok, ...kids) => { preview.className = "preview" + (ok ? "" : " err"); fill(preview, kids); };
  // After a failed download «Готово» would only download it again: it says so, beside «Сохранить без проверки».
  const primaryLabel = (failed) => {
    const b = preview.closest(".drawer") && preview.closest(".drawer").querySelector("footer .btn.primary");
    if (b && c.type === "subscription") b.textContent = failed ? T("Проверить снова") : T("Готово");
  };
  let nameInput, urlBox;
  // 0.4.7: an app's import link in «Адрес подписки» becomes the address it carries (its name too, if any)
  const fromAppLink = () => {
    const a = c.type === "subscription" ? appLinkUrl(c.url) : null;
    if (!a) return false;
    if (a.error) throw new FieldError("url", a.error);
    c.url = a.url;
    const inp = urlBox && urlBox.querySelector("input");
    if (inp) inp.value = a.url;
    if (!String(c.name || "").trim() && a.name && nameInput) { c.name = a.name.replace(/\//g, "-").slice(0, 40); nameInput.value = c.name; }
    return true;
  };
  const check = async () => {
    try {
      if (c.type === "link") {
        if (!String(c.link || "").trim()) throw new FieldError("link", T("Вставьте ссылку"));
        if (linkKind(c.link)) { kindNote(); throw new FieldError("link", T("Нужна ссылка одного сервера: vless://, trojan://, ss://…")); }
        const r = await api("parse-link", { method: "POST", body: { link: String(c.link || "").trim(), allow_insecure: !!c.allow_insecure } });
        say(true, T("Ссылка распознана: ") + r.type + " · " + r.server + ":" + r.server_port + (r.name ? " · " + r.name : "") + (r.sidecar ? T(" · через sing-box-forkop") : ""),
          h("div", { class: "muted" }, T("Отвечает ли сервер, станет видно после «Применить», когда он выбран в секции.")));  // 0.5.9
        // The name comes from the link («#NL»), or from its host when the link has none.
        if (!String(c.name || "").trim() && (r.name || r.server)) { c.name = String(r.name || r.server).replace(/\//g, "-").slice(0, 40); nameInput.value = c.name; }
      } else if (c.type === "wireguard") {
        if (!String(c.conf || "").trim()) throw new FieldError("conf", T("Вставьте содержимое .conf"));
        const r = await api("parse-wg", { method: "POST", body: { conf: c.conf || "" } });
        say(true, r.summary + (r.peers > 1 ? T(" · пиров: ") + r.peers : "") + (r.needs_forkop ? T(" · отдельный процесс sing-box-forkop") : ""));
      } else if (c.type === "json") {
        let ob;
        try { ob = JSON.parse(c.json_text || "{}"); } catch (e) { throw new FieldError("json", T("Не JSON: ") + e.message); }
        if (!ob || typeof ob !== "object" || !ob.type) throw new FieldError("json", T("В объекте нет поля type"));
        c.outbound = ob; say(true, "sing-box · " + ob.type);
      } else {
        fromAppLink();
        const url = String(c.url || "").trim();
        if (!url.startsWith("https://") && !url.startsWith("/")) throw new FieldError("url", T("Нужен https-адрес подписки"));
        say(true, T("Скачиваю подписку…"));
        const r = await api("subscriptions/preview", { method: "POST", body: { connection: subPayload(Object.assign({}, c, { url })) } });
        if (!String(c.name || "").trim()) { c.name = nameFromUrl(url); nameInput.value = c.name; }
        if (r.nodes) S.subPreview[subPreviewKey(Object.assign({}, c, { url }))] = { nodes: r.nodes, at: new Date().toISOString() };
        const more = r.names.length < r.nodes ? r.nodes - r.names.length : 0;
        const fm = Object.entries(r.formats || {});
        say(!!r.nodes, h("div", {}, T("Серверов после фильтров: ") + r.nodes + T(" из ") + r.links), quotaView(quotaOf(r.userinfo)),
          fm.length ? h("div", { class: "conn-meta" }, fm.slice(0, 6).map(([k, n]) => h("span", { class: "chip fmt" }, fm.length > 1 ? k + " ×" + n : k))) : null,
          r.names.length ? h("div", { class: "names" }, r.names.slice(0, 12).join(", ") + (r.names.length > 12 || more ? T(" и ещё ") + (r.nodes - Math.min(12, r.names.length)) : "")) : null,
          r.nodes ? null : h("div", {}, T("Ни один сервер не прошёл фильтр — проверьте «Фильтр серверов».")),
          r.warnings.length ? h("ul", { class: "tight-list" }, r.warnings.slice(0, 5).map((x) => h("li", {}, x))) : null,
          r.nodes ? null : overrideBtn());
        checked = subShape(c);
        primaryLabel(!r.nodes);
        return !!r.nodes;
      }
      return true;
    } catch (e) {
      if (e.field) { preview.className = "preview idle"; fill(preview, idleText); throw e; }
      // A provider that binds subscriptions to devices answers 404 without an HWID: one click makes one and asks again.
      const hwidFix = c.type === "subscription" && !c.hwid && /HWID/.test(e.message) ? h("button", { class: "btn small primary", type: "button", onclick: () => {
        const d = preview.closest(".drawer"), more = d && d.querySelector("details.more"), box = d && d.querySelector('[data-focus-key="sub-hwid"]');
        c.hwid = newHwid();
        if (box) { box.value = c.hwid; box.dispatchEvent(new Event("input")); }
        if (more) more.open = true;
        checkBtn.click();
      } }, T("Создать HWID и проверить снова")) : null;
      say(false, errorText(e.message, c.type === "subscription" ? h("div", { class: "toolbar wrap mt-8" }, hwidFix, overrideBtn(true)) : null));
      primaryLabel(true);
      // The text that failed is marked, and the message under it is what a screen reader reads for it.
      const box = preview.closest(".drawer") && preview.closest(".drawer").querySelector({ link: '[data-field="link"]', wireguard: '[data-field="conf"]', json: '[data-field="json"]' }[c.type] || "#none");
      if (box) {
        preview.id = preview.id || "pv" + (++fieldSeq);
        box.setAttribute("aria-invalid", "true"); box.setAttribute("aria-describedby", preview.id);
        box.addEventListener("input", () => { box.removeAttribute("aria-invalid"); box.removeAttribute("aria-describedby"); }, { once: true });
      }
      return false;
    }
  };
  // A provider can be down or unreachable from the router while the address is right: «Готово»
  // checks the subscription, and this keeps it anyway.
  let force = false, checked = null;
  const overrideBtn = (bare) => { const b = h("button", { class: "btn small", type: "button", onclick: () => { force = true; topDrawer()._save(); } }, T("Сохранить без проверки")); return bare ? b : h("div", { class: "mt-8" }, b); };
  let autoT = null;
  const autoCheck = (text) => {
    clearTimeout(autoT);
    if (!/^\s*([a-z][a-z0-9+.-]*:\/\/\S{8,}|\[Interface\][\s\S]*\[Peer\])/i.test(text || "")) return;
    autoT = setTimeout(() => { if (topDrawer() && document.contains(preview)) check().catch(() => {}); }, 450);
  };
  const checkBtn = h("button", { class: "btn small", type: "button", onclick: async (ev) => {
    const b = ev.currentTarget; if (!hold(b)) return;
    try { await check(); } catch (e) { showError(topDrawer(), e); }
    release(b);
  } }, T("Проверить"));
  nameInput = bText(c, "name", { placeholder: c.type === "subscription" ? T("Из адреса, если пусто") : c.type === "link" ? T("Из ссылки, если пусто") : T("напр. NL"), "data-field": "name", maxlength: 64 });
  const nameField = field(T("Имя"), nameInput, T("Так сервер называется в «Серверах» и в секциях, которые его используют."));
  const kindBox = h("div", { "aria-live": "polite" });
  const kindText = (k) => ({ url: T("Это адрес подписки, а не ссылка сервера."), app: T("Это ссылка приложения на подписку, а не ссылка сервера."), base64: T("Похоже на содержимое подписки, а не на ссылку сервера: вставьте её https-адрес в тип «Подписка»."),
    many: T("Здесь несколько ссылок, а одна ссылка — один сервер. Добавьте их по одной или возьмите адрес подписки у провайдера.") })[k] || "";
  const kindNote = () => {
    const k = c.type === "link" ? linkKind(c.link) : "";
    preview.hidden = !!k;  // one message at a time: the note says what this is, the idle hint would contradict it
    fill(kindBox, k ? h("div", { class: "note" }, h("span", {}, kindText(k)),
      (k === "url" || k === "app") && isNew ? h("button", { class: "btn small", type: "button", "data-focus-key": "as-sub", onclick: () => {
        const url = String(c.link).trim(); closeDrawer(); editConnection(w, null, "subscription", paint, st, c.name, { url }); focusKey("url");
      } }, T("Открыть как «Подписку»")) : null) : null);
  };
  kindNote();
  const body = [];
  const users = isNew ? [] : serverUsers(orig.name);
  if (users.length) body.push(h("p", { class: "hint muted" }, h("span", {}, T("Используется в секциях: ") + users.map((x) => x.name).join(", ") + T(". Правка коснётся всех. Удалить сервер можно, когда ни одна секция его не использует."))));
  // A new server starts as a link; the other kinds are one click away, the name carries over.
  if (isNew) body.push(h("div", { class: "seg type-seg", role: "group", "aria-label": T("Тип сервера") }, Object.entries(CONN_TYPES).map(([k, t]) =>
    h("button", { type: "button", "aria-pressed": String(k === c.type), "data-focus-key": "ctype:" + k, onclick: () => {
      if (k === c.type) return;
      const carry = k === "subscription" && c.type === "link" && ["url", "app"].includes(linkKind(c.link)) ? { url: String(c.link).trim() } : null;
      closeDrawer(); editConnection(w, null, k, paint, st, c.name, carry); focusKey("ctype:" + k);
    } }, T(t)))));
  if (c.type === "link") {
    // The link first: it is what a provider hands out, and the name comes from it.
    const linkArea = bArea(c, "link", { "data-field": "link", placeholder: "vless://…  trojan://…  ss://…  hysteria2://…  tuic://…  vmess://…",
      oninput: (e) => {
        c.link = e.target.value;
        // a subscription address pasted into «Ссылка» of a new server: open it where it belongs, with a way back
        if (isNew && e.inputType === "insertFromPaste" && ["url", "app"].includes(linkKind(c.link))) {
          const url = String(c.link).trim(), name = c.name;
          closeDrawer(); editConnection(w, null, "subscription", paint, st, name, { url }); focusKey("url");
          toast(T("Это адрес подписки — открыт тип «Подписка»."), "", { label: T("Оставить ссылкой"), draft: true, run: () => { closeDrawer(); editConnection(w, null, "link", paint, st, name, { link: url }); } });
          return;
        }
        kindNote(); if (!linkKind(c.link)) autoCheck(c.link);
      } });
    // 0.4.6: a saved link carries its key (the UUID) like a subscription address does: hidden the same way,
    // what it is stays in sight.
    let linkBox = linkArea;
    if (!isNew && String(c.link || "").trim()) {
      linkBox = h("div", { class: "secret secret-link" }, h("span", { class: "mono small grow" }, linkSummary(c.link)),
        h("button", { class: "btn small", type: "button", "data-focus-key": "link-show", onclick: () => { linkBox.replaceWith(linkArea); linkArea.focus(); } }, T("Показать ссылку")));
    }
    body.push(field(T("Ссылка"), linkBox, !isNew && linkBox !== linkArea ? T("Скрыта, чтобы не попасть на скриншот: в ней ключ доступа.") : null), kindBox,
      h("div", { class: "check-row" }, checkBtn, preview), nameField,
      // 0.4.6: under «Дополнительно», not level with the name: it is not the fix for a link that «does not work».
      h("details", { class: "more", open: c.allow_insecure || c.reality_pq || /[?&](allowInsecure|insecure)=(1|true)/i.test(c.link || "") ? true : null }, h("summary", {}, T("Дополнительно")),
        ...realityPq(c),
        bCheck(c, "allow_insecure", T("Разрешить небезопасное: без проверки сертификата или без шифрования")),
        h("div", { class: "hint pull-up" }, T("Только для своего сервера с самоподписанным сертификатом: без проверки трафик можно перехватить."))));
  } else if (c.type === "wireguard") {
    body.push(nameField, field(T("Конфиг WireGuard или AmneziaWG (.conf)"), bArea(c, "conf", { "data-field": "conf", class: "ta-xl", oninput: (e) => { c.conf = e.target.value; autoCheck(c.conf); }, placeholder: "[Interface]\nPrivateKey = …\nAddress = 10.8.0.2/32\nJc = 4\n…\n\n[Peer]\nPublicKey = …\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0" }), T("Как в AmneziaVPN или WireGuard. DNS из файла не используется.")));
  } else if (c.type === "json") {
    c.json_text = c.json_text || (c.outbound ? JSON.stringify(c.outbound, null, 2) : "");
    body.push(nameField, field(T("Outbound sing-box (описание сервера в JSON)"), bArea(c, "json_text", { "data-field": "json", class: "ta-xl", placeholder: '{\n  "type": "vless",\n  "server": "…",\n  "server_port": 443\n}' }), T("Объект outbound sing-box %s; тег подставится сам.").replace("%s", S.core.current === "sing-box" ? "1.13" : "1.14")));
  } else {
    // The address first (it is what a provider hands out), the name can come from it; the rarely
    // touched fields wait under «Дополнительно».
    if (c.user_agent === "Happ") c.user_agent = HAPP_UA;  // what the router sends for the old default
    Object.assign(c, Object.assign({ user_agent: HAPP_UA, update_interval: "1h", prefix: "", suffix: "", rename: "", hwid: "", filter: { mode: "all" } }, c));
    c.patch_text = c.patch_text ?? (c.patch && Object.keys(c.patch).length ? JSON.stringify(c.patch, null, 2) : "");
    const key = isNew ? null : subKey(null, { shared: true, name: orig.name });
    const known = key && (S.status.subscriptions || {})[key];
    const advanced = c.user_agent !== HAPP_UA || c.update_interval !== "1h" || c.hwid || c.prefix || c.suffix || c.rename || c.patch_text || c.allow_insecure || c.reality_pq;
    // A loaded subscription opens on what the router has, not on «Вставьте и нажмите…».
    const lastErr = key && (S.subErr[key] || (known && known.error));
    if (known && known.updated) {
      fill(preview, T("На роутере: ") + plural(known.nodes, "сервер", "сервера", "серверов") + T(", загружено ") + fmtAgo(known.updated) + "."
        + (lastErr ? " " + T("Последняя попытка обновить не удалась: ") + noteParts(subReason(lastErr)).lead : ""), quotaView(quotaOf(known.userinfo)));
      if (lastErr) preview.className = "preview err";
      checkBtn.textContent = T("Проверить снова");
    } else if (lastErr) {
      preview.className = "preview err";
      fill(preview, T("Роутер не скачал её: ") + noteParts(subReason(lastErr)).lead);
      setTimeout(() => primaryLabel(true));  // the drawer and its footer exist once this body is mounted
    }
    const allNames = async () => (await api("subscriptions/preview", { method: "POST", body: { connection: subPayload(Object.assign({}, c, { filter: { mode: "all" } })), cached_key: key } })).names;
    body.push(
      // 0.4.7 (F12): a pasted address is checked at once, no «Проверить» click; typed by hand it waits.
      field(T("Адрес подписки"), urlBox = secret(c, "url", "https://…", "url", (e) => {
        if (e.inputType !== "insertFromPaste") return;
        let app = false;
        try { app = fromAppLink(); } catch (er) { showError(topDrawer(), er); return; }
        if (app) toast(T("Адрес подписки взят из ссылки приложения."), "ok");
        if (/^https:\/\/\S{8,}$/.test(String(c.url || "").trim())) autoCheck(c.url);
      }), T("Скрыт, чтобы не попасть на скриншот. Подойдёт и ссылка «Добавить в Happ» (happ://, v2raytun://…).")),
      // 0.4.7 (F11): the result of the check sits under the address it is about.
      h("div", { class: "check-row" }, checkBtn, preview),
      nameField,
      filterBox(c, "filter", T("Фильтр серверов"), allNames),
      h("details", { class: "more", open: advanced ? true : null }, h("summary", {}, T("Дополнительно")),
        h("div", { class: "row" }, field("User-Agent", bText(c, "user_agent")), field(T("Обновлять"), bSelect(c, "update_interval", [["30m", 30, "мин"], ["1h", 1, "ч"], ["3h", 3, "ч"], ["6h", 6, "ч"], ["12h", 12, "ч"], ["1d", 1, "д"]].map(([v, n, u]) => ({ v, t: T("раз в ") + n + " " + T(u) }))))),
        field(T("ID устройства (HWID)"), hwidRow(c),
          T("Нужен, если провайдер привязывает подписку к устройствам: без него такой провайдер отвечает 404. Роутер займёт одно место в лимите устройств.")),
        h("div", { class: "row" }, field(T("Префикс имён"), bText(c, "prefix")), field(T("Суффикс имён"), bText(c, "suffix"))),
        field(T("Переименование"), bArea(c, "rename", { class: "ta-2", placeholder: T("^HK-(.*)$ => Гонконг $1\n🇩🇪 => DE") }), T("«шаблон => замена» по строке, регулярные выражения.")),
        field(T("JSON-правка серверов"), bArea(c, "patch_text", { "data-field": "patch", class: "ta-3", placeholder: '{"tls": {"utls": {"enabled": true, "fingerprint": "chrome"}}}' }), T("Сливается с каждым сервером, кроме xhttp; null удаляет поле.")),
        ...realityPq(c, async () => numberedNames(await allNames())),
        bCheck(c, "allow_insecure", T("Разрешить небезопасные серверы: без проверки сертификата или без шифрования"))),
      known && known.updated ? h("div", { class: "toolbar wrap mt-12" }, h("span", { class: "muted" }, T("Загрузить серверы подписки снова, не дожидаясь расписания:")),
        h("button", { class: "btn small", type: "button", onclick: async (e) => {
          const b = e.currentTarget; if (!hold(b, T("Загружаю…"))) return;
          try {
            const r = await api("subscriptions/refresh", { method: "POST", body: { key } });
            if (r.warnings.length) { S.subErr[key] = r.warnings.join("; "); r.warnings.forEach((x) => toast(noteParts(x).lead, "err")); }
            else { delete S.subErr[key]; toast(subLoadedText(r), "ok"); }
            await setStatus((await api("state")).status);
          } catch (er) { toast(plainError(er.message).text, "err"); }
          release(b);
        } }, T("Обновить серверы"))) : null);
  }
  if (c.type === "wireguard" || c.type === "json") body.push(h("div", { class: "check-row" }, checkBtn, preview));
  const initial = JSON.stringify(c);
  if (isNew && c.type === "subscription" && appLinkUrl(c.url)) setTimeout(() => {  // the fields exist once mounted
    try { if (fromAppLink()) { say(true, T("Адрес подписки взят из ссылки приложения.")); autoCheck(c.url); } } catch (er) { showError(topDrawer(), er); }
  });
  const nested = !!topDrawer();  // inside a section editor its own «Готово» carries the hint
  drawer((isNew ? T("Новый сервер") : q(orig.name)) + " · " + T(CONN_TYPES[c.type]), body, {
    level: 2, draft: !nested,
    isDirty: () => JSON.stringify(c) !== initial,
    // A shared server in use is taken out of its sections first: deleting it would break them.
    onDelete: isNew || users.length ? null : () => {
      const i = w.connections.indexOf(orig);
      w.connections.splice(i, 1); paint();
      toast(T("Сервер ") + q(orig.name) + T(" удалён."), "", { label: T("Вернуть"), draft: true, run: () => { w.connections.splice(Math.min(i, w.connections.length), 0, orig); paint(); render(); } });
    },
    onSave: async () => {
      c.name = String(c.name || "").trim();
      if (c.type === "subscription") {
        c.url = String(c.url || "").trim();
        fromAppLink();
        if (!c.url.startsWith("https://")) throw new FieldError("url", T("Нужен https-адрес подписки"));
        if (!c.name) { c.name = nameFromUrl(c.url); nameInput.value = c.name; }
        // Downloaded once more only when the address or what shapes the names changed since the last check.
        const same = checked === subShape(c) || (!isNew && subShape(c) === subShape(orig));
        if (!force && !same) {
          hold(checkBtn);
          const ok = await check().finally(() => release(checkBtn));
          if (!ok) { preview.scrollIntoView({ block: "nearest" }); return false; }
        }
      } else if (!(await check())) return false;
      if (!topDrawer() || !topDrawer().contains(nameInput)) return false;  // 0.7.1: cancelled while the check ran
      if (!c.name) throw new FieldError("name", T("Укажите имя"));
      if (c.name.includes("/")) throw new FieldError("name", T("В имени не может быть «/»"));
      if (w.connections.some((x) => x !== orig && x.name === c.name)) throw new FieldError("name", T("В «Серверах» уже есть сервер ") + q(c.name));
      const renamed = !isNew && c.name !== orig.name;
      if (c.type === "subscription") {
        const p = subPayload(c);
        if (p.patch) c.patch = p.patch; else delete c.patch;
        delete c.patch_text;
      }
      if (c.type === "json") delete c.json_text;
      if (c.type === "link") c.link = String(c.link || "").trim();
      if (c.type === "wireguard") c.conf = String(c.conf || "").trim() + "\n";
      if (!c.allow_insecure) delete c.allow_insecure;
      if (!c.reality_pq || (c.type !== "link" && c.type !== "subscription")) delete c.reality_pq;
      const pqf = c.reality_pq && c.type === "subscription" ? filterClean(c.reality_pq_filter) : null;
      if (pqf) c.reality_pq_filter = pqf; else delete c.reality_pq_filter;
      if (isNew) w.connections.push(c); else w.connections[w.connections.indexOf(orig)] = c;
      if (isNew && st.onAdd) st.onAdd(c);
      // The sections follow a renamed shared server.
      const names = new Map(renamed ? [[orig.name, c.name]] : []), inFilters = c.type === "subscription" ? new Map() : names;
      if (renamed) { users.forEach((x) => renameServerRefs(x, names, inFilters)); noteRename(orig.name, c.name); }
      // 0.5.0: so does a section editor open underneath: it works on a copy that still held the old name.
      if (renamed && st.onRename) st.onRename(names, inFilters);
      paint();
    },
  });
}

// The device id a provider binds a subscription to. A new one is a new device for the provider (one more
// place in its limit, and the old id stops working), so replacing a set id can be taken back.
const HAPP_UA = "Happ/3.6.0";
function newHwid() {
  const a = new Uint8Array(8); crypto.getRandomValues(a);
  return "unikop-" + [...a].map((x) => x.toString(16).padStart(2, "0")).join("");
}
// 0.5.2: «REALITY для новых серверов» of a link or a subscription: the key share servers on Xray 26.9+
// require and the core sends only when asked to. Off unless needed: a server older than 25.6 fails with it.
// 0.5.3: names (source) — a subscription's servers: the switch can be for some of them only, the way
// «Фильтр серверов» picks them, since one list can hold servers on new and on old Xray.
function realityPq(c, names) {
  const official = S.core && S.core.current === "sing-box";
  const box = h("div", {});
  const paint = () => fill(box, c.reality_pq && names ? h("div", { class: "pq-for" },
    filterBox(c, "reality_pq_filter", T("Для каких серверов подписки"), names),
    h("div", { class: "hint pull-up" }, T("Если после включения один сервер перестал отвечать, а остальные заработали, — он на старом Xray: выберите «Все, кроме» и его."))) : null);
  paint();
  return [bCheck(c, "reality_pq", T("REALITY для новых серверов (Xray 26.9 и новее)"), paint),
    h("div", { class: "hint pull-up" }, T("Включите, если серверы с REALITY не отвечают, а в других приложениях работают. Серверы на Xray старше 25.6 с этой настройкой могут перестать отвечать.")
      + (official ? " " + T("Действует только с ядром sing-box-extended: Настройки → Система → Ядро.") : "")), box];
}
// 0.5.3: a provider's servers that share a name, as the tiles show them: «DE», «DE #2» (generator.unique)
function numberedNames(names) {
  const n = {};
  return names.map((x) => { n[x] = (n[x] || 0) + 1; return n[x] > 1 ? x + " #" + n[x] : x; });
}
// What a filter leaves in the config: only the fields of its mode, nothing for «Все».
function filterClean(f) {
  if (!f || !f.mode || f.mode === "all") return null;
  const [list, rx] = f.mode === "only" ? ["include", "include_regex"] : ["exclude", "exclude_regex"];
  const o = { mode: f.mode };
  if ((f[list] || []).length) o[list] = f[list].slice();
  if (String(f[rx] || "").trim()) o[rx] = String(f[rx]).trim();
  return o;
}
// The router's name_filter (model.py) for a name: Go's (?i) at the start is the JS flag i. A pattern JS
// cannot read matches nothing — the router checked it when it was saved.
// 0.5.3: Python's \w and \d take any letter and digit, JS's only ASCII ones: with the u flag they become
// Unicode classes; leading flags (?ims) become JS flags, \A and \Z the ends.
function pyRegExp(p) {
  const m = /^\(\?([imsx]+)\)/.exec(p);
  if (m && m[1].includes("x")) return /$^/;  // verbose patterns are not worth porting: say nothing about them
  const flags = m ? [...new Set(m[1])].join("") : "", body = m ? p.slice(m[0].length) : p;
  const cls = { w: ["[\\p{L}\\p{N}_]", "\\p{L}\\p{N}_"], W: ["[^\\p{L}\\p{N}_]", null], d: ["\\p{Nd}", "\\p{Nd}"], D: ["\\P{Nd}", "\\P{Nd}"] };
  let out = "", inClass = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === "\\" && i + 1 < body.length) {
      const nx = body[++i], c = cls[nx];
      if (c && (inClass ? c[1] : c[0])) out += inClass ? c[1] : c[0];
      else if (!inClass && nx === "A") out += "^";
      else if (!inClass && nx === "Z") out += "$";
      else out += ch + nx;
      continue;
    }
    if (ch === "[" && !inClass) inClass = true;
    else if (ch === "]" && inClass) inClass = false;
    out += ch;
  }
  try { return new RegExp(out, flags + "u"); } catch (e) { /* an escape JS refuses with u, Python takes */ }
  try { return new RegExp(body, flags); } catch (e) { return /$^/; }
}
// The router's name_filter (model.py) for a name. A pattern JS cannot read matches nothing — the router
// checked it when it was saved.
function nameFilterOk(f, name) {
  if (!f || !f.mode || f.mode === "all") return true;
  const exc = f.exclude_regex ? pyRegExp(f.exclude_regex) : null, inc = f.include_regex ? pyRegExp(f.include_regex) : null;
  if ((f.exclude || []).includes(name) || (exc && exc.test(name))) return false;
  if (f.mode === "only") return (f.include || []).includes(name) || !!(inc && inc.test(name));
  return true;
}
// generator.reality_pq_for: a tile's «DE #2» is also «DE»; «DE» stands for all of them, «DE #2» for that one
function realityPqFor(f, tileName) {
  const base = String(tileName).replace(/ #\d+$/, "");
  return f && f.mode === "only" ? nameFilterOk(f, base) || nameFilterOk(f, tileName) : nameFilterOk(f, base) && nameFilterOk(f, tileName);
}

// What a subscription was checked with. 0.5.2: without the REALITY switch — it changes neither the names
// nor the count, so turning it does not ask the provider for the list once more.
// 0.5.3: its own filter likewise, but for the patterns: a changed one goes through the router's check, which
// names a bad one before it reaches the draft.
const subShape = (c) => {
  const o = subPayload(c), f = c.reality_pq ? filterClean(c.reality_pq_filter) : null;
  delete o.reality_pq; delete o.reality_pq_filter;
  if (f && (f.include_regex || f.exclude_regex)) o.reality_pq_rx = [f.include_regex || "", f.exclude_regex || ""];
  return JSON.stringify(o);
};

function hwidRow(c, after) {
  const input = bText(c, "hwid", { "data-focus-key": "sub-hwid", "aria-label": T("ID устройства (HWID)"), spellcheck: "false", autocomplete: "off",
    placeholder: T("ID из приложения провайдера — или «Создать»"),
    oninput: (e) => { c.hwid = e.target.value; btn.textContent = c.hwid ? T("Создать новый") : T("Создать"); } });
  const set = (v) => { c.hwid = v; input.value = v; btn.textContent = v ? T("Создать новый") : T("Создать"); input.classList.remove("flash"); void input.offsetWidth; input.classList.add("flash"); };
  const btn = h("button", { class: "btn", type: "button", "data-focus-key": "sub-hwid-new", onclick: () => {
    const was = c.hwid;
    set(newHwid());
    if (after) after();
    toast(was ? T("Создан новый HWID: для провайдера это новое устройство.") : T("HWID создан — сохраните сервер."), "ok",
      was ? { label: T("Вернуть прежний"), draft: true, run: () => { set(was); if (after) after(); } } : null);
  } }, c.hwid ? T("Создать новый") : T("Создать"));
  return h("div", { class: "hwid-row" }, input, btn);
}
// ------------------------------------------------------------------ servers (the shared list)
// A server kept once and chosen in any section: a provider's subscription is added and downloaded once.
// onAdd: a section that asked for a new server gets it too.
function editSharedServer(orig, paint, type, onAdd, onRename) {
  if (orig) dropToasts("server:" + orig.name);
  S.cfg.servers = S.cfg.servers || [];
  // most owners start from a provider's subscription: a new server opens on it until there is one
  const first = S.cfg.servers.some((x) => x.type === "subscription") ? "link" : "subscription";
  editConnection({ name: "", connections: S.cfg.servers }, orig || null, orig ? orig.type : type || first, paint || render, { shared: true, savedName: null, onAdd, onRename });
}
// A shared server's state from its copies in the sections that use it (the core probes each as «Section/name»).
// «подписка «X» не скачалась: сервер ответил 404 — …» under a label that already says it: the reason alone.
const subReason = (msg) => String(msg).replace(/^[^:]*?(не скачалась|не обновлена|not updated|did not download)[^:]*:\s*/, "");
// 0.4.7: the plan as the provider tells it (subscription-userinfo): what is left and until when.
// warn: under a tenth of the traffic left, or three days to the end; over: it has ended.
function quotaOf(ui, now = nowSec()) {
  if (!ui || (!ui.total && !ui.expire)) return null;
  const parts = [];
  let warn = false, over = false;
  if (ui.total) {
    const left = Math.max(0, ui.total - (ui.used || 0));
    if (!left) { over = true; parts.push(T("трафик закончился")); }
    else { warn = left < ui.total / 10; parts.push(T("осталось ") + fmtBytes(left) + T(" из ") + fmtBytes(ui.total)); }
  }
  if (ui.expire) {
    const day = fmtDate(new Date(ui.expire * 1000), "dmy", { day: "numeric", month: "short", year: "numeric" });
    if (ui.expire <= now) { over = true; parts.push(T("срок истёк ") + day); }
    else { warn = warn || ui.expire - now < 3 * 86400; parts.push(T("до ") + day); }
  }
  return { text: parts.join(" · "), warn: warn || over, over };
}
const quotaView = (q) => q ? h("div", { class: "small " + (q.warn ? "fail-text" : "muted") + " sub-quota" }, q.text) : null;
// Subscriptions whose plan ends soon or has ended, by server name: «Обзор» says it before the servers stop.
function quotaAlerts() {
  return (S.cfg.servers || []).filter((c) => c.type === "subscription").map((c) => {
    const info = (S.status.subscriptions || {})[subKey(null, Object.assign({}, c, { shared: true }))];
    const q = quotaOf(info && info.userinfo);
    return q && q.warn ? { name: c.name, q } : null;
  }).filter(Boolean);
}
// What «Проверить» found for a subscription not downloaded yet: by its address, so a rename keeps it.
S.subPreview = {};
const subPreviewKey = (c) => [c.url, c.user_agent, c.hwid].map((x) => x || "").join("\n");
function subPendingText(c) {
  const p = S.subPreview[subPreviewKey(c)];
  return p ? plural(p.nodes, "сервер", "сервера", "серверов") + T(" при проверке · загрузятся при «Применить»") : T("серверы загрузятся при «Применить»");
}
function savedSubscription(c) {
  let saved = [];
  try { saved = JSON.parse(S.saved || "{}").servers || []; } catch (_) { /* nothing saved yet */ }
  return saved.find((x) => x.type === "subscription" && x.name === c.name
    && ["url", "user_agent", "hwid"].every((k) => (x[k] || "") === (c[k] || "")));
}
function sharedServerState(c) {
  const rt = S.runtime && !S.runtime.error ? S.runtime : null;
  const tags = serverUsers(c.name).map((x) => x.name + "/" + c.name);
  if (!tags.length) return { unused: true };
  let best = null;
  for (const tag of tags) {
    const md = memberDelay({ tag });
    const at = rt && rt.probed ? rt.probed[tag] : null;
    if (!best || (md.d && !best.d) || (at && !best.at)) best = { d: md.d, failed: md.failed, at };
  }
  return best;
}
// 0.7.1: the timer takes a new list of what runs by itself: with nothing edited there is no «Применить» to press.
function subLoadedText(r) {
  return !r.changed ? T("Подписка скачана, изменений нет") : r.auto ? T("Подписка скачана, список изменился: роутер применит его сам в течение минуты")
    : T("Подписка скачана, список изменился");
}
function stateText(x) {
  if (x.unused) return T("Не используется ни в одной секции — ядро его не проверяет.");
  const age = x.at ? T(" · проверка ") + fmtAgo(x.at) : "";
  return x.d ? T("Отвечает, ") + x.d + T(" мс") + age : x.failed ? T("Не отвечает на проверку") + age : T("Ещё не проверялся: проверка идёт, пока служба работает.");
}
VIEWS.servers = () => {
  const list = S.cfg.servers || [];
  const add = h("button", { class: "btn primary", type: "button", "data-focus-key": "add-server", onclick: () => editSharedServer(null, render) }, icon("plus"), T("Добавить сервер"));
  // Every server of the router lives here; a section only points at the ones it uses.
  if (!list.length) return [card(T("Серверов пока нет"), T("Добавьте подписку VPN-провайдера или отдельный сервер. Секции выбирают их в шаге «Куда отправлять», подписка скачивается один раз для всех."), null,
    h("div", { class: "card-body" }, h("div", { class: "toolbar wrap" },
      h("button", { class: "btn primary", type: "button", "data-focus-key": "add-server", onclick: () => editSharedServer(null, render, "subscription") }, icon("plus"), T("Подписка провайдера")),
      h("button", { class: "btn", type: "button", onclick: () => editSharedServer(null, render) }, T("Ссылка, WireGuard или JSON")))))];
  const state = (c, users, i) => {
    if (c.type === "subscription") {
      const key = subKey(null, Object.assign({}, c, { shared: true })), info = (S.status.subscriptions || {})[key];
      // The router keeps the last failed download (info.error): the reason survives a reload and shows
      // on every device. S.subErr only bridges the moment between a click and the next state.
      const failed = S.subErr[key] || (info && info.error);
      const quota = quotaView(quotaOf(info && info.userinfo));
      if (info && info.updated && !failed && !info.stale) return quota ? h("div", {}, h("span", { class: "muted" }, plural(info.nodes, "сервер", "сервера", "серверов") + " · " + fmtAgo(info.updated)), quota)
        : h("span", { class: "muted" }, plural(info.nodes, "сервер", "сервера", "серверов") + " · " + fmtAgo(info.updated));
      // The router downloads only what is saved: a new or changed subscription is fetched by «Применить».
      // 0.4.6: what «Проверить» found is said here, not «сначала «Применить»» over an empty row.
      if (!(info && info.updated) && !savedSubscription(c)) return h("span", { class: "muted" }, subPendingText(c));
      const btn = h("button", { class: "btn small sub-load", type: "button", "data-focus-key": "sub-load:" + i, onclick: async (e) => {
        e.stopPropagation(); const b = e.currentTarget; if (!hold(b, T("Загружаю…"))) return;
        try {
          const r = await api("subscriptions/refresh", { method: "POST", body: { key } });
          if (r.warnings.length) {
            // The reason stays in the row until the next try: a toast alone is gone before it is read.
            S.subErr[key] = r.warnings.join("; ");
            toast(noteParts(r.warnings[0]).lead, "err", { label: T("Открыть сервер"), key: "server:" + c.name,
              // 0.8.5: the server as it is now: after «Применить» this row's one is of the draft that was, an edit of it was lost
              run: () => { const now = sharedServer(c.name); if (now) editSharedServer(now, render); } });
          } else {
            delete S.subErr[key];
            toast(r.auto ? subLoadedText(r) : users.length ? T("Подписка скачана — нажмите «Применить», чтобы секции получили её серверы.")
              : T("Подписка скачана. Чтобы трафик пошёл через её серверы, выберите её в секции: шаг «Куда отправлять»."), "ok");
          }
          await setStatus((await api("state")).status);
        } catch (er) { S.subErr[key] = plainError(er.message).text; toast(S.subErr[key], "err"); }
        render(); focusKey("sub-load:" + i);
      } }, failed || (info && info.updated) ? T("Обновить серверы") : T("Загрузить серверы"));
      if (info && info.updated) {
        // Servers from the last good copy still work; say since when the list has not been renewed.
        const head = failed ? T("не обновляется") : T("давно не обновлялась");
        return h("div", { class: "sub-failed" }, h("span", { class: failed ? "fail-text" : "chip warn" }, head), " ", btn,
          h("div", { class: "muted small" }, plural(info.nodes, "сервер", "сервера", "серверов") + " " + T("с прошлого раза") + " · " + fmtAgo(info.updated)
            + (failed ? " · " : ""), failed ? noteView(subReason(failed)) : null), quota);
      }
      return failed ? h("div", { class: "sub-failed" }, h("span", { class: "fail-text" }, T("не скачалась")), " ", btn,
        h("div", { class: "muted small" }, noteView(subReason(failed)))) : btn;
    }
    if (!users.length) return h("span", { class: "muted" }, "—");
    const x = sharedServerState(c);
    // 0.4.6: the probe alone said «87 мс» in green while the server failed real traffic; the errors of
    // the last 15 minutes (as «Что не работает» counts them) stand beside it and open in «Трафике».
    const tags = users.map((u) => u.name + "/" + c.name);
    // 0.5.6: the journal read once for the table, not once per row (200 servers took 0.9 s on a phone)
    const errs = S.connlog && !S.connlog.error ? (recentAll || (recentAll = recentErrors().filter((e) => !itself(e)))).filter((e) => tags.some((t) => viaServer(e, t))) : [];
    if (!errs.length) return delayBadge(x.d, x.failed);
    const tag = tags.find((t) => errs.some((e) => viaServer(e, t)));
    return h("div", { class: "srv-health" }, delayBadge(x.d, x.failed), h("button", { class: "btn link-btn srv-errs", type: "button", "data-focus-key": "srv-errs:" + i,
      onclick: (e) => { e.stopPropagation(); go("monitor/conns?state=error&srv=" + encodeURIComponent(tag)); } },
      h("span", { class: "dot warn", "aria-hidden": "true" }), plural(errs.length, "ошибка", "ошибки", "ошибок") + T(" за 15 мин")));
  };
  let recentAll = null;
  const usedIn = (users) => users.map((x, i) => [i ? ", " : null, longName(x.name)]);
  const body = h("table", { class: "fit servers" }, h("thead", {}, h("tr", {}, h("th", {}, T("Сервер")), h("th", {}, T("Состояние")), h("th", { class: "hide-sm c-fmt" }, T("Формат")), h("th", { class: "hide-sm" }, T("Где используется")))),
    h("tbody", {}, list.map((c, i) => {
      const users = serverUsers(c.name), r = Object.assign({}, c, { shared: true });
      const sum = c.type === "subscription" ? connSummary(null, r).replace(T("подписка · "), "") : connSummary(null, r);
      return h("tr", { class: "clickable", "data-q": [c.name, T(CONN_TYPES[c.type]), sum, users.map((x) => x.name).join(" ")].join(" ").toLowerCase(), onclick: () => editSharedServer(c, render) },
        h("td", {}, h("div", { class: "cell-main" }, rowIco("server", users.length ? "blue" : ""), h("div", { class: "cell-text" },
          rowLink(c.name, () => editSharedServer(c, render), "server:" + i),
          h("div", { class: "muted small conn-addr" }, T(CONN_TYPES[c.type]) + " · " + sum),
          h("div", { class: "muted small show-sm" }, users.length ? [T("в секциях: "), usedIn(users)] : T("ни в одной секции"))))),
        h("td", { class: "srv-state-cell" }, state(c, users, i)),
        h("td", { class: "hide-sm c-fmt" }, h("div", { class: "conn-meta" }, connFormats(null, r).map((f) => h("span", { class: "chip fmt" }, f)))),
        h("td", { class: "hide-sm" }, users.length ? usedIn(users) : h("span", { class: "muted" }, T("ни в одной секции"))));
    })));
  // 0.4.6: with many single links, a search (in place, the list is not redrawn while typing) and one
  // step to take out the servers no section uses, with the way back.
  const unused = list.filter((c) => !serverUsers(c.name).length);
  const filter = (q) => { q = q.trim().toLowerCase(); body.querySelectorAll("tbody tr").forEach((tr) => { tr.hidden = !!q && !tr.dataset.q.includes(q); }); };
  // 0.4.7 (F12): one click re-tests every server in use, not section by section in each drawer.
  const groups = (S.runtime && !S.runtime.error && S.runtime.groups) || [];
  const testAll = groups.length ? h("button", { class: "btn small", type: "button", "data-focus-key": "srv-test-all", onclick: async (e) => {
    const b = e.currentTarget; if (!hold(b, T("Проверяю…"))) return;
    const res = await Promise.allSettled(groups.map((g) => api("groups/" + encodeURIComponent(g.tag) + "/test", { method: "POST", body: {} })));
    res.forEach((x, i) => { if (x.status === "fulfilled") noteTested(groups[i], x.value); });  // 0.7.1: a silent one reads «нет ответа»
    try { await loadRuntime(); } catch (_) { /* the rows keep the last delays */ }
    const bad = res.filter((x) => x.status === "rejected");
    render(); focusKey("srv-test-all");
    if (bad.length) toast(plainError(bad[0].reason.message).text, "err"); else toast(T("Задержка проверена"), "ok");
  } }, icon("refresh"), T("Проверить все")) : null;
  // 0.5.0: the search stays while it holds text: once the list fell to five the box went and the rows stayed hidden
  const tools = list.length > 5 || S.srvQ || unused.length > 1 || testAll ? h("div", { class: "card-body toolbar wrap srv-tools" }, testAll,
    list.length > 5 || S.srvQ ? h("input", { type: "search", value: S.srvQ || "", placeholder: T("Найти: имя, адрес, формат"), "aria-label": T("Найти сервер"), "data-focus-key": "srv-q",
      oninput: (e) => { S.srvQ = e.target.value; filter(S.srvQ); } }) : null,
    unused.length > 1 ? h("button", { class: "btn small", type: "button", onclick: () => {
      const was = S.cfg.servers.slice();
      S.cfg.servers = S.cfg.servers.filter((c) => serverUsers(c.name).length);
      render();
      toast(T("Убрано серверов, которые не используются: ") + unused.length + ".", "", { label: T("Вернуть"), draft: true,
        // 0.5.0: only the removed ones come back, each to its place: the old list as a whole undid a rename made since.
        run: () => { const cur = S.cfg.servers; unused.forEach((c) => { if (!cur.some((x) => x.name === c.name)) cur.splice(Math.min(was.indexOf(c), cur.length), 0, c); }); render(); } });
    } }, T("Убрать неиспользуемые") + " (" + unused.length + ")") : null) : null;
  if (S.srvQ) filter(S.srvQ);
  return [card(T("Все серверы"), [plural(list.length, "сервер", "сервера", "серверов"), T(" · секции выбирают их в шаге «Куда отправлять»")], add, [tools, h("div", { class: "table-wrap" }, body)])];
};

// ------------------------------------------------------------------ entries
VIEWS.entries = () => {
  const saved = (e) => S.status.entries.some((x) => x.id === e.id);
  const body = h("table", { class: "fit" }, h("thead", {}, h("tr", {}, h("th", {}, T("Название")), h("th", {}, T("VPN Client в UniFi")), h("th", { class: "hide-sm" }, T("Адрес")), h("th", {}, h("span", { class: "visually-hidden" }, T("Действия"))))),
    h("tbody", {}, S.cfg.entries.map((e) => h("tr", { class: "clickable", onclick: () => editEntry(e) },
      h("td", {}, h("div", { class: "cell-main" }, rowIco("vpn", tunnelOf(e.id).state === "up" ? "blue" : ""), h("div", { class: "cell-text" },
        rowLink(e.name || e.id, () => editEntry(e), "entry:" + e.id), e.name && e.name !== e.id ? h("div", { class: "muted small mono" }, e.id) : null))),
      h("td", { class: "tunnel" }, tunnelCell(e.id)),
      h("td", { class: "mono hide-sm" }, "127.0.0.1:" + e.port),
      h("td", { class: "actions" }, saved(e) ? h("a", { class: "btn small", href: "api/entries/" + encodeURIComponent(e.id) + "/conf", download: "unikop-" + e.id + ".conf", title: T("Скачать .conf"), "aria-label": T("Скачать .conf") + ": " + (e.name || e.id), onclick: (ev) => ev.stopPropagation() },
        icon("download"), h("span", { class: "hide-sm" }, ".conf")) : h("span", { class: "muted hide-sm" }, T("скачать можно после «Применить»")))))));
  return [
    card(T("Все точки входа"), T("Точка входа — WireGuard-сервер unikop на самом роутере. В UniFi он подключён как VPN Client, и через него Policy Engine отправляет устройства в секции. Обычно хватает одной, до четырёх — если удобнее делить по сетям или VLAN."),
      h("div", { class: "toolbar" }, h("button", { class: "btn", type: "button", onclick: () => go("setup") }, icon("plug"), T("Подключение к UniFi")),
        S.cfg.entries.length < 4 ? h("button", { class: "btn primary", onclick: () => editEntry(null), "data-focus-key": "add-entry" }, icon("plus"), T("Добавить точку входа")) : null),
      body, { help: helpLink("setup", T("Точки входа")) }),
  ];
};

function editEntry(e) {
  const isNew = !e;
  const used = S.cfg.entries.map((x) => x.port);
  let port = 51821; while (used.includes(port)) port++;
  const w = clone(e || { id: "", name: "", port });
  const initial = JSON.stringify(w);
  drawer(isNew ? T("Новая точка входа") : T("Точка входа ") + q(e.name || e.id), [
    field("ID", bText(w, "id", { placeholder: "tv", disabled: isNew ? null : true, "data-field": "id", maxlength: 16, autocapitalize: "off", spellcheck: "false" }), isNew ? T("Латиница, цифры и «-». Потом не меняется: ключи WireGuard привязаны к нему.") : T("ID не меняется: к нему привязаны ключи WireGuard.")),
    field(T("Название"), bText(w, "name", { placeholder: T("ТВ-приставки") })),
    field(T("Порт на 127.0.0.1"), bText(w, "port", { type: "number", inputmode: "numeric", min: 1024, max: 65535, "data-field": "port",
      // 0.5.0: kept as a number, the way it is stored: the same port typed again made the card «изменена»
      oninput: (ev) => { w.port = ev.target.value !== "" && Number.isFinite(+ev.target.value) ? +ev.target.value : ev.target.value; } }), T("Не занимайте порты VPN-сервера и Teleport UniFi.")),
  ], {
    draft: true,
    isDirty: () => JSON.stringify(w) !== initial,
    onDelete: isNew || S.cfg.entries.length === 1 ? null : () => {
      const i = S.cfg.entries.indexOf(e);
      S.cfg.entries.splice(i, 1);
      const refs = S.cfg.sections.filter((s) => (s.entries || []).includes(e.id)), had = refs.map((s) => ({ entries: s.entries, enabled: s.enabled }));
      const off = keepEntries(S.cfg.sections, S.cfg.entries), left = refs.map((s) => JSON.stringify(s.entries));
      toast(T("Точка входа ") + q(e.name || e.id) + T(" удалена.") + (refs.length ? " " + T("Убрана из секций: ") + refs.map((s) => s.name).join(", ") + "." : "") + offText(off), "", {
        label: T("Вернуть"), draft: true, run: () => {
          if (S.cfg.entries.some((x) => x.id === e.id)) return;
          S.cfg.entries.splice(Math.min(i, S.cfg.entries.length), 0, e);
          // the sections as they are now: one edited since is a new object with the same id
          S.cfg.sections.forEach((s) => {
            const k = refs.findIndex((r) => r === s || r._uid === s._uid);
            if (k < 0 || (s.entries || []).includes(e.id)) return;
            if (JSON.stringify(s.entries) === left[k]) s.entries = had[k].entries; else (s.entries = s.entries || []).push(e.id);
            // 0.7.1: on again only what this deletion switched off
            if (s.enabled === false && off.includes(refs[k].name)) { if (had[k].enabled === undefined) delete s.enabled; else s.enabled = had[k].enabled; }
          });
          render();
        } });
    },
    onSave: () => {
      const v = String(w.id).trim();
      if (!/^[a-z0-9][a-z0-9-]{0,15}$/.test(v)) throw new FieldError("id", T("ID: латиница в нижнем регистре, цифры и «-», до 16 символов"));
      if (S.cfg.entries.some((x) => x !== e && x.id === v)) throw new FieldError("id", T("Такой ID уже есть"));
      const p = +w.port; if (!(Number.isInteger(p) && p >= 1024 && p <= 65535)) throw new FieldError("port", T("Порт: 1024–65535"));
      if (S.cfg.entries.some((x) => x !== e && x.port === p)) throw new FieldError("port", T("Порт уже занят другой точкой входа"));
      // 0.8.5: the rest of the entry stays: an "mtu" set by hand was lost with a new name
      const next = { ...e, id: v, name: String(w.name || "").trim() || v, port: p };
      if (isNew) S.cfg.entries.push(next); else S.cfg.entries[S.cfg.entries.indexOf(e)] = next;
    },
  });
}

// ------------------------------------------------------------------ settings
// Two kinds of settings, kept apart: routing ones wait for «Применить» like sections do;
// language, the UniFi card and the core take effect the moment they are changed.
VIEWS.settings = () => {
  const st = ST();
  const rerender = () => render();
  // Sections «через сервер» that are on. Any other stays listed only while it is the current choice, marked: the core then
  // refuses (or sends direct, per «При сбое»). 0.8.5: also one whose action was changed: the field said «Напрямую» and took no press
  const sectionOpts = (empty, key) => [{ v: "", t: empty }, ...S.cfg.sections
    .filter((s) => (s.action === "connection" && s.enabled !== false) || s.name === st[key])
    .map((s) => ({ v: s.name, t: s.name + (s.action !== "connection" ? T(" — не через сервер") : s.enabled === false ? T(" — выключена") : "") }))];
  const onBlur = (el) => { el.addEventListener("change", () => afterPress(rerender)); return el; };
  const system = S.setTab === "system";
  const draftHere = changes().some((c) => c.go === "settings");
  const tabOn = (k) => S.setTab === k || (k === "routing" && !system);
  const tab = (k, label, note) => h("button", { role: "tab", type: "button", id: "settab-" + k, "aria-controls": tabOn(k) ? "settab-panel" : null, "aria-selected": String(tabOn(k)), tabindex: tabOn(k) ? null : "-1", "data-focus-key": "settab:" + k,
    onclick: () => { if (S.setTab === k) return; S.setTab = k; history.pushState(null, "", "#settings" + (k === "system" ? "/system" : "")); refreshTab(); render(); focusKey("settab:" + k); } },
    label, note ? h("span", { class: "count" }, note) : null);
  const head = [h("div", { class: "tabs settings-tabs", role: "tablist", "aria-label": T("Настройки"), onkeydown: menuArrows },
      tab("routing", T("Маршрутизация"), draftHere ? T("есть правки") : null), tab("system", T("Система"))),
    h("p", { class: "group-p" }, system ? T("Эти настройки не ждут «Применить»: меняются сразу.") : T("Вступает в силу после «Применить», вместе с секциями.")),
    h("nav", { class: "settings-toc", id: "settings-toc", "aria-label": T("Разделы настроек") })];
  // 0.4.6: the cards are the selected tab's panel, so a screen reader knows what the tabs switch
  const panel = (cards) => h("div", { role: "tabpanel", id: "settab-panel", "aria-labelledby": "settab-" + (system ? "system" : "routing") }, cards);
  if (system) return [...head, panel([serviceControlCard(), languageCard(), uiCard(), coreCard(), aboutCard(), updateCard(), notifyCard(), diagCard()])];
  return [...head, panel([
    card(T("Поведение трафика"), null, null, h("div", { class: "card-body" },
      field(T("Если сервер секции не отвечает"), bSelect(st, "on_failure", [
        { v: "direct", t: T("Пускать напрямую, пока сервер не ответит") },
        { v: "block", t: T("Блокировать трафик секции") }], rerender), T("Напрямую — сеть не пропадает; блокировать — ничего не уходит мимо прокси.") + " " + T("Проверка каждые 30 секунд по адресу проверки задержки: напрямую — после двух неудачных проверок подряд, обратно — после трёх удачных. Если пропал весь интернет, ничего не переключается.")),
      field(T("Адрес проверки задержки"), testUrlField(st, "latency_test_url", { focusKey: "latency-url", after: rerender }),
        T("По нему проверяются серверы и интернет напрямую. Секция может задать свой в «Самый быстрый».")),
      bCheck(st, "disable_quic", T("Отключить QUIC (HTTP/3) — сайты перейдут на TCP, это часто ускоряет YouTube через прокси"), rerender),
      bCheck(st, "bittorrent_direct", T("BitTorrent всегда напрямую"), rerender),
      bCheck(st, "private_direct", T("Локальные адреса (10.x, 192.168.x и т. п.) всегда напрямую"), rerender),
      // 0.4.8: one control: switching it on runs the check, which turns it on when the addresses come through
      // no aria-busy: it would swallow the click that switches it off; the countdown (role=status) says it is checking
      h("label", { class: "checks mb-12" }, toggle(!!st.preserve_source_ip || (srcipBusy && !srcipOff), (v) => { if (v) srcipRun(rerender); else { srcipOff = true; st.preserve_source_ip = false; rerender(); } }, { inLabel: true }),
        T("Сохранять IP устройств — нужно для условий «Только для устройств» и «Весь трафик устройств»")),
      h("div", { class: "hint muted srcip-hint" }, T("Служба видит устройства под их адресами, а не под адресом туннеля: UniFi перестаёт подменять адреса (NAT) для своего VPN Client."),
        st.preserve_source_ip ? null : [" ", T("При включении панель сначала проверит, что адреса доходят (20 с)."), srcipSsh()]),
      devicesField(st, "excluded_devices", T("Исключённые устройства"), T("Их трафик всегда идёт напрямую, мимо всех секций.")),
      // filled in but silently idle: said where it is typed, with the fix
      !st.preserve_source_ip && (st.excluded_devices || []).length ? note(T("Исключения сейчас не действуют: выключено «Сохранять IP устройств», и служба не отличает устройства.")) : null),
      { help: helpLink("srcip", T("Поведение трафика")) }),
    card("DNS", T("Домены секций узнаются из самих соединений: по имени сайта в начале TLS- и HTTP-соединения (SNI, Host). DNS решает другое: кто видит, какие сайты открывают устройства, и какой адрес сайта получит прокси."), null, h("div", { class: "card-body" },
      field(T("DNS устройств"), bSelect(st, "dns_mode", [
        { v: "unifi", t: T("DNS UniFi — как без unikop") },
        { v: "singbox", t: T("Через sing-box — на DNS-серверы ниже") }], rerender),
        st.dns_mode === "singbox"
          ? h("span", null, T("Запросы устройств к роутеру (порт 53) уходят в sing-box и дальше на первый DNS-сервер ниже; с «DNS через секцию» — через прокси. На местные имена (DHCP, .lan, .local) по-прежнему отвечает UniFi. Если ядро остановлено, устройства сами вернутся на DNS UniFi."),
            (st.dns_servers || []).some((x) => String(x).trim()) ? null : [" ", h("span", { class: "fail-text" }, T("Укажите DNS-сервер ниже (лучше https:// или tls://): без него запросы всё равно уйдут резолверу роутера, а через него провайдеру."))])
          : T("Устройства спрашивают DNS у UniFi, а он — у провайдера: провайдер видит имена всех сайтов, и прокси получает адрес, который выдал провайдер. В «Дополнительно» — DNS для запросов, которые устройства сами шлют на внешние серверы (8.8.8.8 и т. п.).")),
      st.dns_mode === "singbox" ? devicesField(st, "dns_devices", T("Только для устройств"), T("Устройства и сети, которые Policy Engine направляет в unikop. Только они получают ответы от sing-box и FakeIP; остальные спрашивают UniFi. Пусто — DNS через sing-box для всей сети, но без FakeIP.")) : null,
      st.dns_mode === "singbox" ? [
        bCheck(st, "fakeip", T("FakeIP для доменов секций"), rerender),
        h("div", { class: "hint muted hint-sub" }, T("Устройства получают для сайтов из списков адрес 198.18.x.x, а sing-box подключается к серверу по имени сайта — не по адресу, который выдал чужой DNS. Только для устройств выше: устройство, чей трафик идёт мимо unikop, по такому адресу никуда не попадёт."),
          st.fakeip && !(st.dns_devices || []).some((x) => String(x).split("#")[0].trim()) ? [" ", h("span", { class: "fail-text" }, T("Не включён: укажите устройства выше."))] : null)] : null,
      // 0.4.7 (F16): the card showed every DNS field at once (the routing tab ran 2700 px). What the chosen
      // mode needs stays in sight; the rest waits under «Дополнительно», open by itself when something there is set.
      // 0.8.5: an edit in it keeps it open: its only value cleared folded it away under the pointer and the focus.
      st.dns_mode === "singbox" ? field(T("DNS-серверы"), onBlur(bList(st, "dns_servers", { class: "ta-3", placeholder: "https://1.1.1.1/dns-query\ntls://dns.google\n8.8.8.8" })), T("Используется первый сервер из списка.")) : null,
      h("details", { class: "more", oninput: () => { S.dnsMore = true; }, open: S.dnsMore || (st.bootstrap_dns || []).some((x) => String(x).trim()) || (st.dns_strategy && st.dns_strategy !== "prefer_ipv4") || String(st.static_hosts || "").trim()
          || st.dns_detour_section || (st.dns_mode === "singbox" ? st.dns_fallback === "none" : (st.dns_servers || []).some((x) => (x = String(x).trim()) && x !== "https://1.1.1.1/dns-query")) ? true : null },
        // the reader's own open/close survives a re-render (a select here redraws the page); not «toggle»:
        // it also fires for the open set at creation
        h("summary", { "data-focus-key": "dns-more", onclick: (e) => { S.dnsMore = !e.currentTarget.parentElement.open; } }, T("Дополнительно")),
        st.dns_mode === "singbox" ? null : field(T("DNS-серверы"), onBlur(bList(st, "dns_servers", { class: "ta-3", placeholder: "https://1.1.1.1/dns-query\ntls://dns.google\n8.8.8.8" })), T("Используется первый сервер из списка. Пусто — резолвер самого роутера: надёжнее, не зависит от внешнего DNS.")),
        field(T("DNS через секцию"), bSelect(st, "dns_detour_section", sectionOpts(T("Напрямую"), "dns_detour_section"), rerender)),
        st.dns_mode === "singbox" ? field(T("Если DNS через sing-box не отвечает"), bSelect(st, "dns_fallback", [
        { v: "unifi", t: T("Временно на DNS UniFi") },
        { v: "none", t: T("Не переключать") }], rerender),
        st.dns_fallback === "none"
          ? T("Устройства остаются на sing-box: пока его DNS-сервер не отвечает, у них не открываются сайты, но имена не видит ни UniFi, ни провайдер. Остановка службы unikop всё равно возвращает устройства на DNS UniFi.")
          : T("Через полторы минуты без ответов устройства временно спрашивают UniFi (имена видит его DNS-сервер), а через минуту после восстановления возвращаются.")) : null,
        field(T("DNS для адресов DNS-серверов (bootstrap)"), onBlur(bList(st, "bootstrap_dns", { class: "ta-1", placeholder: T("напр. 77.88.8.8") })), T("Только IP. Через него роутер узнаёт адрес DNS-сервера, заданного именем, например dns.google.")),
        field(T("Адреса сайтов: IPv4 или IPv6"), bSelect(st, "dns_strategy", [{ v: "prefer_ipv4", t: T("Сначала IPv4") }, { v: "prefer_ipv6", t: T("Сначала IPv6") }, { v: "ipv4_only", t: T("Только IPv4") }, { v: "ipv6_only", t: T("Только IPv6") }], rerender)),
        field(T("Статические записи"), onBlur(bArea(st, "static_hosts", { class: "ta-2", placeholder: T("напр. 192.168.0.20 nas.home media.home") })), T("Как в hosts: IP и имена через пробел.")))), {}),
    card(T("Списки и наборы правил"), null, null, h("div", { class: "card-body" },
      h("div", { class: "row" },
        field(T("Обновлять"), bSelect(st, "update_interval", [["1h", 1, "ч"], ["3h", 3, "ч"], ["6h", 6, "ч"], ["12h", 12, "ч"], ["1d", 1, "д"], ["3d", 3, "д"], ["7d", 7, "д"]]
          .concat(["1h", "3h", "6h", "12h", "1d", "3d", "7d"].includes(st.update_interval) ? [] : [[st.update_interval, st.update_interval, ""]])
          .map(([v, n, u]) => ({ v, t: u ? (n === 1 && u === "ч" ? T("раз в час") : n === 1 && u === "д" ? T("раз в день") : T("раз в ") + n + " " + T(u)) : v })), rerender)),
        field(T("Скачивать через секцию"), bSelect(st, "lists_via_section", sectionOpts(T("Напрямую"), "lists_via_section"), rerender))),
      listsStatus()), {}),
    card(T("Уровень логов"), null, null, h("div", { class: "card-body" }, field(T("Уровень"), bSelect(st, "log_level", [["error", "error"], ["warn", "warning"], ["info", "info"], ["debug", "debug"]].map(([v, k]) => ({ v, t: T(LOG_LEVELS.find((x) => x[0] === k)[1]) + " · " + v })), rerender), T("Сколько пишет служба. «Всё и отладка» — для разбора проблем: журнал быстро растёт.")),
      h("div", { class: "hint" }, T("Смотреть: страница"), " ", h("button", { class: "btn link-btn", type: "button", onclick: () => go("logs") }, T("Логи")), T(", или по SSH:"), " ", cmd("journalctl -u unikop -f"))), {}),
    snapshotsCard(),
  ])];
};

// The configs that ran before the last applies: any of them opens as the draft.
S.snaps = { list: null, error: null, loading: false };
async function loadSnapshots() {
  S.snaps.loading = true;
  try { S.snaps.list = (await api("snapshots")).snapshots; S.snaps.error = null; } catch (e) { S.snaps.error = plainError(e.message).text; }
  S.snaps.loading = false;
  if (S.page === "settings") render();
}
// What opening a snapshot would change against the saved config, in a line.
const SNAP_OTHER = { settings: "настройки", servers: "серверы", entries: "точки входа" };
function snapDiffText(d) {
  const out = [];
  if (d.back.length) out.push(T("вернёт: ") + firstN(d.back, 2));
  if (d.gone.length) out.push(T("уберёт: ") + firstN(d.gone, 2));
  if (d.changed.length) {
    // what changes in each: «Российское (выключится)»; without the detail (an older router) the names alone
    const word = { on: T("включится"), off: T("выключится"), "on+edit": T("включится, другие условия"), "off+edit": T("выключится, другие условия") };
    const named = d.changed.map((n) => (d.how && word[d.how[n]] ? n + " (" + word[d.how[n]] + ")" : n));
    out.push(T("изменит: ") + firstN(named, 2));
  }
  if (d.order && !d.back.length && !d.gone.length) out.push(T("другой порядок секций"));
  if (d.other.length) out.push(T("иначе: ") + d.other.map((k) => T(SNAP_OTHER[k])).join(", "));
  // 0.4.8: «уберёт: Реклама» beside the date read as a past event: what opening it would do, said as such
  return out.length ? T("если открыть: ") + out.join(" · ") : T("совпадает с текущей");
}
// 0.4.6: the saved configuration as a file, and back: snapshots live on the router and go with it.
// 0.5.0: the whole setup in one file — the configuration, what Telegram writes about (never the bot's
// token or chat) and where updates come from. «Без серверов»: to share with someone, links, subscription
// addresses and WireGuard keys left out; on import, a section without servers takes this router's.
const SETUP_KIND = "unikop-setup";
async function exportSetup(withServers) {
  const cfg = JSON.parse(S.saved || "{}");
  if (!withServers) {
    cfg.servers = [];
    (cfg.sections || []).forEach((s) => { s.connections = []; });
  }
  const out = { kind: SETUP_KIND, format: 1, version: S.version || "", exported: new Date().toISOString(), servers: !!withServers, config: cfg };
  // review of 0.5.0: a file for others carries no addresses: a Bot API or proxy of the sender's would get
  // the receiver's bot token and every message. Only events and quiet hours go, and only with a bot.
  try {
    const n = S.ntf.data && !S.ntf.data.error ? S.ntf.data : await api("notify");
    if (n.set) out.telegram = Object.assign({ events: n.events, quiet: n.quiet || "" }, withServers && n.api ? { api: n.api } : {});
  } catch (_) { /* an older router: the file goes without it */ }
  if (withServers) {
    try {
      const d = (S.upd.data || await api("update")).download || {};
      if (d.mirror || d.proxy) out.download = { mirror: d.mirror || "", proxy: d.proxy || "" };
    } catch (_) { /* the same */ }
  }
  const a = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(out, null, 2) + "\n"], { type: "application/json" })),
    download: "unikop-" + (withServers ? "setup" : "setup-no-servers") + "-" + new Date().toISOString().slice(0, 10) + ".json" });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
// The settings beside the configuration: they take effect at once, so they are offered, not taken.
async function importExtras(file) {
  try {
    const done = [];
    let noBot = false;
    if (file.telegram) {
      // the router keeps alert settings only with a bot: the token is never in the file
      if ((await api("notify")).set) {
        await api("notify", { method: "POST", body: Object.assign({ events: file.telegram.events, quiet: file.telegram.quiet || "" }, file.telegram.api ? { api: file.telegram.api } : {}) });
        done.push(T("уведомления"));
      } else noBot = true;
    }
    if (file.download) {
      await api("update/source", { method: "POST", body: { mirror: file.download.mirror || "", proxy: file.download.proxy || "" } });
      done.push(T("загрузка обновлений"));
    }
    S.ntf.data = null; S.ntf.loading = false; S.upd.data = null;
    toast((done.length ? T("Перенесено: ") + done.join(", ") + "." : "") +
      (noBot ? (done.length ? " " : "") + T("Уведомления не перенесены: сначала подключите бота (Настройки → Система → Уведомления в Telegram).") : ""), done.length ? "ok" : "");
    render();
  } catch (e) { toast(plainError(e.message).text, "err"); }
}
// 0.8.5: the first part of a file that no page can draw (a null, a word for a list), in the reader's words: it
// opened as a draft and every page went blank. What the values mean is the router's to check.
const whole = (list) => Array.isArray(list) && list.every((x) => x && typeof x === "object");
function configFlaw(cfg) {
  const lists = (x, like) => Object.keys(like).every((k) => !x[k] || !Array.isArray(like[k]) || Array.isArray(x[k]));
  const sound = (s) => ACTIONS[s.action] && lists(s, newSection()) && [s.connections, s.rule_sets].every((v) => !v || whole(v));
  const i = cfg.sections.findIndex((s) => !sound(s));
  return i >= 0 ? T("секция ") + q(cfg.sections[i].name || "№" + (i + 1)) : cfg.servers && !whole(cfg.servers) ? T("серверы")
    : cfg.entries && !whole(cfg.entries) ? T("точки входа") : !lists(cfg.settings || {}, ST()) ? T("настройки") : null;
}
function importConfig() {
  const inp = h("input", { type: "file", accept: ".json,application/json", hidden: true, onchange: async () => {
    const f = inp.files && inp.files[0]; inp.remove();
    if (!f) return;
    let file;
    try { file = JSON.parse(await f.text()); } catch (e) { toast(T("Файл не JSON: ") + e.message, "err"); return; }
    const setup = file && file.kind === SETUP_KIND;
    const cfg = setup ? file.config : file;  // a configuration alone: the file of 0.4.6–0.4.8
    if (!cfg || !whole(cfg.sections)) { toast(T("Это не конфигурация unikop: в файле нет списка секций."), "err"); return; }
    // 0.8.5: the router's own default; and a file without a version is its first one there, where a section has an
    // "outbound" and no action: a «Блокировать» written by hand came out as «Напрямую»
    if (cfg.version < 2 || (!cfg.version && cfg.sections.some((s) => "outbound" in s))) { toast(T("Файл слишком старого формата (версия 1): панель его не открывает."), "err"); return; }
    if (!cfg.version) cfg.version = JSON.parse(S.saved || "{}").version || 3;
    for (const s of cfg.sections) if (!s.action) s.action = "connection";
    const flaw = configFlaw(cfg);
    if (flaw) { toast(T("Файл конфигурации повреждён: ") + flaw + ".", "err"); return; }
    let missing = [], off = [];
    if (setup && !file.servers) {
      // a section of the same name keeps this router's servers; the shared list comes along for them
      const cur = JSON.parse(S.saved || "{}");
      cfg.servers = clone(cur.servers || []);
      // 0.7.1: and its entry points: UniFi's VPN Client is set up with their ports, those of the file lead nowhere
      cfg.entries = clone(cur.entries || []);
      off = keepEntries(cfg.sections, cfg.entries);
      cfg.sections.forEach((s) => {
        if (s.action !== "connection" || (s.connections || []).length) return;
        const mine = (cur.sections || []).find((x) => x.name === s.name && (x.connections || []).length);
        if (mine) s.connections = clone(mine.connections); else missing.push(s.name);
      });
    } else if (!cfg.entries) {  // 0.8.5: a file of sections alone, written by hand: the same dead pages
      cfg.entries = JSON.parse(S.saved || "{}").entries || [];
      off = keepEntries(cfg.sections, cfg.entries);
    }
    openConfig(cfg, T("Конфигурация из файла ") + q(f.name) + T(" открыта как черновик: проверьте изменения и нажмите «Применить».") +
      (missing.length ? " " + T("Без серверов: ") + firstN(missing.map(q), 3) + T(" — добавьте их в секциях.") : "") + offText(off));
    if (setup && (file.telegram || file.download)) {
      // the addresses are named: through them go the bot token and the downloads
      const tg = file.telegram || {}, dl = file.download || {};
      const where = [tg.api ? T("адрес Bot API ") + tg.api : "", dl.mirror ? T("зеркало ") + dl.mirror : "", dl.proxy ? T("прокси ") + dl.proxy : ""].filter(Boolean);
      setTimeout(() => toast(T("В файле ещё настройки уведомлений Telegram и загрузки обновлений. Они действуют сразу, без «Применить».") +
        (where.length ? " " + T("Через эти адреса пойдут токен бота и загрузки — переносите, только если файл ваш: ") + where.join(", ") + "." : ""), "",
        { label: T("Перенести"), run: () => importExtras(file) }), 400);
    }
  } });
  document.body.append(inp); inp.click();
}
function snapshotsCard() {
  const sn = S.snaps;
  if (!sn.list && !sn.error && !sn.loading) loadSnapshots();
  const body = sn.error ? h("div", { class: "card-body" }, h("p", { class: "err-text" }, sn.error))
    : !sn.list ? h("div", { class: "card-body muted" }, T("Загружаю…"))
    : !sn.list.length ? h("div", { class: "card-body muted" }, T("Пока пусто: снимок появится после следующего «Применить», которое что-то изменит."))
    : h("table", { class: "snaps" }, h("tbody", {}, sn.list.map((x) => h("tr", {},
        h("td", {}, T("работала до ") + fmtTime(x.at), h("div", { class: "muted small" }, fmtAgo(x.at))),
        h("td", { class: "muted" }, plural(x.sections, "секция", "секции", "секций") + (x.enabled !== x.sections ? T(", включено ") + x.enabled : ""),
          x.diff ? h("div", { class: "small snap-diff" }, snapDiffText(x.diff)) : null),
        h("td", { class: "act" }, h("button", { class: "btn small", type: "button", onclick: () => openSnapshot(x.id, x.at) }, T("Открыть как черновик")))))));
  const file = h("div", { class: "card-body snap-file" },
    h("div", { class: "toolbar wrap" },
      h("button", { class: "btn small", type: "button", "data-focus-key": "setup-export", onclick: () => exportSetup(true) }, icon("download"), T("Скачать настройку")),
      h("button", { class: "btn small", type: "button", "data-focus-key": "setup-share", onclick: () => exportSetup(false) }, icon("download"), T("Без серверов — поделиться")),
      h("button", { class: "btn small", type: "button", "data-focus-key": "setup-import", onclick: importConfig }, T("Загрузить из файла…"))),
    h("p", { class: "hint muted" }, T("Настройка — секции, серверы, параметры, уведомления (без токена бота) и загрузка обновлений; ключей точек входа (VPN Client в UniFi) в ней нет. В полном файле ссылки серверов и адреса подписок: храните его как пароль. Файл «без серверов» можно отдать другому: у секций с теми же названиями останутся ваши серверы. Загруженное откроется черновиком.")));
  return card(T("Прежние конфигурации"), T("Перед каждым «Применить», которое что-то меняет, роутер сохраняет конфигурацию, работавшую до него. Последние 10."), null, [body.tagName === "TABLE" ? h("div", { class: "table-wrap" }, body) : body, file]);
}

// A long page: its cards as a strip that stays under the header, built from the cards' own titles.
// 0.5.6: filled by render() before the page is painted. Filled a task later, the strip came after the
// first paint: every refresh of «Настройки» showed the page without it, then pushed everything down.
function settingsToc() {
  const toc = $("settings-toc");
  if (!toc) return;
  const top = document.querySelector(".top");
  const sticky = top && getComputedStyle(top).position === "sticky";
  document.documentElement.style.setProperty("--top-h", (sticky ? top.getBoundingClientRect().height : 0) + "px");
  const items = [...$("content").querySelectorAll(".group-h, .card-head h2, .card-head h3")].map((el) => {
    if (el.classList.contains("group-h")) return h("span", { class: "toc-group" }, el.textContent);
    const name = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join("").trim();
    const target = el.closest(".card");
    return h("button", { class: "toc-link", type: "button", onclick: () => {
      target.scrollIntoView({ block: "start" });
      const f = target.querySelector(FOCUSABLE); if (f) f.focus({ preventScroll: true });
    } }, name);
  });
  fill(toc, items);
}

// Downloaded lists of the running config: when each was updated, the last error, «update now».
S.lst = { data: null, busy: false, open: false };
async function loadLists() {
  try { S.lst.data = await api("lists"); } catch (_) { S.lst.data = null; }
  if (S.page === "settings" && S.setTab === "routing") render();  // 0.5.6: not a repaint of «Система» for a card it lacks
}
function listsStatus() {
  const L = S.lst, d = L.data;
  if (!d) return h("div", { class: "lists-status muted" }, T("Загрузка списков…"));
  const items = d.items || [];
  if (!items.length) return h("div", { class: "lists-status muted" }, T("Встроенных списков и наборов правил в секциях пока нет."));
  const bad = items.filter((i) => i.error), none = items.filter((i) => !i.file);
  const oldest = Math.min(...items.filter((i) => i.file).map((i) => i.file.updated_at));
  const now = async () => {
    L.busy = true; render();
    try {
      const r = await api("lists/update", { method: "POST", body: {} });
      L.data = r.status;
      const failed = (r.status.items || []).filter((i) => i.error).length;
      toast(failed ? plural(failed, "список не обновился", "списка не обновились", "списков не обновились") : r.rebuilt ? T("Списки обновлены, конфигурация пересобрана") : T("Списки обновлены"), failed ? "warn" : "ok");
    } catch (e) { toast(plainError(e.message).text, "err"); }
    L.busy = false; render(); focusKey("lists-now");
  };
  const name = (i) => i.title || i.url.replace(/^https:\/\//, "");
  const row = (i) => h("tr", { class: i.error ? "bad" : "" },
    h("td", { class: "ls-name" }, h("span", {}, name(i)), i.key.endsWith("-ip") ? h("small", { class: "muted" }, " · " + T("подсети")) : null,
      h("small", { class: "ls-url" }, i.url)),
    h("td", {}, i.file ? [fmtBytes(i.file.size), h("span", { class: "muted" }, " · " + i.file.format.toUpperCase())] : h("span", { class: "muted" }, "—")),
    h("td", {}, i.file ? fmtAgo(i.file.updated_at) : T("не скачан"), i.error ? h("small", { class: "field-error" }, i.error) : null));
  return h("div", { class: "lists-status" },
    h("div", { class: "upd-row" },
      h("span", {}, bad.length || none.length ? h("span", { class: "dot warn", "aria-hidden": "true" }) : h("span", { class: "dot ok", "aria-hidden": "true" }), " ",
        plural(items.length, "файл", "файла", "файлов"), " · ",
        none.length ? none.length + T(" не скачано") : T("старейший обновлён ") + fmtAgo(oldest),
        bad.length ? " · " + bad.length + T(" с ошибкой") : ""),
      h("button", { class: "btn small", type: "button", "data-focus-key": "lists-now", ...waitAttr(L.busy), onclick: now }, icon("restart"), L.busy ? T("Обновляю…") : T("Обновить сейчас")),
      h("button", { class: "btn small link-btn", type: "button", "aria-expanded": String(L.open), onclick: () => { L.open = !L.open; render(); } }, L.open ? T("Скрыть") : T("Подробнее"))),
    L.open ? h("div", { class: "table-wrap" }, h("table", { class: "ls-table" },
      h("thead", {}, h("tr", {}, h("th", {}, T("Список")), h("th", {}, T("Размер")), h("th", {}, T("Обновлён")))),
      h("tbody", {}, items.map(row)))) : null,
    h("p", { class: "hint" }, T("Здесь списки работающей конфигурации; добавленные в секции начнут скачиваться после «Применить». Если файл не скачался, работает прежний.")));
}

function languageCard() {
  // Saved on its own: nothing is rebuilt or restarted, and unsaved edits elsewhere stay as they are.
  // 0.5.0: busy, not disabled, while it switches (the focus stayed on the page, not on the list)
  const pick = select(LANG, Object.entries(LANGS).map(([v, t]) => ({ v, t })), { "data-focus-key": "lang", onchange: async (e) => {
    const lang = e.target.value;
    if (e.target.getAttribute("aria-busy") === "true") return;
    e.target.setAttribute("aria-busy", "true"); e.target.setAttribute("aria-disabled", "true");
    try {
      // the dictionary first: saved English with no words for it would leave a Russian page under it
      if (!(await loadWords(lang))) throw new Error(T("не удалось загрузить перевод — проверьте связь с роутером"));
      await api("language", { method: "PUT", body: { language: lang } });
      setLang(lang);
      const saved = JSON.parse(S.saved); saved.settings.language = lang; S.saved = JSON.stringify(saved);
      S.cfg.settings.language = lang;
      { const st2 = await api("state"); S.lists = st2.lists || S.lists; S.listSources = st2.list_sources || S.listSources;  // list notes in the new language
        // 0.5.0: the language is written into config.json, so its revision moves: with the old one the next
        // «Применить» was refused as «изменили в другом месте». Taken only if nothing else changed there.
        if (st2.revision && JSON.stringify(st2.config) === S.saved) S.revision = st2.revision; }
      S.historyAt = 0;  // the switch reasons in the history come in the language asked for: asked again
    } catch (er) { toast(plainError(er.message).text, "err"); }
    render(); focusKey("lang");
  } });
  return card(T("Язык"), null, null, h("div", { class: "card-body" },
    field(T("Язык интерфейса"), pick, T("Панель, сообщения об ошибках и карточка в Settings → VPN."))));
}

// 0.5.6: the state is asked once per opening of «Настройки», not by every render(): each refresh of the
// page showed «Проверяю…» in place of the card, then the card again.
let uiAsking = null, uiSeq = 0;
// 0.5.6: a tab shows what it had while its data is asked again (go(), a click on the tab)
function refreshTab() { if (S.setTab === "system") return Promise.all([loadUi(), loadNotify()]); return S.snaps.loading ? null : loadSnapshots(); }
// fresh: a new question even with one in flight — after «Встроить»/«Убрать» an answer asked before it is old
function loadUi(fresh) {
  if (uiAsking && !fresh) return uiAsking;
  const seq = ++uiSeq;
  return uiAsking = api("ui").then((st) => { if (seq === uiSeq) S.uiEmbed = { st }; }, (e) => { if (seq === uiSeq) S.uiEmbed = { error: e.message }; })
    .finally(() => { if (seq !== uiSeq) return; uiAsking = null; if (S.page === "settings" && S.setTab === "system") render(); });
}
// 0.8.5: the answer may draw the button pressed away: the focus goes to the one in its place, but not out of the field
// where the owner types meanwhile
async function uiAgain(key) {
  const a = document.activeElement, on = a && a.dataset.focusKey === key;
  await loadUi(true);
  if (on && document.activeElement === document.body) focusKey(S.uiEmbed && S.uiEmbed.error ? "ui-retry" : "ui-embed");
}
function uiCard() {
  const box = h("div", { class: "card-body" });
  const u = S.uiEmbed;
  if (!u) { loadUi(); fill(box, h("div", { class: "muted" }, T("Проверяю…"))); }
  else if (u.error) {
    // 0.5.6: asked once per visit now, so a failure has its own way to ask again
    fill(box, h("div", { class: "muted mb-12" }, plainError(u.error).text),
      h("button", { class: "btn small", type: "button", "data-focus-key": "ui-retry", onclick: (e) => {
        if (hold(e.currentTarget)) uiAgain("ui-retry");  // the error stays until the answer: the focus stays on the button
      } }, T("Повторить")));
  }
  else {
    const st = u.st, on = st.enabled && st.active;
    fill(box,
      h("p", { class: "mt-0 mb-12" }, on ? T("Панель встроена: Settings → VPN → «Unikop».") : T("Добавить карточку «Unikop» в Settings → VPN интерфейса UniFi Network. Файлы UniFi не меняются, и карточку можно убрать здесь же.")),
      typeof st.error === "string" && st.error && st.enabled ? h("p", { class: "muted mt-0 mb-12" }, st.error) : null,
      h("div", { class: "toolbar wrap" },
        h("button", { class: "btn", type: "button", "data-focus-key": "ui-embed", onclick: async (e) => {
          if (!hold(e.currentTarget)) return;
          try { await api("ui", { method: "POST", body: { enable: !on } }); toast(on ? T("Встраивание убрано") : T("Встроено. Откройте ссылку «Сбросить кеш», чтобы увидеть карточку."), "ok"); }
          catch (er) { toast(plainError(er.message).text, "err"); }
          // asked again: what the router did, not what was asked of it. 0.8.5: the button stays, busy, until the answer:
          // drawn away for «Проверяю…», it took the focus with it
          uiAgain("ui-embed");
        } }, on ? T("Убрать из интерфейса UniFi") : T("Встроить в интерфейс UniFi")),
        on ? h("a", { class: "btn", href: "refresh", target: "_top" }, T("Сбросить кеш и открыть")) : null));
  }
  return card(T("Интерфейс UniFi"), null, null, box, { help: helpLink("embed", T("Интерфейс UniFi")) });
}

// What runs is a line; changing it is rare and restarts the core, so it waits under «Дополнительно»
// behind a question that says what will happen.
let coreAsk = null;
function coreCard() {
  const cur = S.core.current || "extended";
  // What to pick first, how it works second (smaller): the choice is made on the first line.
  const notes = {
    extended: [T("Рекомендуется для UniFi: один процесс, сам умеет AmneziaWG и xhttp. Проверено на UDM SE."),
      T("sing-box 1.14 в отдельном сетевом пространстве; VPN Client UniFi подключается к нему через NAT.")],
    "sing-box": [T("Официальная сборка sing-box 1.13 — если с рекомендуемым ядром что-то не так."),
      T("Работает прямо на шлюзе. Для AmneziaWG и xhttp сама скачивает и запускает второй процесс, sing-box-forkop.")],
  };
  const sizes = CORE_MB;
  const info = (n) => S.core.available.find((c) => c.name === n) || { name: n, title: n };
  const now = info(cur);
  const live = S.status.service === "active";
  const run = async (name, btn) => {
    if (dirty()) { toast(T("Сначала сохраните или отмените изменения"), "warn"); return; }
    if (btn && !hold(btn, name === cur ? T("Устанавливаю…") : T("Переключаю…"))) return;
    try {
      const r = await postCore(name);
      r.warnings.forEach((w) => toast(w, "warn"));
      toast(name === cur ? T("Ядро установлено") : T("Ядро переключено"), "ok");
      coreAsk = null;
      await loadKeeping();  // 0.7.1: a slow download takes minutes and the panel stays usable: what was edited meanwhile stays
      const ran = JSON.parse(S.saved).core;
      if (ran) S.cfg.core = ran;  // the switch is made; the draft must not undo it
      await loadRuntime();
    } catch (e) { toast(plainError(e.message).text, "err"); }
    render();
  };
  // Three different facts — chosen, installed, running — each said only when it is true.
  const line = (dot, text, extra) => h("div", { class: "svc-line" }, h("span", { class: "dot " + dot, "aria-hidden": "true" }), h("span", {}, text, extra || null));
  const state = now.installed
    ? line(live ? "ok" : "warn", (live ? T("Работает: ") : T("Выбрано, но служба не работает: ")) + now.title)
    : [line("warn", T("Выбрано: ") + now.title + T(" — файл ядра не установлен")),
      h("p", { class: "muted core-why" }, live
        ? T("Служба ещё работает на уже запущенном процессе, но следующий перезапуск (или «Применить») не удастся, пока ядро не установлено.")
        : T("Без файла ядра служба не запустится.")),
      h("div", { class: "toolbar" }, installCoreButton("primary"))];
  // forkop is a sidecar, not a choice; it stays listed only while an old install still runs on it.
  const options = S.core.available.filter((c) => c.name !== "forkop" || c.name === cur);
  const others = options.filter((c) => c.name !== cur);
  const ask = coreAsk ? info(coreAsk) : null;
  const askBox = ask ? h("div", { class: "svc-ask", role: "group", "aria-label": T("Переключить ядро?") },
    h("p", {}, h("b", {}, T("Переключить на ") + ask.title + "?"), " ",
      T("Служба unikop перезапустится, соединения устройств оборвутся на несколько секунд.") + (ask.installed ? "" : " " + T("Будет скачано ~%s МБ.").replace("%s", sizes[ask.name] || 12)) + " " + T("Если новое ядро не запустится, вернётся прежнее.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn primary", type: "button", "data-focus-key": "core-yes", ...waitAttr(S.coreBusy), onclick: (e) => run(ask.name, e.currentTarget) }, T("Переключить")),
      h("button", { class: "btn", type: "button", onclick: () => { coreAsk = null; render(); focusKey("core-pick:" + ask.name); } }, T("Отмена")))) : null;
  const more = h("details", { class: "more", open: coreAsk ? true : null }, h("summary", {}, T("Дополнительно: другое ядро")),
    options.map((c) => h("div", { class: "radio-card" + (c.name === cur ? " on" : "") },
      h("div", { class: "grow" }, h("div", {}, c.title,
          c.name === cur ? h("span", { class: "chip blue ml-8" }, c.installed ? T("выбрано") : T("выбрано · не установлено")) : null,
          c.name === "extended" && c.name !== cur ? h("span", { class: "chip ml-8" }, T("рекомендуется")) : null),
        h("div", { class: "fs-m mt-2" }, (notes[c.name] || [""])[0]),
        notes[c.name] ? h("div", { class: "muted fs-s mt-2" }, notes[c.name][1]) : null),
      c.name === cur ? null : h("button", { class: "btn small", type: "button", "data-focus-key": "core-pick:" + c.name, ...waitAttr(S.busy),
        onclick: () => { coreAsk = c.name; render(); focusKey("core-yes"); } }, T("Переключить…")))),
    askBox, others.length ? null : h("div", { class: "muted" }, T("Других ядер нет.")));
  return card(T("Ядро"), null, null, h("div", { class: "card-body core-body" }, state, more), { help: helpLink("cores", T("Ядро")) });
}

// ------------------------------------------------------------------ traffic: shared words
// The rule and the chain in the panel's words: which section caught it and which server carries it.
// sing-box's own text stays in the details. A direct or blocked connection is matched back to the
// first section whose lists or own domains the rule names.
// sing-box prints a rule as «domain_suffix=[ru xn--p1ai] port=443 => route(direct)», a long list cut at three.
// 0.7.1: whole items are compared, in the form the router writes them (generator.py), and the action counts:
// a section «Напрямую» did not block. The same as _rule_section in notify.py.
const RULE_CATCHES = [["rule_set"], ["domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"], ["port", "port_range"], ["source_ip_cidr"], ["inbound"]];
function netText(x) {  // 10.0.0.5/24 → 10.0.0.0/24, an address → /32 or /128; not an address → null
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\/(\d+))?$/.exec(x);
  if (m) {
    const bits = m[5] === undefined ? 32 : +m[5], size = 2 ** (32 - bits), n = ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4], net = n - (n % size);
    return [24, 16, 8, 0].map((b) => Math.floor(net / 2 ** b) % 256).join(".") + "/" + bits;
  }
  if (!x.includes(":")) return null;
  const [a, bits = 128] = x.split("/");
  try { return new URL("http://[" + a + "]").hostname.slice(1, -1) + "/" + bits; } catch (_) { return null; }
}
const destMemo = new WeakMap();  // section → its parsed «Домены и IP», until the text changes
function destItems(s) {
  let v = destMemo.get(s);
  if (v && v.text === s.destinations) return v;
  v = { text: s.destinations, domain: [], domain_suffix: [], domain_keyword: [], domain_regex: [], ip_cidr: [] };
  const host = (d) => { try { return /[^\x00-\x7f]/.test(d) ? new URL("http://" + d).hostname : d; } catch (_) { return d; } };
  for (const line of condLines(s.destinations)) {
    if (/^regex:/i.test(line)) { v.domain_regex.push(line.slice(6).replace(/\s*(#|\/\/).*$/, "").trim()); continue; }
    const d = line.split(/\s/)[0].toLowerCase(), net = netText(d);
    if (net) v.ip_cidr.push(net);
    else if (d.startsWith("full:")) v.domain.push(host(d.slice(5)));
    else if (d.startsWith("keyword:")) v.domain_keyword.push(d.slice(8));
    else v.domain_suffix.push(host(d.replace(/^domain:/, "").replace(/^\.+/, "")));
  }
  destMemo.set(s, v);
  return v;
}
function ruleSection(rule, block = /=>\s*reject/.test(rule || "")) {
  const head = String(rule || "").split("=>")[0], said = {};
  if (head.startsWith("!")) return null;  // «only our own inbounds»
  for (const m of head.matchAll(/([a-z_]+)=(\[[^\]]*\]|\S+)/g)) said[m[1]] = m[2].replace(/^\[|(\.\.\.)?\]$/g, "").split(/\s+/);
  const group = RULE_CATCHES.find((g) => g.some((k) => said[k]));
  if (!group) return null;
  const nets = (xs) => (xs || []).map((x) => netText(String(x).replace(/\s*#.*$/, "").trim())).filter(Boolean);
  const like = (a, b) => (a || []).join() === b.join();
  const all = S.cfg.sections.filter((s) => s.enabled !== false && s.action !== "connection" && (s.action === "block") === block);
  const ownSets = all.filter((s) => (s.rule_sets || []).length);
  let best = null, top = -1;
  for (const s of all) {
    const dest = destItems(s), devices = nets(s.devices), entries = (s.entries || []).map((x) => "in-" + x);
    // 0.5.0: a list's rule sets are list-<id with ":" as "-"> and that with -ip; list-ru is not list-ru-blocked
    const lists = (s.lists || []).map((l) => "list-" + l.replace(/:/g, "-"));
    const ports = String(s.ports || "").split(/[\s,;]+/).filter(Boolean).map((p) => p.replace(/^(\d+)-\1$/, "$1"));
    const own = Object.assign({}, dest, { port: ports.filter((p) => !p.includes("-")), port_range: ports.filter((p) => p.includes("-")).map((p) => p.replace("-", ":")),
      source_ip_cidr: nets(s.all_traffic_devices).concat(s.all_traffic ? devices : []), inbound: entries });
    if (group[0] === "port" && (lists.length || (s.rule_sets || []).length || condLines(s.destinations).length)) continue;  // there the ports only narrow
    const has = (k, v) => (k === "rule_set" ? lists.includes(v.replace(/-ip$/, "")) || lists.includes(v)
        || (v.startsWith("rs-") && ownSets.length === 1 && ownSets[0] === s)  // named by a hash of its address: told only when one section has any
      : k === "inbound" ? !!s.all_traffic && (entries.length ? entries.includes(v) : v.startsWith("in-")) : own[k].includes(v));
    const known = group.filter((k) => k !== "domain_regex").flatMap((k) => (said[k] || []).map((v) => has(k, v)));
    if (!known.some(Boolean) && !dest.domain_regex.some((x) => x && head.includes(x))) continue;
    // sections that share a site differ in what else the rule says
    const score = (known.every(Boolean) ? 8 : 0) + like(said.source_ip_cidr, devices.slice(0, 3)) + like(said.port, own.port) + like(said.port_range, own.port_range)
      + (like(said.inbound, entries) ? 2 : entries.length ? 0 : 1);
    if (score > top) { best = s; top = score; }
  }
  return best;
}
// route(direct,tls-fragment): the action's own options are no part of the tag
const routeTarget = (c) => (String(c.rule || "").match(/=>\s*route\((direct(?=,)|[^)]*)/) || [])[1] || (/=>\s*reject/.test(c.rule || "") ? "block" : "") || (c.chain || [])[0] || "";
// Where a connection went, as {label, sec (the section object or null), server (null for direct/block)}.
function connRoute(c) {
  const target = routeTarget(c), chain = c.chain || [];
  if (!target && !c.rule) return { label: "—", sec: null, server: null };
  if (target === "direct" || target === "" || target === "block") {
    const sec = /=>/.test(c.rule || "") ? ruleSection(c.rule) : null;
    const act = target === "block" ? T("блокировать") : T("напрямую");
    // Nothing caught it: the last line of the sections list, said the same way as there.
    if (!sec && target !== "block" && !/=>/.test(c.rule || "")) return { label: T("Всё остальное"), act, rest: true, sec: null, server: null };
    return { label: sec ? sec.name : target === "block" ? T("Блокировать") : T("Напрямую (правило)"), act: sec ? act : "", sec, server: null };
  }
  // 0.7.1: the draft's own name for it, as on the chart; deleted in the draft, it is still named while it runs
  const name = tagSection(target), sec = sectionByRunning(name);
  // A tag the config no longer has (changed after the start, or a leftover of an old run).
  if (!sec) return { label: name || T("секция не найдена"), lost: target, sec: null, server: chain.length ? chain[chain.length - 1] : null };
  return { label: sec.name, sec, server: chain.length ? chain[chain.length - 1] : null };
}
const routeText = (r) => r.label + (r.act ? " → " + r.act : r.server ? " → " + tagLabel(r.server) : "");
const connSection = (c) => routeText(connRoute(c));
const connServer = (c) => { const r = connRoute(c); return r.server ? tagLabel(r.server) : "—"; };

// Section and server names lead somewhere: the section opens its editor (on «Куда отправлять», focus on
// that step, not in the name field), the server its state.
function openSectionRoute(sec) {
  editSection(sec, null, null, "route");
  setTimeout(() => focusKey("step:route"));
}
function secLink(sec, label) {
  if (!sec) return h("span", {}, label);
  return h("button", { type: "button", class: "link-btn", tabindex: "-1", title: T("Открыть секцию «") + sec.name + T("»"),
    onclick: (e) => { e.stopPropagation(); openSectionRoute(sec); } }, label);
}
function serverLink(sec, tag) {
  if (!tag) return null;
  return h("button", { type: "button", class: "link-btn muted", tabindex: "-1", title: T("Состояние сервера"),
    onclick: (e) => { e.stopPropagation(); serverDrawer(sec ? sec.name : tagSection(tag), tag); } }, tagLabel(tag));
}
// «Секция → сервер» on one line wherever a route is shown; «Всё остальное» leads to the sections list.
function routeLine(r) {
  const head = r.rest ? h("button", { type: "button", class: "link-btn", tabindex: "-1", title: T("Открыть «Секции»"), onclick: (e) => { e.stopPropagation(); go("sections"); } }, r.label)
    : r.lost ? h("span", { class: "muted", title: T("Тег sing-box: ") + r.lost + T(". Конфигурация изменилась после запуска? Примените её.") }, r.label)
    : secLink(r.sec, r.label);
  // the section's colour, as on the Traffic chart and the sections list
  return h("span", { class: "route-line" }, r.sec ? swatch(r.sec.name) : null, head, r.act ? [" → ", h("span", { class: "muted" }, r.act)] : r.server ? [" → ", serverLink(r.sec, r.server)] : null);
}
// «Через сервер…»: addresses that do not open directly (a provider's block) go into a section's own
// list in one step, as the address itself or its /24, and the draft is applied right away if asked.
function routeViaDrawer(hosts) {
  const secs = S.cfg.sections.filter((s) => s.action === "connection" && s.enabled !== false);
  const isV4 = (x) => /^\d{1,3}(\.\d{1,3}){3}$/.test(x), isIp = (x) => isV4(x) || x.includes(":");
  const line = (x, mode) => (isV4(x) && mode === "net" ? x.replace(/\.\d+$/, ".0/24") : x);
  const uniq = [...new Set(hosts.filter(Boolean))];
  const pick = uniq.map((x) => ({ host: x, on: true, mode: "one" }));
  // «Сразу применить» sends the whole draft: offered only when the draft holds nothing else, so no
  // unfinished edit reaches the router with these addresses. Otherwise they join the draft.
  const others = dirty() ? changes().length : 0;
  const w = { section: (secs.find((s) => s.name === S.lastVia) || secs[0] || {}).name || "", apply: !others };
  const has = (sec, text) => condLines(sec.destinations).some((d) => d.split(/\s/)[0].toLowerCase() === text.toLowerCase());
  const body = h("div", {});
  // 0.5.0: a toggle or a choice redraws the list: the focus comes back to that control (it fell out
  // of the dialog to the page)
  const keyed = (el, key) => { (el.querySelector("input,select") || el).dataset.focusKey = key; return el; };
  const paint = () => {
    const sec = secs.find((s) => s.name === w.section);
    const key = body.contains(document.activeElement) && document.activeElement.dataset.focusKey;
    fill(body,
      secs.length ? null : h("p", { class: "banner warn" }, T("Нет включённой секции «Через сервер». Создайте её на странице «Секции».")),
      h("p", { class: "hint" }, T("Эти адреса не открываются напрямую — обычно их блокирует провайдер. Добавьте их в секцию, которая идёт через сервер: соединения с ними пойдут через VPN.")),
      h("div", { class: "via-list" }, pick.map((x, i) => {
        const text = line(x.host, x.mode), dup = sec && has(sec, text);
        return h("div", { class: "via-row" },
          h("label", { class: "checks" }, keyed(toggle(x.on && !dup, (v) => { x.on = v; paint(); }, { inLabel: true, disabled: dup }), "via-on:" + i), h("span", { class: "mono" }, x.host)),
          isV4(x.host) ? select(x.mode, [{ v: "one", t: T("только этот адрес") }, { v: "net", t: T("вся подсеть ") + line(x.host, "net") }], { "aria-label": T("Что добавить: ") + x.host, onchange: (e) => { x.mode = e.target.value; paint(); }, "data-focus-key": "via-mode:" + i })
            : h("span", { class: "muted small" }, isIp(x.host) ? T("адрес") : T("домен и поддомены")),
          dup ? h("span", { class: "muted small" }, T("уже в секции")) : null);
      })),
      secs.length ? field(T("В секцию"), select(w.section, secs.map((s) => ({ v: s.name, t: s.name + " → " + routeSummary(s) })), { "data-focus-key": "via-sec", onchange: (e) => { w.section = e.target.value; paint(); } })) : null,
      !secs.length ? null : others ? h("p", { class: "hint" }, T("В черновике уже есть другие изменения (") + others + T("), поэтому адреса добавятся в черновик. Проверьте его и примените всё вместе."))
        : h("label", { class: "checks" }, toggle(w.apply, (v) => { w.apply = v; }, { inLabel: true }), T("Сразу применить (служба unikop перезапустится, соединения прервутся на пару секунд)")));
    if (key) focusKey(key);
  };
  paint();
  drawer(T("Через сервер"), body, {
    saveLabel: T("Добавить"),
    onSave: async () => {
      const sec = secs.find((s) => s.name === w.section);
      if (!sec) throw new Error(T("Выберите секцию «Через сервер»"));
      const add = pick.filter((x) => x.on).map((x) => line(x.host, x.mode)).filter((t) => !has(sec, t));
      if (!add.length) throw new Error(T("Нечего добавлять: отметьте адреса, которых ещё нет в секции"));
      const cur = String(sec.destinations || "").replace(/\s+$/, "");
      sec.destinations = (cur ? cur + "\n" : "") + add.join("\n");
      S.lastVia = sec.name;
      setTimeout(() => {
        if (w.apply && !others) saveAndApply();  // the usual pre-checks: overlaps warn as with «Применить»
        else toast(plural(add.length, "адрес добавлен", "адреса добавлены", "адресов добавлено") + T(" в «") + sec.name + T("» — в черновике. Нажмите «Применить»."), "ok");
      }, 0);
      return true;
    },
  });
}

function serverDrawer(secName, tag) {
  const body = h("div", {});
  let probe = null;  // the result of «Проверить сейчас»: {delay} or {busy} or {error}
  // 0.5.0: «Замерить скорость»: {tag: {busy} | {error} | {bytes, seconds}} for this server and «direct»
  const speed = {};
  // 0.5.0: a redraw keeps the focus on the control that has a key (it fell to the page under the dialog)
  const paint = () => {
    const key = body.contains(document.activeElement) && document.activeElement.dataset.focusKey;
    draw();
    if (key && !body.contains(document.activeElement)) focusKey(key);
  };
  const draw = () => {
    const rt = S.runtime && !S.runtime.error ? S.runtime : null;
    const runs = tagSection(tag) || secName;  // 0.7.1: the draft may have renamed the section
    const groups = rt ? rt.groups.filter((g) => g.section === runs) : [];
    const now = nowSec();
    const all = connEntries();
    const errs = all.filter((c) => c.state === "error" && c.outbound === tag && !itself(c) && c.start >= now - RECENT);
    const sec = sectionByRunning(runs) || S.cfg.sections.find((s) => s.name === secName);
    // Its last measured delay: the health check probes every server, a group also measures its members.
    const member = groups.flatMap((g) => g.members).find((m) => m.tag === tag);
    const last = rt && rt.delays && tag in rt.delays ? rt.delays[tag] : member ? member.delay : undefined;
    const via = all.filter((c) => c.state !== "error" && (c.down || 0) > 0 && (c.chain || []).includes(tag));
    const okAt = via.reduce((a, c) => Math.max(a, c.state === "open" ? now : Math.min(c.end || 0, now)), 0);
    const devs = [...new Set(errs.flatMap((e) => (e.source ? [e.source] : e.maybe || [])))];
    const hosts = [...new Set(errs.map((e) => e.host).filter(Boolean))];
    // One verdict from both sources: the latest probe (its age) and the connections of the last hour.
    const probed = probe && "delay" in probe;
    const delayNow = probed ? probe.delay : last;
    const at = probed ? now : rt && rt.probed && rt.probed[tag];
    const age = at ? h("span", { class: "muted" }, " · " + (probed ? T("только что") : T("проверка ") + fmtAgo(at))) : null;
    const nErr = plural(errs.length, "ошибка соединения", "ошибки соединений", "ошибок соединений");
    const verdict = (dot, text, ...more) => h("span", { class: "srv-verdict", role: "status" }, h("span", { class: "dot " + dot, "aria-hidden": "true" }), h("b", {}, text), ...more);
    const state = probe && probe.busy ? h("span", { class: "muted" }, T("Проверяю…"))
      : probe && probe.error ? h("span", { class: "st st-error" }, probe.error)
      : delayNow && !errs.length ? verdict("ok", T("Работает"), " · " + delayNow + T(" мс"), age)
      : delayNow ? verdict("warn", T("Отвечает на проверку, но за 15 мин ") + nErr, " · " + delayNow + T(" мс"), age)
      : delayNow === 0 || (probed && !delayNow) ? verdict("err", T("Не отвечает на проверку") + (errs.length ? T(", за 15 мин ") + nErr : ""), age)
      : errs.length ? verdict("warn", T("За 15 мин ") + nErr, h("span", { class: "muted" }, T(" · ещё не проверялся")))
      : h("span", { class: "muted" }, T("Ещё не проверялся"));
    // aria-busy, not disabled: in a drawer nothing gives the focus back to a button that was shut
    const waiting = (on) => (on ? { "aria-disabled": "true", "aria-busy": "true" } : {});
    const test = rt ? h("button", { class: "btn small", type: "button", "data-focus-key": "srv-test", ...waiting(probe && probe.busy), onclick: async () => {
      if (probe && probe.busy) return;
      probe = { busy: true }; paint(); focusKey("srv-test");
      try { probe = await api("proxies/test", { method: "POST", body: { tag } }); }
      catch (er) { probe = { error: plainError(er.message).text }; }
      paint(); focusKey("srv-test");
      announce(probe.error || (probe.delay ? T("Работает") + " · " + probe.delay + T(" мс") : T("Не отвечает на проверку")));
    } }, T("Проверить сейчас")) : null;
    const measure = async (t, key) => {
      if (Object.values(speed).some((x) => x.busy)) return;
      speed[t] = { busy: true }; paint(); focusKey(key);
      try { speed[t] = await api("proxies/speed", { method: "POST", body: { tag: t } }); }
      catch (er) { speed[t] = { error: plainError(er.message).text }; }
      paint(); focusKey(key);
      announce((t === "direct" ? T("Напрямую: ") : T("Через сервер: ")) + said(speed[t]));
    };
    const said = (r) => r.busy ? T("замеряю…") : r.error ? r.error : r.seconds ? fmtRate(r.bytes / r.seconds) : "—";
    const mine = speed[tag], direct = speed.direct, busy = Object.values(speed).some((x) => x.busy);
    const speedRow = rt ? h("div", { class: "srv-speed" },
      h("div", { class: "toolbar wrap" },
        h("button", { class: "btn small", type: "button", "data-focus-key": "srv-speed", ...waiting(busy), onclick: () => measure(tag, "srv-speed") },
          mine && mine.busy ? T("Замеряю…") : T("Замерить скорость")),
        mine && mine.seconds ? h("button", { class: "btn small", type: "button", "data-focus-key": "srv-speed-direct", ...waiting(busy),
          onclick: () => measure("direct", "srv-speed-direct") }, direct && direct.busy ? T("Замеряю…") : T("Сравнить с «напрямую»")) : null),
      mine || direct ? h("p", { class: "srv-speed-out", role: "status" },
        mine ? [T("Через сервер: "), h("b", { class: mine.error ? "st-error" : "" }, said(mine))] : null,
        direct ? [mine ? " · " : "", T("напрямую: "), h("b", { class: direct.error ? "st-error" : "" }, said(direct))] : null) : null,
      h("p", { class: "hint" }, T("Роутер скачивает тестовый файл Cloudflare через этот сервер около 8 секунд — на это время канал занят. Скорость устройства может отличаться: Wi-Fi и сам сервер тоже ограничивают."))) : null;
    const dl = [];
    const item = (k, v) => { if (v) dl.push(h("dt", {}, k), h("dd", {}, v)); };
    item(T("Секция"), sec ? h("span", {}, swatch(sec.name), h("button", { type: "button", class: "link-btn", onclick: () => openSectionRoute(sec) }, sec.name)) : secName || "—");
    item(T("Последний трафик"), okAt ? fmtStamp(okAt) + (okAt >= now - 30 ? T(" (идёт сейчас)") : "") : T("не видно в истории соединений"));
    if (errs.length) {
      item(T("Ошибки за 15 мин"), plural(errs.length, "ошибка", "ошибки", "ошибок") + T(", последняя ") + fmtStamp(errs[0].start) + ": " + errDiagnosis(errs[0]).title);
      item(T("Затронуты"), devs.length ? h("span", {}, devs.map((ip, i) => [i ? ", " : "", h("button", { type: "button", class: "link-btn", onclick: () => deviceDrawer(ip) }, deviceName(ip) || ip)])) : T("устройство не определено"));
      item(T("Сайты"), hosts.slice(0, 5).join(", ") + (hosts.length > 5 ? T(" и ещё ") + (hosts.length - 5) : ""));
    }
    // 0.7.1: by the configuration when nothing runs: without the service there are no groups at all
    const conns = (sec && sec.connections) || [];
    const single = !groups.length && conns.length < 2 && !conns.some((c) => resolveConn(c).type === "subscription");
    fill(body,
      h("div", { class: "srv-state" }, state, test),
      speedRow,
      !rt ? h("p", { class: "muted" }, T("Служба не работает: проверить сервер можно, когда она запустится.")) : null,
      h("dl", { class: "conn-dl" }, dl),
      errs.length ? h("div", { class: "toolbar" }, h("button", { class: "btn small", type: "button", onclick: () => {
        closeDrawer(true); Object.assign(S, { monView: "conns", connState: "error", connGroup: "none", connSrv: tag, connDev: "", connOnly: "", filter: "" }); connAnnounce = true; render(); focusKey("conn-filter"); } }, T("Показать ошибки"))) : null,
      // 0.8.5: of the groups' own auto-selects, the one this server is in
      groups.filter((g) => !groupName(g.tag) || g.members.some((m) => m.tag === tag)).map((g) => h("div", { class: "srv-group" },
        h("div", { class: "sub-h" }, h("span", {}, (groupName(g.tag) ? T("Группа ") + q(groupName(g.tag)) + ": " : T("Режим секции: ")) + T(MODES[g.type]).toLowerCase()), h("button", { class: "btn small", type: "button", "data-focus-key": "srv-group:" + g.tag, onclick: async (ev) => {
          const b = ev.currentTarget; if (!hold(b, T("Проверяю…"))) return;
          try { noteTested(g, await api("groups/" + encodeURIComponent(g.tag) + "/test", { method: "POST", body: {} })); await loadRuntime(); paint(); toast(T("Задержка проверена"), "ok"); }
          catch (er) { toast(plainError(er.message).text, "err"); release(b); } } }, T("Проверить все"))),
        h("table", { class: "fit" }, h("thead", { class: "visually-hidden" }, h("tr", {}, h("th", {}, T("Сервер")), h("th", {}, T("Задержка")), h("th", {}, T("Действие")))),
          h("tbody", {}, g.members.map((m) => h("tr", { class: m.tag === g.now ? "now" : null },
            h("td", {}, m.tag === tag ? h("b", {}, memberLabel(g, m.tag)) : memberLabel(g, m.tag), m.tag === g.now ? h("span", { class: "chip blue" }, T("сейчас")) : null),
            h("td", { class: "num" }, delayBadge(memberDelay(m).d, memberDelay(m).failed)),
            h("td", { class: "actions" }, g.type === "selector" && m.tag !== g.now ? h("button", { class: "btn small", type: "button", onclick: async () => {
              try { await api("groups/" + encodeURIComponent(g.tag) + "/select", { method: "POST", body: { name: m.tag } }); await loadRuntime(); paint(); toast(T("Сервер переключён"), "ok");
                focusKey("srv-group:" + g.tag); }  // the pressed button is gone: the group's own button
              catch (er) { toast(plainError(er.message).text, "err"); } } }, T("Переключить")) : null))))),
        g.type !== "selector" ? h("p", { class: "hint" }, g.type === "urltest" ? T("Сервер выбирается сам — самый быстрый из отвечающих. Чтобы выбирать вручную, смените режим в секции.") : T("Сервер выбирается по приоритету: следующий — когда предыдущий не отвечает.")) : null)),
      // What to do when it fails: a spare server, or the section direct for now (a draft edit, applied as usual).
      sec && sec.action === "connection" ? h("div", { class: "srv-help" },
        h("div", { class: "sub-h" }, T("Если сервер не работает")),
        h("p", { class: "hint" }, single ? T("У секции один сервер. Добавьте запасной: unikop будет переключаться на него сам, пока этот не отвечает. Или временно отправьте секцию напрямую.")
          : T("Добавьте ещё сервер или временно отправьте секцию напрямую.")),
        h("div", { class: "toolbar" },
          h("button", { class: "btn", type: "button", onclick: () => { closeDrawer(true); openSectionRoute(sec); } }, single ? T("Добавить запасной сервер") : T("Изменить серверы")),
          h("button", { class: "btn", type: "button", onclick: () => {
            sec.action = "bypass"; closeDrawer(true); render();
            toast(T("«") + sec.name + T("» → напрямую, в черновике. Нажмите «Применить»; вернуть — в списке черновика."), "ok");
          } }, T("Временно напрямую")))) : null);
  };
  paint();
  drawer(T("Сервер ") + tagLabel(tag), body, { readOnly: true, level: (document.querySelectorAll(".drawer").length || 0) + 1 });
}

// 0.5.3: what a REALITY server's failed handshake tells the owner. Whatever the core's words — «reality
// verification failed», or an x509 error when the site behind the server has a certificate the router does
// not trust for that SNI — the server answered as that site, not as REALITY. Which way out depends on the
// core and on whether «REALITY для новых серверов» is already on for the server that failed.
function realityPqOf(tag) {
  const sec = tagSection(tag), name = sec ? String(tag).slice(sec.length + 1) : "";
  const s = sec && sectionByRunning(sec);
  const conns = s ? (s.connections || []).map(resolveConn) : [];
  const own = conns.find((c) => c.name === name);
  if (own) return !!own.reality_pq;
  const subs = conns.filter((c) => c.type === "subscription");  // a subscription's server, named by the provider
  if (!subs.length) return false;
  // 0.5.3: which subscription the server came from is not known here: when they disagree, null — not a guess
  const on = subs.map((c) => !!c.reality_pq && realityPqFor(c.reality_pq_filter, name));
  return on.every(Boolean) ? true : on.some(Boolean) ? null : false;
}
function realityCause(tag) {
  if (S.core && S.core.current === "sing-box")
    return T("Неверный ключ или SNI — либо сервер новый (Xray 26.9 и новее): с такими работает ядро sing-box-extended (Настройки → Система → Ядро) с настройкой «REALITY для новых серверов».");
  const pqOn = tag ? realityPqOf(tag) : false;
  if (pqOn)
    return T("«REALITY для новых серверов» уже включена — значит, не подходят ключ (pbk), shortId или SNI ссылки: сверьте их с приложением, где сервер работает, или обновите подписку.");
  if (pqOn === null)
    return T("Неверный ключ или SNI — либо сервер новый (Xray 26.9 и новее): проверьте у его подписки в «Дополнительно», действует ли для него «REALITY для новых серверов».");
  return T("Неверный ключ или SNI — либо сервер новый (Xray 26.9 и новее): тогда включите у него или у его подписки «REALITY для новых серверов» в «Дополнительно».");
}

// 0.8.5: failures of the address itself, not of the way to it. One without a site's name on a port no service has
// (the router says so: lone) is a computer that is switched off. A refusal through a WireGuard server came from the
// address, so the server works.
const WG_REFUSED = /outbound\/wireguard\[.+?\]: .*refused/;
const itself = (e) => !!e.lone || WG_REFUSED.test(e.text || "");
// sing-box's error text in plain words: what happened and the usual cause. The original stays in «Подробности».
function errDiagnosis(e) {
  const t = e.text || "", direct = e.outbound === "direct", srv = e.outbound && !direct ? tagLabel(e.outbound) : "";
  const via = srv ? T(" через сервер «") + srv + T("»") : "";
  const reality = srv && / REALITY /.test(" " + (((S.runtime && S.runtime.formats) || {})[e.outbound] || "").replace(/·/g, " ") + " ");
  // Straight to the address, no server: what fails is the provider's path to it, most often a block.
  // 0.8.5: not of a lone one: a torrent's peers were «blocked», with a button to send them all through a server.
  const off = T("Это адрес без имени сайта и на необычном порту: скорее всего, компьютер там выключен или закрыт снаружи. У торрентов и игр так бывает постоянно.");
  const blocked = e.lone ? off : T("Прямое соединение не прошло — скорее всего, провайдер блокирует этот адрес. Если он нужен, добавьте его в секцию «через сервер».");
  // A name that opened before failing now points at DNS rather than at the site.
  const dnsCause = seenHosts().has(String(e.host || "").toLowerCase())
    ? T("Раньше этот адрес открывался — скорее всего, сбой DNS, а не сайта. Если так со всеми сайтами — проверьте DNS роутера.")
    : T("Такого адреса нет, или DNS недоступен. Если так со всеми сайтами — проверьте DNS роутера.");
  const R = [
    [/no such host|server misbehaving|lookup .*(no answer|timeout)/i, "dns", T("DNS не ответил"), dnsCause],
    [/process DNS packet|exchange[46]?:/i, "dns", T("DNS-сервер не ответил"), T("Ядро не получило ответ от DNS-сервера. Если так со многими адресами — проверьте настройку DNS и связь роутера.")],
    [/missing fakeip record/i, "dns", T("Устаревший адрес FakeIP"), T("Устройство подключается к адресу 198.18.x.x, которого ядро не выдавало: обычно его выдал прежний DNS, до включения FakeIP. Проходит само, когда у устройства истечёт кэш DNS; быстрее — сбросить его (Windows: ipconfig /flushdns) или переподключить устройство к сети. Какое это устройство и сайт, ядро не сообщает.")],
    [/canceled/i, "site", T("Устройство не дождалось соединения"), T("Приложение само отменило попытку — обычно вслед за медленным или заблокированным адресом рядом в журнале.")],
    // The server side opened; telling the device so failed: it had already gone. Not the server's fault.
    [/report handshake success/i, "site", T("Устройство не дождалось ответа"), T("Соединение через сервер открылось, но устройство к этому времени уже закрыло своё. Обычно это не проблема; если таких много — проверьте связь устройства с роутером.")],
    // 0.5.2: the server answered as the site it hides behind: a wrong key or SNI, or a new server that
    // wants the key share the core sends only when asked to
    [/reality verification failed/i, "server", T("Сервер не принял REALITY") + via, realityCause(e.outbound)],
    // 0.5.3: the same through a REALITY server in other words (see realityCause)
    [reality ? /tls|handshake|certificate|x509/i : /$^/, "server", T("Сервер не принял REALITY") + via, realityCause(e.outbound)],
    [/tls|handshake|certificate|x509|reality/i, "server", T("Ошибка шифрования") + via, T("Обычно это неверные настройки сервера (SNI, ключ, Reality) или подмена трафика по пути.")],
    [/authenticat|unauthori[sz]ed|invalid user|bad password|uuid/i, "server", T("Сервер не принял ключ") + via, T("Неверный пароль или UUID, либо подписка истекла.")],
    [e.lone ? /refused/i : /$^/, "site", T("Адрес отказал в соединении"), off],
    [WG_REFUSED, "site", T("Адрес отказал в соединении"), T("Сервер «") + srv + T("» работает: отказал сам адрес — он выключен или не принимает соединения на этом порту.")],
    [e.lone ? /i\/o timeout|timed out|deadline exceeded|timeout/i : /$^/, "site", T("Адрес не ответил"), off],
    [/refused/i, srv ? "server" : "site", srv ? T("Сервер «") + srv + T("» отказал в соединении") : T("Адрес отказал в соединении"), T("Сервер перегружен, не пускает к этому сайту или не работает на этом порту.")],
    [/i\/o timeout|timed out|deadline exceeded|timeout/i, srv ? "server" : "site", srv ? T("Сервер «") + srv + T("» не ответил вовремя") : direct ? T("Адрес не ответил напрямую") : T("Адрес не ответил вовремя"),
      direct ? blocked : T("Сервер недоступен или перегружен, либо связь с ним блокируется.")],
    [/reset by peer|connection reset/i, srv ? "server" : "net", T("Соединение оборвано") + via, direct ? blocked : T("Обычно его обрывает провайдер или фильтрация по пути к серверу.")],
    [/no route|network is unreachable|host is unreachable/i, "net", T("Нет маршрута до адреса"), T("Нет связи с этой сетью: проверьте подключение роутера или IPv6.")],
    [/EOF|broken pipe|use of closed/i, srv ? "server" : "site", T("Соединение закрыто раньше времени") + via, T("Сервер закрыл соединение: часто неверный ключ или лимит подписки.")],
  ];
  const m = R.find(([rx]) => rx.test(t));
  return m ? { kind: m[1], title: m[2], cause: m[3] }
    : { kind: srv ? "server" : e.host ? "site" : "net", title: srv || e.host ? T("Ошибка соединения") + via : T("Ошибка ядра"),
      cause: T("Сообщение ядра: ") + (t.length > 160 ? t.slice(0, 160) + "…" : t) };
}
// What failed, in one word, for the status column: the kind of failure, not sing-box's log level.
const KIND_LABEL = { dns: "DNS", server: "сбой сервера", site: "адрес", net: "сеть" };
const kindLabel = (k) => T(KIND_LABEL[k] || "ошибка");
// Hosts that worked at some point (closed or open with bytes back): their DNS answered then.
let seenMemo = { log: undefined, rt: undefined, set: new Set() };
function seenHosts() {
  if (seenMemo.log === S.connlog && seenMemo.rt === S.runtime) return seenMemo.set;
  const set = new Set(), add = (c) => { if ((c.down || 0) > 0 && c.host) set.add(String(c.host).toLowerCase()); };
  ((S.connlog && !S.connlog.error && S.connlog.closed) || []).forEach(add);
  ((S.runtime && !S.runtime.error && S.runtime.connections) || []).forEach(add);
  seenMemo = { log: S.connlog, rt: S.runtime, set };
  return set;
}
// How bad it is, by what it did: repeats, or several sites or devices hit through the same server.
// «high» is red, «low» (a single miss) amber.
function errSeverity(c, recent) {
  // 0.8.5: a lone address says nothing of the way to the others. Windows alone asks it three times in a row.
  if (c.lone) return recent.reduce((a, x) => a + (x.lone && x.host === c.host ? x.repeat || 1 : 0), 0) >= 10 ? "high" : "low";
  if ((c.repeat || 1) >= 3) return "high";
  const same = recent.filter((x) => !x.lone && (c.outbound ? x.outbound === c.outbound : x.host === c.host));
  const hosts = new Set(same.map((x) => x.host)), devs = new Set(same.map((x) => x.source).filter(Boolean));
  return hosts.size >= 2 || devs.size >= 2 || same.reduce((a, x) => a + (x.repeat || 1), 0) >= 3 ? "high" : "low";
}
// The last 15 minutes are «now» on this page: the summary, the badges and the counters count them.
const RECENT = 15 * 60;
const recentErrors = () => { const since = nowSec() - RECENT; return connEntries().filter((c) => c.state === "error" && (c.start || 0) >= since); };
const touches = (c, ip) => c.source === ip || (!c.source && (c.maybe || []).includes(ip));
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast(T("Скопировано"), "ok"); }
  catch (_) { toast(T("Не удалось скопировать: выделите текст вручную"), "warn"); }
}

// Device names from UniFi's client list, fetched once for this page; the IP stays beside the name.
let clientsFailed = false;
function deviceName(ip) {
  const c = clientsCache && clientsCache.find((x) => x.ip === ip);
  return c ? c.name : null;
}
const deviceInfo = (ip) => (clientsCache && clientsCache.find((x) => x.ip === ip)) || null;
// 0.5.6: asked with the page's data (go), for «Обзор» too — its failures named IPs until «Трафик» was opened
let clientsAsk = null, clientsAskAt = 0;
function loadDeviceNames() {
  // 0.7.1: now and then again, behind the page: it does not wait, and is painted only if a name changed
  if (clientsAsk && Date.now() - clientsAskAt > CLIENTS_MS) {
    const was = clientsCache;
    clientsAskAt = Date.now();
    unifiClients().then(() => { if (clientsCache === was) return; clientsFailed = false; if (S.page === "monitor" && !selecting()) paintMonitor(true); else if (S.page === "overview") renderSoon(); }, () => {});
    return null;
  }
  if (!clientsAsk) clientsAskAt = Date.now();
  if (!clientsAsk) clientsAsk = unifiClients().then(() => true, () => { clientsFailed = true; return false; }).then((named) => {
    if (S.page === "monitor") paintMonitor(true);
    else if (named && S.page === "overview" && calmPage()) render();  // names to show, and not under an open help or a selection
  });
  return clientsAsk;
}

// Numbers: a comma in Russian; speeds in bits per second (as the ISP plan and UniFi say them).
function fmtRate(bytesPerSec) {
  let v = (+bytesPerSec || 0) * 8, i = 0;
  const u = [T("бит/с"), T("Кбит/с"), T("Мбит/с"), T("Гбит/с")];
  while (v >= 1000 && i < 3) { v /= 1000; i++; }
  return (i === 0 ? Math.round(v) : fmtNum(v, v < 10 ? 1 : 0)) + " " + u[i];  // the unit never wraps away
}
const fmtDur = (s) => {
  s = Math.max(0, Math.round(s));
  const n = (v, u) => v + " " + T(u);
  if (s < 60) return n(s, "с");
  if (s < 3600) return n(Math.floor(s / 60), "мин") + (s % 60 ? " " + n(s % 60, "с") : "");
  return n(Math.floor(s / 3600), "ч") + " " + n(Math.floor(s / 60) % 60, "мин");
};
// Dates: in English as 2026-12-04 (04/12 reads as April to half the readers).
const pad2 = (v) => String(v).padStart(2, "0");
const isoDay = (d) => d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate());
const clock = (d) => fmtDate(d, "hms", { ...HM, second: "2-digit", hour12: false });
const fmtStamp = (ts) => {
  const d = new Date(ts * 1000), today = new Date(nowSec() * 1000).toDateString() === d.toDateString();
  if (today) return clock(d);
  return LANG === "en" ? isoDay(d).slice(5) + " " + clock(d) : fmtDate(d, "dm hms", { ...DM, ...HM, second: "2-digit" });
};
const fmtFull = (ts) => { const d = new Date(ts * 1000); return LANG === "en" ? isoDay(d) + " " + clock(d) : fmtDate(d, "dmy hms", { ...DM, year: "numeric", ...HM, second: "2-digit" }); };
const updatedText = () => S.monPaused ? T("пауза") : T("обновлено ") + clock(new Date());
// 0.5.1: a wrapped status line began with the dot («· пауза»): the dot stays with the words before it
const dotsStay = (s) => s.replace(/ · /g, "\u00a0· ");

// The service state, said the same way on both views; the numbers below it may be old. Not knowing
// the state and knowing it is stopped are two different sentences.
const devErrText = (sure, maybe) => (sure ? plural(sure, "ошибка", "ошибки", "ошибок") + T(" за 15 мин") + (maybe ? T(", ещё ") + maybe + T(" — возможно, этого устройства") : "")
  : T("возможно, ") + plural(maybe, "ошибка", "ошибки", "ошибок") + T(" за 15 мин: устройство определено предположительно"));
function serviceBanner() {
  const st = S.status || {}, si = serviceInfo();
  if (si.offline) return h("div", { class: "banner err conn-down", role: "status" }, h("span", {}, si.label + T(": цифры ниже — до ") + fmtClock(S.offline.since) + "."), retryLink("link-retry"));  // 0.5.9
  if (st.service === "active") return null;
  const text = !st.service || st.service === "unknown" ? T("Не удаётся узнать состояние службы — цифры ниже могут быть устаревшими.")
    : st.service === "activating" || st.service === "reloading" ? T("Служба запускается — свежие цифры появятся через несколько секунд.")
    : si.label + T(": трафик сейчас идёт мимо unikop. Ниже — то, что было до остановки.");
  return h("div", { class: "banner warn conn-down", role: "status" }, h("span", {}, text), h("button", { class: "btn small", type: "button", onclick: () => go("overview") }, T("Открыть «Обзор»")));
}
const serviceUp = () => S.status && S.status.service === "active";

// ------------------------------------------------------------------ traffic per device
// The router samples live connections every 10 s and sums them per device and minute (6 h kept).
// Colors follow the section, in the order of the config: the same section has the same color on
// every row and in every chart. Red is kept for errors, so seven slots; the rest fold into «Другое».
const CAT = { direct: "\u0001direct", block: "\u0001block", other: "\u0001other" };
const CAT_SLOTS = 7;
// 0.4.6: the same few targets are classified for every minute of every device (a RegExp per list each
// time): remembered until the config on screen changes.
let catMemo = new Map(), catMemoCfg = null, catMemoSaved = null, catMemoN = -1;
function targetCat(key) {
  if (catMemoCfg !== S.cfg || catMemoSaved !== S.saved || catMemoN !== S.cfg.sections.length) {
    catMemo = new Map(); catMemoCfg = S.cfg; catMemoSaved = S.saved; catMemoN = S.cfg.sections.length;
  }
  let v = catMemo.get(key);
  const at = S.cfg.sections[(v || {}).i];
  if (v === undefined || (at && at.name !== v.cat)) {  // 0.7.1: renamed or moved in the draft since
    const cat = targetCatOf(key), i = S.cfg.sections.findIndex((s) => s.name === cat);
    v = { cat, i }; catMemo.set(key, v);
  }
  return v.cat;
}
function targetCatOf(key) {
  const m = /^(direct|block)\|([\s\S]*)$/.exec(key);
  let name;
  // 0.7.1: «=», not «=>»: the router keeps 160 characters of a rule; «final» has neither
  if (m) { const sec = /=/.test(m[2]) ? ruleSection(m[2], m[1] === "block") : null; if (!sec) return m[1] === "block" ? CAT.block : CAT.direct; name = sec.name; }
  else name = (sectionByRunning(tagSection(key)) || {}).name;
  const i = S.cfg.sections.findIndex((s) => s.name === name);
  return i < 0 || i >= CAT_SLOTS ? CAT.other : name;
}
function catInfo(cat) {
  // Striped across: the grey of «Напрямую» is close to the teal series for deuteranopes; the texture
  // tells them apart (horizontal lines stay lines in the chart, which stretches only sideways).
  if (cat === CAT.direct) return { label: T("Напрямую, без секции"), color: "var(--cat-direct)", cls: "lines", order: 100 };
  if (cat === CAT.other) return { label: T("Другое"), color: "var(--cat-other)", cls: "", order: 101 };
  if (cat === CAT.block) return { label: T("Блокировать"), color: "var(--cat-block)", cls: "hatch", order: 102 };
  const i = S.cfg.sections.findIndex((s) => s.name === cat);
  // A blocking section keeps its color and is hatched, like «Блокировать»: blocked bytes never left.
  return { label: cat, color: "var(--cat-" + (sectionColors().get(S.cfg.sections[i]) || i + 1) + ")", cls: S.cfg.sections[i] && S.cfg.sections[i].action === "block" ? "hatch" : "", order: i };
}
// 0.4.6: a section keeps its colour (s.color, 1–8) whatever its place: deleting or moving another one
// no longer repaints it, nor the last six hours of the chart. A section without one (made before 0.4.6)
// takes the colour of its place in the saved configuration (so editing the draft does not repaint it),
// else the first free one; «Применить» writes them down (ensureColors).
let colorMemo = { key: null, map: null }, savedMemo = { raw: null, at: null };
function savedPlaces() {
  if (savedMemo.raw !== S.saved) {
    let list = [];
    try { list = JSON.parse(S.saved || "{}").sections || []; } catch (_) { /* nothing saved yet */ }
    savedMemo = { raw: S.saved, at: new Map(list.map((s, i) => [s.name, i + 1])) };
  }
  return savedMemo.at;
}
function sectionColors(list = S.cfg.sections) {
  const key = list.map((s) => s.name + ":" + (s.color || "")).join("\n");
  if (list === S.cfg.sections && colorMemo.key === key && colorMemo.saved === S.saved) return colorMemo.map;
  const used = new Set(), out = new Map(), ok = (c) => Number.isInteger(c) && c >= 1 && c <= CAT_SLOTS && !used.has(c);
  for (const s of list) if (ok(s.color)) { used.add(s.color); out.set(s, s.color); }
  const at = savedPlaces();
  for (const s of list) if (!out.has(s) && ok(at.get(s.name))) { used.add(at.get(s.name)); out.set(s, at.get(s.name)); }
  let next = 1;
  list.forEach((s, i) => {
    if (out.has(s)) return;
    while (next <= CAT_SLOTS && used.has(next)) next++;
    const c = next <= CAT_SLOTS ? next : (i % CAT_SLOTS) + 1;
    used.add(c); out.set(s, c);
  });
  if (list === S.cfg.sections) colorMemo = { key, saved: S.saved, map: out };
  return out;
}
function ensureColors(cfg) { const m = sectionColors(cfg.sections); cfg.sections.forEach((s) => { s.color = m.get(s); }); }
const catOrder = (cats) => Object.keys(cats).filter((k) => cats[k] > 0).sort((a, b) => catInfo(a).order - catInfo(b).order);
const swatch = (k) => h("i", { class: "key " + catInfo(k).cls, style: "background-color:" + catInfo(k).color });

// The last 6 h in 5-minute steps, as average bytes per second. Steps end where the data ends (the
// last finished minute), so the newest step is complete and does not fake a drop.
const STEP = 300;
// noCats: the rates alone (sparklines, peaks); one device's are remembered for the repaint, which
// asked for them three times (the shared scale, the peak, the line).
const lineMemo = new WeakMap();
function timeline(series, noCats) {
  const now = (S.clients && S.clients.live_at) || nowSec();
  const end = Math.floor(now / 60) * 60, n = 72, t0 = end - n * STEP;
  const one = noCats && series.length === 1 && series[0] && typeof series[0] === "object" ? series[0] : null;
  const hit = one && lineMemo.get(one);
  if (hit && hit.t0 === t0) return hit;
  const down = new Array(n).fill(0), up = new Array(n).fill(0), cats = noCats ? null : Array.from({ length: n }, () => ({}));
  for (const s of series) for (const [t, u, d, tg] of s) {
    const i = Math.floor((t - t0) / STEP);
    if (i < 0 || i >= n) continue;
    up[i] += u / STEP; down[i] += d / STEP;
    if (cats) for (const k in tg || {}) { const c = targetCat(k); cats[i][c] = (cats[i][c] || 0) + tg[k] / STEP; }
  }
  const tl = { t0, n, up, down, cats };
  if (one) lineMemo.set(one, tl);
  return tl;
}
function niceMax(v) {  // in bytes per second, rounded so the axis reads in round bits
  const bits = v * 8;
  if (!(bits > 0)) return 125000;
  const p = Math.pow(10, Math.floor(Math.log10(bits)));
  return [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((x) => x * p >= bits) * p / 8;
}
// Line chart, one axis. «Направление»: download (solid, with an area) and upload (dashed), in ink, so
// the section colors keep one meaning. «Секции»: download+upload stacked by section in their colors.
// A crosshair with a tooltip on hover; ←/→ from the keyboard, read out by a live region; Esc hides it.
let chartSeq = 0;
function rateChart(tl, { height = 160, label = "", now = null } = {}) {
  const ns = "http://www.w3.org/2000/svg", { n, up, down, t0, cats } = tl, bySec = S.chartMode === "sec";
  const keys = bySec ? catOrder(cats.reduce((a, c) => { for (const k in c) a[k] = (a[k] || 0) + c[k]; return a; }, {})) : [];
  const stacks = bySec ? cats.map((c) => { let acc = 0; return keys.map((k) => (acc += c[k] || 0)); }) : null;
  const top = bySec ? stacks.map((s) => s[s.length - 1] || 0) : null;
  const nowV = now ? (bySec ? now.down + now.up : now.down) : 0;
  const max = niceMax(Math.max(1, nowV, ...(bySec ? top : [...down, ...up])) * 1.04);
  const sv = (tag, attrs) => { const e = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
  const x = (i) => (n === 1 ? 0 : i);
  const y = (v) => (100 - (v / max) * 100).toFixed(2);
  const line = (arr) => arr.map((v, i) => (i ? "L" : "M") + x(i) + " " + y(v)).join("");
  const svg = sv("svg", { viewBox: "0 0 " + (n - 1) + " 100", preserveAspectRatio: "none", "aria-hidden": "true" });
  // Hatched layers (blocked traffic) keep their own color in the stripes, as in the legend.
  const seq = ++chartSeq, defs = sv("defs", {});
  const linesFill = (k, j) => {
    const id = "lines" + seq + "-" + j, pat = sv("pattern", { id, width: "10", height: "3", patternUnits: "userSpaceOnUse" });
    pat.append(sv("rect", { width: "10", height: "3", style: "fill:" + catInfo(k).color }), sv("rect", { width: "10", height: "0.9", class: "lines-ln" }));
    defs.append(pat);
    return "url(#" + id + ")";
  };
  const hatchFill = (k, j) => {
    const id = "hatch" + seq + "-" + j, pat = sv("pattern", { id, width: "6", height: "6", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
    pat.append(sv("rect", { width: "6", height: "6", class: "hatch-bg" }), sv("line", { x1: 0, y1: 0, x2: 0, y2: 6, class: "hatch-ln", style: "stroke:" + catInfo(k).color }));
    defs.append(pat);
    return "url(#" + id + ")";
  };
  svg.append(defs);
  for (const f of [0, 0.5, 1]) svg.append(sv("line", { x1: 0, x2: n - 1, y1: f * 100, y2: f * 100, class: "grid" + (f === 1 ? " base" : ""), "vector-effect": "non-scaling-stroke" }));
  if (bySec) {
    keys.forEach((k, j) => {
      const upper = stacks.map((s) => s[j]), lower = stacks.map((s) => (j ? s[j - 1] : 0));
      const d = line(upper) + lower.map((v, i) => "L" + x(n - 1 - i) + " " + y(lower[n - 1 - i])).join("") + "Z";
      const ci = catInfo(k);
      svg.append(sv("path", { d, class: "stack", style: "fill:" + (ci.cls === "hatch" ? hatchFill(k, j) : ci.cls === "lines" ? linesFill(k, j) : ci.color), "vector-effect": "non-scaling-stroke" }));
    });
  } else {
    svg.append(sv("path", { d: line(down) + "L" + (n - 1) + " 100L0 100Z", class: "area" }));
    svg.append(sv("path", { d: line(down), class: "ln down", "vector-effect": "non-scaling-stroke" }));
    svg.append(sv("path", { d: line(up), class: "ln up", "vector-effect": "non-scaling-stroke" }));
  }
  const hair = h("div", { class: "hair", hidden: true }), dotD = h("i", { class: "dot-d", hidden: true }), dotU = h("i", { class: "dot-u", hidden: true });
  const tip = h("div", { class: "rc-tip", hidden: true }), live = h("div", { class: "visually-hidden", "aria-live": "polite" });
  const total = bySec ? top : down;
  const peak = total.reduce((b, v, i) => (v > total[b] ? i : b), 0);
  const sumD = down.reduce((a, v) => a + v * STEP, 0), sumU = up.reduce((a, v) => a + v * STEP, 0);
  const span = (i) => fmtClock(t0 + i * STEP) + "–" + fmtClock(t0 + (i + 1) * STEP);
  const summary = (label ? label + ": " : "") + T("за 6 ч ↓ ") + fmtBytes(sumD) + " · ↑\u00a0" + fmtBytes(sumU) +
    (total[peak] > 0 ? T(", пик ") + fmtRate(total[peak]) + T(" в ") + fmtClock(t0 + peak * STEP) : "") +
    (now ? T(", сейчас ↓ ") + fmtRate(now.down) : "") + T(". Стрелки — по шагам.");
  const plot = h("div", { class: "rc-plot", style: "height:" + height + "px", tabindex: "0", role: "img", "aria-label": summary }, svg, hair, dotD, dotU, tip);
  let at = -1;
  const show = (i, speak) => {
    at = Math.max(0, Math.min(n - 1, i));
    const xp = (at / Math.max(1, n - 1)) * 100;
    hair.hidden = tip.hidden = false;
    dotD.hidden = dotU.hidden = bySec;
    hair.style.left = dotD.style.left = dotU.style.left = xp + "%";
    dotD.style.top = y(down[at]) + "%"; dotU.style.top = y(up[at]) + "%";
    const rows = bySec
      ? keys.filter((k) => cats[at][k] > 0).map((k) => h("div", {}, swatch(k), catInfo(k).label, h("b", {}, fmtRate(cats[at][k]))))
      : [h("div", {}, h("i", { class: "key ln-key down" }), T("Получено"), h("b", {}, fmtRate(down[at]))), h("div", {}, h("i", { class: "key ln-key up" }), T("Отдано"), h("b", {}, fmtRate(up[at])))];
    fill(tip, h("div", { class: "rc-time" }, span(at)), rows.length ? rows : h("div", { class: "muted" }, T("нет трафика")));
    tip.classList.toggle("left", xp > 60);
    tip.style.left = xp + "%";
    if (speak) live.textContent = span(at) + ": " + (bySec ? keys.filter((k) => cats[at][k] > 0).map((k) => catInfo(k).label + " " + fmtRate(cats[at][k])).join(", ") || T("нет трафика")
      : T("получено ") + fmtRate(down[at]) + T(", отдано ") + fmtRate(up[at]));
  };
  const hide = () => { at = -1; hair.hidden = dotD.hidden = dotU.hidden = tip.hidden = true; };
  plot.addEventListener("pointermove", (e) => { const r = plot.getBoundingClientRect(); show(Math.round(((e.clientX - r.left) / r.width) * (n - 1))); });
  plot.addEventListener("pointerleave", () => { if (document.activeElement !== plot) hide(); });
  plot.addEventListener("blur", hide);
  plot.addEventListener("keydown", (e) => {
    const step = { ArrowLeft: -1, ArrowRight: 1, PageUp: -12, PageDown: 12 }[e.key];
    if (step) { e.preventDefault(); show((at < 0 ? n - 1 : at) + step, true); }
    else if (e.key === "Home" || e.key === "End") { e.preventDefault(); show(e.key === "Home" ? 0 : n - 1, true); }
    else if (e.key === "Escape" && at >= 0) { e.preventDefault(); e.stopPropagation(); hide(); }
  });
  const yAxis = h("div", { class: "rc-y", "aria-hidden": "true" }, [1, 0.5, 0].map((f) => h("span", { style: "top:" + (1 - f) * 100 + "%" }, f ? fmtRate(max * f) : "0")));
  const ticks = [];
  // A label at either edge leans inwards instead of hanging over it.
  for (let t = Math.ceil(t0 / 3600) * 3600; t <= t0 + n * STEP; t += 3600) {
    const at = Math.min(100, ((t - t0) / STEP / Math.max(1, n - 1)) * 100);
    ticks.push(h("span", { style: "left:" + at + "%" + (at > 94 ? ";transform:translateX(-100%)" : at < 6 ? ";transform:none" : "") }, fmtClock(t)));
  }
  // «Сейчас» at the right edge: the last 10-second reading, so the 5-minute averages and the number
  // in the table are seen side by side instead of disagreeing.
  const nowMark = now ? [h("i", { class: "rc-now-dot", style: "top:" + y(nowV) + "%", "aria-hidden": "true" }),
    h("div", { class: "rc-now", "aria-hidden": "true" }, T("сейчас ") + (bySec ? fmtRate(nowV) : "↓\u00a0" + fmtRate(now.down)))] : null;
  if (nowMark) plot.append(...nowMark);
  // The same numbers as a table, for reading and for screen readers: the columns follow the chart's mode.
  const rowsT = [];
  for (let i = n - 1; i >= 0; i--) {
    if (bySec ? !top[i] : !(down[i] || up[i])) continue;
    rowsT.push(h("tr", {}, h("td", {}, span(i)), bySec ? keys.map((k) => h("td", { class: "num" }, cats[i][k] ? fmtRate(cats[i][k]) : "—"))
      : [h("td", { class: "num" }, fmtRate(down[i])), h("td", { class: "num" }, fmtRate(up[i]))]));
  }
  const headT = bySec ? keys.map((k) => h("th", { class: "num" }, catInfo(k).label)) : [h("th", { class: "num" }, T("↓ Получено")), h("th", { class: "num" }, T("↑ Отдано"))];
  const table = h("details", { class: "rc-table" }, h("summary", {}, T("Таблицей")), rowsT.length ? h("div", { class: "table-wrap" }, h("table", { class: "fit" },
    h("thead", {}, h("tr", {}, h("th", {}, T("Время")), headT)), h("tbody", {}, rowsT))) : h("p", { class: "muted" }, T("Нет данных")));
  const cap = bySec ? h("p", { class: "rc-cap muted" }, T("Получено + отдано, по секциям")) : null;
  return h("div", {}, cap, h("div", { class: "rchart" }, yAxis, plot, h("div", { class: "rc-x", "aria-hidden": "true" }, ticks), live), table);
}
function chartLegend(tl) {
  if (S.chartMode === "sec") {
    const sums = {};
    tl.cats.forEach((c) => { for (const k in c) sums[k] = (sums[k] || 0) + c[k]; });
    return catLegend(catOrder(sums));
  }
  return h("div", { class: "rc-legend" }, h("span", {}, h("i", { class: "key ln-key down" }), T("↓ Получено")), h("span", {}, h("i", { class: "key ln-key up" }), T("↑ Отдано")));
}
function chartModeSeg(onChange) {
  const b = (k, label) => h("button", { type: "button", "aria-pressed": String(S.chartMode === k), "data-focus-key": "chart:" + k,
    onclick: () => { S.chartMode = k; onChange(); focusKey("chart:" + k); } }, label);
  return h("div", { class: "seg small", role: "group", "aria-label": T("Что показывать на графике") }, b("dir", T("Направление")), b("sec", T("Секции")));
}
// Each row's sparkline shares one scale with the others, so a small device looks small.
function rateSpark(series, max) {
  const tl = timeline([series], true), ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const peak = tl.down.reduce((b, v, i) => (v > tl.down[b] ? i : b), 0);
  svg.setAttribute("class", "rspark"); svg.setAttribute("viewBox", "0 0 " + (tl.n - 1) + " 24"); svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", tl.down[peak] > 0 ? T("пик ↓ ") + fmtRate(tl.down[peak]) + T(" в ") + fmtClock(tl.t0 + peak * STEP) : T("нет трафика"));
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", tl.down.map((v, i) => (i ? "L" : "M") + i + " " + (23 - (v / Math.max(1, max)) * 21).toFixed(1)).join(""));
  p.setAttribute("vector-effect", "non-scaling-stroke");
  svg.append(p);
  return svg;
}
const seriesPeak = (series) => Math.max(0, ...timeline([series], true).down);
// The sparkline with its peak written beside it: on the shared scale a quiet device is a flat line,
// and the number says how quiet.
function sparkCell(series, max) {
  const pk = seriesPeak(series);
  return [rateSpark(series, max), h("div", { class: "spark-peak muted", "aria-hidden": "true" }, pk > 0 ? T("пик ") + fmtRate(pk) : T("нет трафика"))];
}
// A floating tooltip for the bars: text in the UI's ink, the colored key beside it.
let vizTip = null;
function tipOn(el, content) {
  const move = (e) => { vizTip.style.left = Math.min(e.clientX + 12, innerWidth - vizTip.offsetWidth - 8) + "px"; vizTip.style.top = (e.clientY + 14) + "px"; };
  el.addEventListener("pointerenter", (e) => {
    if (!vizTip) { vizTip = h("div", { class: "viz-tip", role: "presentation" }); document.body.append(vizTip); }
    fill(vizTip, content()); vizTip.hidden = false; vizTip.anchor = el; move(e);
  });
  el.addEventListener("pointermove", move);
  el.addEventListener("pointerleave", () => { if (vizTip) vizTip.hidden = true; });
}
const pct = (n, total) => (total ? (n / total < 0.01 ? "<1" : Math.round((n / total) * 100)) : 0) + "%";
const catTip = (cat, n, total) => () => [swatch(cat), catInfo(cat).label, h("b", {}, fmtBytes(n) + " · " + pct(n, total))];
// Where a device's traffic went, as one thin stacked bar; the legend above the table names the colors.
function segBar(cats) {
  const keys = catOrder(cats), total = keys.reduce((a, k) => a + cats[k], 0);
  if (!total) return h("span", { class: "muted" }, "—");  // an empty track would read as «loading»
  const bar = h("div", { class: "segbar", role: "img", "aria-label": keys.map((k) => catInfo(k).label + " " + pct(cats[k], total) + " (" + fmtBytes(cats[k]) + ")").join(", ") || T("нет данных") });
  for (const k of keys) {
    const seg = h("span", { class: catInfo(k).cls, style: "flex:" + cats[k] + " 1 0;background-color:" + catInfo(k).color });
    tipOn(seg, catTip(k, cats[k], total));
    bar.append(seg);
  }
  return bar;
}
function catLegend(keys) {
  return keys.length ? h("div", { class: "cat-legend" }, keys.map((k) => h("span", {}, swatch(k), catInfo(k).label))) : null;
}
function deviceList() {
  const cl = (S.clients && S.clients.clients) || {}, live = (S.clients && S.clients.live) || {};
  return [...new Set([...Object.keys(cl), ...Object.keys(live)])].map((ip) => {
    const c = cl[ip] || { series: [], targets: {}, hosts: [] };
    let up = 0, down = 0;
    for (const p of c.series) { up += p[1]; down += p[2]; }
    const cats = {};
    for (const [k, v] of Object.entries(c.targets || {})) { const cat = targetCat(k); cats[cat] = (cats[cat] || 0) + v; }
    const lv = serviceUp() && live[ip] ? live[ip] : { up: 0, down: 0, count: 0 };
    const lastAt = c.series.length ? c.series[c.series.length - 1][0] + 60 : 0;
    // Active: an open connection now, or traffic within the last minutes. The router decides, by its
    // clock: «Забыть неактивные» sends back exactly the devices shown here as inactive.
    const active = cl[ip] ? cl[ip].active !== false : true;
    return { ip, name: deviceName(ip), series: c.series, cats, hosts: c.hosts || [], up, down, live: lv, lastAt, active };
  });
}
const IDLE_LABELS = { 30: "30 мин", 60: "1 час", 180: "3 часа", 360: "6 часов" };
function devShowSeg(devs) {
  const n = { all: devs.length, active: devs.filter((d) => d.active).length };
  n.idle = n.all - n.active;
  if (S.devShow !== "all" && !n[S.devShow]) S.devShow = "all";
  const opts = { all: T("Все"), active: T("Активные"), idle: T("Неактивные") };
  return h("div", { class: "seg small", id: "devices-show", role: "group", "aria-label": T("Показать устройства") }, Object.entries(opts).map(([v, t]) =>
    h("button", { type: "button", "aria-pressed": String(S.devShow === v), "data-focus-key": "dshow:" + v, disabled: v !== "all" && !n[v] ? "" : null,
      onclick: () => { S.devShow = v; paintMonitor(true); focusKey("dshow:" + v); } }, t, h("span", { class: "count" }, n[v]))));
}
// Under the list: how long an idle device stays, and a way to drop the idle ones now.
function devicesFoot(devs) {
  const c = S.clients || {}, F = S.devForget;
  const idleIps = devs.filter((d) => !d.active && (c.clients || {})[d.ip]).map((d) => d.ip), idle = idleIps.length;
  const choices = (c.idle_choices || [30, 60, 180, 360]).map((m) => ({ v: String(m), t: T(IDLE_LABELS[m] || m + " мин") }));
  const keep = h("label", { class: "inline-field" }, T("Убирать неактивные через"), select(String(c.idle_minutes || 360), choices, {
    "data-focus-key": "dev-idle", disabled: F.busy ? "" : null, onchange: (e) => setIdleMinutes(+e.target.value) }));
  // The confirm names a fixed list: what was shown is what goes, never more (the router also keeps
  // any of them that came back meanwhile).
  const ask = F.ask && F.ips && F.ips.length;
  return h("div", { class: "card-body devices-foot", id: "devices-foot" }, keep, h("div", { class: "grow" }),
    ask ? h("div", { class: "toolbar", role: "group", "aria-label": T("Подтверждение") },
      // 0.5.0: by name: under a search or «Активные» the count alone covered devices that were not in sight
      h("span", {}, T("Убрать из списка: ") + plural(F.ips.length, "устройство", "устройства", "устройств") + " (" + firstN(F.ips.map((ip) => deviceName(ip) || ip), 3) + ")" + T(" вместе с историей трафика?")),
      h("button", { class: "btn small danger", type: "button", "data-focus-key": "dev-forget-yes", ...waitAttr(F.busy), onclick: () => forgetDevices({ ips: F.ips }) }, T("Забыть")),
      h("button", { class: "btn small", type: "button", "data-focus-key": "dev-forget-no", onclick: () => { F.ask = false; F.ips = null; refill("devices-foot", devicesFoot(deviceList())); focusKey("dev-forget"); } }, T("Отмена")))
    : h("button", { class: "btn small", type: "button", "data-focus-key": "dev-forget", disabled: idle ? null : "",
        title: idle ? null : T("Неактивных устройств нет"),
        onclick: () => { F.ask = true; F.ips = idleIps; refill("devices-foot", devicesFoot(deviceList())); focusKey("dev-forget-no"); } }, T("Забыть неактивные") + (idle ? " · " + idle : "")));
}
async function forgetDevices(body) {
  const F = S.devForget;
  F.busy = true; refill("devices-foot", devicesFoot(deviceList()));
  try {
    const r = await api("clients/forget", { method: "POST", body });
    F.ask = false; F.ips = null;
    await loadClients();
    const kept = body.ips ? body.ips.length - r.forgotten.length : 0;
    toast(body.ip ? T("Устройство убрано из списка") : (r.forgotten.length ? T("Убрано из списка: ") + plural(r.forgotten.length, "устройство", "устройства", "устройств") : T("Ничего не убрано"))
      + (kept ? T(" · снова активны и оставлены: ") + kept : ""));
  } catch (e) { toast(plainError(e.message).text, "err"); }
  F.busy = false;
  if (S.page === "monitor") { render(); focusKey(body.ip ? "dev-forget" : "dev-idle"); }
}
async function setIdleMinutes(minutes) {
  try {
    await api("clients/idle", { method: "POST", body: { minutes } });
    await loadClients();
    toast(T("Неактивные устройства будут убираться через ") + T(IDLE_LABELS[minutes] || minutes + " мин"));
  } catch (e) { toast(plainError(e.message).text, "err"); }
  if (S.page === "monitor") { paintMonitor(true); focusKey("dev-idle"); }
}
const ipKey = (ip) => String(ip).split(".").map((x) => x.padStart(3, "0")).join(".");
function sortHead(state, key, label, cls, defDir, onSort, ariaLabel) {
  const on = state.k === key;
  return h("th", { class: cls, "aria-sort": on ? (state.dir < 0 ? "descending" : "ascending") : null },
    h("button", { type: "button", class: "sort" + (on ? " on" : ""), "data-focus-key": "sort:" + key, "aria-label": ariaLabel || null,
      title: on ? (state.dir < 0 ? T("Сортировать по возрастанию") : T("Сортировать по убыванию")) : T("Сортировать"),
      onclick: () => onSort({ k: key, dir: on ? -state.dir : defDir }) }, label, h("span", { class: "sort-ind", "aria-hidden": "true" }, on ? (state.dir < 0 ? " ▾" : " ▴") : " ⇅")));
}
function devicesTable(devs) {
  const qs = S.devFilter.trim().toLowerCase();
  let rows = devs.filter((d) => (!qs || [d.ip, d.name].join(" ").toLowerCase().includes(qs))
    && (S.devShow === "all" || d.active === (S.devShow === "active")));
  const { k, dir } = S.devSort;
  const recent = recentErrors();
  const errsOf = (ip) => recent.filter((c) => touches(c, ip));
  const by = { total: (d) => d.up + d.down, now: (d) => d.live.up + d.live.down, count: (d) => d.live.count, err: (d) => errsOf(d.ip).length };
  rows = rows.slice().sort((a, b) => k === "name" ? dir * String(a.name || "￿" + ipKey(a.ip)).localeCompare(String(b.name || "￿" + ipKey(b.ip)), locale())
    : (by[k](a) - by[k](b)) * dir || ipKey(a.ip).localeCompare(ipKey(b.ip)));
  rows.sort((a, b) => b.active - a.active);  // stable: the chosen order within active, then within idle
  if (!rows.length) return h("div", { class: "empty" }, qs ? [h("p", {}, T("Ничего не найдено")), h("button", { class: "btn small", type: "button", onclick: () => { S.devFilter = ""; render(); } }, T("Сбросить фильтр"))] : T("Нет данных"));
  // One scale for every device, filtered out or not: a filter does not redraw the others taller.
  const max = Math.max(1, ...devs.map((d) => seriesPeak(d.series)));
  const onSort = (s) => { S.devSort = s; paintMonitor(true); focusKey("sort:" + s.k); };
  const up = serviceUp();
  // Errors of the last 15 minutes beside the name: the device that has trouble does not look healthy.
  const errBadge = (ip) => {
    const e = errsOf(ip);
    if (!e.length) return null;
    // Only errors known to be this device's are counted: a guessed one is «possibly» on each candidate, and
    // summing those would show more errors than the journal has.
    const sure = e.filter((c) => c.source === ip && !c.guess).length, maybe = e.length - sure;
    const full = devErrText(sure, maybe);
    return h("button", { type: "button", class: "err-badge" + (sure ? "" : " maybe"), "data-focus-key": "deverr:" + ip, title: full + ". " + T("Показать ошибки устройства"), "aria-label": full,
      onclick: (ev) => { ev.stopPropagation(); Object.assign(S, { monView: "conns", connState: "error", connGroup: "none", connDev: ip, connSrv: "", connOnly: "", filter: "", connWindow: "15" }); connAnnounce = true; render(); focusKey("conn-filter"); } },
      // one text beside the dot: as two flex items «за 15 мин» stood apart as a column in a narrow table
      h("span", {}, sure ? plural(sure, "ошибка", "ошибки", "ошибок") : T("возможно, ") + plural(maybe, "ошибка", "ошибки", "ошибок"), h("span", { class: "hide-sm" }, T(" за 15 мин"))));
  };
  return h("table", { class: "devices fit" }, h("thead", {}, h("tr", {}, sortHead(S.devSort, "name", T("Устройство"), "", 1, onSort),
      sortHead(S.devSort, "now", T("Сейчас"), "num", -1, onSort), sortHead(S.devSort, "count", T("Соединений"), "num hide-sm c-conns", -1, onSort), sortHead(S.devSort, "total", T("За 6 ч"), "num", -1, onSort),
      h("th", { class: "hide-sm c-spark" }, T("Получено за 6 ч"), h("div", { class: "th-sub", title: T("Высота графиков одна для всех устройств: по самому загруженному из всех, не из показанных") }, T("одна шкала для всех"))), h("th", { class: "hide-sm" }, T("По секциям"))),
    ),
    h("tbody", {}, rows.map((d, i) => [
      !d.active && (i === 0 ? S.devShow === "all" : rows[i - 1].active) ? h("tr", { class: "idle-head", "data-row": "idle" }, h("td", { colspan: 6 },
        T("Неактивные"), h("span", { class: "muted" }, " · " + T("без трафика больше ") + Math.round(((S.clients && S.clients.active_seconds) || 600) / 60) + T(" мин")))) : null,
      h("tr", { class: "clickable" + (d.active ? "" : " idle"), "data-row": d.ip, onclick: (e) => { if (!e.target.closest("button")) deviceDrawer(d.ip); } },
      h("td", {}, h("div", { class: "cell-main" }, rowIco(deviceIcon(d.name)), h("div", { class: "cell-text" },
        h("button", { type: "button", class: "row-link", "data-focus-key": "dev:" + d.ip, onclick: () => deviceDrawer(d.ip) }, longName(d.name || d.ip)),
        d.name ? h("div", { class: "dev-ip mono" }, d.ip) : null, errBadge(d.ip),
        d.active ? null : h("div", { class: "idle-since muted" }, d.lastAt ? T("последний трафик ") + fmtAgo(d.lastAt) : T("нет трафика")),
        h("div", { class: "show-sm" }, segBar(d.cats))))),
      h("td", { class: "num" }, !up ? h("span", { class: "muted", title: T("Служба не работает") }, "—") : d.live.down || d.live.up ? ["↓\u00a0" + fmtRate(d.live.down), h("div", { class: "muted" }, "↑\u00a0" + fmtRate(d.live.up))] : h("span", { class: "muted" }, "—")),
      h("td", { class: "num muted hide-sm c-conns" }, up && d.live.count ? d.live.count : "—"),
      h("td", { class: "num" }, "↓\u00a0" + fmtBytes(d.down), h("div", { class: "muted" }, "↑\u00a0" + fmtBytes(d.up))),
      h("td", { class: "hide-sm spark-cell c-spark" }, sparkCell(d.series, max)),
      h("td", { class: "seg-cell hide-sm" }, segBar(d.cats)))])));
}
function devicesSummary(devs) {
  const now = devs.reduce((a, d) => [a[0] + d.live.down, a[1] + d.live.up], [0, 0]);
  const at = S.clients && S.clients.live_at;
  return dotsStay(plural(devs.length, "устройство", "устройства", "устройств") + (serviceUp() ? T(" · сейчас ↓ ") + fmtRate(now[0]) + " · ↑\u00a0" + fmtRate(now[1]) + (at ? T(" (замер ") + clock(new Date(at * 1000)) + ")" : "") : "") + " · " + updatedText());
}
function namesNote(devs) {
  if (clientsFailed) return T("Имена устройств берутся из клиентов UniFi, но список сейчас недоступен (панель открыта не внутри UniFi?) — показаны IP-адреса.");
  if (clientsCache && devs.some((d) => !d.name)) return T("Устройство без имени: задайте ему имя в UniFi (Client Devices) — здесь оно появится само.");
  return null;
}
// While the first answer is on its way: the shapes of what will be there, so nothing jumps.
function skeleton(kind) {
  const bar = (w) => h("span", { class: "skel", style: "width:" + w });
  if (kind === "chart") return h("div", { class: "card-body", "aria-hidden": "true" }, h("div", { class: "skel skel-chart" }));
  return h("div", { class: "card-body skel-rows", "aria-hidden": "true" }, [0, 1, 2].map(() => h("div", { class: "skel-row" }, bar("22%"), bar("14%"), bar("10%"), bar("30%"))));
}
// The router did not answer: what failed, a retry, and where to look next.
// 0.5.0: redrawn every few seconds while the router stays silent, the same failure is an alert only
// the first time (a screen reader read it out on every redraw); a new or a later one is said again.
const failSeen = new Map();
function loadFailed(what, err, retry) {
  const k = what + "|" + err, now = Date.now(), seen = failSeen.get(k);
  failSeen.set(k, now);
  return h("div", { class: "banner err", role: seen && now - seen < 60000 ? null : "alert" }, h("div", { class: "grow" },
    h("div", { class: "title" }, what), h("div", {}, errorText(err)),
    h("div", { class: "hint" }, T("Если не проходит — журнал панели:"), " ", cmd("journalctl -u unikop-api -n 50"))),
    h("button", { class: "btn small", type: "button", "data-focus-key": "retry", onclick: async (ev) => { if (!hold(ev.currentTarget)) return; await retry(); failSeen.delete(k); render(); focusKey("retry"); } }, T("Повторить")));
}
const liveTotal = (devs) => devs.reduce((a, d) => ({ down: a.down + d.live.down, up: a.up + d.live.up }), { down: 0, up: 0 });
function devicesView() {
  const c = S.clients;
  const help = { help: helpLink("traffic", T("Трафик через unikop")) };
  if (!c) return [card(T("Трафик через unikop"), T("Все устройства за 6 часов, шаг 5 минут"), null, skeleton("chart"), help), card(T("Устройства"), T("Загрузка…"), null, skeleton("rows"))];
  if (c.error) return [serviceBanner(), h("div", { id: "monitor-failed", "data-err": c.error }, loadFailed(T("Не удалось получить данные с роутера"), c.error, () => loadClients()))];
  const devs = deviceList();
  if (!devs.length) return [serviceBanner(), card(T("Трафик через unikop"), null, null, h("div", { class: "empty" },
    h("p", {}, T("Пока нечего показать. Роутер смотрит активные соединения каждые 10 секунд и складывает их по устройствам — первые точки появятся через минуту.")),
    h("div", { class: "toolbar" }, h("button", { class: "btn", type: "button", onclick: () => { S.monView = "conns"; render(); } }, T("Открыть «Соединения»")))), help)];
  const cats = {};
  devs.forEach((d) => { for (const [k, v] of Object.entries(d.cats)) cats[k] = (cats[k] || 0) + v; });
  const filterInput = h("input", { type: "search", value: S.devFilter, "aria-label": T("Фильтр устройств"), placeholder: T("Имя или IP"),
    oninput: (e) => { S.devFilter = e.target.value; searchPaint(); } });
  const chartBox = h("div", { class: "card-body", id: "devices-chart" });
  const head = h("div", { class: "chart-tools" });
  const paintChart = () => { const ds = deviceList(), tl = timeline(ds.map((d) => d.series)); fill(chartBox, rateChart(tl, { label: T("Все устройства"), now: serviceUp() ? liveTotal(ds) : null })); fill(head, chartLegend(tl), chartModeSeg(paintChart)); };
  paintChart();
  const note = namesNote(devs);
  return [serviceBanner(),
    card(T("Трафик через unikop"), T("Все устройства за 6 часов, шаг 5 минут"), head, chartBox, help),
    card(T("Устройства"), h("span", { id: "devices-total" }, devicesSummary(devs)), h("div", { class: "mon-tools" }, devShowSeg(devs), filterInput),
      [h("div", { class: "card-body legend-row", id: "devices-legend" }, catLegend(catOrder(cats))), h("div", { id: "devices-body", class: "table-wrap" }, devicesTable(devs)),
        note ? h("div", { class: "card-body names-note muted", id: "names-note" }, note) : null, devicesFoot(devs)]),
    h("p", { class: "muted fine" }, T("Только трафик через unikop; соединение короче 10 секунд может не попасть в цифры.")),
  ];
}
// Sections that name this device in their conditions (devices, or all traffic of devices).
function sectionsForDevice(ip) {
  return S.cfg.sections.filter((s) => s.enabled !== false && [...condLines(s.devices), ...condLines(s.all_traffic_devices)].some((l) => l.split(/[\s#]/)[0] === ip));
}
// A section meant for this device sits below one that takes its traffic first: say so, it is the
// usual answer to «why does it go there».
function orderHint(ip, cats) {
  const own = sectionsForDevice(ip);
  if (!own.length) return null;
  const idx = (name) => S.cfg.sections.findIndex((s) => s.name === name);
  const taken = Object.keys(cats).filter((k) => cats[k] > 0 && idx(k) >= 0).sort((x, y) => cats[y] - cats[x]);
  for (const mine of own) {
    const before = taken.find((k) => k !== mine.name && idx(k) < idx(mine.name));
    if (before) return h("div", { class: "banner warn order-hint" }, h("div", { class: "grow" },
      T("«") + mine.name + T("» (для этого устройства) стоит ниже «") + before + T("». Сайты, которые подходят под обе, уходят в «") + before + T("»: секции проверяются сверху вниз. Чтобы они шли через «") + mine.name + T("», поднимите её выше.")),
      h("button", { class: "btn small", type: "button", onclick: () => go("sections") }, T("Открыть «Секции»")));  // 0.5.6: go() closes the card and takes its step; closed first, the card's step stayed behind and «Назад» stopped on it
  }
  return null;
}
function deviceDrawer(ip) {
  const d = deviceList().find((x) => x.ip === ip) || { ip, name: deviceName(ip), series: [], cats: {}, hosts: [], up: 0, down: 0, live: { up: 0, down: 0, count: 0 } };
  const info = deviceInfo(ip);
  const keys = catOrder(d.cats), totalCat = keys.reduce((a, k) => a + d.cats[k], 0);
  const sorted = keys.slice().sort((a, b) => d.cats[b] - d.cats[a]);
  const hostTotal = d.hosts.reduce((a, x) => a + x[1], 0) || 1;
  const conns = connEntries().filter((c) => touches(c, ip)).sort((a, b) => (b.start || 0) - (a.start || 0));
  // Each site with the section that took it (from the journal), so «why there» has an answer.
  const hostRoute = {};
  for (const c of conns) if (c.host && !hostRoute[c.host] && c.state !== "error") hostRoute[c.host] = routeText(connRoute(c));
  const hbar = (label, n, max, color, cls, share, tip, sub) => {
    const row = h("div", { class: "hbar" }, h("div", { class: "hb-label", title: label + (sub ? " → " + sub : "") }, label, sub ? h("span", { class: "hb-sub" }, " → " + sub) : null),
      h("div", { class: "hb-track" }, h("span", { class: cls || "", style: "width:" + Math.max(1, (n / max) * 100) + "%;background-color:" + color })),
      h("div", { class: "hb-val" }, fmtBytes(n), h("span", { class: "muted" }, " · " + share)));
    if (tip) tipOn(row.querySelector(".hb-track"), tip);
    return row;
  };
  const errs = recentErrors().filter((c) => touches(c, ip)), sureErrs = errs.filter((c) => c.source === ip && !c.guess).length;
  const up = serviceUp();
  const at = S.clients && S.clients.live_at;
  const chartBox = h("div", {}), legend = h("div", { class: "chart-tools" });
  const paintChart = () => { const tl = timeline([d.series]); fill(chartBox, rateChart(tl, { height: 140, label: d.name || ip, now: up ? d.live : null })); fill(legend, chartLegend(tl), chartModeSeg(paintChart)); };
  paintChart();
  const showAll = (state) => { closeDrawer(true); Object.assign(S, { monView: "conns", connState: state, connGroup: "none", connDev: ip, connSrv: "", connOnly: "", filter: "" }); connAnnounce = true; loadConnlog().then(() => S.page === "monitor" && render()); render(); focusKey("conn-filter"); };
  const body = [
    info && (info.mac || info.vendor) ? h("p", { class: "muted dev-meta" }, [info.vendor, info.mac ? "MAC " + info.mac : ""].filter(Boolean).join(" · ")) : null,
    // Red only for what repeats or spreads; a one-off failure is amber, as on «Что не работает».
    errs.length ? h("div", { class: "banner dev-errs " + (errs.some((c) => errSeverity(c, recentErrors()) === "high") ? "err" : "warn") }, h("div", { class: "grow" },
      // 0.5.9: counted as in the device's row: the ones only guessed to be its own apart
      h("div", { class: "title" }, devErrText(sureErrs, errs.length - sureErrs)),
      h("div", {}, errDiagnosis(errs[0]).title + " · " + fmtStamp(errs[0].start))),
      h("button", { class: "btn small", type: "button", onclick: () => showAll("error") }, T("Показать ошибки"))) : null,
    orderHint(ip, d.cats),
    h("div", { class: "stats dev-stats" },
      h("div", { class: "stat" }, h("div", { class: "label" }, T("Сейчас")), h("div", { class: "value" }, up ? "↓\u00a0" + fmtRate(d.live.down) : "—"),
        h("div", { class: "sub" }, up ? "↑\u00a0" + fmtRate(d.live.up) + " · " + plural(d.live.count, "соединение", "соединения", "соединений") + (at ? T(" · замер ") + clock(new Date(at * 1000)) : "") : T("служба не работает"))),
      h("div", { class: "stat" }, h("div", { class: "label" }, T("За 6 часов")), h("div", { class: "value" }, "↓\u00a0" + fmtBytes(d.down)), h("div", { class: "sub" }, "↑\u00a0" + fmtBytes(d.up)))),
    h("div", { class: "sub-h row-h" }, T("Скорость"), legend),
    chartBox,
    h("div", { class: "sub-h" }, T("По секциям")),
    sorted.length ? h("div", { class: "hbars" }, sorted.map((k) => hbar(catInfo(k).label, d.cats[k], d.cats[sorted[0]], catInfo(k).color, catInfo(k).cls, pct(d.cats[k], totalCat), catTip(k, d.cats[k], totalCat)))) : h("p", { class: "muted" }, T("Нет данных")),
    h("div", { class: "sub-h" }, T("Сайты и адреса"), h("small", {}, T("и куда они ушли"))),
    d.hosts.length ? h("div", { class: "hbars" }, d.hosts.slice(0, 10).map(([host, n]) => hbar(host, n, d.hosts[0][1], "var(--faint)", "", pct(n, hostTotal), null, hostRoute[host]))) : h("p", { class: "muted" }, T("Нет данных")),
    h("div", { class: "sub-h row-h" }, h("span", {}, T("Последние соединения")),
      conns.length ? h("button", { class: "btn small", type: "button", onclick: () => showAll("all") }, T("Показать все")) : null),
    conns.length ? h("table", { class: "fit dev-conns" }, h("thead", { class: "visually-hidden" }, h("tr", {}, h("th", {}, T("Начало")), h("th", {}, T("Назначение")), h("th", {}, T("Длительность")))),
      h("tbody", {}, conns.slice(0, 10).map((c) => {
        const r = connRoute(c), dg = c.state === "error" ? errDiagnosis(c) : null;
        const sev = dg ? errSeverity(c, recentErrors()) : "";
        return h("tr", { class: dg ? "err-mini sev-" + sev : null },
          h("td", { class: "mono muted when-s" }, fmtStamp(c.start)),
          h("td", {}, h("div", { class: "host" }, c.host || "—", c.port ? h("span", { class: "muted" }, ":" + c.port) : null),
            dg ? [h("div", { class: "muted fs-s" }, h("span", { class: "st st-error sev-" + sev }, dg.title)),
              // 0.5.1: the diagnosis takes its own lines, so what follows it started with a stray «·»
              h("div", { class: "muted fs-s err-more" }, [c.outbound ? h("button", { type: "button", class: "link-btn muted", onclick: () => serverDrawer(r.sec ? r.sec.name : tagSection(c.outbound), c.outbound) }, T("сервер ") + tagLabel(c.outbound)) : null,
                c.guess || !c.source ? T("возможно, это устройство") : null, c.repeat > 1 ? "×" + c.repeat : null].filter(Boolean).flatMap((x, i) => i ? [" · ", x] : [x]))]
              : h("div", { class: "muted fs-s" }, c.ip && c.ip !== c.host ? c.ip + " · " : "", routeText(r))),
          h("td", { class: "num muted" }, c.state === "open" ? h("span", { class: "st st-open" }, T("открыто")) : c.dur != null ? fmtDur(c.dur) : ""));
      }))) : h("p", { class: "muted" }, T("Соединений пока нет")),
    (S.clients && S.clients.clients || {})[ip] ? h("div", { class: "dev-forget" },
      h("p", { class: "muted" }, d.active ? T("Устройство сейчас активно: если убрать его из списка, оно появится снова со следующим трафиком, но без прежней истории.")
        : T("Убрать устройство из списка вместе с историей трафика. Если оно снова выйдет в сеть через unikop, то появится опять.")),
      h("button", { class: "btn small danger", type: "button", "data-focus-key": "dev-forget-one", onclick: (e) => {
        // History goes with it and does not come back: asked in place first.
        const box = e.currentTarget.parentNode;
        fill(box, h("div", { class: "svc-ask", role: "group", "aria-label": T("Забыть устройство?") },
          h("p", {}, h("b", {}, T("Забыть устройство?")), " ", T("История его трафика удалится, вернуть её нельзя.")),
          h("div", { class: "toolbar" },
            h("button", { class: "btn danger", type: "button", "data-focus-key": "dev-forget-yes", onclick: () => { closeDrawer(true); forgetDevices({ ip }); } }, T("Забыть")),
            h("button", { class: "btn", type: "button", onclick: () => { closeDrawer(true); deviceDrawer(ip); } }, T("Отмена")))));
        box.querySelector("[data-focus-key=dev-forget-yes]").focus();
      } }, T("Забыть устройство…"))) : null,
  ];
  drawer(d.name ? [d.name, " ", h("span", { class: "dev-ip mono" }, ip)] : ip, body, { wide: true, readOnly: true });
}

// ------------------------------------------------------------------ connection journal
// One journal: connections open now (from the core), recently closed ones and the core's errors
// (both kept by the router). Each row says who, where to (name and address), through what, when
// and for how long; it opens for the rule, the chain and the exact times.
const STATES = { all: "Все", error: "Ошибки", open: "Открытые", closed: "Закрытые" };
const WINDOWS = { 15: "15 мин", 60: "1 ч", all: "Всё" };
const GROUPS = { none: "Нет", host: "По адресу", device: "По устройству" };
function connEntries() {
  const now = nowSec(), rt = S.runtime && !S.runtime.error ? S.runtime : null, log = (S.connlog && !S.connlog.error && S.connlog) || { closed: [], errors: [] };
  // The router notices a closed connection at its next reading: never later than now.
  const seen = Math.min(now, (S.clients && S.clients.live_at) || now);
  const out = [];
  (rt ? rt.connections : []).forEach((c, i) => out.push(Object.assign({}, c, { key: "o" + (c.id || [c.source, c.host, c.port, c.start, i].join("|")), state: "open", dur: c.start ? now - c.start : null })));
  for (const c of log.closed) { const end = Math.min(c.end, Math.max(seen, c.start || 0)); out.push(Object.assign({}, c, { key: "c" + c.id, state: "closed", end, dur: c.start != null ? end - c.start : null })); }
  for (const e of log.errors) {
    const isIp = /^[\d.]+$|:/.test(e.host || "");
    // 0.5.0: the route and the text are in the key: two errors of one moment to one address opened and closed together
    out.push({ key: "e" + (e.first || e.ts) + e.host + e.level + "|" + (e.outbound || "") + "|" + hashText(e.text || ""), state: "error", level: e.level, text: e.text, repeat: e.repeat || 1, others: !!e.others, start: e.ts, first: e.first || e.ts, dur: null,
      source: e.source, guess: !!e.guess, maybe: e.maybe || [], host: e.host, ip: isIp ? e.host : "", port: e.port, outbound: e.outbound,
      lone: !!e.lone, chain: e.chain || (e.outbound ? [e.outbound] : []), rule: e.rule || "", up: 0, down: 0, network: "" });
  }
  return out;
}
// Service names find their domains: «youtube» also finds googlevideo.com and ytimg.com.
const SERVICE_ALIASES = {
  youtube: ["youtube", "googlevideo", "ytimg", "youtu.be", "ggpht"], instagram: ["instagram", "cdninstagram", "fbcdn"], facebook: ["facebook", "fbcdn", "fb.com"],
  telegram: ["telegram", "t.me", "tdesktop", "telesco.pe"], whatsapp: ["whatsapp", "wa.me"], netflix: ["netflix", "nflxvideo", "nflximg", "nflxso"],
  tiktok: ["tiktok", "tiktokcdn", "byteoversea", "ttwstatic"], twitter: ["twitter", "twimg", "x.com", "t.co"], discord: ["discord"], spotify: ["spotify", "scdn.co"],
  chatgpt: ["openai", "chatgpt", "oaistatic", "oaiusercontent"], google: ["google", "gstatic", "googleapis", "gvt1"],
};
const isIpQuery = (q) => /^\d{1,3}(\.\d{1,3}){3}$/.test(q);
function connMatches(c, qs) {
  if (!qs) return true;
  if (isIpQuery(qs)) return c.source === qs || c.ip === qs || c.host === qs || (c.maybe || []).includes(qs);
  const hay = [c.host, c.ip, c.port, c.source, deviceName(c.source), entryName(c.inbound), connSection(c), connServer(c), (c.chain || []).join(" "), c.rule, c.text,
    c.state === "error" ? errDiagnosis(c).title : ""].join(" ").toLowerCase();
  if (hay.includes(qs)) return true;
  const alias = SERVICE_ALIASES[qs.replace(/\s+/g, "")];
  return !!alias && alias.some((a) => String(c.host || "").toLowerCase().includes(a));
}
// Filters that are not text: a device or a server picked elsewhere (a card, the summary), shown as chips.
const viaServer = (c, tag) => c.outbound === tag || (c.chain || []).includes(tag);
// 0.5.0: S.connOnly, «kind:key» — exactly the rows a group or a problem counted: its address (host:),
// its device (dev:) or the problem itself (prob:). A text search for the same words found other rows too.
// One term of each kind, a line each: a device, then an address inside it, narrow together.
const onlyTerms = () => (S.connOnly ? S.connOnly.split("\n") : []);
const onlyKind = (t) => t.slice(0, t.indexOf(":"));
const onlyValid = (t) => /^(host|dev):./.test(t) || /^prob:(dns|direct|lone|srv:.+|host:.*)$/.test(t);
function addOnly(term) { S.connOnly = onlyTerms().filter((t) => onlyKind(t) !== onlyKind(term)).concat([term]).join("\n"); }
function matchesOnly(c, only) {
  const i = only.indexOf(":"), kind = only.slice(0, i), key = only.slice(i + 1);
  if (kind === "host") return (c.host || c.ip || "") === key;
  if (kind === "dev") return (c.source || "") === key;
  return kind === "prob" && c.state === "error" && problemKey(c) === key;
}
function onlyLabel(only) {
  const i = only.indexOf(":"), kind = only.slice(0, i), key = only.slice(i + 1);
  if (kind === "host") return T("Адрес: ") + key;
  if (kind === "dev") return T("Устройство: ") + (deviceName(key) || key);
  return T("Проблема: ") + (key === "dns" ? T("DNS не отвечает") : key === "direct" ? T("не открывается напрямую") : key === "lone" ? T("адрес не отвечает") : key.startsWith("srv:") ? T("сервер ") + tagLabel(key.slice(4)) : key.slice(5) || T("адрес не определён"));
}
function connFiltered(all, anyTime) {
  const qs = S.filter.trim().toLowerCase(), since = anyTime || S.connWindow === "all" ? 0 : nowSec() - (+S.connWindow) * 60;
  return all.filter((c) => connMatches(c, qs) && (!S.connDev || touches(c, S.connDev)) && (!S.connSrv || viaServer(c, S.connSrv)) && onlyTerms().every((t) => matchesOnly(c, t)) &&
    (!since || c.state === "open" || (c.start || 0) >= since || (c.end || 0) >= since));
}
const filtersOn = () => !!(S.filter.trim() || S.connDev || S.connSrv || S.connOnly || S.connState !== "all" || S.connWindow !== "15");
function resetFilters() { Object.assign(S, { filter: "", connDev: "", connSrv: "", connOnly: "", connState: "all", connWindow: "15" }); connLimit = 200; }
const monitorTotal = (rt) => dotsStay((rt && !rt.error ? T("Открыто сейчас: ") + rt.total.count + T(" · с их начала ↓ ") + fmtBytes(rt.total.down) + " · ↑\u00a0" + fmtBytes(rt.total.up) + " · " : "") + updatedText());
let connLimit = 200, connAnnounce = false, connFiltersOpen = false;
const connOpen = new Set();
function whoCell(c) {
  // one line: «возможно Телефон +1»; the others are listed in the row's details
  if (!c.source && (c.maybe || []).length) return h("td", { class: "who" }, h("div", { class: "who-maybe" }, h("span", { class: "muted" }, T("возможно")), devButton(c.maybe[0]),
    c.maybe.length > 1 ? h("span", { class: "muted guess-n", title: T("ещё ") + (c.maybe.length - 1) + T(" — в подробностях") }, "+" + (c.maybe.length - 1)) : null));
  if (!c.source) return h("td", { class: "who" }, h("span", { class: "muted" }, T("неизвестно")), c.inbound ? h("div", { class: "muted guess" }, T("вход «") + entryName(c.inbound) + T("»")) : null);
  return h("td", { class: "who" }, devButton(c.source), c.guess ? h("div", { class: "muted guess" }, T("определено по времени соединения")) : null);
}
function devButton(ip, focusable) {
  const name = deviceName(ip);
  return h("button", { type: "button", class: "link-btn dev", tabindex: focusable ? null : "-1", title: T("Карточка устройства"), onclick: (e) => { e.stopPropagation(); deviceDrawer(ip); } },
    name ? [h("span", {}, name), h("span", { class: "dev-ip mono" }, ip)] : h("span", { class: "mono" }, ip));
}
// A host name with break chances after its dots and dashes: «www.\u200bexample.\u200bcom».
// 0.4.8: one span with the whole name: screenshot mode masks the name, not its pieces between the <wbr>
const breakable = (name, cls = "brk") => h("span", { class: cls, "data-shot": String(name) }, String(name).split(/(?<=[.\-:_])/).flatMap((part, i) => (i ? [h("wbr"), part] : [part])));
// 0.8.5: a name with nowhere to break (Xiaomi_Mi_Robot_Vacuum_Mop) pushed the columns beside it off a phone. Only
// such a name may break anywhere: allowed in every cell, that cut «Основной» in two as well.
const longName = (name) => (/[^\s-]{16,}/.test(name) ? breakable(name, "long-name") : name);
function destCell(c) {
  const addr = c.ip && c.ip !== c.host ? c.ip : "";
  // an IPv4 address and its port stay on one line (213.180.204.21:443); a long IPv6 may break at its colons
  // 0.4.8: an IPv6 with its port in brackets ([2001:db8::1]:443): the port is not one more group of the address
  const where = addr ? (c.port && addr.includes(":") ? "[" + addr + "]" : addr) + (c.port ? ":" + c.port : "") : c.port ? T("порт ") + c.port : "";
  return h("td", { class: "dest" }, h("div", { class: "host" }, c.host ? breakable(c.host) : h("span", { class: "muted" }, "—")),
    h("div", { class: "muted mono addr" }, where ? (addr.includes(":") ? breakable(where) : h("span", { class: "nowrap" }, where)) : null, where && c.network ? " · " : null, c.network || null));
}
const routeCell = (c) => h("td", { class: "route" }, routeLine(connRoute(c)));
// The status says what failed (DNS, the server, the address), colored by how much it hurt.
function statusOf(c, recent) {
  if (c.state === "open") return h("div", { class: "st st-open" }, T("открыто"));
  if (c.state === "closed") return h("div", { class: "st st-closed" }, T("закрыто"));
  const sev = errSeverity(c, recent);
  const once = sev !== "high" && !(c.repeat > 1);  // 0.8.5: «разово» stood beside «×9»
  return h("div", { class: "st st-error sev-" + sev, title: once ? T("Разовый сбой") : T("Повторяется или задевает несколько сайтов и устройств") },
    // The colour is said in words too: red repeats or spreads, amber happened once.
    kindLabel(errDiagnosis(c).kind), h("span", { class: "st-sev" }, once ? T("разово") : T("повторяется")));
}
function whenCell(c, recent) {
  const open = connOpen.has(c.key);
  return h("td", { class: "when" }, h("button", { type: "button", class: "row-toggle", "aria-expanded": String(open), "data-focus-key": "row:" + c.key,
      "aria-label": T("Подробности: ") + (c.host || "") + " " + fmtStamp(c.start || 0), onclick: (e) => { e.stopPropagation(); toggleRow(c.key); } },
    h("span", { class: "chev", "aria-hidden": "true" }, chevIcon(open)), h("span", { class: "mono" }, c.start ? fmtStamp(c.start) : "—")), statusOf(c, recent));
}
function toggleRow(key) { if (connOpen.has(key)) connOpen.delete(key); else connOpen.add(key); paintMonitor(true); focusKey("row:" + key); }
function detailRow(c) {
  const r = connRoute(c), dl = [];
  const item = (k, v) => { if (v !== null && v !== undefined && v !== "") dl.push(h("dt", {}, k), h("dd", {}, v)); };
  if (c.state === "error") {
    item(T("Когда"), c.repeat > 1 ? plural(c.repeat, "раз", "раза", "раз") + T(": с ") + fmtFull(c.first) + T(" по ") + fmtFull(c.start) +
      (c.others ? T(". Это вместе с другими адресами: не отвечал сам сервер, через который они идут.") : "") : fmtFull(c.start));
    item(T("Что случилось"), errDiagnosis(c).title);
    item(T("Сообщение sing-box"), h("code", { class: "raw" }, c.text));
    if (c.guess) item(T("Устройство"), T("определено предположительно: по соединениям к этому адресу в то же время"));
    if (!c.source && (c.maybe || []).length) item(T("Возможно"), h("span", { class: "dev-list" }, c.maybe.map((ip) => devButton(ip, true))));
  } else {
    item(T("Начало"), c.start ? fmtFull(c.start) : "—");
    item(c.state === "open" ? T("Идёт") : T("Закрыто"), c.state === "open" ? (c.dur != null ? fmtDur(c.dur) : "—") : T("не позже ") + fmtFull(c.end) + T(" (замечено при замере)"));
    item(T("Объём"), "↓\u00a0" + fmtBytes(c.down) + " · ↑\u00a0" + fmtBytes(c.up));
    item(T("Точка входа"), c.inbound ? entryName(c.inbound) : null);
  }
  item(T("Куда отправлено"), r.lost ? T("секция не найдена: тег «") + r.lost + T("» не из текущей конфигурации. Она менялась после запуска? Примените её.") : routeText(r));
  // sing-box's own words, for a bug report or a forum: folded away from the plain answer above.
  const debug = (c.chain || []).length || c.rule ? h("details", { class: "debug" }, h("summary", {}, T("Для отладки")), h("dl", { class: "conn-dl" },
    (c.chain || []).length ? [h("dt", {}, T("Цепочка")), h("dd", {}, h("span", { class: "mono" }, c.chain.join(" → ")))] : null,
    c.rule ? [h("dt", {}, T("Правило sing-box")), h("dd", {}, h("code", { class: "raw" }, c.rule))] : null)) : null;
  const copy = (label, text) => text ? h("button", { class: "btn small", type: "button", onclick: () => copyText(text) }, label) : null;
  const hostIsIp = /^[\d.]+$|:/.test(c.host || "");
  return h("tr", { class: "detail" }, h("td", { colspan: journalCols() }, h("dl", { class: "conn-dl" }, dl), debug,
    h("div", { class: "toolbar" },
      c.source ? h("button", { class: "btn small", type: "button", onclick: () => deviceDrawer(c.source) }, T("Устройство: ") + (deviceName(c.source) || c.source)) : null,
      r.sec ? h("button", { class: "btn small", type: "button", onclick: () => openSectionRoute(r.sec) }, T("Секция: ") + r.sec.name) : null,
      r.server ? h("button", { class: "btn small", type: "button", onclick: () => serverDrawer(r.sec ? r.sec.name : tagSection(r.server), r.server) }, T("Сервер: ") + tagLabel(r.server)) : null,
      c.state === "error" && c.outbound === "direct" && c.host ? h("button", { class: "btn small", type: "button", onclick: () => routeViaDrawer([c.host]) }, T("Через сервер…")) : null,
      c.host ? h("button", { class: "btn small", type: "button", onclick: () => debugHost(c.host, c.source) }, T("Проверить маршрут")) : null,
      copy(hostIsIp ? T("Скопировать адрес") : T("Скопировать домен"), c.host), copy(T("Скопировать IP"), c.ip && c.ip !== c.host ? c.ip : ""),
      c.state === "error" ? copy(T("Скопировать сообщение"), c.text) : null)));
}
// An error is two rows: the facts in the columns, the plain-words diagnosis under them across the
// table, so the number columns keep their grid.
// Between the phone cards and a wide table the journal drops its duration column (it stays in the
// row's details): seven fixed columns would leave the address a few pixels.
// 0.5.0: by the width the table really has (beside the menu, inside UniFi), not the window's: at 900 px the
// address was left 62 px. Wide: all six columns; mid: no duration; narrow: no volume either (both are in
// the row's details). A phone draws cards from the same cells, so it keeps them all.
const PHONE = matchMedia("(max-width:600px)");
function journalMode() {
  if (PHONE.matches) return "full";
  const c = $("content");
  if (!c) return "full";
  const cs = getComputedStyle(c), w = c.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
  return w < 660 ? "narrow" : w < 900 ? "mid" : "full";
}
let journalWas = null;
addEventListener("resize", () => { const m = journalMode(); if (m !== journalWas && S.page === "monitor" && S.monView === "conns") paintMonitor(true); });
const journalCols = () => ({ full: 6, mid: 5, narrow: 4 })[journalMode()];
const bytesCell = (down, up) => h("td", { class: "num muted bytes" }, h("span", {}, "↓\u00a0" + fmtBytes(down)), " ", h("span", { class: "b-up" }, "↑\u00a0" + fmtBytes(up)));
// 0.4.6: what a row shows, as one string: the 3-second repaint keeps a row whose signature is the same
// instead of serialising both tables row by row (outerHTML was most of a tick with a few hundred rows).
// Everything a row draws comes from the connection, the config, device names, the language and the day.
let savedSeen = null, savedGen = 0;
const cfgGen = () => { if (S.saved !== savedSeen) { savedSeen = S.saved; savedGen++; } return savedGen; };
const rowSig = (c, sev) => [JSON.stringify(c), connOpen.has(c.key), journalMode(), sev, c.source ? deviceName(c.source) : "", c.maybe && c.maybe.length ? deviceName(c.maybe[0]) : "",
  LANG, new Date(nowSec() * 1000).toDateString(), savedGen].join("\u0001");
function connRow(c, recent) {
  const toggle = (e) => { if (!e.target.closest("button,a,code,select,summary")) toggleRow(c.key); };
  if (c.state === "error") {
    const dg = errDiagnosis(c), sev = errSeverity(c, recent), sig = rowSig(c, sev);
    return [h("tr", { class: "err-row clickable sev-" + sev, onclick: toggle, "data-sig": sig }, whenCell(c, recent), whoCell(c), destCell(c), routeCell(c),
      journalCols() > 4 ? h("td", { colspan: journalCols() - 4, class: "num muted rep" }, c.repeat > 1 ? "×" + c.repeat + T(" с ") + fmtStamp(c.first) + (c.others ? T(" · разные адреса") : "") : "") : null),
      h("tr", { class: "err-diag sev-" + sev, onclick: toggle, "data-sig": "d" + sig }, h("td", {}), h("td", { colspan: journalCols() - 1 }, h("span", { class: "err-title" }, dg.title), h("span", { class: "muted" }, " — " + dg.cause)))];
  }
  return h("tr", { class: (c.state === "closed" ? "closed " : "") + "clickable", onclick: toggle, "data-sig": rowSig(c, "") }, whenCell(c, recent), whoCell(c), destCell(c), routeCell(c),
    journalCols() > 5 ? h("td", { class: "num muted dur" }, c.dur == null ? "—" : fmtDur(c.dur)) : null,
    journalCols() > 4 ? bytesCell(c.down, c.up) : null);
}
// Grouped: rows are counted as rows everywhere (an error that repeated is one row with ×N).
function groupRows(rows) {
  const by = new Map();
  for (const c of rows) {
    const key = S.connGroup === "host" ? (c.host || c.ip || "") : (c.source || "");
    const g = by.get(key) || { key, n: 0, err: 0, down: 0, up: 0, last: 0, devs: new Set(), hosts: new Set() };
    g.n += 1; if (c.state === "error") g.err += 1;
    g.down += c.down || 0; g.up += c.up || 0; g.last = Math.max(g.last, c.start || 0);
    if (c.source) g.devs.add(c.source); if (c.host) g.hosts.add(c.host);
    by.set(key, g);
  }
  const groups = [...by.values()].sort((a, b) => b.err - a.err || b.n - a.n);
  // 0.5.0: the group's own rows: a search for «googlevideo.com» also found rr4.googlevideo.com, and a device
  // filter added the errors where the device is a guess.
  const pick = (g) => { addOnly((S.connGroup === "device" ? "dev:" : "host:") + g.key); S.connGroup = "none"; connAnnounce = true; render(); focusKey("conn-filter"); };
  const label = (g) => !g.key ? T("Не определено") : S.connGroup === "device" ? deviceName(g.key) || g.key : g.key;
  return h("table", { class: "connlog grouped fit" }, h("thead", {}, h("tr", {}, h("th", {}, S.connGroup === "host" ? T("Адрес") : T("Устройство")),
      h("th", { class: "num hide-sm" }, T("Соединений")), h("th", { class: "num hide-sm" }, T("Ошибок")), h("th", { class: "num" }, T("Объём")), h("th", { class: "num hide-sm" }, T("Последнее")))),
    h("tbody", {}, groups.map((g) => h("tr", { class: "clickable" + (g.err ? " has-err" : ""), onclick: () => g.key && pick(g) },
      h("td", {}, g.key ? h("button", { type: "button", class: "row-link", "data-focus-key": "grp:" + g.key, onclick: (e) => { e.stopPropagation(); pick(g); } }, label(g)) : h("span", { class: "muted" }, label(g)),
        // 0.5.0: an error whose device is a guess counted as «0 устройств»
        h("div", { class: "muted fs-s" }, S.connGroup === "host" ? (g.devs.size ? plural(g.devs.size, "устройство", "устройства", "устройств") : T("устройство не определено"))
          : (g.hosts.size ? plural(g.hosts.size, "адрес", "адреса", "адресов") : T("адрес не определён"))),
        // a phone has room for two columns: the counts go under the name
        h("div", { class: "show-sm fs-s" + (g.err ? "" : " muted") }, plural(g.n, "соединение", "соединения", "соединений"),
          g.err ? [" · ", h("span", { class: "st st-error sev-high" }, plural(g.err, "ошибка", "ошибки", "ошибок"))] : null)),
      h("td", { class: "num hide-sm" }, g.n), h("td", { class: "num hide-sm" }, g.err ? h("span", { class: "st st-error sev-high" }, g.err) : h("span", { class: "muted" }, "—")),
      bytesCell(g.down, g.up), h("td", { class: "num mono muted hide-sm" }, g.last ? fmtStamp(g.last) : "—")))));
}
// Up/Down walk the rows (one Tab stop per row), E jumps to the next error, Shift+E to the previous.
function journalKeys(e) {
  const t = e.target.closest(".row-toggle");
  if (!t || e.ctrlKey || e.metaKey || e.altKey) return;
  const all = [...e.currentTarget.querySelectorAll(".row-toggle")], i = all.indexOf(t);
  let j = -1;
  if (e.key === "ArrowDown") j = i + 1; else if (e.key === "ArrowUp") j = i - 1;
  else if (e.key === "Home") j = 0; else if (e.key === "End") j = all.length - 1;
  else if ((e.key === "e" || e.key === "E" || e.code === "KeyE") && singleKeys()) {  // 0.4.8: off with the other single keys
    const errs = all.map((b, k) => [b, k]).filter(([b]) => b.closest("tr").classList.contains("err-row"));
    const next = e.shiftKey ? errs.reverse().find(([, k]) => k < i) : errs.find(([, k]) => k > i);
    if (next) j = next[1];
  } else return;
  e.preventDefault();
  if (all[j]) all[j].focus();
}
function chipsRow() {
  const chip = (label, off) => h("span", { class: "chip filter-chip" }, label, h("button", { type: "button", class: "chip-x", "aria-label": T("Убрать фильтр: ") + label, onclick: () => { off(); connLimit = 200; paintMonitor(true); syncMonHash(); focusKey("conn-filter"); } }, "×"));
  const out = [];
  if (S.connDev) out.push(chip(T("Устройство: ") + (deviceName(S.connDev) || S.connDev), () => { S.connDev = ""; }));
  if (S.connSrv) out.push(chip(T("Сервер: ") + tagLabel(S.connSrv), () => { S.connSrv = ""; }));
  onlyTerms().forEach((t) => out.push(chip(onlyLabel(t), () => { S.connOnly = onlyTerms().filter((x) => x !== t).join("\n"); })));
  return out.length ? h("div", { class: "chips-row" }, out) : null;
}
let connViewOpen = false;
function monitorRows() {
  cfgGen();
  const log = S.connlog, ready = log && !log.error;
  const all = connFiltered(connEntries()), recent = recentErrors();
  const counts = { all: all.length, open: 0, closed: 0, error: 0 };
  all.forEach((c) => counts[c.state]++);
  let rows = all.filter((c) => S.connState === "all" || c.state === S.connState);
  // 0.5.0: a column the width has no room for does not order the rows: nothing on the screen said why
  const sortNow = (S.connSort.k === "bytes" && journalCols() < 5) || (S.connSort.k === "dur" && journalCols() < 6) ? { k: "start", dir: -1 } : S.connSort;
  const { k, dir } = sortNow;
  const val = (c) => (k === "start" ? c.start : k === "dur" ? c.dur : k === "dev" ? (deviceName(c.source) || "￿" + ipKey(c.source || "")) : k === "dest" ? (c.host || c.ip || "") : k === "route" ? connSection(c) : k === "bytes" ? (c.down || 0) + (c.up || 0) : c[k]);
  rows.sort((a, b) => {
    const x = val(a), y = val(b);
    if (x == null || y == null) return (x == null) - (y == null);  // unknown values go last either way
    const d = typeof x === "string" ? x.localeCompare(y, locale()) : x - y;
    return d * dir || (b.start || 0) - (a.start || 0);
  });
  const pick = () => { connLimit = 200; connAnnounce = true; paintMonitor(true); syncMonHash(); };
  const seg = (obj, cur, key, label, onPick, extra, cls) => h("div", { class: "seg small" + (cls ? " " + cls : ""), role: "group", "aria-label": label }, Object.entries(obj).map(([v, t]) =>
    h("button", { type: "button", "aria-pressed": String(cur === v), "data-focus-key": key + ":" + v, onclick: () => { onPick(v); pick(); focusKey(key + ":" + v); } },
      T(t), extra ? extra(v) : null)));
  // Until the journal answers, closed and errors are unknown, not zero.
  const countOf = (v) => (!ready && (v === "closed" || v === "error" || v === "all") ? "…" : counts[v]);
  // 0.5.0: of the rows the filters leave: it counted the whole journal beside a filtered «Ошибки»
  const since15 = nowSec() - RECENT, n15 = ready ? connFiltered(connEntries(), true).filter((c) => c.state === "error" && (c.start || 0) >= since15).length : 0;
  const stateSeg = seg(STATES, S.connState, "cstate", T("Показать"), (v) => { S.connState = v; }, (v) => [h("span", { class: "count" + (v === "error" && counts.error ? " bad" : ""), title: S.connWindow === "all" ? T("За всё, что хранит журнал") : T("За ") + T(WINDOWS[S.connWindow]) }, countOf(v)),
    // the tab and the menu count 15 minutes: here the same number stands beside the window's own
    v === "error" && ready && S.connWindow !== "15" && n15 !== counts.error ? h("span", { class: "count-sub" }, T("за 15 мин: ") + n15) : null], "states");
  const windowSeg = seg(WINDOWS, S.connWindow, "cwin", T("За какое время"), (v) => { S.connWindow = v; });
  const groupSeg = h("label", { class: "inline-field" }, T("Группировать"), select(S.connGroup, Object.entries(GROUPS).map(([v, t]) => ({ v, t: T(t) })), {
    "data-focus-key": "cgroup", onchange: (e) => { S.connGroup = e.target.value; paintMonitor(true); syncMonHash(); focusKey("cgroup"); } }));
  // On a phone the sort is a short list: the key, then the direction.
  const SORTS = { start: T("Время"), dur: T("Длительность"), bytes: T("Объём"), dev: T("Устройство"), dest: T("Назначение"), route: T("Секция") };
  const sortSel = h("span", { class: "inline-field show-sm-flex sort-pair" }, h("label", { class: "inline-field" }, T("Сортировать"), select(S.connSort.k, Object.entries(SORTS).map(([v, t]) => ({ v, t })), {
      "data-focus-key": "csort", onchange: (e) => { const kk = e.target.value; S.connSort = { k: kk, dir: kk === "dev" || kk === "dest" || kk === "route" ? 1 : -1 }; paintMonitor(true); focusKey("csort"); } })),
    h("button", { type: "button", class: "btn small", "data-focus-key": "csort-dir", "aria-label": S.connSort.dir < 0 ? T("По убыванию, сменить") : T("По возрастанию, сменить"),
      onclick: () => { S.connSort = { k: S.connSort.k, dir: -S.connSort.dir }; paintMonitor(true); focusKey("csort-dir"); } }, S.connSort.dir < 0 ? "↓" : "↑"));
  const nOn = [S.connState !== "all", S.connWindow !== "all", S.connGroup !== "none"].filter(Boolean).length;
  const toggleBtn = h("button", { type: "button", class: "btn small show-sm-flex filters-toggle", "aria-expanded": String(connFiltersOpen), "data-focus-key": "cfilters",
    onclick: () => { connFiltersOpen = !connFiltersOpen; paintMonitor(true); focusKey("cfilters"); } }, T("Фильтры") + (nOn ? " (" + nOn + ")" : ""), caretIcon(connFiltersOpen));
  // States stay in sight; the time window and grouping wait behind «Вид», which says what is set.
  const viewNote = [S.connWindow !== "all" ? T("за ") + T(WINDOWS[S.connWindow]) : null, S.connGroup !== "none" ? T(GROUPS[S.connGroup]).toLowerCase() : null].filter(Boolean).join(" · ");
  const viewBox = h("details", { class: "view-pop", open: connViewOpen || null, ontoggle: (e) => { connViewOpen = e.target.open; } },
    h("summary", { class: "btn small", "data-focus-key": "cview" }, T("Вид") + (viewNote ? ": " + viewNote : "")),
    h("div", { class: "view-pop-body" }, h("div", { class: "inline-field" }, h("span", {}, T("За какое время")), windowSeg), groupSeg));
  const bar = h("div", { class: "conn-bar" + (connFiltersOpen ? "" : " collapsed") }, toggleBtn, stateSeg, viewBox, sortSel);
  const failed = log && log.error ? loadFailed(T("История соединений не загрузилась"), log.error, () => loadConnlog()) : null;
  const chips = chipsRow();
  const nothing = () => h("div", { class: "empty" }, filtersOn() ? [h("p", {}, T("Ничего не найдено")),
      h("p", { class: "muted" }, T("Фильтры: ") + [S.filter.trim() ? "«" + S.filter.trim() + "»" : "", S.connDev ? deviceName(S.connDev) || S.connDev : "", S.connSrv ? T("сервер ") + tagLabel(S.connSrv) : "", ...onlyTerms().map(onlyLabel),
        S.connState !== "all" ? T(STATES[S.connState]).toLowerCase() : "", S.connWindow !== "all" ? T("за ") + T(WINDOWS[S.connWindow]) : ""].filter(Boolean).join(", ")),
      h("button", { class: "btn small", type: "button", "data-focus-key": "reset-filters", onclick: () => { resetFilters(); render(); focusKey("conn-filter"); } }, T("Сбросить фильтры"))]
    : !ready && !(log && log.error) ? T("Загрузка…") : T("Соединений пока нет"));
  if (S.connGroup !== "none") return [failed, chips, bar, rows.length ? h("div", { class: "table-wrap conn-scroll" }, groupRows(rows)) : nothing()];
  const shown = rows.slice(0, connLimit);
  const onSort = (s) => { S.connSort = s; paintMonitor(true); focusKey("sort:" + s.k); };
  const cols = journalCols();
  journalWas = journalMode();
  const table = shown.length ? h("table", { class: "connlog fit m-" + journalWas, onkeydown: journalKeys },
    h("colgroup", {}, h("col", { class: "c-when" }), h("col", { class: "c-who" }), h("col", {}), h("col", { class: "c-route" }), cols > 5 ? h("col", { class: "c-dur" }) : null, cols > 4 ? h("col", { class: "c-bytes" }) : null),
    h("thead", {}, h("tr", {}, sortHead(sortNow, "start", T("Начало"), "", -1, onSort), sortHead(sortNow, "dev", T("Устройство"), "", 1, onSort), sortHead(sortNow, "dest", T("Назначение"), "", 1, onSort),
      sortHead(sortNow, "route", T("Секция → сервер"), "", 1, onSort), cols > 5 ? sortHead(sortNow, "dur", T("Длительность"), "num", -1, onSort) : null,
      cols > 4 ? sortHead(sortNow, "bytes", T("Объём"), "num", -1, onSort) : null)),
    h("tbody", {}, shown.map((c) => connOpen.has(c.key) ? [connRow(c, recent), detailRow(c)] : connRow(c, recent))))
    : nothing();
  const more = rows.length > shown.length ? h("div", { class: "more-row" }, h("button", { class: "btn small", type: "button", "data-focus-key": "conn-more",
    onclick: () => { connLimit += 200; paintMonitor(true); focusKey("conn-more"); } }, T("Показать ещё ") + Math.min(200, rows.length - shown.length) + T(" из ") + (rows.length - shown.length))) : null;
  return [failed, chips, bar, h("div", { class: "table-wrap conn-scroll" }, table), more,
    h("div", { class: "visually-hidden", "aria-live": "polite", id: "conn-live" })];
}
function journalCoverage() {
  const log = S.connlog && !S.connlog.error ? S.connlog : null;
  if (!log) return "";
  const first = Math.min(...log.closed.map((c) => c.start || c.end || Infinity), ...log.errors.map((e) => e.first || e.ts));
  const cleared = log.cleared_at ? T("Очищен в ") + fmtStamp(log.cleared_at) + ". " : "";
  return cleared + (isFinite(first) ? T("История хранит соединения с ") + fmtStamp(first) + T(": последние 1000 закрытых и 300 ошибок. ") : "")
    + ((log.peers || []).length ? T("Попытки торрентов, на которые никто не ответил, сюда не входят: их число — вверху страницы. ") : "");
}

// ------------------------------------------------------------------ what is broken now
// Which problem an error is part of. Straight-out failures are one problem: the provider's blocks,
// however many addresses they hit. 0.5.0: a name that did not resolve on the way out directly is a DNS
// problem (it was titled «Сервер «Напрямую»: DNS не ответил»).
function problemKey(c) {
  const dns = errDiagnosis(c).kind === "dns";
  if (c.lone) return "lone";  // 0.8.5: apart from the sites that do not open, and never a server's fault
  if (itself(c)) return "host:" + (c.host || "");
  if (c.outbound === "direct") return dns ? "dns" : "direct";
  return c.outbound ? "srv:" + c.outbound : dns ? "dns" : "host:" + (c.host || "");
}
// The page opens on this: the problems of the last 15 minutes, each with who it hit and a way to
// act. A server's errors are one problem; DNS failures are one; the rest group by address.
function problems() {
  const recent = recentErrors(), by = new Map();
  for (const c of recent) {
    const dg = errDiagnosis(c), key = problemKey(c);
    const p = by.get(key) || { key, rows: [], hosts: new Set(), devs: new Set(), maybe: new Set(), last: 0, first: Infinity,
      outbound: key.startsWith("srv:") ? c.outbound : "", kind: dg.kind, host: c.host };
    p.rows.push(c); if (c.host) p.hosts.add(c.host);
    if (c.source && !c.guess) p.devs.add(c.source); else (c.source ? [c.source] : c.maybe || []).forEach((ip) => p.maybe.add(ip));
    p.last = Math.max(p.last, c.start || 0); p.first = Math.min(p.first, c.first || c.start || 0);
    by.set(key, p);
  }
  const list = [...by.values()], now = nowSec();
  // As the window slides, a problem loses old rows: its colour and place would jump every few minutes.
  // A serious one stays serious for SEV_HOLD after its last serious error («затихает»), and problems
  // keep the order they first appeared in, serious ones first.
  list.forEach((p) => {
    p.latest = p.rows.reduce((a, c) => ((c.start || 0) > (a.start || 0) ? c : a));
    const high = p.rows.filter((c) => errSeverity(c, recent) === "high");
    if (high.length) sevSeen.set(p.key, Math.max(...high.map((c) => c.start || 0)));
    const held = sevSeen.get(p.key);
    p.sev = high.length ? "high" : held && now - held < SEV_HOLD ? "high" : "low";
    p.fading = p.sev === "high" && !high.length;
    if (!problemOrder.includes(p.key)) problemOrder.push(p.key);
  });
  const keys = new Set(list.map((p) => p.key));
  problemOrder = problemOrder.filter((k) => keys.has(k));
  return list.sort((a, b) => (a.sev === b.sev ? 0 : a.sev === "high" ? -1 : 1) || problemOrder.indexOf(a.key) - problemOrder.indexOf(b.key));
}
const SEV_HOLD = 600;
const sevSeen = new Map();
let problemOrder = [];
function problemTitle(p) {
  if (p.outbound) {
    const r = connRoute(p.latest);
    return T("Сервер «") + tagLabel(p.outbound) + T("»") + (r.sec ? T(" (секция «") + r.sec.name + T("»)") : "") + ": " + errDiagnosis(p.latest).title.replace(/^Сервер «[^»]*» /, "").replace(/^Server "[^"]*" /, "");
  }
  if (p.key === "dns") return T("DNS не отвечает") + (p.hosts.size === 1 ? ": " + p.host : T(" для ") + plural(p.hosts.size, "адреса", "адресов", "адресов"));
  if (p.key === "direct") {
    const hosts = [...p.hosts];
    return hosts.length === 1 ? T("Не открывается напрямую: ") + hosts[0]
      : T("Напрямую не открываются ") + plural(hosts.length, "адрес", "адреса", "адресов") + ": " + hosts.slice(0, 2).join(", ") + (hosts.length > 2 ? T(" и ещё ") + (hosts.length - 2) : "");
  }
  if (p.key === "lone") {
    const hosts = [...p.hosts];
    return hosts.length === 1 ? T("Не отвечает адрес ") + hosts[0]
      : T("Не отвечают ") + plural(hosts.length, "адрес", "адреса", "адресов") + ": " + hosts.slice(0, 2).join(", ") + (hosts.length > 2 ? T(" и ещё ") + (hosts.length - 2) : "");
  }
  const title = errDiagnosis(p.latest).title;
  return p.host ? title + ": " + p.host : title;
}
// 0.8.5: a torrent asks for hundreds of addresses a minute, and most of them are switched off. The router counts
// those attempts apart from the errors: one calm line under the failures, in no count and no badge.
function peersLines() {
  return ((S.connlog && !S.connlog.error && S.connlog.peers) || []).map((p) => {
    const devs = Object.entries(p.devices || {}).sort((a, b) => b[1] - a[1]).slice(0, 3)
      .map(([ip]) => h("button", { type: "button", class: "link-btn", "data-focus-key": "peers-dev:" + ip, onclick: () => deviceDrawer(ip) }, deviceName(ip) || ip));
    return h("div", { class: "fail-peers muted" }, h("b", {}, T("Торренты")), devs.length ? [" (", devs.flatMap((d, i) => (i ? [", ", d] : [d])), ")"] : null,
      p.outbound === "direct" ? "" : T(" через сервер «") + tagLabel(p.outbound) + T("»"),
      T(": без ответа ") + (p.more ? T("более ") : "") + plural(p.addresses, "адрес", "адреса", "адресов") + ", " + plural(p.attempts, "попытка", "попытки", "попыток")
        + T(" за 15 минут. Для торрентов это обычно: не сбой и не блокировка."));
  });
}
let showAllProblems = false, failOpen = false;
function failuresCard() {
  const log = S.connlog;
  if (log && log.error) return h("div", { id: "fail-summary" }, loadFailed(T("Не удалось проверить сбои: история соединений не загрузилась"), log.error, () => loadConnlog()));
  if (!log) return h("div", { id: "fail-summary" }, h("div", { class: "fail-ok muted" }, T("Проверяю сбои за 15 минут…")));
  const list = problems();
  if (!list.length) {
    const last = (log.errors || []).reduce((a, e) => Math.max(a, e.ts || 0), 0);
    return h("div", { id: "fail-summary" }, h("div", { class: "fail-ok", role: "status" }, h("span", { class: "dot ok", "aria-hidden": "true" }), T("Сбоев за 15 минут нет"),
      last ? h("span", { class: "muted" }, T(" · последняя ошибка ") + fmtStamp(last)) : null), peersLines());
  }
  if (PHONE.matches && !failOpen) {
    return h("div", { id: "fail-summary" }, h("button", { type: "button", class: "fail-line sev-" + list[0].sev, "aria-expanded": "false", "data-focus-key": "fail-open",
      onclick: () => { failOpen = true; paintMonitor(true); focusKey("fail-close"); } },
      icon("warn"), h("span", { class: "grow" }, h("b", {}, problemCount(list) + T(" за 15 мин")), h("span", { class: "fail-first" }, problemTitle(list[0]) + (list.length > 1 ? T(" и ещё ") + (list.length - 1) : ""))), chevIcon(false)), peersLines());
  }
  const shown = showAllProblems ? list : list.slice(0, 3);
  const names = (set) => [...set].map((ip) => deviceName(ip) || ip);
  const row = (p) => {
    const sure = names(p.devs), maybe = names(p.maybe).filter((n) => !sure.includes(n));
    const who = sure.length ? T("устройства: ") + sure.join(", ") + (maybe.length ? T("; возможно: ") + maybe.join(", ") : "")
      : maybe.length ? T("возможно: ") + maybe.join(", ") : T("устройство не определено");
    const act = (label, fn, key) => h("button", { class: "btn small", type: "button", "data-focus-key": key, onclick: fn }, label);
    // 0.5.0: the rows of this problem and no others: a search by its title found a different number than the card counts
    const show = () => { Object.assign(S, { monView: "conns", connState: "error", connGroup: "none", connWindow: "15", connDev: "", connSrv: "", filter: "", connOnly: "prob:" + p.key }); connAnnounce = true; render(); focusKey("conn-filter"); };
    return h("li", { class: "problem sev-" + p.sev },
      h("div", { class: "grow" }, h("div", { class: "p-title" }, problemTitle(p), p.fading ? h("span", { class: "chip fading", title: T("Новых серьёзных ошибок нет уже несколько минут; проблема уйдёт из списка, когда её ошибки выйдут из окна 15 минут.") }, T("затихает")) : null),
        h("div", { class: "muted p-meta" }, [plural(p.rows.length, "ошибка", "ошибки", "ошибок") + (p.last - p.first < 1 ? T(" в ") + fmtStamp(p.last) : T(" с ") + fmtStamp(p.first) + T(" по ") + fmtStamp(p.last)),
          p.hosts.size ? plural(p.hosts.size, "сайт", "сайта", "сайтов") : null, who].filter(Boolean).join(" · ")),
        h("div", { class: "muted p-cause" }, errDiagnosis(p.latest).cause)),
      h("div", { class: "toolbar" }, p.key === "direct" ? act(T("Через сервер…"), () => routeViaDrawer([...p.hosts]), "prob-via:" + p.key) : null,
        p.key === "direct" && p.hosts.size ? act(T("Заблокирован?"), () => debugHost([...p.hosts][0], null, true), "prob-rkn:" + p.key) : null,
        p.outbound ? act(T("Открыть сервер"), () => { const r = connRoute(p.latest); serverDrawer(r.sec ? r.sec.name : tagSection(p.outbound), p.outbound); }, "prob-srv:" + p.key) : null,
        p.host && !p.outbound && (p.key !== "lone" || p.hosts.size === 1) ? act(T("Проверить"), () => (p.key === "dns" ? debugCmd(p.host, "dns") : debugHost(p.host)), "prob-dbg:" + p.key) : null,
        act(T("Показать"), show, "prob:" + p.key)));
  };
  const fold = PHONE.matches ? h("button", { class: "btn small", type: "button", "aria-expanded": "true", "data-focus-key": "fail-close", onclick: () => { failOpen = false; paintMonitor(true); focusKey("fail-open"); } }, T("Свернуть")) : null;
  return h("div", { id: "fail-summary" }, card(T("Что не работает"), T("за 15 минут: ") + problemCount(list), fold,
    [h("ul", { class: "problems" }, shown.map(row)),
      list.length > 3 ? h("div", { class: "more-row" }, h("button", { class: "btn small", type: "button", "data-focus-key": "prob-more", onclick: () => { showAllProblems = !showAllProblems; paintMonitor(true); focusKey("prob-more"); } },
        showAllProblems ? T("Свернуть") : T("Ещё ") + (list.length - 3))) : null], { help: helpLink("failures", T("Что не работает")) }), peersLines());
}

// ------------------------------------------------------------------ the page, its address and its refresh
// The view and the filters live in the address (#monitor/conns?state=error&q=…): a reload keeps them,
// Back returns to the previous view, and a link can be shared.
function monHash() {
  if (S.monView !== "conns") return "#monitor" + (S.devFilter ? "?q=" + encodeURIComponent(S.devFilter) : "");
  const q = new URLSearchParams();
  if (S.connState !== "all") q.set("state", S.connState);
  if (S.connWindow !== "15") q.set("win", S.connWindow);
  if (S.connGroup !== "none") q.set("group", S.connGroup);
  if (S.filter.trim()) q.set("q", S.filter.trim());
  if (S.connDev) q.set("dev", S.connDev);
  if (S.connSrv) q.set("srv", S.connSrv);
  onlyTerms().forEach((t) => q.append("only", t));
  const qs = q.toString();
  return "#monitor/conns" + (qs ? "?" + qs : "");
}
function syncMonHash(push) {
  if (S.page !== "monitor") return;
  const want = monHash();
  if (location.hash !== want) history[push ? "pushState" : "replaceState"](null, "", want);
}
function applyMonHash(hash) {
  const m = /^monitor(\/conns)?(?:\?(.*))?$/.exec(hash);
  if (!m) return;
  const q = new URLSearchParams(m[2] || "");
  S.monView = m[1] ? "conns" : "devices";
  if (S.monView === "conns") {
    S.connState = STATES[q.get("state")] ? q.get("state") : "all";
    S.connWindow = WINDOWS[q.get("win")] ? q.get("win") : "15";
    S.connGroup = GROUPS[q.get("group")] ? q.get("group") : "none";
    S.filter = q.get("q") || ""; S.connDev = q.get("dev") || ""; S.connSrv = q.get("srv") || "";
    S.connOnly = ""; q.getAll("only").filter(onlyValid).forEach(addOnly);
  } else S.devFilter = q.get("q") || "";
}
// The refresh and the filters repaint only the tables: the filter keeps focus and caret, the chart
// keeps its crosshair until a new minute arrives, and the navigation is not rebuilt under the reader.
let chartMinute = null, paintedClients = null;
function refill(id, node) {
  const old = $(id);
  if (!old) return;
  // 0.5.6: an open help in it is not shut by a tick — replaced every 3 s, the card closed its «?» and sent
  // the focus to the page's body. Only then: the markup alone does not say a select's choice or what the
  // buttons' handlers hold, so an equal-looking card is replaced like any other.
  if (helpOpen && old.contains(helpOpen)) return;
  const key = old.contains(document.activeElement) && document.activeElement.dataset.focusKey;
  old.replaceWith(node);
  if (key) focusKey(key);
}
// The tab's count says its window; the menu's counts problems (errors grouped by cause) over the same 15 minutes.
const errCountText = (n) => [h("span", { class: "hide-sm-inline" }, plural(n, "ошибка", "ошибки", "ошибок") + T(" за 15 мин")), h("span", { class: "show-sm-inline" }, n + T(" ош. · 15 мин"))];
function paintCounts() {
  // 0.5.0: the menu counts errors, as it does on every other page: here it fell to the number of problems
  const n = recentErrors().length, np = S.connlog && !S.connlog.error ? errorTotal(problems()) : 0;
  // Every copy of the tab (phone and desktop layouts), without asking which is visible: that would
  // force a layout in the middle of the repaint.
  document.querySelectorAll('[data-focus-key="mview:conns"] .count').forEach((c) => { fill(c, n ? errCountText(n) : ""); c.hidden = !n; });
  const nav = document.querySelector('#nav [data-page="monitor"] .count');
  if (nav) { nav.textContent = np || ""; nav.hidden = !np; }
}
// 0.4.6: a search repaints once typing pauses, not on every key: with a few hundred rows each key
// rebuilt the table (up to 300 ms on a slow phone) and the letters lagged behind the fingers.
let searchTimer = 0;
function searchPaint() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => { if (S.page === "monitor") { paintMonitor(true); syncMonHash(); } }, 150);
}
function paintMonitor(force) {
  if (renderOwed && calmPage() && !typing()) return render();
  refill("fail-summary", failuresCard());
  // 0.4.6: the menu's count is redrawn with the summary: «Трафик 2» beside «3 ошибки» on the same screen
  const nc = document.querySelector('.nav [data-page="monitor"] .count'), mp = PAGES.find((x) => x[0] === "monitor");
  if (nc && mp) nc.replaceWith(navCount(mp));
  paintCounts();
  if (S.monView === "devices") {
    const body = $("devices-body");
    // the same failure as on screen: nothing to redraw (the focus stays where it is)
    if (S.clients && S.clients.error && !force && $("monitor-failed") && $("monitor-failed").dataset.err === S.clients.error) return;
    if (!body || !S.clients || S.clients.error) return render();
    if (!force && S.clients === paintedClients) { const t = $("devices-total"); if (t) t.textContent = devicesSummary(deviceList()); return; }
    paintedClients = S.clients;
    const devs = deviceList();
    if (!devs.length) return render();
    const key = body.contains(document.activeElement) && document.activeElement.dataset.focusKey;
    // 0.5.0: the table is updated cell by cell, not rebuilt: every 9 s the rebuild took the focus off the row's
    // button (a screen reader re-read it) and the hover off the chart
    const nt = devicesTable(devs);
    if (!(body.children.length === 1 && morphTable(body.firstElementChild, nt))) fill(body, nt);
    if (vizTip && !(vizTip.anchor && vizTip.anchor.isConnected)) vizTip.hidden = true;
    if (key && !body.contains(document.activeElement)) focusKey(key);
    refill("devices-show", devShowSeg(devs));
    if (!S.devForget.ask) refill("devices-foot", devicesFoot(devs));
    $("devices-total").textContent = devicesSummary(devs);
    const nn = $("names-note"), note = namesNote(devs);
    if (nn && note) nn.textContent = note;
    const minute = S.clients.live_at && Math.floor(S.clients.live_at / 60);
    if (minute !== chartMinute) {
      chartMinute = minute;
      const plot = $("devices-chart");
      if (plot && !plot.contains(document.activeElement)) fill(plot, rateChart(timeline(devs.map((d) => d.series)), { label: T("Все устройства"), now: serviceUp() ? liveTotal(devs) : null }));
    }
    return;
  }
  const body = $("monitor-body"), total = $("monitor-total");
  if (!body) return render();
  const key = body.contains(document.activeElement) && document.activeElement.dataset.focusKey;
  morph(body, monitorRows());
  if (key && !body.contains(document.activeElement)) focusKey(key);
  if (total) total.textContent = monitorTotal(S.runtime);
  const cov = $("journal-cov"); if (cov) cov.textContent = journalCoverage();
  if (connAnnounce) { connAnnounce = false; announceRows(); }
}
// The 3-second repaint keeps what did not change: a part that reads the same stays the same node, and
// the table keeps its rows whose text and state are unchanged (by their markup, wherever they moved).
// The browser then lays out only the rows that did change, and focus, hover and scroll stay put.
function morph(parent, kids) {
  kids = [].concat(kids).flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false);
  const old = [...parent.children];
  if (old.length !== kids.length) return fill(parent, kids);
  kids.forEach((k, i) => {
    const o = old[i];
    // the part with the journal's table is compared row by row below, never serialised whole
    const ot = o.querySelector && o.querySelector("table.connlog"), nt = k.querySelector && k.querySelector("table.connlog");
    if (!(ot && nt) && o.outerHTML === k.outerHTML) return;
    if (o.tagName === k.tagName && o.className === k.className && ot && nt && ot.tHead && nt.tHead && ot.tHead.outerHTML === nt.tHead.outerHTML && ot.className === nt.className) {
      morphRows(ot.tBodies[0], nt.tBodies[0]);
      // anything around the table (the «Показать ещё» row lives outside it) follows as is
      [...k.children].forEach((c, j) => { if (!c.contains(nt) && o.children[j] && o.children[j].outerHTML !== c.outerHTML) o.children[j].replaceWith(c); });
      return;
    }
    o.replaceWith(k);
  });
}
// Rows by their data-row, then cells by their markup: a row whose rate changed keeps its name cell (and the focus in it).
function morphTable(ot, nt) {
  if (!ot || ot.tagName !== "TABLE" || nt.tagName !== "TABLE" || ot.className !== nt.className
    || !ot.tHead || !nt.tHead || ot.tHead.outerHTML !== nt.tHead.outerHTML || !ot.tBodies[0] || !nt.tBodies[0]) return false;
  const ob = ot.tBodies[0], pool = new Map([...ob.children].map((r) => [r.dataset.row, r]));
  const next = [...nt.tBodies[0].children].map((r) => {
    const o = r.dataset.row && pool.get(r.dataset.row);
    if (!o || o.className !== r.className || o.children.length !== r.children.length) return r;
    pool.delete(r.dataset.row);
    [...r.children].forEach((c, i) => { if (o.children[i].outerHTML !== c.outerHTML) o.children[i].replaceWith(c); });
    return o;
  });
  const keep = new Set(next);
  let ref = ob.firstChild;
  for (const r of next) {
    if (r === ref) { ref = ref.nextSibling; continue; }
    ob.insertBefore(r, ref);
  }
  [...ob.children].forEach((r) => { if (!keep.has(r)) r.remove(); });
  return true;
}
function morphRows(ob, nb) {
  if (!ob || !nb) return;
  const pool = new Map();
  const sigOf = (r) => (r.dataset.sig ? "s" + r.dataset.sig : r.outerHTML);
  for (const r of ob.children) { const sig = sigOf(r); (pool.get(sig) || pool.set(sig, []).get(sig)).push(r); }
  const next = [...nb.children].map((r) => { const same = pool.get(sigOf(r)); return same && same.length ? same.shift() : r; });
  const keep = new Set(next);
  let ref = ob.firstChild;
  for (const r of next) {
    if (r === ref) { ref = ref.nextSibling; continue; }
    ob.insertBefore(r, ref);
  }
  [...ob.children].forEach((r) => { if (!keep.has(r)) r.remove(); });
}
function announceRows() {
  const live = $("conn-live");
  if (!live) return;
  const n = document.querySelectorAll("#monitor-body table.connlog:not(.grouped) tbody tr.clickable:not(.err-diag)").length;
  setTimeout(() => { live.textContent = n ? T("Найдено: ") + n : T("Ничего не найдено"); }, 50);
}
async function clearConnlog() {
  const C = S.connClear;
  C.busy = true; render();
  try {
    const r = await api("connlog/clear", { method: "POST", body: { close_open: !!C.closeOpen } });
    C.ask = false; C.closeOpen = false;
    await Promise.all([loadConnlog(), loadRuntime()]);
    toast(r.closed_open ? T("История очищена, разорвано соединений: ") + r.closed_open : T("История соединений очищена"));
  } catch (e) { toast(plainError(e.message).text, "err"); }
  C.busy = false; render(); focusKey("conn-clear");
}
VIEWS.monitor = () => {
  loadDeviceNames();
  const hasData = S.monView === "conns" || deviceList().length;
  const pauseText = S.monPaused ? T("Продолжить обновление") : T("Пауза обновления");
  // On a phone only its icon fits beside the views; the words stay for screen readers and the tooltip.
  const pause = hasData ? h("button", { class: "btn", type: "button", "data-focus-key": "mon-pause", title: pauseText,
    onclick: () => { S.monPaused = !S.monPaused; render(); } }, icon(S.monPaused ? "play" : "pause"), h("span", { class: "pause-l" }, pauseText)) : null;
  const nErr = recentErrors().length;
  const view = (k, label, key) => h("button", { type: "button", "aria-pressed": String(S.monView === k), "data-focus-key": "mview:" + k, "aria-keyshortcuts": key, title: T("Клавиша ") + key.toUpperCase(),
    onclick: () => switchView(k) }, label, k === "conns" && nErr ? h("span", { class: "count bad" }, errCountText(nErr)) : null);
  chartMinute = S.clients && S.clients.live_at && Math.floor(S.clients.live_at / 60);
  paintedClients = S.clients;
  setTimeout(() => { syncMonHash(); if (connAnnounce) { connAnnounce = false; announceRows(); } });
  return [failuresCard(),
    h("div", { class: "mon-switch" }, h("div", { class: "seg", role: "group", "aria-label": T("Вид") }, view("devices", T("Устройства"), "d"), view("conns", T("Соединения"), "c")), pause),
    S.monView === "devices" ? devicesView() : connectionsView()];
};
function switchView(k) {
  if (S.monView === k) return;
  S.monView = k;
  (k === "devices" ? loadClients() : loadConnlog()).then(() => S.page === "monitor" && render());
  render(); syncMonHash(true); focusKey("mview:" + k);
}
function connectionsView() {
  // Without the service there is nothing open, but the journal still says what failed and when.
  const filterInput = h("input", { type: "search", value: S.filter, "aria-label": T("Фильтр соединений"), placeholder: T("Сайт, IP, устройство"), "data-focus-key": "conn-filter",
    title: T("Сайт, IP, устройство, секция, сервер или сервис (youtube, telegram…)"),
    oninput: (e) => { S.filter = e.target.value; connLimit = 200; searchPaint(); } });
  const C = S.connClear || (S.connClear = { ask: false, closeOpen: false, busy: false });
  // The destructive one is a menu item, away from the thumb and from the search.
  const clearBtn = h("span", { class: "menu-wrap" },
    h("button", { class: "btn icon-only", type: "button", "aria-label": T("Ещё действия"), title: T("Ещё действия"), "aria-haspopup": "menu", "aria-expanded": String(!!C.menu), "data-focus-key": "conn-menu",
      onclick: () => { C.menu = !C.menu; render(); if (C.menu) focusKey("conn-clear"); } }, icon("more")),
    C.menu ? h("div", { class: "menu-pop", role: "menu", onkeydown: menuArrows },
      h("button", { role: "menuitem", tabindex: "-1", type: "button", class: "danger", "data-focus-key": "conn-clear", ...waitAttr(C.busy),
        onclick: () => { C.menu = false; C.ask = true; render(); focusKey("conn-clear-yes"); } }, icon("trash"), T("Очистить историю…"))) : null);
  const ask = C.ask ? h("div", { class: "svc-ask conn-ask", role: "group", "aria-label": T("Очистить историю соединений?") },
    h("p", {}, h("b", {}, T("Очистить историю соединений?")), " ", T("Закрытые соединения и ошибки удалятся, сводка «Что не работает» начнётся заново. Открытые соединения останутся в списке и продолжат работать.")),
    h("label", { class: "checks" }, toggle(C.closeOpen, (v) => { C.closeOpen = v; }, { inLabel: true }),
      T("Также разорвать открытые соединения — устройства переподключатся, и новые соединения пойдут по текущим секциям")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn danger", type: "button", "data-focus-key": "conn-clear-yes", ...waitAttr(C.busy), onclick: clearConnlog }, C.busy ? T("Очищаю…") : T("Очистить")),
      h("button", { class: "btn", type: "button", onclick: () => { C.ask = false; render(); focusKey("conn-menu"); } }, T("Отмена")))) : null;
  return [serviceBanner(), card(T("Соединения"), h("span", { id: "monitor-total" }, monitorTotal(S.runtime)), h("div", { class: "mon-tools" }, filterInput, clearBtn),
    [ask, h("div", { id: "monitor-body" }, monitorRows())], { help: helpLink("journal", T("Соединения")) }),
    h("p", { class: "muted fine" }, h("span", { id: "journal-cov" }, journalCoverage()),
      T("Время конца — с точностью до 10 секунд; устройство у ошибки сервера угадано по соседним соединениям."), h("span", { class: "keys-hint" }, " ", T("Клавиши: ↑/↓ — строки, E — следующая ошибка, D и C — виды.")))];
}

// ------------------------------------------------------------------ boot
const framed = window.self !== window.top;
if (framed || /[?&]embed=1/.test(location.search)) document.body.classList.add("embed");
if (framed) document.body.classList.add("framed");
// Inside UniFi, follow UniFi's own theme rather than the OS one: read the parent page's background.
function syncTheme() {
  try {
    if (!framed) return;
    // What is painted right behind our frame: the nearest ancestor with an opaque background.
    // UniFi paints its pages on inner containers and leaves body transparent.
    const doc = window.parent.document, win = window.parent;
    let m = null;
    for (let el = window.frameElement; el && !m; el = el.parentElement) {
      const c = (win.getComputedStyle(el).backgroundColor || "").match(/\d+(\.\d+)?/g);
      if (c && c.length >= 3 && !(c.length > 3 && +c[3] < 0.5)) m = c;
    }
    if (!m) {
      const c = (win.getComputedStyle(doc.body).backgroundColor || "").match(/\d+(\.\d+)?/g);
      if (!c || c.length < 3 || (c.length > 3 && +c[3] === 0)) return false;  // parent not painted yet
      m = c;
    }
    const lum = (0.2126 * m[0] + 0.7152 * m[1] + 0.0722 * m[2]) / 255;
    document.documentElement.dataset.theme = lum < 0.5 ? "dark" : "light";
    return true;
  } catch (_) { return true; /* not same-origin: keep the OS theme */ }
}
// The frame reaches the bottom of UniFi's scrolling content area instead of a guessed height, so
// nothing is cut off and nothing is left blank under it; the panel scrolls inside.
function fitFrame() {
  try {
    const fe = framed && window.frameElement;
    if (!fe) return;
    const win = window.parent;
    let sc = fe.parentElement;
    while (sc && !/(auto|scroll)/.test(win.getComputedStyle(sc).overflowY)) sc = sc.parentElement;
    const top = fe.getBoundingClientRect().top + (sc ? sc.scrollTop : win.scrollY);
    const bottom = sc ? sc.getBoundingClientRect().bottom - parseFloat(win.getComputedStyle(sc).paddingBottom || 0) : win.innerHeight;
    let hgt = Math.floor(bottom - top - 2);
    // What the page still adds under the frame (paddings, margins) would scroll the frame away: take it off.
    if (sc && sc.scrollHeight > sc.clientHeight + 1) hgt -= sc.scrollHeight - sc.clientHeight;
    hgt = Math.max(420, hgt);
    if (Math.abs(fe.getBoundingClientRect().height - hgt) > 1) { fe.style.height = hgt + "px"; fe.style.minHeight = "0"; }
  } catch (_) { /* not same-origin: keep UniFi's size */ }
}
if (framed) try { window.parent.addEventListener("resize", fitFrame); } catch (_) { /* cross-origin */ }
// 0.4.6: only inside UniFi (a page of its own has no parent to follow), and not while the tab is hidden.
if (framed) (function themeLoop(tries) {
  // Poll fast until the parent page is painted, then slowly: UniFi can switch themes live.
  const ok = document.hidden || (fitFrame(), syncTheme());
  setTimeout(() => themeLoop(tries + 1), ok || tries > 50 ? 2000 : 100);
})(0);
// «Назад» first closes the card on top (asking, if it holds unsaved edits), then walks the pages.
let popping = false;
window.addEventListener("popstate", (e) => {
  popping = true; setTimeout(() => { popping = false; });
  if (drawerPops > 0) { drawerPops--; return; }  // the panel itself stepped back after closing a card
  const d = topDrawer();
  // an address typed by hand (or a step to another page) while a clean card is open: close the card
  // without writing the old page back over the address, and go where it points
  const target = location.hash.slice(1), elsewhere = target.split(/[/?]/)[0] !== S.page;
  if (d && d._hist && elsewhere && !(d._dirty && d._dirty())) { d._hist = 0; d._hash = null; cancelDrawer(d); onHash(); return; }
  if (d && d._hist && !(e.state && e.state.drawer >= d._hist)) return backOutOfDrawer(d);
  onHash();
});
window.addEventListener("hashchange", () => { if (!popping) onHash(); });  // an address typed by hand
function onHash() {
  const full = location.hash.slice(1), page = full.split(/[/?]/)[0];
  if (!S.cfg || !page || page === "content") return;  // the skip link's own anchor, not a page
  if (page !== S.page) return go(full, true);
  const sec = page === "sections" && !topDrawer() && /^sections\/(.+)$/.exec(full);
  if (sec) { const s = S.cfg.sections.find((x) => x.name === safeDecode(sec[1])); if (s) editSection(s); }
  if (page === "settings" && (full === "settings/system" ? "system" : "routing") !== (S.setTab || "routing")) { S.setTab = full === "settings/system" ? "system" : "routing"; refreshTab(); render(); }
  if (page === "monitor" && full !== monHash().slice(1)) {
    const was = S.monView;
    applyMonHash(full);
    if (S.monView !== was) (S.monView === "devices" ? loadClients() : loadConnlog()).then(() => S.page === "monitor" && render());
    render();
  }
}
// The traffic page's small menus close on a click elsewhere and on Escape.
document.addEventListener("click", (e) => {
  if (!e.target.isConnected) return;
  const C = S.connClear;
  if (C && C.menu && !e.target.closest(".menu-wrap")) { C.menu = false; render(); }
  if (S.logs && S.logs.menu && !e.target.closest(".menu-wrap")) { S.logs.menu = false; render(); }
  if (connViewOpen && !e.target.closest(".view-pop")) { connViewOpen = false; paintMonitor(true); }
});
// A menu left by Tab closes too, so it never covers the control the focus went to (WCAG 2.4.11).
// Only the popup goes: a full render here would pull the focus back.
document.addEventListener("focusin", (e) => {
  const t = e.target;
  if (!t.closest) return;
  if (navMoreOpen && !t.closest(".nav-more,.nav-more-btn")) {
    navMoreOpen = false;
    const m = document.getElementById("nav-more"), b = document.querySelector(".nav-more-btn");
    if (m) m.remove();
    if (b) b.setAttribute("aria-expanded", "false");
  }
  const inside = t.closest(".menu-wrap");
  document.querySelectorAll(".menu-wrap").forEach((w) => {
    const pop = w.querySelector(".menu-pop");
    if (w === inside || !pop) return;
    pop.remove();
    const b = w.querySelector("[aria-expanded]");
    if (b) b.setAttribute("aria-expanded", "false");
  });
  if (!inside) {
    if (S.connClear) S.connClear.menu = false;
    if (S.logs) S.logs.menu = false;
  }
});
window.addEventListener("beforeunload", (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });
document.addEventListener("keydown", (e) => {
  const d = topDrawer();
  if (e.key === "Escape") {
    if (helpOpen) { const b = helpOpen._btn; closeHelp(); b.focus(); return; }
    if (S.connClear && S.connClear.menu) { S.connClear.menu = false; render(); focusKey("conn-menu"); return; }
    if (S.logs && S.logs.menu) { S.logs.menu = false; render(); focusKey("logs-menu"); return; }
    if (connViewOpen) { connViewOpen = false; paintMonitor(true); focusKey("cview"); return; }
    if (d) askClose(d);
    else if (changesOpen) { showChanges(false); focusKey("changes"); }
    return;
  }
  // Ctrl+Enter (⌘+Enter) is «Готово» in a drawer.
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && d && !d.querySelector("footer")._asking) { e.preventDefault(); d._save(); }
  // Ctrl+S (⌘+S) applies the draft; inside a drawer it first has to be kept with «Готово».
  if ((e.key === "s" || e.key === "S" || e.code === "KeyS") && (e.ctrlKey || e.metaKey) && !e.altKey) {
    e.preventDefault();
    if (d && d.classList.contains("l2")) toast(T("Сначала «Готово» (Ctrl+Enter) в этой панели."), "warn");
    else if (d) { if (!d.querySelector("footer")._asking) d._save().then((ok) => { if (ok && !S.busy) saveAndApply(); }); }
    else if (S.cfg && !S.busy && (dirty() || (S.status && (S.status.config_changed || S.status.rebuild)))) saveAndApply();
    return;
  }
  // D and C switch the views on the traffic page.
  if (S.page === "monitor" && singleKeys() && !d && !e.ctrlKey && !e.metaKey && !e.altKey && !isTyping(e) && (e.code === "KeyD" || e.code === "KeyC")) {
    e.preventDefault(); switchView(e.code === "KeyD" ? "devices" : "conns");
  }
  // N on the sections page adds a section.
  if ((e.key === "n" || e.key === "N" || e.code === "KeyN") && singleKeys() && !e.ctrlKey && !e.metaKey && !e.altKey && !d && S.page === "sections" && !isTyping(e)) {
    e.preventDefault(); editSection(null);
  }
  // «/» goes to the page's search (Logs, Traffic, Sections), as in most consoles.
  if (e.key === "/" && singleKeys() && !e.ctrlKey && !e.metaKey && !e.altKey && !d && !isTyping(e)) {
    const box = document.querySelector('#content input[type=search]');
    if (box) { e.preventDefault(); box.focus(); box.select(); }
  }
  // «?» lists every shortcut.
  if (e.key === "?" && singleKeys() && !e.ctrlKey && !e.metaKey && !d && !isTyping(e)) { e.preventDefault(); shortcutsSheet(); }
});
// Every keyboard shortcut of the panel, on one sheet.
// Keys without a modifier can be switched off (WCAG 2.1.4): voice control types letters too. Kept in this browser.
const KEYS_OFF = "unikop.singleKeysOff";
function singleKeys() { try { return localStorage.getItem(KEYS_OFF) !== "1"; } catch (_) { return true; } }
function shortcutsSheet() {
  const mod = /Mac|iPhone|iPad/.test(navigator.platform || "") ? "⌘" : "Ctrl";
  const rows = [
    [[mod, "S"], T("Применить правки")],
    [[mod, "Enter"], T("«Готово» в открытой панели")],
    ["Esc", T("Закрыть панель или меню")],
    ["N", T("Новая секция (на «Секциях»)")],
    [["Alt", "↑"], T("Переместить секцию выше (на её названии)")],
    [["Alt", "↓"], T("Переместить секцию ниже")],
    ["D", T("«Трафик»: устройства")],
    ["C", T("«Трафик»: соединения")],
    [["↑", "↓"], T("«Трафик» → соединения: предыдущая и следующая строка")],
    ["E", T("«Трафик» → соединения: следующая ошибка (Shift+E — предыдущая)")],
    ["/", T("Поиск на странице (Логи, Трафик, Секции)")],
    [["Alt", "Shift", "S"], T("Режим скриншота: скрыть адреса, сайты и устройства")],
    ["?", T("Этот список")],
  ];
  const keysOf = (k) => [].concat(k).map((x, i) => [i ? " + " : "", h("kbd", {}, x)]);
  const toggle = h("label", { class: "checks keys-toggle" }, h("input", { type: "checkbox", checked: singleKeys(),
    onchange: (e) => { try { if (e.target.checked) localStorage.removeItem(KEYS_OFF); else localStorage.setItem(KEYS_OFF, "1"); } catch (_) { /* private mode */ } } }),
    T("Клавиши без Ctrl и Alt (N, D, C, E, /, ?) — выключите, если пользуетесь голосовым управлением"));
  drawer(T("Сочетания клавиш"), [h("table", { class: "fit keys-sheet" }, h("tbody", {}, rows.map(([k, what]) => h("tr", {}, h("td", { class: "keys" }, keysOf(k)), h("td", {}, what))))), toggle],
    { readOnly: true, level: (document.querySelectorAll(".drawer").length || 0) + 1 });
}
function boot() {
  fill($("content"), h("div", { class: "loading" }, T("Загрузка…")));
  load().then(() => {
    const d = storedDraft();
    if (d) {
      d.cfg.sections.forEach((x, i) => tagUid(x, String(d.uids[i] || "").startsWith("saved:") ? d.uids[i] : undefined));
      const was = S.cfg; S.cfg = d.cfg; const count = changes().length; S.cfg = was;
      S.notice = { kind: "", title: T("Есть черновик"), draft: { data: d, count } };
    } else if (pendingOnRouter()) {
      S.notice = { kind: "warn", title: T("Сохранённые правки не запущены"), pending: true };
    }
    // First open, UniFi not connected yet: the guide instead of an empty overview.
    const hash = (location.hash || "").slice(1);
    // «доступна …» under every page; on «Обзоре» also whether unikop survives a firmware update — 0.5.6: in
    // the first paint, not a notice pushing the page down a moment later
    const upd = loadUpdate();
    go(!hash && !d && !setupDone() && needsSetup() ? "setup" : hash || "overview", true, [upd]);
    beatIn(BEAT_MS);
    upd.then((ok) => { if (ok && (updNewer() || S.page === "settings" || (S.page === "overview" && persistWarn()))) render(); });
  }).catch((e) => {
    $("title").textContent = T("Панель не загрузилась");
    fill($("content"), card(T("Панель не загрузилась"), null, null, h("div", { class: "empty", role: "alert" },
      h("p", {}, plainError(e.message).text), h("div", { class: "toolbar" }, h("button", { class: "btn primary", type: "button", onclick: boot }, T("Повторить"))))));
  });
}
boot();
</script>
</body>
</html>
