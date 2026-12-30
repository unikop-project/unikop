
// ------------------------------------------------------------------ logs: journald of the unikop services
// Newest first, refreshed every 5 s. «Очистить» hides what is there now (journald itself is UniFi's too
// and is not touched); the router remembers the moment, so every browser sees the same.
const LOG_SOURCES = [["", "Все"], ["core", "sing-box", "Маршрутизация трафика"], ["awg", "AmneziaWG", "Отдельный процесс для AmneziaWG и xhttp (с ядром sing-box 1.13)"],
  ["maint", "Обслуживание", "Проверки раз в 30 секунд"], ["api", "Панель", "Эта страница и её API"]];
const LOG_LEVELS = [["error", "Ошибки"], ["warning", "Предупреждения и ошибки"], ["info", "Всё"], ["debug", "Всё и отладка"]];
const LOG_LEVEL_WORD = { error: "Ошибка", warning: "Предупреждение" };
if (!S.logs) S.logs = { data: null, source: "", level: "info", q: "", paused: false, ask: false, busy: false };

// 0.5.0: only the last request asked counts: a slow answer for «sing-box» arrived after «Панель» was
// picked and its records stood under the other service's name until the next refresh.
let logsSeq = 0, logsPending = 0, logsFindTimer = 0;
// 0.8.1: the router leaves out the lines of a torrent's silent addresses, but for the one asked for: 203.0.113 or more of it
const logsFind = () => (/^\d+\.\d+\.[\d.:]*$/.exec(S.logs.q.trim()) || [""])[0];
async function loadLogs() {
  const L = S.logs, seq = ++logsSeq, find = L.find = logsFind();
  const qs = "level=" + L.level + "&lines=500" + (L.source ? "&source=" + L.source : "") + (find ? "&find=" + find : "");
  let data;
  logsPending++;
  try { data = await api("logs?" + qs); } catch (e) { data = { error: e.message, entries: [] }; }
  logsPending--;
  if (seq === logsSeq) { L.data = data; L.stale = false; }
}
// A slow router: the next tick waits for the last answer instead of piling requests up, and an answer
// that brings nothing new repaints nothing (a selection or the scroll position stay).
const logsKey = (d) => d ? JSON.stringify([d.error, d.cleared_at, (d.entries || []).length, ((d.entries || [])[0] || {}).ts, ((d.entries || []).slice(-1)[0] || {}).ts]) : "";
function logsPoll() {
  let inFlight = false;
  return setInterval(() => {
    // logsPending: a service or a level just picked is still being asked; a tick now would throw its answer away
    if (document.hidden || S.logs.paused || S.logs.ask || inFlight || logsPending || selecting()) return;
    inFlight = true;
    const was = logsKey(S.logs.data);
    loadLogs().then(() => {
      if (S.page !== "logs") return;
      if (logsKey(S.logs.data) === was) { const n = $("logs-count"); if (n) n.textContent = logCount(); paintLogPeers(); return; }
      paintLogs();
    }).finally(() => { inFlight = false; });
  }, 5000);
}
// Day and time; the date only when it is not today.
function logTime(ts) {
  const d = new Date(ts * 1000), today = new Date(nowSec() * 1000).toDateString() === d.toDateString();
  const t = clock(d);
  return today ? t : fmtDate(d, "dm", DM) + " " + t;
}
const logSourceName = (s) => T((LOG_SOURCES.find((x) => x[0] === s) || [, s])[1]);
// A traceback or a wrapped message arrives as several journal lines: they read as one record.
const CONT_RE = /^(\s|Traceback |File "|During handling|The above exception|[A-Za-z_.]+(Error|Exception)(:|$))/;
function mergeContinuations(entries) {
  const out = [];
  for (const e of entries) {
    const prev = out[out.length - 1];
    if (prev && prev.source === e.source && Math.abs(e.ts - prev.ts) <= 1 && CONT_RE.test(e.text)) {
      out[out.length - 1] = Object.assign({}, prev, { text: prev.text + "\n" + e.text, level: prev.level === "error" || e.level === "error" ? "error" : prev.level });
    } else out.push(e);
  }
  return out;
}
// The records as the list shows them: tracebacks merged, the search applied.
function logRows(all) {
  const needle = all ? "" : S.logs.q.trim().toLowerCase();
  return mergeContinuations((S.logs.data && S.logs.data.entries) || []).filter((e) => !needle || e.text.toLowerCase().includes(needle));
}
// 0.5.9: a record already in the list keeps its row (kept: rows by key). The whole list was built and laid
// out again for every new record, every 5 s: up to 500 rows on a phone.
function logItems(rows, kept) {
  const seen = {};
  return rows.map((e) => {
    const base = [logTime(e.ts), e.ts, e.source, e.level, e.text].join("\n"), key = base + "\n" + (seen[base] = (seen[base] || 0) + 1);
    const was = kept && kept.get(key);
    if (was) return was;
    const li = h("li", { class: "log-" + e.level },
      h("time", { datetime: new Date(e.ts * 1000).toISOString() }, logTime(e.ts)),
      h("span", { class: "log-src" }, logSourceName(e.source)),
      h("span", { class: "log-text" }, LOG_LEVEL_WORD[e.level] ? h("span", { class: "chip " + (e.level === "error" ? "red" : "warn") }, T(LOG_LEVEL_WORD[e.level])) : null, e.text));
    li._key = key;
    return li;
  });
}
// 0.8.1: a torrent's attempts that nobody answers, up to 50 lines a second: they were the whole list, whatever had failed
function logPeers() {
  const p = S.logs.data && !S.logs.data.error && S.logs.data.peers;
  if (!p) return "";
  const many = p.more && LANG !== "en" ? plural(p.lines, "строки", "строк", "строк") : plural(p.lines, "строка", "строки", "строк");
  return T("Попытки торрентов, на которые никто не ответил, здесь не показаны: ") + (p.more ? T("не меньше ") : "") + many + T(", с ") + logTime(p.since)
    + T(". Их видно при поиске по адресу и на уровне «Всё и отладка».");
}
function paintLogPeers() {
  const el = $("logs-peers");
  if (el) { el.textContent = logPeers(); el.hidden = !el.textContent; }
}
function logLines() {
  const L = S.logs, d = L.data;
  if (!d) return [h("div", { class: "loading" }, T("Загрузка…"))];
  if (d.error) return [h("div", { class: "empty" }, h("div", {}, T("Логи не загрузились: ") + plainError(d.error).text),
    h("div", { class: "hint" }, T("По SSH:"), " ", cmd("journalctl -u unikop -u unikop-api -n 100")))];
  const needle = L.q.trim().toLowerCase();
  const rows = logRows().reverse();
  if (!rows.length) {
    const why = needle ? T("Ничего не найдено.") : d.cleared_at ? T("Новых записей нет с ") + logTime(d.cleared_at) + T(" — тогда логи очищали.") : T("Записей нет.");
    return [h("div", { class: "empty" }, why)];
  }
  return [h("ol", { class: "logs", "aria-label": T("Записи логов, новые сверху") }, logItems(rows)),
    d.truncated ? h("p", { class: "muted fine" }, T("Показаны последние 500 записей. Остальные — по SSH: "), cmd("journalctl -u unikop")) : null];
}
// Newest first: new records come in above. A reader at the top keeps seeing the newest; one scrolled
// down keeps the record they read where it is, in the box or, on a phone, in the window (the list does
// not scroll by itself there).
// 0.5.9: by the record itself, not by how much the list grew: with the 500 records full, as many leave at
// the bottom as come in above, the height stays and the line under the eyes moved away.
function paintLogs() {
  const body = $("logs-body");
  if (!body) return render();
  const list = body.querySelector("ol.logs"), rows = logRows().reverse(), d = S.logs.data;
  const inBox = body.scrollHeight > body.clientHeight + 1, box = body.getBoundingClientRect();
  const edge = inBox ? box.top : 0, reading = inBox ? body.scrollTop >= 8 : box.top < 0;
  const old = list ? [...list.children] : [];
  // the first record in view: the rows go down the page, so a binary search instead of measuring them all
  let lo = 0, hi = reading ? old.length : 0;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (old[mid].getBoundingClientRect().bottom > edge) hi = mid; else lo = mid + 1; }
  const seenAt = reading ? old.slice(lo, lo + 60).map((li) => [li, li.getBoundingClientRect().top]) : [];
  const note = list && list.nextElementSibling;
  if (list && d && !d.error && rows.length && !!note === !!d.truncated) {
    const next = logItems(rows, new Map(old.map((li) => [li._key, li]))), stay = new Set(next);
    for (const li of old) if (!stay.has(li)) li.remove();
    next.forEach((li, i) => { if (list.children[i] !== li) list.insertBefore(li, list.children[i] || null); });
  } else fill(body, ...logLines());
  body.classList.toggle("stale", !!S.logs.stale);
  if (S.logs.stale) body.setAttribute("aria-busy", "true"); else body.removeAttribute("aria-busy");
  const n = $("logs-count");
  if (n) n.textContent = logCount();
  paintLogPeers();
  const mark = seenAt.find(([li]) => li.isConnected);
  if (!mark) { if (inBox && !reading) body.scrollTop = 0; return; }
  const moved = mark[0].getBoundingClientRect().top - mark[1];
  if (moved) { if (inBox) body.scrollTop += moved; else window.scrollBy(0, moved); }
}
function logCount() {
  const d = S.logs.data;
  if (!d || d.error) return "";
  // 0.5.0: the records in the list: it counted journal lines (a traceback is one record of several) and ignored the search
  const total = logRows(true).length, found = S.logs.q.trim() ? logRows().length : total;
  // «11 из 21 записи»: after «из» the Russian word is in the genitive
  const of = LANG === "en" ? plural(total, "запись", "записи", "записей") : plural(total, "записи", "записей", "записей");
  return dotsStay((found === total ? plural(total, "запись", "записи", "записей") : found + T(" из ") + of) + (S.logs.paused ? T(" · пауза") : T(" · обновлено ") + clock(new Date())));
}
function downloadLogs() {
  const d = S.logs.data;
  if (!d || !d.entries) return;
  const text = (logPeers() ? logPeers() + "\n" : "") + d.entries.map((e) => new Date(e.ts * 1000).toISOString() + " " + e.source + " " + e.level + " " + e.text).join("\n") + "\n";
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: "unikop-" + (S.version || "") + "-logs.txt" });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function clearLogs() {
  const L = S.logs;
  L.busy = true; render();
  try {
    await api("logs/clear", { method: "POST", body: {} });
    L.ask = false;
    await loadLogs();
    toast(T("Логи очищены"));
  } catch (e) { toast(plainError(e.message).text, "err"); }
  L.busy = false; render(); focusKey("logs-menu");
}
VIEWS.logs = () => {
  const L = S.logs;
  // 0.5.6: the list stays, dimmed and busy, until the new one comes: it emptied to «Загрузка…», the page
  // shrank by its height and the scroll went back to the top
  const reload = () => { if (L.data) L.stale = true; else L.data = null; render(); loadLogs().then(() => S.page === "logs" && render()); };
  const src = h("div", { class: "seg small log-src-seg", role: "group", "aria-label": T("Служба") }, LOG_SOURCES.map(([k, label, about]) =>
    h("button", { type: "button", "aria-pressed": String(L.source === k), title: about ? T(about) : null, "data-focus-key": "log-src:" + k, onclick: () => { L.source = k; reload(); focusKey("log-src:" + k); } }, T(label))));
  // 0.4.6: on a phone the five sources are a list, not two uneven rows of buttons
  const srcSel = select(L.source, LOG_SOURCES.map(([k, label]) => ({ v: k, t: T(label) })), { class: "log-src-sel", "aria-label": T("Служба"), "data-focus-key": "log-src-sel",
    onchange: (e) => { L.source = e.target.value; reload(); focusKey("log-src-sel"); } });
  const levelSel = select(L.level, LOG_LEVELS.map(([v, t]) => ({ v, t: T(t) })), { id: "log-level", "data-focus-key": "log-level", onchange: (e) => { L.level = e.target.value; reload(); focusKey("log-level"); } });
  const level = h("span", { class: "log-level" }, h("label", { for: "log-level", class: "muted" }, T("Уровень:")), levelSel);
  const search = h("input", { type: "search", value: L.q, placeholder: T("Поиск по тексту"), "aria-label": T("Поиск по тексту"), "data-focus-key": "log-q",
    oninput: (e) => {
      L.q = e.target.value; paintLogs(); clearTimeout(logsFindTimer);
      if (logsFind() !== (L.find || "") && L.data && (L.find || L.data.peers)) logsFindTimer = setTimeout(() => loadLogs().then(() => S.page === "logs" && paintLogs()), 400);
    } });
  const tools = h("div", { class: "toolbar wrap log-acts" },
    h("button", { class: "btn", type: "button", "data-focus-key": "log-pause", onclick: () => { L.paused = !L.paused; if (!L.paused) loadLogs().then(paintLogs); render(); } }, L.paused ? T("Продолжить") : T("Пауза")),
    // the list refreshes itself every few seconds; by hand only while paused
    L.paused ? h("button", { class: "btn", type: "button", onclick: reload }, icon("restart"), T("Обновить")) : null,
    h("button", { class: "btn hide-sm-flex", type: "button", disabled: !(L.data && L.data.entries && L.data.entries.length), onclick: downloadLogs }, icon("download"), T("Скачать")),
    // The destructive one is a menu item, as on «Трафик»: not in a row with the everyday buttons.
    h("span", { class: "menu-wrap" },
      h("button", { class: "btn icon-only", type: "button", "aria-label": T("Ещё действия"), title: T("Ещё действия"), "aria-haspopup": "menu", "aria-expanded": String(!!L.menu), "data-focus-key": "logs-menu",
        onclick: () => { L.menu = !L.menu; render(); if (L.menu) focusKey("logs-clear"); } }, icon("more")),
      L.menu ? h("div", { class: "menu-pop", role: "menu", onkeydown: menuArrows },
        h("button", { role: "menuitem", tabindex: "-1", type: "button", class: "show-sm-flex", disabled: !(L.data && L.data.entries && L.data.entries.length), onclick: () => { L.menu = false; render(); downloadLogs(); } }, icon("download"), T("Скачать")),
        h("button", { role: "menuitem", tabindex: "-1", type: "button", class: "danger", "data-focus-key": "logs-clear", ...waitAttr(L.busy),
          onclick: () => { L.menu = false; L.ask = true; render(); focusKey("logs-clear-yes"); } }, icon("trash"), T("Очистить логи…"))) : null));
  const ask = L.ask ? h("div", { class: "svc-ask", role: "group", "aria-label": T("Очистить логи?") },
    h("p", {}, h("b", {}, T("Очистить логи?")), " ", T("Записи, что есть сейчас, перестанут показываться здесь — для всех, кто открывает панель. Системный журнал роутера не меняется: по SSH они видны, как прежде.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn danger", type: "button", "data-focus-key": "logs-clear-yes", ...waitAttr(L.busy), onclick: clearLogs }, L.busy ? T("Очищаю…") : T("Очистить")),
      h("button", { class: "btn", type: "button", onclick: () => { L.ask = false; render(); focusKey("logs-menu"); } }, T("Отмена")))) : null;
  const lvl = (S.cfg.settings || {}).log_level || "warn";
  const quiet = (L.level === "info" || L.level === "debug") && (lvl === "error" || lvl === "warn" || (L.level === "debug" && lvl !== "debug"))
    ? h("p", { class: "hint muted" }, T("Служба сейчас пишет только «") + T((LOG_LEVELS.find((x) => x[0] === (lvl === "warn" ? "warning" : lvl)) || [, lvl])[1]) + T("». Изменить — "),
      h("button", { class: "btn link-btn", type: "button", onclick: () => { go("settings"); focusSoon("set:log_level"); } }, T("Уровень логов")), ".") : null;
  return [
    card(T("Логи служб"), h("span", { id: "logs-count" }, logCount()), null, h("div", { class: "card-body" },
      h("div", { class: "log-tools" }, src, srcSel, level, search), tools, ask, quiet,
      h("p", { id: "logs-peers", class: "hint muted", hidden: !logPeers() }, logPeers()),
      h("div", { id: "logs-body", class: "logs-body" + (L.stale ? " stale" : ""), "aria-busy": L.stale ? "true" : null, "aria-live": "off", tabindex: "0", role: "region", "aria-label": T("Записи логов") }, logLines()))),
    h("p", { class: "muted fine" }, T("Ошибки соединений по устройствам — на странице"), " ", h("button", { class: "btn link-btn", type: "button", onclick: () => go("monitor/conns?state=error") }, T("Трафик")), ". ",
      T("Для отчёта об ошибке — диагностический архив в карточке"), " ", h("button", { class: "btn link-btn", type: "button", onclick: () => { go("settings/system"); focusSoon("diag"); } }, T("Сообщить об ошибке")), ".")];
};

// ------------------------------------------------------------------ version
const TESTED_ON = "UDM SE · UniFi OS 6.1.7 · Network 11.1.61";
const REPO_URL = "https://github.com/unikop-project/unikop";
const isBeta = () => /-/.test(S.version || "") || !!S.build;
// "0.1.0-beta.2", or "0.1.0-beta.2 · dev 1a2b3c4" for a build of the dev branch
const verLabel = () => (S.version || "?") + (S.build ? " · dev " + S.build.commit.slice(0, 7) : "");
function pageFoot() {
  if (!S.version) return null;
  const nv = updNewer();
  return h("footer", { class: "page-foot" }, "unikop " + verLabel() + (isBeta() && !S.build ? " · " + T("бета") : ""), " · ",
    h("button", { class: "btn link-btn", type: "button", onclick: () => { go("settings/system"); focusSoon("about"); } }, T("О программе")),
    h("span", { class: "hide-sm-inline" }, " · ", h("button", { class: "btn link-btn", type: "button", "aria-keyshortcuts": "?", onclick: () => shortcutsSheet() }, T("Сочетания клавиш"))),
    nv ? [" · ", h("button", { class: "btn link-btn upd-link", type: "button", onclick: () => { go("settings/system"); focusSoon("update"); } },
      T("доступна ") + nv)] : null);
}
// The diagnostic archive (diag.py): built on the router, secrets taken out there. Collecting it runs a few
// commands (up to several seconds), so the button says so and an error stays under it.
S.diag = { busy: false, logs: false, err: "" };
async function downloadDiag() {
  const D = S.diag;
  // hold(), not a repaint: the button keeps focus while the router collects (a few seconds)
  const b = document.querySelector('[data-focus-key="diag"]');
  if (D.busy || (b && !hold(b, T("Собираю архив…")))) return;
  D.busy = true; announce(T("Собираю архив…"));
  if (D.err) { D.err = ""; const e = document.querySelector("#diag-box .fail-text"); if (e) e.remove(); }
  try {
    const res = await fetch("api/diag?logs=" + (D.logs ? "1" : "0"), { credentials: "same-origin", headers: { "X-Unikop-Lang": LANG } });
    if (!res.ok) {
      let msg = httpMessage(res.status);
      try { msg = (await res.json()).error || msg; } catch (_) { /* not JSON: nginx or a dropped link */ }
      throw new Error(msg);
    }
    const name = (/filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "") || [, "unikop-diag.tar.gz"])[1];
    const a = h("a", { href: URL.createObjectURL(await res.blob()), download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast(T("Архив скачан: ") + name, "ok");
  } catch (e) { D.err = e.message && e.message !== "Failed to fetch" ? e.message : httpMessage(0); }
  D.busy = false; release(b);
  if (D.err) { paintDiag(); focusKey("diag"); }
}
function diagBox() {
  const D = S.diag;
  return h("div", { class: "diag", id: "diag-box" },
    h("ol", { class: "diag-steps" },
      h("li", {},
        h("label", { class: "checks" }, toggle(D.logs, (v) => { D.logs = v; }, { inLabel: true }), T("Добавить логи служб — в них видны сайты, которые открывали устройства")),
        h("div", { class: "toolbar wrap" },
          h("button", { class: "btn", type: "button", "data-focus-key": "diag", "aria-disabled": D.busy ? "true" : null, "aria-describedby": "diag-note", onclick: downloadDiag },
          icon("download"), D.busy ? T("Собираю архив…") : T("Скачать диагностический архив"))),
        D.err ? h("p", { class: "fail-text", role: "alert" }, T("Архив не собрался: ") + D.err) : null),
      h("li", {}, h("a", { class: "btn", href: REPO_URL + "/issues/new/choose", target: "_blank", rel: "noopener" }, T("Сообщить об ошибке на GitHub")),
        h("p", { class: "hint muted" }, T("Нужен аккаунт GitHub. Отчёт виден всем: приложите архив и не вставляйте ссылки подписок.")))),
    h("p", { class: "hint muted", id: "diag-note" }, T("В архиве версии, состояние службы и конфиги. Ссылки, ключи, пароли, HWID, адреса серверов и публичные IP из него убраны. Без логов разобрать сбой труднее, но сайты, которые открывают устройства, в архив не попадут.")),
    h("p", { class: "hint muted" }, T("То же по SSH:"), " ", cmd("unikop diag")));
}
const paintDiag = () => { const el = $("diag-box"); if (el) el.replaceWith(diagBox()); };
// A firmware update wipes /etc/systemd/system; persist.py keeps a boot package in UniFi's own cache.
// The panel can set it up itself (update.py → persist.ensure); the same button in «О программе» and on «Обзоре».
function persistFixButton(key, done) {
  return h("button", { class: "btn small", type: "button", "data-focus-key": key, "aria-disabled": S.upd.busy === "persist" ? "true" : null,
    onclick: () => updAction("persist", {}, "persist").then((ok) => { if (ok) toast(T("Готово: после обновления прошивки unikop вернётся сам"), "ok"); updRepaint(); focusKey(ok ? done : key); }) },
    S.upd.busy === "persist" ? T("Настраиваю…") : T("Настроить"));
}
// 0.4.6: losing the network after a UniFi firmware update was told only in a row of «О программе»;
// the overview says it too, with the same one-click fix.
function persistWarn() {
  const p = S.upd.data && S.upd.data.persist;
  if (!p || p.state === "ok") return null;
  if (p.state === "partial" || p.state === "off") {
    return h("div", { class: "svc-warn", "data-focus-key": "persist-warn", tabindex: "-1" },
      h("span", { class: "grow" }, T("После обновления прошивки UniFi unikop не запустится сам, и сеть через него пропадёт.")), persistFixButton("persist-fix-ov", "svc"));
  }
  // 0.4.6: nothing to set up here, only to know: read once, it leaves «Обзор» (it stays in «О программе»),
  // so the orange of real problems is not the colour of every visit.
  if (persistSeen()) return null;
  // 0.4.8: a note, not a problem: grey, not orange, and not counted in «Работает · N проблем»
  return h("div", { class: "svc-warn svc-note", "data-focus-key": "persist-warn", tabindex: "-1" },
    h("span", { class: "grow" }, T("На этой прошивке unikop не возвращается сам после её обновления. После обновления выполните по SSH:"), " ", cmd("/data/unikop/app/bin/unikop boot")),
    h("button", { class: "btn small", type: "button", onclick: () => { try { localStorage.setItem("unikop.persistSeen", "1"); } catch (_) { /* private mode */ } render(); focusKey("svc"); } }, T("Понятно")));
}
const persistSeen = () => { try { return localStorage.getItem("unikop.persistSeen") === "1"; } catch (_) { return false; } };
function persistRow(row) {
  const p = S.upd.data && S.upd.data.persist;
  if (!p) return null;
  let v;
  if (p.state === "ok") {
    v = [T("вернётся сам"), p.package ? null : h("span", { class: "muted" }, " · " + T("через /data/on_boot.d"))];
  } else if (p.state === "partial" || p.state === "off") {
    // the command is for SSH users
    v = h("div", { class: "persist-fix" }, h("span", { class: "chip warn" }, T("не настроено")), " ", persistFixButton("persist-fix", "about"),
      h("details", { class: "fold-inline" }, h("summary", {}, T("по SSH")), cmd("unikop persist install")));
  } else {
    // unsupported: nothing survives the update here, and the panel goes with it
    // the full path: /usr/local/bin is on the system partition the update wipes
    v = h("div", { class: "persist-fix" }, h("span", { class: "chip warn" }, T("вручную")), " ",
      T("unikop не запустится сам, и панели не будет: после обновления выполните по SSH"), " ", cmd("/data/unikop/app/bin/unikop boot"));
  }
  return row(T("После обновления прошивки"), v);
}
// Whether this is the newest version, in the version row itself: the update card is further down.
function updStatus() {
  const d = S.upd.data, c = d && d.check, nv = updNewer();
  if (nv) return h("button", { class: "btn link-btn upd-link", type: "button", onclick: () => focusKey("update") }, T("доступна ") + nv);
  if (c && !c.error) return h("span", { class: "muted" }, T("последняя · проверено ") + fmtClock(c.checked_at));
  if (c && c.error) return h("span", { class: "muted" }, T("проверить не удалось"));
  return d ? h("span", { class: "muted" }, T("обновления ещё не проверялись")) : null;
}

function aboutCard() {
  const core = ((S.core && S.core.available) || []).find((c) => c.name === (S.core && S.core.current));
  const row = (k, v) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v));
  return card(T("О программе"), null, null, h("div", { class: "card-body" },
    h("table", { class: "about", "data-focus-key": "about", tabindex: "-1" }, h("tbody", {},
      row(T("Версия"), [h("b", {}, "unikop " + verLabel()), isBeta() ? h("span", { class: "chip warn ml-8" }, T("бета")) : null,
        " ", updStatus(), " · ", h("a", { href: REPO_URL + "/releases", target: "_blank", rel: "noopener" }, T("Что нового"))]),
      S.build ? row(T("Сборка"), [T("ветка dev, коммит "), h("a", { href: REPO_URL + "/commit/" + S.build.commit, target: "_blank", rel: "noopener" }, h("code", {}, S.build.commit.slice(0, 7))),
        S.build.date ? h("span", { class: "muted" }, " · " + new Date(S.build.date).toLocaleString(locale())) : null]) : null,
      core ? row(T("Ядро"), core.title) : null,
      persistRow(row),
      row(T("Тестировалось на"), TESTED_ON)))));
}
// Rare, so after the version and the updates: a bug report, archive first.
// ------------------------------------------------------------------ Telegram alerts (0.4.8)
S.ntf = { data: null, busy: null, ask: null, tokenEdit: false, rebind: false };
const NTF_EVENTS = [["server", () => T("Сервер секции не отвечает или секция идёт мимо VPN")], ["subscription", () => T("Подписка: не скачалась, кончается трафик или срок")],
  ["dns", () => T("DNS устройств через ядро перестал отвечать")], ["service", () => T("Служба unikop остановилась")],
  ["rollback", () => T("Конфигурация вернулась сама после «Применить»")], ["update", () => T("Вышла новая версия")],
  ["summary", () => T("Сводка за неделю: трафик устройств и секций, отказы серверов, остаток подписок — по понедельникам в 10:00")]];
const NTF_QUIET = [["", () => T("Нет")], ["23-8", () => T("23:00–8:00")], ["22-8", () => T("22:00–8:00")], ["0-8", () => T("0:00–8:00")], ["22-7", () => T("22:00–7:00")]];
// Telegram's answers, said as the owner's next step (the text after «Telegram ответил 403: …» is English).
function ntfError(e) {
  if (/blocked by the user/i.test(e)) return T("Бот заблокирован в Telegram. Разблокируйте его (откройте бота → «Разблокировать») и нажмите «Отправить проверку».");
  if (/chat not found|bot was kicked|not a member|can.t initiate conversation/i.test(e)) return T("Чат недоступен боту. Нажмите «Найти чат заново» и отправьте боту новый код.");
  if (/\b401\b|unauthorized/i.test(e)) return T("Telegram не принимает токен: бота удалили или токен сменили. Нажмите «Другой бот» и вставьте новый токен.");
  if (/\b429\b|too many requests/i.test(e)) return T("Telegram просит подождать: сообщения уйдут чуть позже сами.");
  if (/нет связи с Telegram|cannot reach Telegram/i.test(e)) return plainError(e).text;
  return T("Последнее не отправилось: ") + plainError(e).text;
}
// fields: the drafts the request saves — its refusal goes under the first of them instead of a toast
async function ntfAction(path, body, busy, fields) {
  const N = S.ntf;
  if (N.busy) return null;
  N.busy = busy; render();
  try { const r = await api("notify" + (path ? "/" + path : ""), { method: "POST", body: body || {} }); N.data = r; if (fields) draftDone(...fields); return r; }
  catch (e) { if (fields) draftFail(plainError(e.message).text, fields); else toast(plainError(e.message).text, "err"); return null; }
  finally { N.busy = null; render(); }
}
// 0.5.6: asked with the tab's data (refreshTab), so «Система» is painted with it
// 0.6.0: «Применить» gives the bot its own way through the VPN; it takes it within a few seconds
function refreshNotify() {
  const N = S.ntf;
  if (!N.data || !(N.data.need_apply || N.data.bot_error)) return;
  for (const ms of [0, 8000]) setTimeout(() => {
    if (N.busy || !N.data || N.data.error) return;
    api("notify").then((r) => { if (N.busy) return; N.data = r; if (S.page === "settings" && S.setTab === "system") render(); }, () => {});
  }, ms);
}
function loadNotify() {
  // 0.7.1: on every opening of the tab, with what it had on screen meanwhile: one lost answer stood there until
  // the page was reloaded, and «последнее сообщение» was as old as the tab. A save made meanwhile is newer.
  const N = S.ntf, was = N.data, put = (d) => { if (!N.busy && (!N.data || N.data === was)) N.data = d; };
  if (!N.loading) N.loading = api("notify").then(put, (e) => { if (!was || was.error) put({ error: e.message }); })
    .then(() => { N.loading = false; if (S.page === "settings" && S.setTab === "system") render(); });
  return N.loading;
}
function notifyCard() {
  const N = S.ntf, d = N.data;
  const body = h("div", { class: "card-body ntf", "data-focus-key": "notify", tabindex: "-1" });
  const title = T("Уведомления в Telegram");
  if (!d) {
    loadNotify();
    body.append(h("p", { class: "muted" }, T("Загрузка…")));
    return card(title, null, null, body);
  }
  if (d.error) {
    body.append(h("p", { class: "field-error" }, plainError(d.error).text), h("div", { class: "toolbar" }, h("button", { class: "btn small", type: "button", "data-focus-key": "ntf-retry",
      onclick: async (e) => { if (!hold(e.currentTarget)) return; await loadNotify(); focusKey(N.data && N.data.error ? "ntf-retry" : "notify"); } }, T("Повторить"))));
    return card(title, null, null, body);
  }
  const btn = (label, onclick, cls, key, busyKey) => h("button", { class: "btn" + (cls ? " " + cls : ""), type: "button", "data-focus-key": key, ...waitAttr(N.busy), onclick }, N.busy === busyKey ? T("Подождите…") : label);
  if (!d.set || N.tokenEdit) {
    const input = draftInput("ntf-token", "", { type: "password", autocomplete: "off", spellcheck: "false", placeholder: "123456789:AA…" });
    const save = async () => {
      // 0.4.8: an empty token means «off» to the router — that is «Отключить…», asked first, not this button
      if (!input.value.trim()) {
        if (!input.dataset.errorId) markField(input, T("Вставьте токен от @BotFather."));
        input.focus();
        return;
      }
      if (await ntfAction("", { token: input.value }, "token", ["ntf-token"])) { N.tokenEdit = false; focusKey("ntf-find"); }
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); save(); } });
    body.append(h("p", {}, T("Роутер пишет, когда что-то сломалось: сервер секции не отвечает, подписка не скачалась или кончается, служба остановилась. А по кнопкам в чате показывает графики: трафик, серверы, устройства, подписки.")),
      h("ol", { class: "ntf-steps" },
        h("li", {}, T("В Telegram откройте "), h("a", { href: "https://t.me/BotFather", target: "_blank", rel: "noopener" }, "@BotFather"), T(", отправьте /newbot и придумайте боту имя.")),
        h("li", {}, T("Скопируйте токен, который он пришлёт, сюда:"))),
      field(T("Токен бота"), input, T("Хранится на роутере и в панель не возвращается.")),
      h("div", { class: "toolbar" }, btn(T("Сохранить"), save, "primary", "ntf-token-save", "token"),
        d.set ? btn(T("Отмена"), () => { draftDone("ntf-token"); N.tokenEdit = false; render(); }) : null));
    return card(title, null, null, body);
  }
  // 0.5.11: with the code step too: where Telegram is blocked, the chat could not be found and there was nowhere to say another way
  const blocked = () => {
    const url = draftInput("ntf-api", d.api, { type: "url", placeholder: "https://api.telegram.org", spellcheck: "false" });
    return h("details", { class: "ntf-more", open: N.moreOpen || null, ontoggle: (e) => { N.moreOpen = e.currentTarget.open; } }, h("summary", {}, T("Если Telegram недоступен")),
      h("p", { class: "hint" }, T("Роутер сам ищет путь: напрямую, через секцию из «Скачивать через секцию» (если задана), через серверы ваших секций. Дальше пишет тем, который сработал. Ещё можно указать свой адрес Bot API (прокси к api.telegram.org).")),
      field(T("Адрес Bot API"), url), h("div", { class: "toolbar" }, btn(T("Сохранить"), () => ntfAction("", { api: url.value }, "api", ["ntf-api"]), "", "ntf-api-save", "api")));
  };
  // 0.5.0: the chat is the one that sends this router's code: a stranger who found the bot cannot take the alerts
  const bindStep = (again) => {
    const link = d.bot_name ? "https://t.me/" + d.bot_name + "?start=" + d.code : null;
    const found = (r) => { N.rebind = false; toast(T("Чат найден: ") + r.found.name, "ok"); render(); focusKey("ntf-test"); };
    const find = async () => { const r = await ntfAction("find-chat", {}, "find"); if (r && r.found) found(r); };
    // 0.5.0: back from Telegram after «Запустить», the chat is looked for once without a click; quietly,
    // since the code may not have been sent yet (then «Найти чат» says why)
    const back = () => {
      window.removeEventListener("focus", back);
      if (N.busy || (N.data && N.data.chat_id && !N.rebind)) return;
      api("notify/find-chat", { method: "POST", body: {} }).then((r) => { if (r && r.found) { N.data = r; found(r); } }).catch(() => {});
    };
    return [
      h("p", {}, again ? T("Чтобы сменить чат, отправьте боту код из этого роутера — так никто другой не подключится к уведомлениям.")
        : T("Бот сохранён. Осталось связать его с вашим чатом: отправьте боту код — так никто другой не подключится к уведомлениям.")),
      h("ol", { class: "ntf-steps" },
        link ? h("li", {}, T("Откройте "), h("a", { href: link, target: "_blank", rel: "noopener", "data-focus-key": "ntf-link",
          onclick: () => { window.removeEventListener("focus", back); window.addEventListener("focus", back); } }, "@" + d.bot_name),
          T(" и нажмите «Запустить» — код уйдёт сам. Или отправьте его вручную: ")) : h("li", {}, T("Откройте бота в Telegram и отправьте ему код: ")),
        h("li", {}, T("Код: "), h("b", { class: "mono ntf-code", "data-no-mask": "" }, d.code), " ",
          h("button", { class: "btn small", type: "button", onclick: () => copyText(d.code) }, T("Копировать"))),
        h("li", {}, T("Нажмите «Найти чат»."))),
      h("div", { class: "toolbar" }, btn(T("Найти чат"), find, "primary", "ntf-find", "find"),
        again ? btn(T("Отмена"), () => { N.rebind = false; render(); focusKey("ntf-refind"); })
          : btn(T("Другой бот"), () => { N.tokenEdit = true; render(); focusKey("ntf-token"); }))];
  };
  if (!d.chat_id || N.rebind) {
    body.append(...bindStep(!!d.chat_id), blocked());
    return card(title, null, null, body);
  }
  const events = new Set(d.events || []);
  // a switch saves at once, as everywhere in Settings: said, so it is not taken for a draft
  const setEvents = async (k, on) => { if (on) events.add(k); else events.delete(k); if (await ntfAction("", { events: [...events] }, "events")) toast(T("Сохранено"), "ok"); };
  // 0.4.8: green only while messages go out; the reason in words, with the step that fixes it
  const err = d.last_error ? ntfError(d.last_error) : null;
  body.append(...[
    h("p", { class: "ntf-who" }, h("span", { class: "dot " + (err ? "warn" : "ok"), "aria-hidden": "true" }), " ",
      err ? T("Сообщения не доходят") : T("Включено"), " · ", T("чат "), d.chat_name ? q(d.chat_name) : h("code", {}, d.chat_id),
      d.bot_name ? [T(" · бот "), h("a", { href: "https://t.me/" + d.bot_name, target: "_blank", rel: "noopener" }, "@" + d.bot_name)] : null,
      ["lists", "server"].includes(d.way) ? T(" · через VPN") : null,
      d.last_sent ? h("span", { class: "muted" }, " · " + T("последнее сообщение ") + fmtAgo(d.last_sent)) : null),
    err ? h("div", { class: "svc-warn" }, h("span", { class: "grow" }, err)) : null,
    h("div", { class: "toolbar wrap" }, btn(T("Отправить проверку"), async () => { if (await ntfAction("test", {}, "test")) toast(T("Отправлено — проверьте Telegram"), "ok"); }, "", "ntf-test", "test"),
      events.has("summary") ? btn(T("Прислать сводку сейчас"), async () => { if (await ntfAction("summary", {}, "summary")) toast(T("Отправлено — проверьте Telegram"), "ok"); }, "", "ntf-summary", "summary") : null,
      btn(T("Найти чат заново"), () => { N.rebind = true; render(); focusKey("ntf-find"); }, "", "ntf-refind")),
    h("div", { class: "sub-h" }, T("О чём писать")),
    h("div", { class: "ntf-events" }, NTF_EVENTS.map(([k, label]) => h("label", { class: "checks" },
      // 0.7.1: shut while a save runs: a second quick click was dropped without a word
      toggle(events.has(k), (v) => setEvents(k, v), { inLabel: true, key: "ntf-ev-" + k, disabled: !!N.busy }), label()))),
    field(T("Тихие часы"), select(d.quiet || "", NTF_QUIET.map(([v, t]) => ({ v, t: t() })), { "data-focus-key": "ntf-quiet", disabled: !!N.busy, onchange: (e) => ntfAction("", { quiet: e.target.value }, "quiet") }),
      T("Сообщения приходят и ночью, но без звука.")),
    // 0.6.0: the bot answers with charts
    h("div", { class: "sub-h" }, T("Графики в чате")),
    h("div", { class: "ntf-events" }, h("label", { class: "checks" }, toggle(d.menu, async (v) => { if (await ntfAction("", { menu: v }, "menu")) toast(T("Сохранено"), "ok"); },
      { inLabel: true, key: "ntf-menu", disabled: !!N.busy }), T("Отвечать на команды и кнопки"))),
    d.menu ? h("p", { class: "hint" }, T("Напишите боту /status — придёт карточка с кнопками: трафик, серверы, устройства, подписки. Отвечает только этому чату, в группе — всем её участникам."))
      : h("p", { class: "hint" }, T("Включите — и на /status бот пришлёт карточку с кнопками: трафик, серверы, устройства, подписки. Если сообщения этого бота читает ещё одна программа, заведите для unikop отдельного.")),
    d.menu && d.need_apply ? h("div", { class: "svc-warn" }, h("span", { class: "grow" }, T("Telegram доступен только через VPN, и боту нужен свой канал в нём. Нажмите «Применить» один раз — бот начнёт отвечать.")), applyNowButton(T("Применить")))
      : d.menu && d.bot_error ? h("div", { class: "svc-warn" }, h("span", { class: "grow" }, T("Бот пока не отвечает: "), ntfError(d.bot_error))) : null,
    field(T("Картинки"), select(d.theme || "dark", [{ v: "dark", t: T("Тёмные") }, { v: "light", t: T("Светлые") }], { "data-focus-key": "ntf-theme", disabled: !!N.busy, onchange: (e) => ntfAction("", { theme: e.target.value }, "theme") }),
      T("В ответах бота, сводке за неделю и сообщениях о серверах.")),
    // 0.7.0: off until said, and only in a private chat: whoever has the chat has the VPN
    d.menu ? h("div", { class: "sub-h" }, T("Управление из чата")) : null,
    d.menu ? h("div", { class: "ntf-events" }, h("label", { class: "checks" }, toggle(d.control, async (v) => { if (await ntfAction("", { control: v }, "control")) toast(T("Сохранено"), "ok"); },
      { inLabel: true, key: "ntf-control", disabled: !!N.busy || (!d.can_control && !d.control) }), T("Разрешить управлять VPN"))) : null,
    d.menu ? h("p", { class: "hint" }, !d.can_control ? T("Доступно только в личном чате с ботом: в группе кнопку нажмёт любой участник.")
      : T("По команде /control: сменить сервер секции, замерить скорость, пустить всё напрямую на время, перезапустить службу, вернуть прежнюю конфигурацию. Любой, кто откроет ваш Telegram, сможет сделать то же — включите в нём двухэтапную аутентификацию.")
        + (d.api ? " " + T("Команды идут через ваш адрес Bot API: его владелец тоже сможет их отправлять.") : "")) : null,
    blocked(),
    N.ask === "off" ? h("div", { class: "svc-ask", role: "group", "aria-label": T("Отключить уведомления?") },
      h("p", {}, h("b", {}, T("Отключить уведомления?")), " ", T("Токен бота удалится с роутера.")),
      h("div", { class: "toolbar" }, h("button", { class: "btn danger", type: "button", "data-focus-key": "ntf-off-yes", onclick: () => { N.ask = null; ntfAction("", { token: "" }, "off"); } }, T("Отключить")),
        h("button", { class: "btn", type: "button", onclick: () => { N.ask = null; render(); focusKey("ntf-off"); } }, T("Отмена"))))
      : h("div", { class: "toolbar" }, btn(T("Другой бот"), () => { N.tokenEdit = true; render(); focusKey("ntf-token"); }, "small", "ntf-other"),
        h("button", { class: "btn small danger", type: "button", "data-focus-key": "ntf-off", onclick: () => { N.ask = "off"; render(); focusKey("ntf-off-yes"); } }, T("Отключить…")))]
    .filter(Boolean));  // append() writes a null as the text «null»
  return card(title, null, null, body);
}
const diagCard = () => card(T("Сообщить об ошибке"), null, null, h("div", { class: "card-body" }, diagBox()));

// ------------------------------------------------------------------ updates
// The router asks GitHub itself (update.py); the panel only shows it and starts the install. While
// install.sh runs, the panel API restarts: the status calls fail for a few seconds, and the page
// reloads once the new version answers.
S.upd = { data: null, busy: null, ask: null, tokenEdit: false, waiting: false, seen: null };
let updTimer = null;
const updNewer = () => { const c = S.upd.data && S.upd.data.check; return c && c.newer && c.latest ? (c.latest.label || c.latest.version) : null; };
async function loadUpdate() {
  try { S.upd.data = await api("update"); } catch (_) { return false; }
  const j = S.upd.data.job || {};
  if (j.running && !updTimer) updWatch();
  return true;
}
function updRepaint() { if (S.page === "settings" || S.page === "overview") render(); }
// opts.fields: the drafts the request saves — its refusal goes under the one it names (opts.pick) or the first
async function updAction(action, opts = {}, busy = action) {
  const U = S.upd, { fields, pick, ...req } = opts;
  if (U.busy) return false;  // one request at a time: a second press while busy sends nothing
  U.busy = busy; updRepaint();
  try {
    U.data = await api("update/" + action, Object.assign({ method: "POST", body: {} }, req));
    U.busy = null;
    if (fields) draftDone(...fields);
    return true;
  } catch (e) {
    const text = plainError(e.message).text;
    if (fields) draftFail(text, fields, pick && ((k) => pick(k, e.message)));
    U.busy = null; updRepaint();
    if (!fields) toast(text, "err");
    return false;
  }
}
// Polls while the installer runs; the API is gone for a moment when install.sh restarts it.
function updWatch() {
  const U = S.upd;
  U.waiting = true;
  clearInterval(updTimer);
  updTimer = setInterval(async () => {
    const ok = await loadUpdate();
    const j = (U.data && U.data.job) || {};
    if (ok && !j.running && j.rc != null) {
      clearInterval(updTimer); updTimer = null; U.waiting = false;
      if (j.rc === 0) {
        toast(j.kind === "rollback" ? T("Возвращена версия ") + j.version : T("Установлена версия ") + j.version);
        updReload();
      } else updRepaint();
      return;
    }
    if (ok && j.lost) { clearInterval(updTimer); updTimer = null; U.waiting = false; }
    updRepaint();
  }, 2000);
  updRepaint();
}
// The panel itself is new. 0.7.1: not over a card being filled in: once it is closed.
function updReload(said) {
  setTimeout(() => {
    if (![...document.querySelectorAll(".drawer")].some((d) => d._dirty && d._dirty())) { location.reload(); return; }
    if (!said) toast(T("Страница обновится, когда вы закроете эту карточку."));
    updReload(true);
  }, 1500);
}
async function updInstall() {
  S.upd.ask = null;
  if (await updAction("apply", {}, "apply")) updWatch();
}
async function updUpdate() {  // the newest release: download, check, install
  S.upd.ask = null;
  if (await updAction("download", {}, "download")) await updInstall();
}
async function updUpload(file) {
  if (!file) return;
  if (await updAction("upload", { raw: file, body: undefined, headers: { "X-Unikop-Filename": encodeURIComponent(file.name) } }, "upload")) {
    S.upd.ask = "apply"; updRepaint(); focusKey("upd-apply-yes");
  }
}
function updAsk(kind, text, yes, run) {
  return h("div", { class: "svc-ask", role: "group", "aria-label": text },
    h("p", {}, h("b", {}, text), " ", kind === "rollback"
      ? T("Вернётся код прошлой версии; настройки, ключи и секции останутся. Панель перезапустится, страница обновится сама.")
      : T("Ядро продолжит работать, панель перезапустится на несколько секунд, страница обновится сама. Если установка не удастся, вернётся текущая версия.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn primary", type: "button", "data-focus-key": "upd-" + kind + "-yes", onclick: run }, yes),
      h("button", { class: "btn", type: "button", onclick: () => { S.upd.ask = null; updRepaint(); } }, T("Отмена"))));
}
// Where updates come from: releases (main) or every change of the dev branch before it is released.
const UPD_CHANNELS = [["main", "Релизы (main)"], ["dev", "Бета (dev)"]];
function updChannelBlock(d) {
  const U = S.upd;
  const pick = async (ch) => {
    if (ch === d.channel || U.busy) return;
    if (await updAction("channel", { body: { channel: ch } }, "channel")) { updRepaint(); focusKey("upd-ch:" + ch); }
  };
  return h("div", { class: "upd-channel" },
    h("div", { class: "upd-row" }, h("span", { id: "upd-ch-label" }, T("Канал обновлений")),
      h("div", { class: "seg small", role: "group", "aria-labelledby": "upd-ch-label" }, UPD_CHANNELS.map(([k, t]) =>
        h("button", { type: "button", "aria-pressed": String(d.channel === k), "data-focus-key": "upd-ch:" + k, ...waitAttr(U.busy && U.busy !== "channel"), onclick: () => pick(k) }, T(t)))),
      U.busy === "channel" ? h("span", { class: "muted" }, T("Проверяю…")) : null),
    h("p", { class: "hint" }, d.channel === "dev"
      ? [T("Каждая правка из ветки "), h("code", {}, d.branch || "dev"), T(" — до выхода релиза. Может содержать ошибки; архив скачивается с GitHub по HTTPS, без файла SHA256SUMS. Вернуться на релизы можно в любой момент.")]
      : T("Только опубликованные релизы, архив сверяется с контрольной суммой. Если сейчас стоит бета, предложат и следующую бету.")));
}
// 0.4.8: where GitHub is slow or blocked — a mirror for files whose hash is known, a proxy for all of it
function updSourceBlock(d) {
  const U = S.upd, src = d.download || {}, set = !!(src.mirror || src.proxy), ex = src.examples || [];
  // 0.4.8: «например, …» in the empty field, so an example is not taken for a set value; the examples are
  // buttons that fill it in
  const mirror = draftInput("upd-mirror", src.mirror, { type: "url", placeholder: ex[0] ? T("например, ") + ex[0] : "https://…/", spellcheck: "false", autocomplete: "off" });
  const proxy = draftInput("upd-proxy", src.proxy, { type: "text", placeholder: T("например, ") + "http://192.168.1.10:3128", spellcheck: "false", autocomplete: "off" });
  const save = async () => {
    // the router names the field it refused: «прокси: …» or «зеркало: …»
    if (await updAction("source", { body: { mirror: mirror.value, proxy: proxy.value }, fields: ["upd-mirror", "upd-proxy"],
      pick: (k, msg) => (k === "upd-proxy") === /прокси|proxy/i.test(msg) }, "source")) {
      updRepaint(); toast(mirror.value || proxy.value ? T("Сохранено: обновления и ядро пойдут этим путём") : T("Убрано: всё снова напрямую с GitHub"), "ok");
    }
  };
  return h("details", { class: "upd-source", open: (U.srcOpen === undefined ? set : U.srcOpen) || null, ontoggle: (e) => { U.srcOpen = e.currentTarget.open; } },
    h("summary", {}, T("Если GitHub недоступен"), set ? h("span", { class: "chip ml-8" }, src.mirror ? T("зеркало") : T("прокси")) : null),
    h("p", { class: "hint" }, T("Обычно хватает зеркала. Прокси — если в вашей сети есть свой сервер, через который GitHub открывается.")),
    field(T("Зеркало"), mirror, [ex.length ? [T("Подставить: "), ex.map((x) => h("button", { class: "chip", type: "button", onclick: () => { mirror.value = x; drafts["upd-mirror"] = x; mirror.focus(); } }, x))] : null,
      h("div", {}, T("Зеркала — сторонние сервисы, их держат не авторы unikop. Берутся, только если GitHub не отдал файл, и только для файлов с известной контрольной суммой (архив релиза и ядро): другой файл зеркало не подсунет."))]),
    field(T("Прокси"), proxy, T("HTTP-прокси для всех запросов к GitHub: проверка обновлений, архивы, ядро. Без логина и пароля.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn", type: "button", ...waitAttr(U.busy), "data-focus-key": "upd-source-save", onclick: save }, U.busy === "source" ? T("Сохраняю…") : T("Сохранить"))),
    h("p", { class: "hint" }, T("Для установки по SSH: "), h("code", {}, "… | sh -s -- --mirror " + (ex[0] || "https://…/"))));
}
function updTokenBlock(d) {
  const U = S.upd, t = d.token || {};
  if (t.set && !U.tokenEdit) {
    if (U.ask === "token") {
      return h("div", { class: "svc-ask", role: "group", "aria-label": T("Удалить токен GitHub?") },
        h("p", {}, h("b", {}, T("Удалить токен GitHub?")), " ", T("Без токена роутер спрашивает GitHub анонимно — для открытого репозитория этого достаточно. Токен нужен только для приватного форка.")),
        h("div", { class: "toolbar" },
          h("button", { class: "btn danger", type: "button", "data-focus-key": "upd-token-yes", ...waitAttr(U.busy), onclick: () => { U.ask = null; updAction("token", { body: { token: "" } }, "token").then(updRepaint); } }, T("Удалить")),
          h("button", { class: "btn", type: "button", onclick: () => { U.ask = null; updRepaint(); focusKey("upd-token-del"); } }, T("Отмена"))));
    }
    return h("div", { class: "upd-row" }, h("span", {}, T("Токен GitHub: "), h("code", {}, t.hint)),
      h("button", { class: "btn small", type: "button", onclick: () => { U.tokenEdit = true; updRepaint(); focusKey("upd-token"); } }, T("Заменить")),
      h("button", { class: "btn small danger", type: "button", "data-focus-key": "upd-token-del", ...waitAttr(U.busy), onclick: () => { U.ask = "token"; updRepaint(); focusKey("upd-token-yes"); } }, T("Удалить…")));
  }
  const input = draftInput("upd-token", "", { type: "password", autocomplete: "off", spellcheck: "false", placeholder: "github_pat_…", "aria-label": T("Токен GitHub") });
  const save = async () => {
    if (await updAction("token", { body: { token: input.value }, fields: ["upd-token"] }, "token")) {
      U.tokenEdit = false; updRepaint();
      const c = U.data.check;
      toast(c && c.error ? c.error : T("Токен сохранён"), c && c.error ? "warn" : "ok");
    }
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); save(); } });
  const form = h("div", { class: "upd-token" },
    h("p", { class: "hint" }, T("Репозиторий открыт, и токен не нужен. Он пригодится, только если "), h("code", {}, d.repo), T(" — приватный форк или GitHub ограничил число анонимных запросов. Токен только на чтение: на GitHub "),
      h("a", { href: "https://github.com/settings/personal-access-tokens/new", target: "_blank", rel: "noopener" }, T("Fine-grained token")),
      T(" → Repository access: Only select repositories → "), h("code", {}, d.repo), T(" → Permissions: Contents — Read-only. Токен хранится на роутере, в панель не возвращается.")),
    h("div", { class: "upd-row" }, input,
      h("button", { class: "btn primary", type: "button", ...waitAttr(U.busy), "data-focus-key": "upd-token-save", onclick: save }, U.busy === "token" ? T("Проверяю…") : T("Сохранить")),
      t.set ? h("button", { class: "btn", type: "button", onclick: () => { draftDone("upd-token"); U.tokenEdit = false; updRepaint(); } }, T("Отмена")) : null));
  // Most routers never need it: shown open only when replacing one or when the check failed.
  if (t.set || U.tokenEdit || (d.check && d.check.error)) return form;
  // 0.5.0: stays open through the redraws of a save, and with a typed token or the router's refusal of it
  const open = U.tokOpen || "upd-token" in drafts || !!draftErrs["upd-token"];
  return h("details", { class: "upd-token-fold", open: open || null, ontoggle: (e) => { U.tokOpen = e.currentTarget.open; } }, h("summary", {}, T("Токен GitHub (для приватного форка)")), form);
}
function updateCard() {
  const U = S.upd, d = U.data;
  const body = h("div", { class: "card-body", "data-focus-key": "update", tabindex: "-1" });
  if (!d) {
    body.append(h("p", { class: "muted" }, T("Загрузка…")));
    return card(T("Обновления unikop"), null, null, body);
  }
  const j = d.job || {}, c = d.check, st = d.staged, busy = U.busy;
  const tail = (log) => h("pre", { class: "upd-log" }, String(log || "").trim().split("\n").slice(-14).join("\n") || "…");
  if (j.running || U.waiting) {
    body.append(h("div", { class: "upd-run", role: "status" },
      h("p", {}, h("b", {}, (j.kind === "rollback" ? T("Возвращаю unikop ") : T("Устанавливаю unikop ")) + (j.version || "")),
        " ", T("Панель перезапустится — страница обновится сама.")), tail(j.log)));
    return card(T("Обновления unikop"), null, null, body);
  }
  if (j.rc != null && j.rc !== 0 && U.seen !== j.started_at) {
    body.append(h("div", { class: "svc-ask upd-failed", role: "alert" },
      h("p", {}, h("b", {}, T("Не удалось установить ") + (j.version || "")), " ", T("Работает прежняя версия. Что написал установщик:")),
      tail(j.log), h("div", { class: "toolbar" }, h("button", { class: "btn", type: "button", onclick: () => { U.seen = j.started_at; updRepaint(); } }, T("Скрыть")))));
  } else if (j.lost && U.seen !== j.started_at) {
    body.append(h("p", { class: "field-error" }, T("Установка ") + (j.version || "") + T(" прервалась. Посмотрите журнал ниже или повторите.")), tail(j.log));
  }
  body.append(updChannelBlock(d));
  // what GitHub has
  const nv = updNewer();
  if (nv) {
    const rel = c.latest, dev = rel.channel === "dev";
    // a dev build on the release channel: the release is a step back to tested code, not an "update"
    const toRelease = !dev && d.build;
    const verb = toRelease ? T("Перейти на релиз ") : T("Обновить до ");
    const when = rel.published_at ? new Date(rel.published_at) : null;
    body.append(h("div", { class: "upd-new" },
      h("p", {}, h("b", {}, (dev ? T("Новая сборка ") : T("Доступна unikop ")) + nv), (rel.prerelease && !dev) ? h("span", { class: "chip warn ml-8" }, T("бета")) : null,
        when ? h("span", { class: "muted" }, " · " + (dev ? when.toLocaleString(locale()) : when.toLocaleDateString(locale()))) : null),
      rel.notes ? (dev ? h("p", { class: "upd-commit" }, rel.notes.split("\n")[0])
        : h("details", { class: "upd-notes" }, h("summary", {}, T("Что нового")), h("div", { class: "upd-notes-body" }, rel.notes))) : null,
      U.ask === "update" ? updAsk("update", verb + nv + "?", toRelease ? T("Перейти") : T("Обновить"), updUpdate)
        : h("div", { class: "toolbar wrap" },
          h("button", { class: "btn primary", type: "button", "data-focus-key": "upd-update", disabled: !!st || null, ...waitAttr(busy), onclick: () => { U.ask = "update"; updRepaint(); focusKey("upd-update-yes"); } },
            busy === "download" ? T("Скачиваю…") : busy === "apply" ? T("Запускаю…") : verb + nv),
          rel.url ? h("a", { class: "btn", href: rel.url, target: "_blank", rel: "noopener" }, dev ? T("Коммит на GitHub") : T("Релиз на GitHub")) : null)));
  } else if (c && !c.error) {
    body.append(h("p", {}, h("span", { class: "dot ok", "aria-hidden": "true" }), " ",
      c.channel === "dev" ? T("Установлена последняя сборка dev") : T("Установлена последняя версия"),
      h("span", { class: "muted" }, " · " + T("проверено ") + fmtClock(c.checked_at))));
  }
  // 0.7.1: a release known from before stays on offer when a check fails: the failure is said below it
  if (c && c.error) body.append(h("p", { class: "field-error" }, T("Не удалось проверить: ") + c.error));
  // an archive waiting to be installed (uploaded, or downloaded and not installed)
  if (st) {
    body.append(h("div", { class: "upd-staged" },
      h("p", {}, T("Готово к установке: "), h("b", {}, "unikop " + (st.label || st.version)), " ", h("span", { class: "muted" }, T("из ") + st.name + T(" · сейчас ") + d.current)),
      U.ask === "apply" ? updAsk("apply", T("Установить unikop ") + (st.label || st.version) + "?", T("Установить"), updInstall)
        : h("div", { class: "toolbar" },
          h("button", { class: "btn primary", type: "button", "data-focus-key": "upd-apply", ...waitAttr(busy), onclick: () => { U.ask = "apply"; updRepaint(); focusKey("upd-apply-yes"); } }, busy === "apply" ? T("Запускаю…") : T("Установить")),
          h("button", { class: "btn", type: "button", ...waitAttr(busy), "data-focus-key": "upd-discard", onclick: () => updAction("discard").then(updRepaint) }, T("Убрать")))));
  }
  const file = h("input", { type: "file", accept: ".tar.gz,.tgz,.zip,application/gzip,application/zip", hidden: true, onchange: (e) => updUpload(e.target.files[0]) });
  body.append(h("div", { class: "toolbar wrap" },
    h("button", { class: "btn", type: "button", ...waitAttr(busy), "data-focus-key": "upd-check", onclick: () => updAction("check").then(updRepaint) }, icon("restart"), busy === "check" ? T("Проверяю…") : T("Проверить обновления")),
    h("button", { class: "btn", type: "button", ...waitAttr(busy), "data-focus-key": "upd-upload", onclick: () => file.click() }, icon("upload"), busy === "upload" ? T("Загружаю…") : T("Установить из файла…")), file),
    h("p", { class: "hint" }, T("Из файла — архив релиза (.tar.gz) или тестовая сборка (.zip). Ключи, секции и настройки при обновлении сохраняются.")));
  if (d.previous) {
    body.append(U.ask === "rollback" ? updAsk("rollback", T("Вернуть unikop ") + d.previous + "?", T("Вернуть"), async () => { U.ask = null; if (await updAction("rollback")) updWatch(); })
      : h("p", { class: "upd-row" }, h("span", { class: "muted" }, T("Предыдущая версия: ") + d.previous),
        h("button", { class: "btn small", type: "button", "data-focus-key": "upd-rollback", ...waitAttr(busy), onclick: () => { U.ask = "rollback"; updRepaint(); focusKey("upd-rollback-yes"); } }, T("Вернуть"))));
  }
  body.append(updTokenBlock(d));
  body.append(updSourceBlock(d));
  return card(T("Обновления unikop"), null, null, body);
}
