
// ------------------------------------------------------------------ logs: journald of the unikop services
// Newest first, refreshed every 5 s. «Очистить» hides what is there now (journald itself is UniFi's too
// and is not touched); the router remembers the moment, so every browser sees the same.
const LOG_SOURCES = [["", "Все"], ["core", "sing-box"], ["awg", "AmneziaWG"], ["maint", "Обслуживание"], ["api", "Панель"]];
const LOG_LEVELS = [["error", "Ошибки"], ["warning", "Предупреждения и ошибки"], ["info", "Всё"], ["debug", "Всё и отладка"]];
const LOG_LEVEL_WORD = { error: "Ошибка", warning: "Предупреждение" };
if (!S.logs) S.logs = { data: null, source: "", level: "info", q: "", paused: false, ask: false, busy: false };

async function loadLogs() {
  const L = S.logs;
  const qs = "level=" + L.level + "&lines=500" + (L.source ? "&source=" + L.source : "");
  try { L.data = await api("logs?" + qs); } catch (e) { L.data = { error: e.message, entries: [] }; }
}
function logsPoll() {
  return setInterval(() => {
    if (document.hidden || S.logs.paused || S.logs.ask) return;
    loadLogs().then(() => S.page === "logs" && paintLogs());
  }, 5000);
}
// Day and time; the date only when it is not today.
function logTime(ts) {
  const d = new Date(ts * 1000), today = new Date().toDateString() === d.toDateString();
  const t = clock(d);
  return today ? t : d.toLocaleDateString(locale(), { day: "2-digit", month: "2-digit" }) + " " + t;
}
const logSourceName = (s) => T((LOG_SOURCES.find((x) => x[0] === s) || [, s])[1]);
function logLines() {
  const L = S.logs, d = L.data;
  if (!d) return [h("div", { class: "loading" }, T("Загрузка…"))];
  if (d.error) return [h("div", { class: "empty" }, h("div", {}, T("Журнал не загрузился: ") + plainError(d.error).text),
    h("div", { class: "hint" }, T("По SSH:"), " ", cmd("journalctl -u unikop -u unikop-api -n 100")))];
  const needle = L.q.trim().toLowerCase();
  const rows = (d.entries || []).filter((e) => !needle || e.text.toLowerCase().includes(needle)).reverse();
  if (!rows.length) {
    const why = needle ? T("Ничего не найдено.") : d.cleared_at ? T("Новых записей нет с ") + logTime(d.cleared_at) + T(" — тогда журнал очищали.") : T("Записей нет.");
    return [h("div", { class: "empty" }, why)];
  }
  return [h("ol", { class: "logs", "aria-label": T("Записи журнала, новые сверху") }, rows.map((e) => h("li", { class: "log-" + e.level },
    h("time", { datetime: new Date(e.ts * 1000).toISOString() }, logTime(e.ts)),
    h("span", { class: "log-src" }, logSourceName(e.source)),
    h("span", { class: "log-text" }, LOG_LEVEL_WORD[e.level] ? h("span", { class: "chip " + (e.level === "error" ? "red" : "warn") }, T(LOG_LEVEL_WORD[e.level])) : null, e.text)))),
    d.truncated ? h("p", { class: "muted fine" }, T("Показаны последние 500 записей. Остальные — по SSH: "), cmd("journalctl -u unikop")) : null];
}
function paintLogs() {
  const body = $("logs-body");
  if (!body) return render();
  const top = body.getBoundingClientRect().top < 0 ? null : 0;
  fill(body, ...logLines());
  const n = $("logs-count");
  if (n) n.textContent = logCount();
  if (top === 0) body.scrollTop = 0;
}
function logCount() {
  const d = S.logs.data;
  if (!d || d.error) return "";
  return plural((d.entries || []).length, "запись", "записи", "записей") + (S.logs.paused ? T(" · пауза") : T(" · обновлено ") + clock(new Date()));
}
function downloadLogs() {
  const d = S.logs.data;
  if (!d || !d.entries) return;
  const text = d.entries.map((e) => new Date(e.ts * 1000).toISOString() + " " + e.source + " " + e.level + " " + e.text).join("\n") + "\n";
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
    toast(T("Журнал очищен"));
  } catch (e) { toast(plainError(e.message).text, "err"); }
  L.busy = false; render(); focusKey("logs-clear");
}
VIEWS.logs = () => {
  const L = S.logs;
  const reload = () => { L.data = null; render(); loadLogs().then(() => S.page === "logs" && render()); };
  const src = h("div", { class: "seg small", role: "group", "aria-label": T("Служба") }, LOG_SOURCES.map(([k, label]) =>
    h("button", { type: "button", "aria-pressed": String(L.source === k), "data-focus-key": "log-src:" + k, onclick: () => { L.source = k; reload(); focusKey("log-src:" + k); } }, T(label))));
  const level = select(L.level, LOG_LEVELS.map(([v, t]) => ({ v, t: T(t) })), { "aria-label": T("Уровень"), "data-focus-key": "log-level", onchange: (e) => { L.level = e.target.value; reload(); focusKey("log-level"); } });
  const search = h("input", { type: "search", value: L.q, placeholder: T("Поиск по тексту"), "aria-label": T("Поиск по тексту"), "data-focus-key": "log-q",
    oninput: (e) => { L.q = e.target.value; paintLogs(); } });
  const tools = h("div", { class: "toolbar wrap" },
    h("button", { class: "btn", type: "button", "aria-pressed": String(L.paused), "data-focus-key": "log-pause", onclick: () => { L.paused = !L.paused; if (!L.paused) loadLogs().then(paintLogs); render(); } }, L.paused ? T("Продолжить") : T("Пауза")),
    h("button", { class: "btn", type: "button", onclick: reload }, icon("restart"), T("Обновить")),
    h("button", { class: "btn", type: "button", disabled: !(L.data && L.data.entries && L.data.entries.length), onclick: downloadLogs }, icon("download"), T("Скачать")),
    h("button", { class: "btn danger", type: "button", "data-focus-key": "logs-clear", disabled: L.busy, onclick: () => { L.ask = true; render(); focusKey("logs-clear-yes"); } }, T("Очистить")));
  const ask = L.ask ? h("div", { class: "svc-ask", role: "group", "aria-label": T("Очистить журнал?") },
    h("p", {}, h("b", {}, T("Очистить журнал?")), " ", T("Записи, что есть сейчас, перестанут показываться здесь — для всех, кто открывает панель. Системный журнал роутера не меняется: по SSH они видны, как прежде.")),
    h("div", { class: "toolbar" },
      h("button", { class: "btn danger", type: "button", "data-focus-key": "logs-clear-yes", disabled: L.busy, onclick: clearLogs }, L.busy ? T("Очищаю…") : T("Очистить")),
      h("button", { class: "btn", type: "button", onclick: () => { L.ask = false; render(); focusKey("logs-clear"); } }, T("Отмена")))) : null;
  const lvl = (S.cfg.settings || {}).log_level || "warn";
  const quiet = (L.level === "info" || L.level === "debug") && (lvl === "error" || lvl === "warn" || (L.level === "debug" && lvl !== "debug"))
    ? h("p", { class: "hint muted" }, T("sing-box пишет в журнал только уровень «") + lvl + T("» и выше. Подробнее — "),
      h("button", { class: "btn link-btn", type: "button", onclick: () => go("settings") }, T("Настройки → Журнал")), ".") : null;
  return [
    card(T("Журнал служб"), h("span", { id: "logs-count" }, logCount()), null, h("div", { class: "card-body" },
      h("div", { class: "log-tools" }, src, level, search), tools, ask, quiet,
      h("div", { id: "logs-body", class: "logs-body", "aria-live": "off" }, logLines()))),
    h("p", { class: "muted fine" }, T("sing-box — маршрутизация трафика, AmneziaWG — отдельный процесс для AmneziaWG и xhttp, обслуживание — проверки раз в 30 секунд, панель — эта страница и её API. Ошибки соединений с разбором по устройствам — на странице «Трафик»."))];
};

// ------------------------------------------------------------------ version
const TESTED_ON = "UDM SE · UniFi OS 6.1.7 · Network 11.1.61";
const REPO_URL = "https://github.com/adkhomukha/unikop";
const isBeta = () => /-/.test(S.version || "");
function pageFoot() {
  if (!S.version) return null;
  return h("footer", { class: "page-foot" }, "unikop " + S.version + (isBeta() ? " · " + T("бета") : ""), " · ",
    h("button", { class: "btn link-btn", type: "button", onclick: () => { go("settings"); focusKey("about"); } }, T("О программе")));
}
function aboutCard() {
  const core = ((S.core && S.core.available) || []).find((c) => c.name === (S.core && S.core.current));
  const row = (k, v) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, v));
  return card(T("О программе"), null, null, h("div", { class: "card-body" },
    h("table", { class: "about", "data-focus-key": "about", tabindex: "-1" }, h("tbody", {},
      row(T("Версия"), [h("b", {}, "unikop " + (S.version || "?")), isBeta() ? h("span", { class: "chip warn", style: "margin-left:8px" }, T("бета")) : null]),
      core ? row(T("Ядро"), core.title) : null,
      row(T("Проверено на"), TESTED_ON))),
    h("div", { class: "toolbar wrap", style: "margin-top:12px" },
      h("a", { class: "btn", href: REPO_URL + "/releases", target: "_blank", rel: "noopener" }, T("Релизы и изменения")),
      h("a", { class: "btn", href: REPO_URL + "/issues/new/choose", target: "_blank", rel: "noopener" }, T("Сообщить об ошибке"))),
    h("p", { class: "hint muted" }, T("Обновление — командой установки из нового релиза: ключи, секции и настройки сохраняются. Версия по SSH:"), " ", cmd("unikop --version"))));
}
