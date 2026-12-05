// ------------------------------------------------------------------ debug: where a site goes, network commands
// «Куда пойдёт сайт?» reads the applied configuration rule by rule, as the core would; the commands run
// on the router itself, outside the sections (its own way out), one at a time.
Object.assign(ICONS, { debug: "M2.5 3h11v10h-11zM5 6.5l2 1.5-2 1.5M8.5 10h2.5" });
NAV_ICON.debug = "debug";
if (!S.dbg) S.dbg = { host: "", device: "", port: "", entry: "", route: null, routeBusy: false, check: {},
  cmdHost: "", tool: "ping", cmdPort: "443", out: null, cmdBusy: false, tools: null };

const DBG_TOOLS = [["ping", "Ping"], ["traceroute", "Traceroute"], ["dns", "DNS"], ["port", "Порт"]];
const DNS_VIA = { system: "Резолвер роутера", singbox: "DNS sing-box (для устройств)", "1.1.1.1": "1.1.1.1 напрямую" };
const ITEM_WORD = { domain: "домен", domain_suffix: "домен и поддомены", domain_keyword: "слово в адресе", domain_regex: "шаблон", ip_cidr: "адреса" };

async function dbgRun(path, body) {
  return api("debug/" + path, { method: "POST", body });
}
async function runRoute() {
  const D = S.dbg;
  if (!D.host.trim()) { toast(T("Укажите сайт или IP-адрес"), "err"); focusKey("dbg-host"); return; }
  D.routeBusy = true; D.check = {}; render();
  try {
    D.route = await dbgRun("route", { host: D.host.trim(), device: D.device.trim() || null, port: D.port.trim() || null, entry: D.entry || null });
  } catch (e) { D.route = { error: plainError(e.message).text }; }
  D.routeBusy = false; render(); focusKey("dbg-verdict");
}
async function runCheck(outbound) {
  const D = S.dbg;
  D.check[outbound] = { busy: true }; render();
  try { D.check[outbound] = await dbgRun("http", { host: D.route.host, outbound }); }
  catch (e) { D.check[outbound] = { error: plainError(e.message).text }; }
  render();
}
async function runCmd() {
  const D = S.dbg;
  if (!D.cmdHost.trim()) { toast(T("Укажите сайт или IP-адрес"), "err"); focusKey("dbg-cmd-host"); return; }
  D.cmdBusy = true; D.out = null; render();
  const tool = D.tool;
  try { D.out = Object.assign({ tool }, await dbgRun(tool, { host: D.cmdHost.trim(), port: D.cmdPort })); }
  catch (e) { D.out = { tool, error: plainError(e.message).text }; }
  D.cmdBusy = false; render(); focusKey("dbg-out");
}

// What the verdict means, in the owner's words.
function routeReason(v) {
  const sec = v.section ? "«" + v.section + "»" : "";
  switch (v.kind) {
    case "lists": return T("сайт в списке ") + "«" + v.list + "»" + T(" секции ") + sec;
    case "dest": return v.item ? T("свой адрес секции ") + sec + ": " + T(ITEM_WORD[v.item.field] || v.item.field) + " " + v.item.value : T("свой адрес секции ") + sec;
    case "ports": return T("порт подходит под секцию ") + sec;
    case "devices": return T("секция ") + sec + T(" забирает весь трафик этого устройства");
    case "all_traffic": return T("секция ") + sec + T(" забирает весь трафик точки входа");
    case "private": return T("адрес локальной сети — всегда напрямую");
    case "excluded": return T("устройство в исключениях (Настройки) — всегда напрямую");
    case "gateway": return T("адрес самого роутера — через туннель не ходит");
    case "final": return T("ни одна секция не подошла — всё остальное идёт напрямую");
    default: return T("правило конфигурации");
  }
}
function routeVerdict(r) {
  const v = r.verdict, D = S.dbg;
  const where = v.action === "reject" ? h("span", { class: "chip red" }, T("Блокируется"))
    : v.outbound === "direct" || !v.outbound ? h("span", { class: "chip" }, T("Напрямую"))
      : h("span", { class: "chip blue" }, T("Через сервер"));
  const head = h("p", { class: "dbg-verdict", tabindex: "-1", "data-focus-key": "dbg-verdict" },
    h("b", {}, r.host), " → ", v.section ? h("b", {}, v.section) : null, v.section ? " · " : null, where,
    v.server ? [" ", h("span", { class: "muted" }, T("сейчас: ")), h("b", {}, tagLabel(v.server))] : null);
  const facts = [];
  facts.push(h("li", {}, T("Почему: "), routeReason(v), "."));
  if (r.ips && r.ips.length && r.domain) facts.push(h("li", { class: "muted" }, T("Адрес по DNS роутера: ") + r.ips.join(", ") + T(" · порт ") + r.port));
  if (r.domain && !(r.ips || []).length) facts.push(h("li", { class: "muted" }, T("Роутер не нашёл адрес сайта: проверены только правила по имени.")));
  if ((r.device_sections || []).length) facts.push(h("li", {}, T("Только для отдельных устройств: ") + r.device_sections.map((n) => "«" + n + "»").join(", ") + T(". Укажите устройство, чтобы учесть их.")));
  if ((r.unchecked || []).length) facts.push(h("li", { class: "warn-text" }, T("Не проверены списки: ") + r.unchecked.join(", ") + T(" — на роутере нет файла ядра, чтобы их прочитать.")));
  if (!r.applied) facts.push(h("li", { class: "muted" }, T("Конфигурация ещё не применялась: показано по сохранённой.")));
  const chk = (outbound, label) => {
    const c = D.check[outbound];
    const res = !c ? null : c.busy ? h("span", { class: "muted" }, T("Проверяю…"))
      : c.error ? h("span", { class: "err-text" }, c.error)
        : c.ok ? h("span", { class: "ok-text" }, T("ответил за ") + c.delay + T(" мс"))
          : h("span", { class: "err-text" }, T("не ответил за 5 с"));
    return h("span", { class: "dbg-check" }, h("button", { class: "btn", type: "button", disabled: c && c.busy, "data-focus-key": "dbg-chk:" + outbound, onclick: () => runCheck(outbound) }, label), res);
  };
  const acts = h("div", { class: "toolbar wrap" },
    v.action === "route" && v.outbound && v.outbound !== "direct" ? chk(v.outbound, T("Открыть сайт через секцию")) : null,
    chk("direct", T("Открыть сайт напрямую")),
    v.section ? h("button", { class: "btn link-btn", type: "button", onclick: () => go("sections/" + encodeURIComponent(v.section)) }, T("Секция ") + "«" + v.section + "»") : null);
  return h("div", { class: "dbg-result", "aria-live": "polite" }, head, h("ul", { class: "dbg-facts" }, facts), acts,
    h("p", { class: "hint muted" }, T("«Открыть сайт» — запрос через ядро, как его сделало бы устройство; показывает, отвечает ли сайт этим путём.")));
}
function routeCard() {
  const D = S.dbg;
  const entries = S.cfg.entries || [];
  const devs = typeof deviceList === "function" && S.clients && !S.clients.error ? deviceList() : [];
  const inp = (key, k, attrs) => h("input", Object.assign({ value: D[k], "data-focus-key": key, oninput: (e) => { D[k] = e.target.value; } }, attrs));
  const form = h("form", { class: "dbg-form", onsubmit: (e) => { e.preventDefault(); runRoute(); } },
    field(T("Сайт или IP-адрес"), inp("dbg-host", "host", { type: "text", placeholder: "youtube.com", autocomplete: "off", spellcheck: "false", autocapitalize: "off", inputmode: "url" })),
    field(T("Устройство"), inp("dbg-dev", "device", { type: "text", placeholder: T("любое"), list: "dbg-devs", autocomplete: "off", inputmode: "decimal" })),
    field(T("Порт"), inp("dbg-port", "port", { type: "text", placeholder: "443", inputmode: "numeric", class: "dbg-port" })),
    entries.length > 1 ? field(T("Точка входа"), select(D.entry || entries[0].id, entries.map((e) => ({ v: e.id, t: e.name || e.id })), { onchange: (e) => { D.entry = e.target.value; } })) : null,
    h("div", { class: "dbg-go" }, h("button", { class: "btn primary", type: "submit", disabled: D.routeBusy, "data-focus-key": "dbg-route-go" }, D.routeBusy ? T("Проверяю…") : T("Проверить"))),
    h("datalist", { id: "dbg-devs" }, devs.map((d) => h("option", { value: d.ip }, d.name && d.name !== d.ip ? d.name : null))));
  const r = D.route;
  const out = !r ? null : r.error ? h("p", { class: "err-text", role: "alert" }, r.error) : routeVerdict(r);
  return card(T("Куда пойдёт сайт?"), T("Какая секция заберёт соединение и почему — по применённой конфигурации, правило за правилом."), null,
    h("div", { class: "card-body" }, form, out));
}

function cmdOutput(o) {
  if (!o) return null;
  if (o.error) return h("p", { class: "err-text", role: "alert", tabindex: "-1", "data-focus-key": "dbg-out" }, o.error);
  let summary = "";
  if (o.tool === "ping") {
    const s = o.summary;
    summary = !s ? (o.ok ? T("ответил") : T("не ответил"))
      : s.received ? T("ответил ") + s.received + T(" из ") + s.sent + (s.avg_ms != null ? T(", в среднем ") + Math.round(s.avg_ms) + T(" мс") : "")
        : T("не ответил ни на один из ") + s.sent;
  } else if (o.tool === "traceroute") {
    summary = o.hops ? plural(o.hops, "узел", "узла", "узлов") + T(" до цели") + (o.ok ? "" : T(" · цель не ответила")) : T("маршрут не построен");
  } else if (o.tool === "port") {
    summary = o.ok ? T("порт ") + o.port + T(" открыт: ") + (o.address || "") + T(", соединение за ") + o.ms + T(" мс")
      : T("порт ") + o.port + T(" не ответил") + (o.address ? " (" + o.address + ")" : "") + ": " + o.error;
  }
  const good = o.tool === "dns" ? (o.rows || []).some((r) => r.addresses.length) : o.ok || (o.summary && o.summary.received);
  const head = o.tool === "dns" ? null : h("p", { class: "dbg-sum", tabindex: "-1", "data-focus-key": "dbg-out" },
    h("span", { class: "chip " + (good ? "green" : "red") }, good ? T("Есть ответ") : T("Нет ответа")), " ", summary);
  if (o.tool === "dns") {
    const rows = (o.rows || []).map((r) => h("tr", {}, h("th", { scope: "row" }, T(DNS_VIA[r.via] || r.via)),
      r.addresses.length ? h("td", { class: "mono" }, r.addresses.join(", ")) : h("td", {}, h("span", { class: "err-text" }, r.error || "—")),
      h("td", { class: "num" }, r.ms != null ? r.ms + T(" мс") : "—")));
    const fake = (o.rows || []).some((r) => r.via === "singbox" && r.addresses.some((a) => /^198\.(18|19)\./.test(a)));
    return h("div", { tabindex: "-1", "data-focus-key": "dbg-out" },
      h("div", { class: "table-wrap" }, h("table", { class: "dbg-dns" }, h("thead", {}, h("tr", {}, h("th", {}, T("Через")), h("th", {}, T("Адреса")), h("th", { class: "num" }, T("Время")))), h("tbody", {}, rows))),
      fake ? h("p", { class: "hint muted" }, T("198.18.x.x — адреса FakeIP: так sing-box отвечает на имена секций с сервером, это нормально.")) : null);
  }
  return [head, o.output ? h("pre", { class: "dbg-out" }, o.output) : null];
}
function cmdCard() {
  const D = S.dbg;
  const have = D.tools || {};
  const seg = h("div", { class: "seg small", role: "group", "aria-label": T("Команда") }, DBG_TOOLS.map(([k, label]) =>
    h("button", { type: "button", "aria-pressed": String(D.tool === k), "data-focus-key": "dbg-tool:" + k,
      title: have[k] === false ? T("На роутере нет этой команды") : null, disabled: have[k] === false,
      onclick: () => { D.tool = k; render(); focusKey("dbg-tool:" + k); } }, T(label))));
  const form = h("form", { class: "dbg-form", onsubmit: (e) => { e.preventDefault(); runCmd(); } },
    field(T("Сайт или IP-адрес"), h("input", { type: "text", value: D.cmdHost, placeholder: "1.1.1.1", autocomplete: "off", spellcheck: "false", autocapitalize: "off", inputmode: "url",
      "data-focus-key": "dbg-cmd-host", oninput: (e) => { D.cmdHost = e.target.value; } })),
    D.tool === "port" ? field(T("Порт"), h("input", { type: "text", value: D.cmdPort, inputmode: "numeric", class: "dbg-port", oninput: (e) => { D.cmdPort = e.target.value; } })) : null,
    h("div", { class: "dbg-go" }, h("button", { class: "btn primary", type: "submit", disabled: D.cmdBusy, "data-focus-key": "dbg-cmd-go" },
      D.cmdBusy ? (D.tool === "traceroute" ? T("Строю маршрут… до минуты") : T("Выполняется…")) : T("Выполнить"))));
  const about = { ping: T("Отвечает ли адрес роутеру и с какой задержкой."), traceroute: T("Через какие узлы идёт трафик самого роутера и где он теряется."),
    dns: T("Какие адреса возвращают разные DNS: резолвер роутера, DNS sing-box и 1.1.1.1 — расхождение подскажет подмену или блокировку."),
    port: T("Открывается ли TCP-соединение с роутера на этот порт.") }[D.tool];
  return card(T("Сетевые команды"), T("Выполняются на самом роутере, мимо секций: показывают его собственный выход в интернет."), null,
    h("div", { class: "card-body" }, seg, h("p", { class: "hint muted" }, about), form,
      h("div", { class: "dbg-cmd-out", "aria-live": "polite" }, cmdOutput(D.out && D.out.tool === D.tool ? D.out : null))));
}
VIEWS.debug = () => {
  if (!S.dbg.tools) { S.dbg.tools = {}; api("debug").then((d) => { S.dbg.tools = d.tools || {}; if (S.page === "debug") render(); }).catch(() => {}); }
  return [routeCard(), cmdCard(),
    h("p", { class: "muted fine" }, T("Ошибки соединений по устройствам — на странице"), " ", h("button", { class: "btn link-btn", type: "button", onclick: () => go("monitor/conns?state=error") }, T("Трафик")),
      T(", записи служб — в "), h("button", { class: "btn link-btn", type: "button", onclick: () => go("logs") }, T("Логах")), ".")];
};
// From a connection or a device elsewhere in the panel: open «Куда пойдёт сайт?» with it filled in.
function debugHost(host, device) {
  Object.assign(S.dbg, { host: host || "", device: device || "", route: null, check: {} });
  go("debug");
  if (host) runRoute();
}
