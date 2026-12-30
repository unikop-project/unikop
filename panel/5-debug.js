// ------------------------------------------------------------------ debug: where a site goes, network commands
// «Куда пойдёт сайт?» reads the applied configuration rule by rule, as the core would, and draws the path
// over the same numbered sections as «Как идёт трафик»; the commands run on the router itself, outside the
// sections (its own way out), one at a time.
Object.assign(ICONS, { debug: "M2.5 3h11v10h-11zM5 6.5l2 1.5-2 1.5M8.5 10h2.5" });
NAV_ICON.debug = "debug";
if (!S.dbg) S.dbg = { host: "", device: "", port: "", entry: "", route: null, routeBusy: false, check: {}, err: {}, rkn: null,
  cmdHost: "", tool: "ping", cmdPort: "443", out: null, cmdBusy: false, tools: null, more: false };
Object.assign(HELP, { debug: ['панель', "panel"], netcmd: ['панель', "panel"] });
Object.assign(HELP_TEXT, {
  debug: "Панель собирает конфигурацию заново из применённой и проходит её правило за правилом, как ядро: первая подходящая секция забирает соединение. Устройство нужно для секций «Только для устройств» и исключений — и только при включённом «Сохранять IP устройств». Точка входа — VPN Client в UniFi, через который приходит устройство.",
  netcmd: "Команды выполняются на самом роутере и идут мимо секций: так видно, открывается ли адрес напрямую. Пинг (ping) — отвечает ли адрес; маршрут (traceroute) — где он теряется; DNS — что отвечают разные резолверы (расхождение подскажет подмену); порт — открывается ли TCP-соединение.",
});

const DBG_TOOLS = [["ping", "Пинг"], ["traceroute", "Маршрут"], ["dns", "DNS"], ["port", "Порт"]];
const DNS_VIA = { system: "Резолвер роутера", singbox: "DNS sing-box (для устройств)", "1.1.1.1": "1.1.1.1 напрямую" };
const ITEM_WORD = { domain: "домен", domain_suffix: "домен и поддомены", domain_keyword: "слово в адресе", domain_regex: "шаблон", ip_cidr: "адреса" };

async function dbgRun(path, body) {
  return api("debug/" + path, { method: "POST", body });
}
// Errors of the form show under their field, as in the editors; the result keeps its place.
function dbgCheckPort(v) {
  const s = String(v || "").trim();
  if (!s) return null;
  const n = Number(s);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? null : T("Порт — число от 1 до 65535");
}
// A server answer about the address itself belongs under the field, like the panel's own check.
const hostRefused = (msg) => /домен или IP|не домен и не IP|domain or an IP/i.test(msg) ? msg.charAt(0).toUpperCase() + msg.slice(1) : null;
async function runRoute() {
  const D = S.dbg;
  if (D.routeBusy) return;
  D.err = {};
  if (!D.host.trim()) D.err.host = T("Укажите сайт или IP-адрес");
  const pe = dbgCheckPort(D.port);
  if (pe) { D.err.port = pe; D.more = true; }
  if (D.err.host || D.err.port) { render(); focusKey(D.err.host ? "dbg-host" : "dbg-port"); return; }
  D.routeBusy = true; D.check = {}; D.rkn = null; render();
  try {
    D.route = await dbgRun("route", { host: D.host.trim(), device: D.device.trim() || null, port: D.port.trim() || null, entry: D.entry || null });
    if (!D.cmdTouched) D.cmdHost = D.route.host;  // follows every check until the reader types there
  } catch (e) {
    const bad = hostRefused(plainError(e.message).text);
    if (bad) { D.route = null; D.err.host = bad; D.routeBusy = false; render(); focusKey("dbg-host"); return; }
    D.route = { error: plainError(e.message).text };
  }
  D.routeBusy = false; render(); focusKey("dbg-verdict");
}
async function runCheck(outbound) {
  const D = S.dbg;
  if (D.check[outbound] && D.check[outbound].busy) return;
  D.check[outbound] = { busy: true }; render();
  try { D.check[outbound] = await dbgRun("http", { host: D.route.host, outbound }); }
  catch (e) { D.check[outbound] = { error: plainError(e.message).text }; }
  render();
  const c = D.check[outbound];
  announce((outbound === "direct" ? T("Напрямую: ") : T("Через секцию: ")) + (c.error || (c.ok ? T("ответил за ") + c.delay + T(" мс") : T("не ответил за 5 с"))));
}
// cheburcheck.ru: only on the button, the address leaves the router (see cheburcheck.py).
async function runRkn() {
  const D = S.dbg;
  if (!D.route || (D.rkn && D.rkn.busy)) return;
  const b = document.querySelector('[data-focus-key="dbg-rkn"]');
  D.rkn = { busy: true };
  if (b) hold(b, T("Проверяю…")); else render();
  announce(T("Проверяю по спискам блокировок…"));
  const host = D.route.host;
  let res;
  try { res = await dbgRun("cheburcheck", { host }); }
  catch (e) { res = { error: plainError(e.message).text }; }
  // a new route was asked meanwhile: this answer is about another site and is dropped
  if (!S.dbg.route || S.dbg.route.host !== host) return;
  S.dbg.rkn = Object.assign({ target: host }, res, { for: host });
  // the focus moves to the answer only from the button (or nowhere): typing elsewhere is not cut off
  const a = document.activeElement, fromButton = !a || a === document.body || (a.dataset && a.dataset.focusKey === "dbg-rkn");
  render();
  if (fromButton) focusKey("dbg-rkn-out");
  else announce(S.dbg.rkn.error || (S.dbg.rkn.blocked ? T("Есть в списках блокировок") : T("В списках блокировок не найден")));
}
// The answer read against this route: a blocked site that the sections send straight out will not open.
function rknResult(r, v) {
  const R = S.dbg.rkn;
  if (!R || R.busy || (R.for && R.for !== r.host)) return null;
  const box = (cls, ...kids) => h("div", { class: "dbg-rkn-out " + cls, tabindex: "-1", "data-focus-key": "dbg-rkn-out" }, ...kids);
  // the service's own pace is not a failure: said in a neutral tone
  if (R.error) return box("", h("span", { class: /несколько запросов|частоту запросов|few requests|request rate/.test(R.error) ? "muted" : "fail-text" }, R.error));
  const when = h("span", { class: "muted" }, " · " + (R.cached ? T("проверено в ") + fmtStamp(R.checked_at) : T("только что")));
  if (!R.blocked) return box("", h("div", {}, h("span", { class: "ok-text" }, icon("check"), " ", T("В списках блокировок не найден")), when),
    h("div", { class: "muted" }, T("Списки показывают не всё: если напрямую сайт всё же не открывается, его могут резать без записи в реестре (ТСПУ).")));
  const why = [];
  if (R.rkn_domain) why.push(T("в реестре Роскомнадзора: ") + R.rkn_domain);
  if (R.blocked_subnets.length) why.push(T("адреса сайта в заблокированных подсетях: ") + R.blocked_subnets.slice(0, 3).join(", ") + (R.blocked_subnets.length > 3 ? T(" и ещё ") + (R.blocked_subnets.length - 3) : ""));
  if (R.cdn.length) why.push(T("на CDN под ограничениями: ") + R.cdn.join(", "));
  if (!why.length) why.push(T("отмечен в списках, без подробностей"));
  const direct = v.action !== "reject" && (v.outbound === "direct" || !v.outbound);
  const verdict = v.action === "reject" ? null
    : direct ? h("div", { class: "dbg-warn" }, T("А секции отправляют его напрямую — скорее всего, не откроется. "),
      h("button", { class: "btn small", type: "button", "data-focus-key": "dbg-rkn-via", onclick: () => routeViaDrawer([r.domain || r.host]) }, T("Через сервер…")))
      : h("div", { class: "ok-text" }, icon("check"), " ", T("Идёт через сервер — так и нужно."));
  return box("", h("div", {}, h("b", {}, T("Есть в списках блокировок")), when),
    h("ul", { class: "dbg-facts" }, why.map((x) => h("li", {}, x))),
    R.whitelist ? h("div", { class: "muted" }, T("Адрес в списке исключений для CDN: обычно открывается и напрямую.")) : null,
    verdict);
}
// Home-network names and addresses are on no block list and are not sent out (cheburcheck.py refuses them too)
const internalHost = (x) => x === "localhost" || /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(x)
  || /^(::1$|f[cd]|fe[89ab])/i.test(x) || (!x.includes(".") && !x.includes(":")) || /\.(local|lan|home|internal|localdomain|home\.arpa)$/i.test(x);
function rknBlock(r, v) {
  if (internalHost(r.host || "")) return null;
  const R = S.dbg.rkn, busy = !!(R && R.busy);
  return h("div", { class: "dbg-rkn" },
    h("div", { class: "trail-h" }, T("Блокировки в России")),
    h("div", { class: "toolbar wrap" },
      h("button", { class: "btn", type: "button", "data-focus-key": "dbg-rkn", "aria-disabled": busy ? "true" : null, "aria-busy": busy ? "true" : null, onclick: runRkn },
        busy ? T("Проверяю…") : T("Проверить по спискам блокировок"))),
    R ? null : h("p", { class: "hint muted" }, T("Адрес уйдёт на "), h("a", { href: "https://cheburcheck.ru/", target: "_blank", rel: "noopener noreferrer" }, "cheburcheck.ru"),
      T(": сервис сверяет его с реестром Роскомнадзора и списками заблокированных CDN и хранит запросы вместе с IP роутера.")),
    rknResult(r, v));
}
async function runCmd() {
  const D = S.dbg;
  if (D.cmdBusy) return;
  D.err = {};
  if (!D.cmdHost.trim()) D.err.cmdHost = T("Укажите сайт или IP-адрес");
  if (D.tool === "port") { const pe = dbgCheckPort(D.cmdPort) || (String(D.cmdPort).trim() ? null : T("Порт — число от 1 до 65535")); if (pe) D.err.cmdPort = pe; }
  if (D.err.cmdHost || D.err.cmdPort) { render(); focusKey(D.err.cmdHost ? "dbg-cmd-host" : "dbg-cmd-port"); return; }
  D.cmdBusy = true; D.out = null; render();
  const tool = D.tool;
  try { D.out = Object.assign({ tool }, await dbgRun(tool, { host: D.cmdHost.trim(), port: D.cmdPort })); }
  catch (e) {
    const bad = hostRefused(plainError(e.message).text);
    if (bad) { D.err.cmdHost = bad; D.cmdBusy = false; render(); focusKey("dbg-cmd-host"); return; }
    D.out = { tool, error: plainError(e.message).text };
  }
  D.cmdBusy = false; render(); focusKey("dbg-out");
}
// An input with its error below it, tied by aria-describedby (the editors' pattern).
function dbgInput(label, key, prop, attrs, hint) {
  const D = S.dbg, err = D.err[prop];
  const input = h("input", Object.assign({ value: D[prop], "data-focus-key": key, "aria-invalid": err ? "true" : null,
    "aria-describedby": err ? key + "-err" : null,
    oninput: (e) => { D[prop] = e.target.value; if (prop === "cmdHost") D.cmdTouched = !!e.target.value.trim(); if (D.err[prop]) { delete D.err[prop]; e.target.removeAttribute("aria-invalid"); const m = document.getElementById(key + "-err"); if (m) m.remove(); } } }, attrs));
  const f = field(label, input, hint);
  if (err) f.appendChild(h("div", { class: "field-error", id: key + "-err" }, err));
  return f;
}

// What the verdict means, in the owner's words.
function routeReason(v) {
  const sec = v.section ? q(v.section) : "";
  switch (v.kind) {
    case "lists": return T("сайт в списке ") + q(v.list) + T(" секции ") + sec;
    case "dest": return v.item ? T("свой адрес секции ") + sec + ": " + T(ITEM_WORD[v.item.field] || v.item.field) + " " + v.item.value : T("свой адрес секции ") + sec;
    case "ports": return T("порт подходит под секцию ") + sec;
    case "devices": return T("секция ") + sec + T(" забирает весь трафик этого устройства");
    case "all_traffic": return T("секция ") + sec + T(" забирает весь трафик точки входа");
    case "private": return T("адрес локальной сети — всегда напрямую");
    case "own": return T("это устройство само ходит через туннель, поэтому ядро отвечает за него и не подключает к нему");
    case "excluded": return T("устройство в исключениях (Настройки) — всегда напрямую");
    case "gateway": return T("адрес самого роутера — через туннель не ходит");
    case "final": return T("ни одна секция не подошла — всё остальное идёт напрямую");
    default: return T("правило конфигурации");
  }
}
// The path over the sections, drawn like «Как идёт трафик»: what each one said to this connection.
const TRAIL_WORD = { hit: "забирает", miss: "не подошла", device: "только для устройств", after: "не дошло", off: "выключена", paused: "сейчас выключена по расписанию" };
function routeTrail(r) {
  const v = r.verdict, special = !v.section && v.kind !== "final";
  const rows = (r.trail || []).map((t, i) => {
    const color = t.state === "off" || t.state === "paused" || i >= CAT_SLOTS ? null : "--sec:" + catInfo(t.section).color;
    const word = t.state === "device" && r.device_ignored ? T("по устройствам — не срабатывает") : T(TRAIL_WORD[t.state] || t.state);
    return h("li", { class: "trail-" + t.state },
      h("span", { class: "flow-n", style: color }, i + 1),
      h("span", { class: "flow-name" }, t.section),
      h("span", { class: "trail-word" }, t.state === "hit" ? [icon("check"), " ", word] : word));
  });
  if (special) rows.unshift(h("li", { class: "trail-hit" }, h("span", { class: "flow-n" }, "·"), h("span", { class: "flow-name" }, T("До секций")), h("span", { class: "trail-word" }, routeReason(v))));
  rows.push(h("li", { class: v.kind === "final" ? "trail-hit" : "trail-after" }, h("span", { class: "flow-n" }, "·"),
    h("span", { class: "flow-name" }, T("Всё остальное → Напрямую")), h("span", { class: "trail-word" }, v.kind === "final" ? [icon("check"), " ", T("забирает")] : T("не дошло"))));
  return h("div", { class: "trail-wrap" }, h("div", { class: "trail-h" }, T("Как проверялось — сверху вниз")), h("ol", { class: "flow dbg-trail" }, rows));
}
function routeVerdict(r) {
  const v = r.verdict, D = S.dbg;
  const server = v.server ? tagLabel(v.server) : null;
  const where = v.action === "reject" ? h("span", { class: "chip red" }, T("Блокируется"))
    : v.outbound === "direct" || !v.outbound ? h("span", { class: "chip" }, T("Напрямую"))
      : h("span", { class: "chip blue" }, server ? T("Через сервер ") + server : T("Через сервер"));
  const head = h("p", { class: "dbg-verdict", tabindex: "-1", "data-focus-key": "dbg-verdict" },
    h("b", {}, r.shown || r.host), " → ", v.section ? [swatch(v.section), h("b", {}, v.section), " · "] : null, where);
  const facts = [];
  facts.push(h("li", {}, T("Почему: "), routeReason(v), "."));
  if (r.ips && r.ips.length && r.domain) facts.push(h("li", { class: "muted" }, (r.ips_via === "singbox" ? T("Адрес по DNS sing-box: ") : T("Адрес по DNS роутера: ")) + r.ips.join(", ") + T(" · порт ") + r.port));
  // 0.8.1: with FakeIP the core knows the site by its name alone
  if (r.fakeip) facts.push(h("li", { class: "muted" }, T("Устройство получает адрес FakeIP (198.18.x.x), поэтому сайт определяется по имени, а правила по IP-адресам его не видят.") +
    (r.fakeip_device ? T(" Показано для устройства из «Только для устройств» в настройках DNS: ") + r.fakeip_device + "." : "")));
  else if (r.domain && !(r.ips || []).length) facts.push(h("li", { class: "muted" }, T("Роутер не нашёл адрес сайта: проверены только правила по имени.")));
  if (r.device_ignored) facts.push(h("li", { class: "dbg-warn" }, T("Устройство не учтено: выключено «Сохранять IP устройств», и служба видит у всех устройств один адрес туннеля — секции по устройствам и исключения сейчас не срабатывают. "),
    h("button", { class: "btn small", type: "button", onclick: () => srcipRun(() => runRoute()) }, T("Проверить и включить"))));
  else if ((r.device_sections || []).length && !ST().preserve_source_ip) facts.push(h("li", { class: "dbg-warn" },
    T("Секции по устройствам сейчас не срабатывают: ") + r.device_sections.map(q).join(", ") + T(" — выключено «Сохранять IP устройств»."), " ",
    h("button", { class: "btn small", type: "button", onclick: () => srcipRun(() => runRoute()) }, T("Проверить и включить"))));
  else if ((r.device_sections || []).length) facts.push(h("li", {}, T("Только для отдельных устройств: ") + r.device_sections.map(q).join(", ") + T(". Укажите устройство, чтобы учесть их.")));
  if ((r.unchecked || []).length) facts.push(h("li", { class: "dbg-warn" }, T("Не проверены списки: ") + r.unchecked.join(", ") + T(" — на роутере нет файла ядра, чтобы их прочитать.")));
  if (v.kind === "own") facts.push(h("li", { class: "dbg-warn" }, T("В домашней сети устройство доступно как обычно. Если к нему нужно подключаться через туннель: выключите «Сохранять IP устройств» и примените, откройте устройство через туннель и, не закрывая его, включите настройку и примените снова.")));
  if (!r.applied) facts.push(h("li", { class: "muted" }, T("Конфигурация ещё не применялась: показано по сохранённой.")));
  const chk = (outbound, label) => {
    const c = D.check[outbound], busy = !!(c && c.busy);
    const res = !c ? null : busy ? h("span", { class: "muted" }, T("Проверяю…"))
      : c.error ? h("span", { class: "fail-text" }, c.error)
        : c.ok ? h("span", { class: "ok-text" }, icon("check"), " ", T("ответил за ") + c.delay + T(" мс"))
          : h("span", { class: "fail-text" }, T("не ответил за 5 с"));
    // aria-disabled, not disabled: the pressed button keeps the focus while the check runs
    return h("span", { class: "dbg-check" }, h("button", { class: "btn", type: "button", "aria-disabled": busy ? "true" : null, "aria-busy": busy ? "true" : null,
      title: T("Запрос через ядро, как его сделало бы устройство: отвечает ли сайт этим путём"),
      "data-focus-key": "dbg-chk:" + outbound, onclick: () => runCheck(outbound) }, label), res);
  };
  const acts = h("div", { class: "toolbar wrap" },
    v.action === "route" && v.outbound && v.outbound !== "direct" ? chk(v.outbound, T("Проверить через секцию")) : null,
    chk("direct", T("Проверить напрямую")),
    v.section ? h("button", { class: "btn link-btn", type: "button", onclick: () => go("sections/" + encodeURIComponent(v.section)) }, T("Секция ") + q(v.section)) : null);
  // The block-list answer, once there, stands beside the verdict too
  const R = D.rkn, listed = R && !R.busy && !R.error && R.blocked && (!R.for || R.for === r.host);
  // (its «Через сервер…» lives in the block-list box below, once is enough)
  if (listed) head.append(" ", h("span", { class: "chip warn" }, T("в списках блокировок")));
  return h("div", { class: "dbg-result" }, head, h("ul", { class: "dbg-facts" }, facts), routeTrail(r), acts, rknBlock(r, v));
}
function routeCard() {
  const D = S.dbg;
  const entries = S.cfg.entries || [];
  const devs = typeof deviceList === "function" && S.clients && !S.clients.error ? deviceList() : [];
  const more = D.more || !!(D.device || D.port || D.err.port);
  const extra = h("div", { class: "dbg-more-fields" },
    dbgInput(T("Устройство"), "dbg-dev", "device", { type: "text", placeholder: T("любое"), list: "dbg-devs", autocomplete: "off", inputmode: "url", spellcheck: "false", autocapitalize: "off" },
      ST().preserve_source_ip ? null : T("Учитывается только с «Сохранять IP устройств».")),
    dbgInput(T("Порт"), "dbg-port", "port", { type: "text", placeholder: "443", inputmode: "numeric", class: "dbg-port" }),
    entries.length > 1 ? field(T("Точка входа"), select(D.entry || entries[0].id, entries.map((e) => ({ v: e.id, t: e.name || e.id })), { onchange: (e) => { D.entry = e.target.value; } }), T("VPN Client в UniFi, через который приходит устройство")) : null);
  const form = h("form", { class: "dbg-form", novalidate: true, onsubmit: (e) => { e.preventDefault(); runRoute(); } },
    dbgInput(T("Сайт или IP-адрес"), "dbg-host", "host", { type: "text", placeholder: T("например, youtube.com"), autocomplete: "off", spellcheck: "false", autocapitalize: "off", inputmode: "url" }),
    h("div", { class: "dbg-go" }, h("button", { class: "btn primary", type: "submit", "aria-disabled": D.routeBusy ? "true" : null, "data-focus-key": "dbg-route-go" }, D.routeBusy ? T("Проверяю…") : T("Проверить"))),
    h("details", { class: "dbg-more", open: more ? "" : null, ontoggle: (e) => { D.more = e.target.open; } },
      h("summary", {}, T("Уточнить: устройство, порт") + (entries.length > 1 ? T(", точка входа") : "")), extra),
    h("datalist", { id: "dbg-devs" }, devs.map((d) => h("option", { value: d.ip }, d.name && d.name !== d.ip ? d.name : null))));
  const r = D.route;
  const out = !r ? null : r.error ? h("p", { class: "fail-text dbg-result", role: "alert", tabindex: "-1", "data-focus-key": "dbg-verdict" }, r.error) : routeVerdict(r);
  return card(T("Куда пойдёт сайт?"), T("Какая секция заберёт соединение и почему — по применённой конфигурации, правило за правилом."), null,
    h("div", { class: "card-body" }, form, out), { help: helpLink("debug", T("Куда пойдёт сайт?")) });
}

// DNS answers side by side, read for the owner: the same, different, a stub, or no answer.
const STUB = /^(0\.0\.0\.0|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1?$)/;
function dnsVerdict(o) {
  const by = Object.fromEntries((o.rows || []).map((r) => [r.via, r]));
  const sys = by.system || { addresses: [] }, cf = by["1.1.1.1"] || { addresses: [] };
  const stub = sys.addresses.find((a) => STUB.test(a));
  if (stub) return ["red", T("Резолвер роутера вернул заглушку ") + stub + T(" — имя подменяют или блокируют. Отправьте сайт через секцию с сервером.")];
  if (!sys.addresses.length && !cf.addresses.length) return ["red", T("Имя не находит ни один DNS — проверьте написание.")];
  if (!sys.addresses.length) return ["red", T("Резолвер роутера не ответил, а 1.1.1.1 ответил — проблема в DNS роутера или провайдера.")];
  if (!cf.addresses.length) return ["warn", T("1.1.1.1 не отвечает с роутера — провайдер может закрывать сторонние DNS. Резолвер роутера работает.")];
  if (sys.addresses.some((a) => cf.addresses.includes(a))) return ["green", T("Адреса совпадают: подмены DNS нет.")];
  return ["warn", T("Адреса разные. У крупных сайтов (CDN) так бывает; если сайт при этом не открывается напрямую, вероятна подмена DNS провайдером.")];
}
function cmdSummary(o) {
  if (o.tool === "ping") {
    const s = o.summary;
    return !s ? (o.ok ? T("ответил") : T("не ответил"))
      : s.received ? T("ответил ") + s.received + T(" из ") + s.sent + (s.avg_ms != null ? T(", в среднем ") + Math.round(s.avg_ms) + T(" мс") : "")
        : T("не ответил ни на один из ") + s.sent;
  }
  if (o.tool === "traceroute") return !o.hops ? T("маршрут не построен") : o.ok ? plural(o.hops, "узел", "узла", "узлов") + T(" до цели") : T("последним ответил узел ") + o.hops;
  if (o.tool === "port") return o.ok ? T("порт ") + o.port + T(" открыт: ") + (o.address || "") + T(", соединение за ") + o.ms + T(" мс")
    : T("порт ") + o.port + T(" не ответил") + (o.address ? " (" + o.address + ")" : "") + ": " + o.error;
  return "";
}
function cmdOutput(o) {
  if (!o) return null;
  if (o.error) return h("p", { class: "fail-text", role: "alert", tabindex: "-1", "data-focus-key": "dbg-out" }, o.error);
  const raw = o.output ? h("details", { class: "dbg-raw" }, h("summary", {}, T("Вывод команды")), h("pre", { class: "dbg-out", tabindex: "0" }, o.output)) : null;
  if (o.tool === "dns") {
    const [tone, text] = dnsVerdict(o);
    const rows = (o.rows || []).map((r) => h("tr", {}, h("th", { scope: "row" }, T(DNS_VIA[r.via] || r.via)),
      r.addresses.length ? h("td", { class: "mono" }, r.addresses.join(", ")) : h("td", {}, h("span", { class: "fail-text" }, r.error || "—")),
      h("td", { class: "num" }, r.ms != null ? r.ms + T(" мс") : "—")));
    const fake = (o.rows || []).some((r) => r.via === "singbox" && r.addresses.some((a) => /^198\.(18|19)\./.test(a)));
    return h("div", {},
      h("p", { class: "dbg-sum", tabindex: "-1", "data-focus-key": "dbg-out" }, h("span", { class: "chip " + tone }, tone === "green" ? T("Совпадают") : tone === "red" ? T("Проблема") : T("Обратите внимание")), " ", text),
      h("div", { class: "table-wrap" }, h("table", { class: "dbg-dns" }, h("thead", {}, h("tr", {}, h("th", {}, T("Через")), h("th", {}, T("Адреса")), h("th", { class: "num" }, T("Время")))), h("tbody", {}, rows))),
      o.dns_mode && o.dns_mode !== "singbox" ? h("p", { class: "hint muted" }, T("DNS sing-box не проверялся: устройства спрашивают DNS UniFi (Настройки → Маршрутизация → DNS)."), " ",
        h("button", { class: "btn link-btn", type: "button", onclick: () => go("settings") }, T("Настройки"))) : null,
      fake ? h("p", { class: "hint muted" }, T("198.18.x.x — адреса FakeIP: так sing-box отвечает на имена секций с сервером, это нормально.")) : null);
  }
  const good = o.ok || (o.summary && o.summary.received);
  const head = h("p", { class: "dbg-sum", tabindex: "-1", "data-focus-key": "dbg-out" },
    h("span", { class: "chip " + (good ? "green" : "red") }, good ? T("Есть ответ") : o.tool === "traceroute" && o.hops ? T("Цель не ответила") : T("Нет ответа")), " ", cmdSummary(o));
  if (o.tool === "traceroute" && (o.rows || []).length) {
    const silent = o.rows.some((x) => !x.addr);
    return [head,
      h("div", { class: "table-wrap" }, h("table", { class: "dbg-hops" }, h("thead", {}, h("tr", {}, h("th", { class: "num" }, "№"), h("th", {}, T("Узел")), h("th", { class: "num" }, T("Задержка")))),
        h("tbody", {}, o.rows.map((x) => h("tr", {}, h("td", { class: "num" }, x.n), x.addr ? h("td", { class: "mono" }, x.addr) : h("td", { class: "muted" }, T("не отвечает на проверку")),
          h("td", { class: "num" }, x.ms != null ? Math.round(x.ms * 10) / 10 + T(" мс") : "—")))))),
      silent ? h("p", { class: "hint muted" }, T("Узел, который не отвечает на проверку, — обычно норма, если дальше ответы есть. Если после какого-то узла ответов нет совсем, маршрут теряется там.")) : null,
      o.ok ? null : h("p", { class: "hint muted" }, T("Многие сайты не отвечают на такую проверку, хотя открываются: проверьте ещё «Порт».")),
      raw];
  }
  return [head, raw];
}
function cmdCard() {
  const D = S.dbg;
  const have = D.tools || {};
  const seg = h("div", { class: "seg small", role: "group", "aria-label": T("Команда") }, DBG_TOOLS.map(([k, label]) =>
    h("button", { type: "button", "aria-pressed": String(D.tool === k), "data-focus-key": "dbg-tool:" + k,
      title: have[k] === false ? T("На роутере нет этой команды") : null, disabled: have[k] === false,
      onclick: () => { D.tool = k; delete D.err.cmdPort; render(); focusKey("dbg-tool:" + k); } }, T(label))));
  const form = h("form", { class: "dbg-form", novalidate: true, onsubmit: (e) => { e.preventDefault(); runCmd(); } },
    dbgInput(T("Сайт или IP-адрес"), "dbg-cmd-host", "cmdHost", { type: "text", placeholder: T("например, 1.1.1.1"), autocomplete: "off", spellcheck: "false", autocapitalize: "off", inputmode: "url" }),
    D.tool === "port" ? dbgInput(T("Порт"), "dbg-cmd-port", "cmdPort", { type: "text", inputmode: "numeric", class: "dbg-port" }) : null,
    h("div", { class: "dbg-go" }, h("button", { class: "btn", type: "submit", "aria-disabled": D.cmdBusy ? "true" : null, "data-focus-key": "dbg-cmd-go" },
      D.cmdBusy ? (D.tool === "traceroute" ? T("Строю маршрут… до минуты") : T("Выполняется…")) : T("Выполнить"))));
  const about = { ping: T("Отвечает ли адрес роутеру и с какой задержкой."), traceroute: T("Через какие узлы идёт трафик самого роутера и где он теряется."),
    dns: T("Какие адреса возвращают разные DNS: резолвер роутера, DNS sing-box и 1.1.1.1 — расхождение подскажет подмену или блокировку."),
    port: T("Открывается ли TCP-соединение с роутера на этот порт.") }[D.tool];
  return card(T("Сетевые команды"), T("Выполняются на самом роутере, мимо секций: показывают его собственный выход в интернет."), null,
    h("div", { class: "card-body" }, seg, h("p", { class: "hint muted" }, about), form,
      h("div", { class: "dbg-cmd-out" }, cmdOutput(D.out && D.out.tool === D.tool ? D.out : null))),
    { help: helpLink("netcmd", T("Сетевые команды")) });
}
// 0.4.7: what an owner would otherwise do over SSH when something sticks. Each says what it touches
// before it runs; «Всё напрямую» ends by itself.
const FIXES = [
  ["conntrack", () => T("Сбросить таблицу соединений"), () => T("Помогает после смены провайдера или WAN: туннель «Нет VPN Client», устройства под одним адресом. Все соединения через роутер прервутся на пару секунд.")],
  ["dns", () => T("Очистить кэш DNS роутера"), () => T("Если сайт открывается по старому адресу или «не найден», хотя должен.")],
  ["connections", () => T("Переподключить соединения ядра"), () => T("Приложения заново откроют соединения — по текущим правилам и серверам. Видео и звонки прервутся на секунду.")],
];
S.fix = { busy: null, note: null };
async function runFix(name, body) {
  S.fix.busy = name; render();
  try {
    const r = await api("fix/" + name, { method: "POST", body: body || {} });
    S.fix.note = { ok: true, text: r.note };
    // 0.7.1: a new object: an answer about the state asked for before this one is older than it (beat)
    if ("direct_until" in r && S.status) S.status = Object.assign({}, S.status, { direct_until: r.direct_until });
  } catch (e) { S.fix.note = { ok: false, text: plainError(e.message).text }; }
  S.fix.busy = null; render(); focusKey("fix-" + name);
}
// «Всё напрямую» is on: said with when it ends and the way back (Отладка and Обзор)
function directNote(withButton = true) {
  const until = S.status && S.status.direct_until;
  if (!until) return null;
  return h("div", { class: "svc-warn direct-on" }, T("Всё идёт напрямую, секции не действуют — до ") + fmtClock(until) + ". ",
    withButton ? h("button", { class: "btn small", type: "button", "data-focus-key": "fix-direct-off", ...waitAttr(S.fix.busy),
      onclick: () => runFix("direct", { minutes: 0 }) }, T("Вернуть секции")) : null);
}
function fixesCard() {
  const live = S.status && S.status.service === "active", busy = S.fix.busy;
  const row = ([k, label, about]) => h("div", { class: "fix-row" },
    h("button", { class: "btn small", type: "button", "data-focus-key": "fix-" + k, disabled: !live && k === "connections" ? true : null, ...waitAttr(busy),
      onclick: () => runFix(k) }, busy === k ? T("Выполняю…") : label()),
    h("span", { class: "muted small" }, about()));
  const direct = S.status && S.status.direct_until ? directNote() : h("div", { class: "fix-row" },
    h("div", { class: "toolbar wrap" }, h("span", {}, T("Всё напрямую на")), [15, 30, 60, 120].map((m) =>
      h("button", { class: "btn small", type: "button", "data-focus-key": "fix-direct-" + m, disabled: !live ? true : null, ...waitAttr(busy),
        onclick: () => runFix("direct", { minutes: m }) }, m < 60 ? m + " " + T("мин") : m / 60 + " " + T("ч")))),
    h("span", { class: "muted small" }, T("Трафик идёт мимо секций, как без unikop: проверить, виноват ли сервер. Затем секции вернутся сами.")));
  return card(T("Быстрые исправления"), T("Что обычно делают по SSH, когда что-то застряло. Конфигурацию не меняют."), null,
    h("div", { class: "card-body fixes" }, FIXES.map(row), direct,
      S.fix.note ? h("p", { class: S.fix.note.ok ? "fix-note" : "fix-note err-text", role: "status" }, S.fix.note.text) : null));
}
VIEWS.debug = () => {
  if (!S.dbg.tools) { S.dbg.tools = {}; api("debug").then((d) => { S.dbg.tools = d.tools || {}; if (S.page === "debug") render(); }).catch(() => {}); }
  return [routeCard(), cmdCard(), fixesCard(),
    h("p", { class: "muted fine" }, T("Ошибки соединений по устройствам — на странице"), " ", h("span", { class: "nowrap" }, h("button", { class: "btn link-btn", type: "button", onclick: () => go("monitor/conns?state=error") }, T("Трафик")), ","),
      " ", T("записи служб — в "), h("span", { class: "nowrap" }, h("button", { class: "btn link-btn", type: "button", onclick: () => go("logs") }, T("Логах")), "."))];
};
// From a connection, a problem or a server elsewhere in the panel: open «Отладка» with it filled in.
function debugHost(host, device, rkn) {
  Object.assign(S.dbg, { host: host || "", device: device || "", route: null, check: {}, err: {}, rkn: null });
  if (device) S.dbg.more = true;
  go("debug");
  // «Заблокирован?» stops at the button: the address leaves the router only once the owner has read where it goes
  if (host) runRoute().then(() => { if (rkn && S.dbg.route && !S.dbg.route.error) focusKey("dbg-rkn"); });
}
function debugCmd(host, tool) {
  Object.assign(S.dbg, { cmdHost: host || "", cmdTouched: !!host, tool: tool || "ping", out: null, err: {} });
  go("debug");
  if (host) setTimeout(() => { runCmd(); }, 0);
}
