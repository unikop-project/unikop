
// ------------------------------------------------------------------ icons for menus, rows and buttons
// One family: 16×16, 1.75 stroke, no fills, drawn here rather than borrowed.
Object.assign(ICONS, {
  server: "M2.5 2.5h11v4.5h-11zM2.5 9h11v4.5h-11zM4.5 4.75h2M4.5 11.25h2",
  undo: "M3 6.5h7a3.5 3.5 0 0 1 0 7H7M3 6.5l3-3M3 6.5l3 3",
  dash: "M2.5 2.5h4.5v5H2.5zM9 2.5h4.5v3H9zM9 7.5h4.5v6H9zM2.5 9.5h4.5v4H2.5z",
  activity: "M1.5 8h3l2-5 3 10 2-5h3",
  layers: "M8 2l6 3-6 3-6-3 6-3zM2 8l6 3 6-3M2 11l6 3 6-3",
  vpn: "M8 1.8l5 2v4c0 3.1-2.1 5.3-5 6.4-2.9-1.1-5-3.3-5-6.4v-4zM8 6.5v3",
  gear: "M12.82 6.67L14.52 7.01L14.52 8.99L12.82 9.33L12.35 10.46L13.32 11.91L11.91 13.32L10.46 12.35L9.33 12.82L8.99 14.52L7.01 14.52L6.67 12.82L5.54 12.35L4.09 13.32L2.68 11.91L3.65 10.46L3.18 9.33L1.48 8.99L1.48 7.01L3.18 6.67L3.65 5.54L2.68 4.09L4.09 2.68L5.54 3.65L6.67 3.18L7.01 1.48L8.99 1.48L9.33 3.18L10.46 3.65L11.91 2.68L13.32 4.09L12.35 5.54ZM10.2 8a2.2 2.2 0 1 1-4.4 0 2.2 2.2 0 0 1 4.4 0z",
  plug: "M5.5 1.5v3M10.5 1.5v3M3.5 4.5h9v2.5a4.5 4.5 0 0 1-9 0zM8 11.5v3",
  plus: "M8 3v10M3 8h10",
  download: "M8 2.5v7.5M4.5 7l3.5 3.5L11.5 7M3 13.5h10", upload: "M8 10.5V3M4.5 6.5L8 3l3.5 3.5M3 13.5h10",
  play: "M5 3l8 5-8 5z",
  stop: "M4 4h8v8H4z",
  pause: "M5.5 3.5v9M10.5 3.5v9",
  restart: "M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3",
  block: "M8 14.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM3.4 3.4l9.2 9.2",
  direct: "M2 8h11M9.5 4.5L13 8l-3.5 3.5",
  globe: "M8 14.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM1.5 8h13M8 1.5c1.8 1.8 2.7 4 2.7 6.5S9.8 12.7 8 14.5C6.2 12.7 5.3 10.5 5.3 8S6.2 3.3 8 1.5",
  phone: "M5 1.5h6v13H5zM7.3 12.3h1.4",
  laptop: "M3 3.5h10v7H3zM1.5 12.5h13",
  tv: "M1.5 3.5h13v8h-13zM5.5 14h5",
  desktop: "M1.5 2.5h13v9h-13zM8 11.5v2.5M5 14h6",
  device: "M3 3h10v10H3zM6 6h4v4H6z",
  file: "M4 1.5h5l3 3v10H4zM9 1.5v3h3",
  arrowl: "M10 3.5L5.5 8l4.5 4.5", arrowr: "M6 3.5l4.5 4.5L6 12.5",
});
const NAV_ICON = { overview: "dash", monitor: "activity", sections: "layers", servers: "server", entries: "vpn", settings: "gear", logs: "file", setup: "plug" };
// A leading icon in a list row, as UniFi draws its device and network lists.
const rowIco = (name, tone) => h("span", { class: "row-ico" + (tone ? " " + tone : ""), "aria-hidden": "true" }, icon(name));
const SECTION_ICON = { block: ["block", ""], bypass: ["direct", ""], connection: ["globe", "blue"] };
const sectionIco = (s) => rowIco(...(SECTION_ICON[s.action] || ["layers", ""]));
// The kind of device from its UniFi name: only a picture, so a wrong guess costs nothing.
function deviceIcon(name) {
  const n = String(name || "").toLowerCase();
  if (/tv|телевиз|приставк|shield|chromecast|roku|bravia|webos|tizen|kinopoisk|кинопоиск/.test(n)) return "tv";
  if (/iphone|android|phone|pixel|galaxy|xiaomi|redmi|poco|oneplus|huawei|honor|телефон|смартфон|ipad|tablet|планшет/.test(n)) return "phone";
  if (/macbook|laptop|notebook|ноутбук|thinkpad|ultrabook/.test(n)) return "laptop";
  if (/desktop|imac|mac-?mini|mac-?studio|\bpc\b|компьютер|nas|server|сервер|synology/.test(n)) return "desktop";
  return "device";
}
const withIcon = (name, ...label) => [icon(name), ...label];

// ------------------------------------------------------------------ the entry's VPN Client in UniFi
// status.entries carry the wgclt interface whose peer is our 127.0.0.1:<port>, and its last handshake.
const HANDSHAKE_FRESH = 300;  // WireGuard renews every 2 minutes while the tunnel is in use
function tunnelOf(id) {
  const st = S.status || {}, e = (st.entries || []).find((x) => x.id === id);
  if (!e) return { state: "unsaved" };
  if (!st.tunnels_known) return { state: "unknown", e };
  if (!e.iface) return { state: "none", e };
  const fresh = e.handshake && nowSec() - e.handshake < HANDSHAKE_FRESH;
  return { state: fresh ? "up" : "idle", e, iface: e.iface, handshake: e.handshake };
}
const anyTunnel = () => ((S.status && S.status.entries) || []).some((e) => e.iface);
function tunnelCell(id) {
  const t = tunnelOf(id);
  switch (t.state) {
    case "up": return [h("span", { class: "dot ok", "aria-hidden": "true" }), T("Подключён"), h("div", { class: "muted small" }, t.iface + " · " + T("рукопожатие ") + fmtAgo(t.handshake))];
    case "idle": return [h("span", { class: "dot warn", "aria-hidden": "true" }), T("Нет рукопожатия"),
      h("div", { class: "muted small" }, t.iface + " · " + (serviceUp() ? (t.handshake ? T("последнее ") + fmtAgo(t.handshake) : T("ещё не было")) : T("служба не работает")))];
    case "none": return [h("span", { class: "dot", "aria-hidden": "true" }), T("Нет VPN Client"),
      h("div", {}, h("button", { class: "btn small ghost link-btn", type: "button", onclick: (ev) => { ev.stopPropagation(); go("setup"); } }, T("Как подключить")))];
    // Without wg the tunnel itself is not visible; traffic coming in through the entry proves it works.
    case "unknown": {
      const n = entryConns().filter((c) => String(c.inbound || "").split("/").pop() === "in-" + id).length;  // "wireguard/in-main"
      return n ? [h("span", { class: "dot ok", "aria-hidden": "true" }), T("Работает"), h("div", { class: "muted small" }, T("идёт трафик: ") + plural(n, "соединение", "соединения", "соединений"))]
        // 0.8.5: not «нет» while nobody has asked, or the core gave no answer
        : [h("span", { class: "dot", "aria-hidden": "true" }), serviceUp() && (!S.runtime || S.runtime.error) ? T("Нет данных") : T("Трафика пока нет"), h("div", { class: "muted small" }, T("подключение видно по трафику устройств"))];
    }
    default: return h("span", { class: "muted", title: T("Точка входа ещё не применена: её файл и состояние появятся после «Применить».") }, T("после «Применить»"));
  }
}

// ------------------------------------------------------------------ service: stop, start, restart
// Only sing-box: the panel, the port guard and the maintenance timer keep running.
const SVC_DONE = { start: "Служба запущена", stop: "Служба остановлена", restart: "Служба перезапущена" };
async function serviceAction(action) {
  S.svcBusy = action; S.svcAsk = false; render();
  try {
    await setStatus(await api("service", { method: "POST", body: { action } }));
    toast(T(SVC_DONE[action]), action === "stop" ? "warn" : "ok");
  } catch (e) {
    toast(plainError(e.message).text, "err");
    try { await setStatus(await api("status")); } catch (_) { /* the state stays as it was shown */ }
  }
  S.svcBusy = null;
  await loadRuntime();
  render();
  focusKey(serviceUp() ? "svc-restart" : "svc-start");
}
const startServiceButton = (cls) => h("button", { class: "btn " + (cls || "small primary"), type: "button", ...waitAttr(S.svcBusy), "data-focus-key": "svc-start", onclick: () => serviceAction("start") },
  icon("play"), S.svcBusy === "start" ? T("Запускаю…") : T("Запустить"));
function serviceControlCard() {
  const st = S.status || {}, si = serviceInfo(), up = st.service === "active", busy = S.svcBusy;
  const since = up && st.since ? h("div", { class: "muted" }, T("работает ") + fmtDur(Math.max(0, nowSec() - st.since)) + T(" · с ") + fmtTime(st.since)) : null;
  const lines = [h("div", { class: "svc-state" }, h("span", { class: "dot " + si.dot, "aria-hidden": "true" }), h("span", {}, si.label)), since];
  if (!up && si.detail && !st.stopped_by_user) lines.push(h("div", {}, si.detail, si.cmd ? [" ", cmd(si.cmd)] : null));
  if (!up && si.logs) lines.push(logsButtons());
  const noRun = !st.applied_at;
  let actions;
  if (S.svcAsk) {
    actions = h("div", { class: "svc-ask", role: "group", "aria-label": T("Остановить службу?") },
      h("p", {}, h("b", {}, T("Остановить службу unikop?")), " ", T("Что станет с устройствами секций, зависит от правила в Policy Engine:")),
      h("ul", { class: "svc-ask-list" }, h("li", {}, h("b", {}, T("с Kill Switch")), T(" — останутся без интернета;")),
        h("li", {}, h("b", {}, T("без Kill Switch")), T(" — пойдут напрямую через провайдера, мимо секций."))),
      h("p", { class: "muted" }, T("Панель продолжит работать.")),
      h("div", { class: "toolbar" },
        h("button", { class: "btn danger", type: "button", "data-focus-key": "svc-stop-yes", onclick: () => serviceAction("stop") }, icon("stop"), T("Остановить")),
        h("button", { class: "btn", type: "button", onclick: () => { S.svcAsk = false; render(); focusKey("svc-stop"); } }, T("Отмена"))));
  } else if (up || st.service === "activating" || st.service === "reloading") {
    actions = h("div", { class: "toolbar wrap" },
      h("button", { class: "btn", type: "button", ...waitAttr(busy), "data-focus-key": "svc-restart", onclick: () => serviceAction("restart") }, icon("restart"), busy === "restart" ? T("Перезапускаю…") : T("Перезапустить")),
      h("button", { class: "btn danger", type: "button", ...waitAttr(busy), "data-focus-key": "svc-stop", onclick: () => { S.svcAsk = true; render(); focusKey("svc-stop-yes"); } },
        icon("stop"), busy === "stop" ? T("Останавливаю…") : T("Остановить")));
  } else {
    actions = h("div", { class: "toolbar wrap" }, h("button", { class: "btn primary", type: "button", disabled: noRun || null, ...waitAttr(busy), "data-focus-key": "svc-start", onclick: () => serviceAction("start") },
      icon("play"), busy === "start" ? T("Запускаю…") : T("Запустить")), noRun ? h("span", { class: "muted" }, T("Сначала создайте секции и нажмите «Применить».")) : null);
  }
  return card(T("Служба"), T("Ведёт трафик секций"), null, h("div", { class: "card-body svc-ctl" }, lines, actions,
    h("p", { class: "hint muted" }, T("Останавливается только служба, панель продолжает работать. После перезагрузки роутера служба запустится снова."))));
}

// ------------------------------------------------------------------ first run: connecting UniFi
// A page, not a dialog: the reader goes back and forth between it and UniFi Network. It checks the
// router every 3 seconds and marks the steps it can see done.
const SETUP_KEY = "unikop.setup.done";
const setupDone = () => { try { return localStorage.getItem(SETUP_KEY) === "1"; } catch (_) { return false; } };
const markSetup = (v) => { try { if (v) localStorage.setItem(SETUP_KEY, "1"); else localStorage.removeItem(SETUP_KEY); } catch (_) { /* this browser forgets */ } };
// Not connected yet: no VPN Client points at us (or, where wg cannot say, nothing was ever applied).
const needsSetup = () => { const st = S.status || {}; return st.tunnels_known ? !anyTunnel() : !st.applied_at; };
const entryConns = () => ((S.runtime && !S.runtime.error && S.runtime.connections) || []).filter((c) => /\bin-|^wireguard/.test(String(c.inbound || "")));
const setupChecks = () => {
  const st = S.status || {}, conns = entryConns();
  // Traffic through an entry proves the steps before it too: the file is loaded and the client is up.
  const seen = !!(S.setupSeen = S.setupSeen || conns.length > 0);
  return {
    conf: !!S.setupDl || anyTunnel() || seen,
    client: anyTunnel() || seen,
    policy: seen,
    vpn: (S.cfg.servers || []).length > 0,
    sections: S.cfg.sections.length > 0 && !!st.applied_at && !st.config_changed,
    devices: new Set(conns.map((c) => c.source).filter(Boolean)).size, conns: conns.length,
  };
};
const SETUP_STEPS = [["conf", "Файл точки входа"], ["client", "VPN Client в UniFi"], ["policy", "Policy Engine"], ["vpn", "Ваш VPN"], ["sections", "Первая секция"]];

function setupPoll() {
  let last = JSON.stringify(setupChecks()) + (S.status && S.status.service);
  let inFlight = false;
  return setInterval(async () => {
    if (document.hidden || S.page !== "setup" || topDrawer() || inFlight || linkExcused()) return;
    inFlight = true;
    const was = S.status;
    try {
      const st = await api("status");
      // 0.7.1: as in beat(): this poll saw the check after «Применить» fail before acWatch did, and nobody showed it
      if (S.status === was && !linkExcused()) await setStatus(st);
      await loadRuntime();
    } catch (_) { return; } finally { inFlight = false; }
    const now = JSON.stringify(setupChecks()) + S.status.service;
    if (now !== last) { last = now; render(); }
    else { const live = $("setup-live"); if (live) fill(live, setupLive()); }
  }, 3000);
}

VIEWS.setup = () => {
  const ok = setupChecks();
  if (S.setupStep == null) S.setupStep = Math.max(0, SETUP_STEPS.findIndex(([k]) => !ok[k]));
  const i = S.setupStep, [key] = SETUP_STEPS[i];
  // A step counts as done only when every step before it is: a rule found ahead of its tunnel is not progress yet.
  const firstOpen = SETUP_STEPS.findIndex(([k]) => !ok[k]);
  const steps = h("ol", { class: "wz-steps" }, SETUP_STEPS.map(([k, label], n) => {
    const done = ok[k] && (firstOpen < 0 || n < firstOpen), ahead = ok[k] && !done;
    return h("li", {},
      h("button", { type: "button", class: "wz-step" + (done ? " done" : ahead ? " ahead" : ""), "aria-current": n === i ? "step" : null, "data-focus-key": "step:" + k,
        title: ahead ? T("Найдено; проверим после шага ") + (firstOpen + 1) : null,
        onclick: () => { S.setupStep = n; S.setupPicked = true; render(); focusKey("step:" + k); } },
        h("span", { class: "wz-n", "aria-hidden": "true" }, done ? icon("check") : n + 1),
        h("span", {}, T(label), done ? h("span", { class: "visually-hidden" }, " — " + T("готово"))
          : ahead ? h("span", { class: "wz-ahead" }, T("после шага ") + (firstOpen + 1)) : null)));
  }));
  const nav = h("div", { class: "toolbar setup-nav" },
    i > 0 ? h("button", { class: "btn", type: "button", onclick: () => { S.setupStep = i - 1; S.setupPicked = true; render(); window.scrollTo(0, 0); } }, icon("arrowl"), T("Назад")) : null,
    h("span", { class: "grow" }),
    i < SETUP_STEPS.length - 1
      ? h("button", { class: "btn " + (ok[key] ? "primary" : ""), type: "button", "data-focus-key": "setup-next", onclick: () => { S.setupStep = i + 1; S.setupPicked = true; render(); window.scrollTo(0, 0); focusKey("setup-next"); } }, T("Далее"), icon("arrowr"))
      : h("button", { class: "btn primary", type: "button", onclick: () => { markSetup(true); S.setupStep = null; toast(T("Мастер всегда можно открыть снова: «Подключение к UniFi» в меню."), "ok"); go("overview"); } }, T("Готово")));
  const head = h("div", { class: "setup-head" },
    h("p", {}, T("Устройства попадают в секции unikop через WireGuard VPN Client в UniFi Network. Пять шагов, около пяти минут; панель проверяет роутер сама и отмечает, что уже сделано.")),
    setupDone() ? null : h("button", { class: "btn small ghost", type: "button", onclick: () => { markSetup(true); go("overview"); } }, T("Скрыть «Подключение к UniFi»")));
  return [head, steps, card(T(SETUP_STEPS[i][1]), null, null, h("div", { class: "card-body setup-step" }, SETUP_BODY[key](ok)), { level: 2 }), nav];
};

// What the router shows right now for the step on screen; repainted in place between checks.
function setupLive() {
  const st = S.status || {}, k = SETUP_STEPS[S.setupStep || 0][0], ok = setupChecks();
  const line = (dot, ...text) => h("div", { class: "live-line" }, h("span", { class: "dot " + dot, "aria-hidden": "true" }), h("span", {}, ...text));
  if (k === "client" || k === "conf") {
    if (!st.tunnels_known) return ok.policy ? line("ok", T("Через точку входа идёт трафик: VPN Client работает."))
      : line("", T("Сам туннель роутер не показывает, поэтому шаг отметится, когда через него пойдёт трафик (шаг «Policy Engine»). Пока проверьте в UniFi, что VPN Client в состоянии Connected."));
    const up = (st.entries || []).filter((e) => e.iface);
    if (!up.length) return line("warn", T("VPN Client с адресом 127.0.0.1:") + ((st.entries || [])[0] || {}).port + T(" пока не виден. Проверяю каждые 3 секунды…"));
    return up.map((e) => { const t = tunnelOf(e.id);
      return line(t.state === "up" ? "ok" : "warn", T("VPN Client подключён к «") + entryName("in-" + e.id) + "»: " + e.iface,
        t.state === "up" ? T(", рукопожатие ") + fmtAgo(e.handshake) : serviceUp() ? T(", рукопожатия пока нет — подождите полминуты") : T(", но служба unikop не работает")); });
  }
  if (k === "policy") {
    if (!serviceUp()) return line("warn", T("Служба unikop не работает — трафик проверить нельзя. Сначала создайте секцию (шаг 5)."));
    if (!ok.conns) return line("warn", T("Через точку входа пока ничего не идёт. Откройте любой сайт на устройстве из правила — проверяю каждые 3 секунды…"));
    return line("ok", T("Через точку входа идут ") + plural(ok.conns, "соединение", "соединения", "соединений") + T(" от ") + plural(ok.devices, "устройства", "устройств", "устройств") + ".");
  }
  return null;
}

const SETUP_BODY = {
  conf: () => {
    const saved = (S.status.entries || []);
    if (!saved.length) return h("p", {}, T("Сначала сохраните точку входа: «Точки входа» → «Добавить», затем «Применить»."));
    if (S.setupEntry == null || !saved.some((e) => e.id === S.setupEntry)) S.setupEntry = saved[0].id;
    const e = saved.find((x) => x.id === S.setupEntry);
    return h("div", { class: "setup-cols" },
      h("div", {},
        h("p", {}, T("Точка входа — WireGuard-сервер unikop на самом роутере (127.0.0.1). В UniFi он подключается как VPN Client: файл .conf загружается как у обычного VPN-провайдера.")),
        saved.length > 1 ? field(T("Точка входа"), select(e.id, saved.map((x) => ({ v: x.id, t: entryName("in-" + x.id) + " · " + x.port })),
          { onchange: (ev) => { S.setupEntry = ev.target.value; render(); } })) : null,
        h("div", { class: "toolbar" }, h("a", { class: "btn primary", href: "api/entries/" + encodeURIComponent(e.id) + "/conf", download: "unikop-" + e.id + ".conf",
          onclick: () => { S.setupDl = true; setTimeout(render, 300); } }, icon("download"), T("Скачать ") + "unikop-" + e.id + ".conf")),
        h("p", { class: "hint muted" }, T("В файле — закрытый ключ туннеля. Он работает только внутри роутера, но пересылать файл всё равно не нужно. Ключ не меняется при «Применить», так что VPN Client настраивается один раз."))),
      schematic(T("Содержимое файла .conf"), confDrawing(e)));
  },
  client: () => h("div", { class: "setup-cols" },
    h("div", {},
      h("ol", { class: "marks" },
        h("li", {}, T("Откройте приложение Network и нажмите шестерёнку Settings внизу меню.")),
        h("li", {}, T("Выберите VPN.")),
        h("li", {}, T("Вкладка VPN Client.")),
        h("li", {}, T("Create New.")),
        h("li", {}, T("Type — WireGuard, имя любое, например unikop.")),
        h("li", {}, T("Setup — File, загрузите скачанный .conf.")),
        h("li", {}, h("div", {}, T("Device Wizard — выберите одно:"),
          h("ul", { class: "marks-sub" },
            h("li", {}, h("b", {}, "Device"), T(" или "), h("b", {}, "Network"), T(" — устройства или целая сеть; UniFi сам создаст правило, шаг «Policy Engine» можно пропустить.")),
            h("li", {}, h("b", {}, "Off"), T(" — правило создадите в шаге «Policy Engine»."))))),
        h("li", {}, T("Content Wizard оставьте Off: какие сайты куда идут, решают секции unikop.")),
        h("li", {}, T("Нажмите Apply Changes. Через несколько секунд клиент станет Connected."))),
      h("div", { id: "setup-live", class: "live", "aria-live": "polite" }, setupLive()),
      h("p", { class: "hint muted" }, T("Названия пунктов зависят от версии UniFi Network; в старых версиях VPN Client находится в Settings → Teleport & VPN."))),
    h("div", { class: "sch-stack" }, schematic(T("UniFi Network: Settings → VPN → VPN Client"), vpnListDrawing()), schematic(T("UniFi Network: новый VPN Client"), vpnFormDrawing()))),
  policy: () => {
    const v6 = (S.status.ipv6_lan || []);
    return h("div", { class: "setup-cols" },
      h("div", {},
        h("ol", { class: "marks" },
          h("li", {}, T("Settings → Policy Engine.")),
          h("li", {}, T("Вкладка Policy Table, Create New Policy.")),
          h("li", {}, T("Type — Route.")),
          h("li", {}, T("Source — устройства или сеть (VLAN), которые пойдут через unikop. Destination — Internet.")),
          h("li", {}, T("Interface — VPN Client, созданный на прошлом шаге (например, unikop).")),
          h("li", {}, T("Kill Switch — выключите, чтобы при остановке unikop устройства выходили напрямую, а не теряли интернет. Включите, если трафик не должен уходить мимо прокси никогда.")),
          h("li", {}, T("Нажмите Add Policy."))),
        h("div", { class: "wz-dns" },
          h("p", {}, h("b", {}, T("Те же устройства — в unikop.")), " ", T("unikop сам ответит им на DNS: сайты из списков получат FakeIP и откроются через сервер по имени, даже если DNS провайдера подменяет адреса. Вступит в силу после «Применить».")),
          devicesField(ST(), "dns_devices", T("Устройства и сети из правила"), T("Сеть целиком — подсетью, например 192.168.77.0/24."))),
        v6.length ? h("div", { class: "banner warn" }, h("span", {}, T("В сетях ") + v6.join(", ") + T(" включён IPv6, а туннель unikop несёт только IPv4: IPv6-трафик пойдёт мимо секций. Выключите IPv6 в сетях из правила."))) : null,
        h("div", { id: "setup-live", class: "live", "aria-live": "polite" }, setupLive()),
        h("p", { class: "hint muted" }, T("В старых версиях UniFi Network это Settings → Routing → Policy-Based Routes (или Traffic Routes)."))),
      schematic(T("UniFi Network: Policy Engine → новое правило Route"), policyDrawing()));
  },
  // unikop is not a VPN itself: the traffic leaves through the reader's server, most often a provider's
  // subscription. Kept once in «Серверы», it is then chosen in any section.
  vpn: () => {
    const list = S.cfg.servers || [];
    return h("div", { class: "setup-one" },
      h("p", {}, T("unikop сам не VPN: трафик секций уходит через ваш сервер. Обычно это подписка VPN-провайдера — https-адрес из его приложения или личного кабинета; подойдёт и одна ссылка vless://, trojan:// и т. п., или конфиг WireGuard.")),
      list.length ? h("p", {}, T("В «Серверах»: ") + list.map((c) => c.name).join(", ") + T(". Секции выбирают их в шаге «Куда отправлять».")) : null,
      h("div", { class: "toolbar wrap" },
        list.length ? h("button", { class: "btn", type: "button", onclick: () => go("servers") }, icon("server"), T("Открыть «Серверы»")) : [
          h("button", { class: "btn primary", type: "button", "data-focus-key": "setup-sub", onclick: () => { go("servers"); editSharedServer(null, render, "subscription"); } }, icon("plus"), T("Подписка провайдера")),
          h("button", { class: "btn", type: "button", onclick: () => { go("servers"); editSharedServer(null, render); } }, T("Ссылка, WireGuard или JSON"))]),
      h("p", { class: "hint muted" }, T("Адрес подписки хранится только на роутере. Роутер скачивает её сам и обновляет по расписанию.")));
  },
  sections: (ok) => {
    const n = S.cfg.sections.length;
    return h("div", { class: "setup-cols" },
      h("div", {},
        h("p", {}, T("Секция решает, куда пойдёт трафик: «такие сайты или устройства → через такой сервер / напрямую / блокировать». Без секций всё идёт напрямую.")),
        n ? h("p", {}, ok.sections ? T("Секций: ") + n + T(". Конфигурация применена — всё готово.") : T("Секций: ") + n + T(". Осталось нажать «Применить»."))
          : h("p", {}, T("Шаблон создаст три секции: «Реклама» блокируется, «Российское» идёт напрямую, «Заблокированное» — через ваш сервер (понадобится ссылка vless://, trojan:// и т. п. или подписка).")),
        h("div", { class: "toolbar wrap" },
          n ? null : h("button", { class: "btn primary", type: "button", onclick: () => { go("sections"); startTemplate(); } }, T("Начать с шаблона")),
          h("button", { class: "btn", type: "button", onclick: () => go("sections") }, icon("layers"), n ? T("Открыть секции") : T("Пустая секция")),
          n && !ok.sections ? applyNowButton(T("Применить")) : null),
        // 0.4.6: the last step also says whether unikop comes back after a firmware update, with the fix
        ok.sections ? persistWarn() : null),
      schematic(n ? T("Ваши секции") : T("Что создаст шаблон"), templateDrawing()));
  },
};

// ------------------------------------------------------------------ schematics of the UniFi screens
// Line drawings in the panel's own colours: where to click, not a copy of UniFi's look. Numbered
// marks match the numbered steps beside them.
const SVGNS = "http://www.w3.org/2000/svg";
function sv(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
// The picture is named by its caption; on a narrow screen it scrolls sideways, so it takes the focus
// (arrow keys scroll it).
let schSeq = 0;
const schematic = (label, svg) => {
  const id = "sch-cap-" + (++schSeq);
  svg.setAttribute("aria-labelledby", id);
  return h("figure", { class: "sch", tabindex: "0", "aria-labelledby": id }, svg, h("figcaption", { id }, label));
};
const frame = (w, hgt, ...kids) => sv("svg", { viewBox: "0 0 " + w + " " + hgt, role: "img", class: "sch-svg" + (w <= 300 ? " narrow" : "") }, sv("rect", { x: .5, y: .5, width: w - 1, height: hgt - 1, rx: 6, class: "sch-win" }), kids);
const box = (x, y, w, hgt, cls, rx) => sv("rect", { x, y, width: w, height: hgt, rx: rx == null ? 3 : rx, class: cls || "sch-box" });
const txt = (x, y, s, cls, anchor) => sv("text", { x, y, class: cls || "sch-t", "text-anchor": anchor || null }, s);
const bar = (x, y, w) => box(x, y, w, 4, "sch-bar", 2);
// A numbered mark beside the thing to press.
const mark = (x, y, n) => sv("g", { class: "sch-mark" }, sv("circle", { cx: x, cy: y, r: 7 }), txt(x, y + 3.2, String(n), "sch-mark-t", "middle"));
const hiBox = (x, y, w, hgt, label, n, mx, my) => [box(x, y, w, hgt, "sch-hi"), txt(x + w / 2, y + hgt / 2 + 3.5, label, "sch-hi-t", "middle"), n ? mark(mx == null ? x + w + 9 : mx, my == null ? y + hgt / 2 : my, n) : null];
// The settings menu of UniFi Network: an icon rail and the list beside it.
function settingsMenu(items, active, n, hgt, gearMark = true) {
  const out = [box(1, 1, 26, hgt - 2, "sch-rail", 5)];
  for (let k = 0; k < 6; k++) out.push(box(9, 14 + k * 20, 10, 10, "sch-ico", 2));
  out.push(sv("g", { class: "sch-gear" }, sv("circle", { cx: 14, cy: hgt - 18, r: 6 }), sv("circle", { cx: 14, cy: hgt - 18, r: 2 })), gearMark ? mark(14, hgt - 34, 1) : null);
  out.push(box(27, 1, 104, hgt - 2, "sch-pane", 0), txt(37, 20, "Settings", "sch-h"));
  items.forEach((it, k) => {
    const y = 34 + k * 17;
    if (it === active) out.push(hiBox(31, y - 11, 88, 15, it, n, 124, y - 4));
    else out.push(txt(37, y, it));
  });
  return out;
}
function vpnListDrawing() {
  const W = 360, H = 190;
  return frame(W, H, settingsMenu(["Overview", "WiFi", "Networks", "Internet", "VPN", "Security", "Routing", "System"], "VPN", 2, H),
    txt(146, 26, "VPN Server", "sch-t"), hiBox(204, 15, 58, 16, "VPN Client", 3, 233, 41), txt(276, 26, "Site-to-Site", "sch-t"),
    sv("line", { x1: 138, y1: 34, x2: W - 10, y2: 34, class: "sch-rule" }),
    hiBox(278, 46, 62, 18, "Create New", 4, 330, 73),
    [0, 1, 2].map((k) => [bar(146, 84 + k * 22, 64), bar(226, 84 + k * 22, 40), bar(288, 84 + k * 22, 52), sv("line", { x1: 138, y1: 95 + k * 22, x2: W - 10, y2: 95 + k * 22, class: "sch-rule" })]));
}
function vpnFormDrawing() {
  const W = 360, H = 236;
  const row = (y, label) => txt(20, y + 12, label, "sch-t");
  const radio = (x, y, label, on) => [sv("circle", { cx: x + 6, cy: y + 9, r: 5, class: on ? "sch-radio on" : "sch-radio" }), txt(x + 16, y + 13, label, on ? "sch-v" : "sch-t")];
  return frame(W, H, txt(20, 24, "New VPN Client", "sch-h"), sv("line", { x1: 10, y1: 34, x2: W - 10, y2: 34, class: "sch-rule" }),
    row(42, "Type"), hiBox(120, 40, 82, 18, "WireGuard", 5), radio(226, 40, "OpenVPN"),
    row(68, "Name"), box(120, 66, 150, 18, "sch-field"), txt(128, 79, "unikop", "sch-v"),
    row(94, "Setup"), hiBox(120, 92, 54, 18, "File", null), radio(186, 92, "Manual"),
    hiBox(120, 118, 150, 18, "unikop-main.conf", 6),
    row(146, "Device Wizard"), radio(120, 144, "Off"), hiBox(166, 144, 60, 18, "Device", null), hiBox(232, 144, 64, 18, "Network", 7, 305, 153),
    row(172, "Content Wizard"), radio(120, 170, "Off", true), mark(160, 179, 8),
    hiBox(240, 204, 100, 20, "Apply Changes", 9, 230, 214));
}
function policyDrawing() {
  const W = 360, H = 230;
  const row = (y, label) => txt(148, y + 12, label, "sch-t");
  return frame(W, H, settingsMenu(["Overview", "WiFi", "Networks", "Internet", "VPN", "Policy Engine", "Routing", "System"], "Policy Engine", 1, H, false),
    hiBox(142, 12, 74, 16, "Policy Table", 2, 232, 20), sv("line", { x1: 138, y1: 34, x2: W - 10, y2: 34, class: "sch-rule" }),
    row(42, "Type"), hiBox(214, 40, 60, 18, "Route", 3),
    row(68, "Source"), hiBox(214, 66, 116, 18, "Devices · VLAN", 4, 341, 75),
    row(94, "Destination"), box(214, 92, 116, 18, "sch-field"), txt(222, 105, "Internet", "sch-v"),
    row(120, "Interface"), hiBox(214, 118, 116, 18, "unikop", 5, 341, 127),
    row(146, "Kill Switch"), sv("g", { class: "sch-switch" }, box(214, 147, 26, 14, "sch-sw", 7), sv("circle", { cx: 222, cy: 154, r: 5, class: "sch-knob" })), txt(248, 158, "Off", "sch-v"), mark(280, 154, 6),
    hiBox(240, 196, 100, 20, "Add Policy", 7, 230, 206));
}
function confDrawing(e) {
  const W = 300, H = 150, l = (y, s, cls) => txt(20, y, s, cls || "sch-code");
  return frame(W, H, sv("path", { d: "M11 9h10l5 5v17H11zM21 9v5h5", class: "sch-ico" }), txt(34, 25, "unikop-" + e.id + ".conf", "sch-h"), sv("line", { x1: 10, y1: 38, x2: W - 10, y2: 38, class: "sch-rule" }),
    l(56, "[Interface]", "sch-code-h"), l(70, "PrivateKey = ••••••••"), l(84, "Address = 10.77.x.2/32"),
    l(104, "[Peer]", "sch-code-h"), l(118, "Endpoint = 127.0.0.1:" + e.port, "sch-code-hi"), l(132, "AllowedIPs = 0.0.0.0/0"));
}
// The template's three sections; once there are sections, the first four of them as they are.
function templateDrawing() {
  const cut = (t, n) => (t.length > n ? t.slice(0, n - 1) + "…" : t);
  const real = S.cfg.sections.slice(0, 4).map((s) => [cut(s.name, 18), s.action === "block" ? T("Блокировать") : s.action === "bypass" ? T("Напрямую")
    : cut((s.connections || []).length ? s.connections[0].name : T("нет сервера"), 12), s.action === "block" ? "sch-red" : s.action === "bypass" ? "" : "sch-blue"]);
  const rows = real.length ? real : [[T("Реклама"), T("Блокировать"), "sch-red"], [T("Российское"), T("Напрямую"), ""], [T("Заблокированное"), T("Ваш сервер"), "sch-blue"]];
  const W = 300, H = 28 + rows.length * 34;
  const rowY = rows.map((_, k) => 16 + k * 34);
  return frame(W, H, rows.map(([name, act, tone], k) => [
    sv("circle", { cx: 26, cy: rowY[k] + 14, r: 9, class: "sch-dot " + tone }), txt(44, rowY[k] + 18, name, "sch-h"),
    box(196, rowY[k] + 5, 92, 18, "sch-chip " + tone, 9), txt(242, rowY[k] + 18, act, "sch-t", "middle"),
    k < rows.length - 1 ? sv("line", { x1: 10, y1: rowY[k] + 32, x2: W - 10, y2: rowY[k] + 32, class: "sch-rule" }) : null]));
}

// The overview says when UniFi is not connected yet, until the guide is finished or hidden.
{
  const overview = VIEWS.overview;
  VIEWS.overview = () => {
    const out = [].concat(overview());
    if (!setupDone() && needsSetup()) out.unshift(h("div", { class: "banner" }, h("div", { class: "grow" }, h("div", { class: "title" }, T("UniFi ещё не подключён")),
      T("Ни один VPN Client в UniFi не смотрит на unikop, поэтому трафик устройств сюда не попадает.")),
      h("div", { class: "toolbar" }, h("button", { class: "btn primary small", type: "button", onclick: () => go("setup") }, icon("plug"), T("Открыть «Подключение к UniFi»")))));
    return out;
  };
}
