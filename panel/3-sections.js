
// ------------------------------------------------------------------ views
const VIEWS = {};

function applyNowButton(label) {
  return h("button", { class: "btn small", type: "button", disabled: S.busy || dirty(), onclick: () => saveAndApply(true) }, label || T("Применить"));
}
// Who is online and how many connections, not bytes: the open connections' total reads as «almost
// nothing» right after they reopen. The bytes stay, said as what these connections carried so far.
const trafficLine = (rt) => {
  const devs = new Set((rt.connections || []).map((c) => c.source).filter(Boolean)).size;
  return plural(rt.total.count, "открытое соединение", "открытых соединения", "открытых соединений") + (devs ? T(" от ") + plural(devs, "устройства", "устройств", "устройств") : "")
    // 0.4.7 (F14): the speed now, as the chart beside it; bytes since the connections opened said little.
    + " · " + (rt.rate ? T("сейчас ") + "↓\u00a0" + fmtRate(rt.rate.down) + " ↑\u00a0" + fmtRate(rt.rate.up)
      : T("передали ") + "↓ " + fmtBytes(rt.total.down) + " ↑ " + fmtBytes(rt.total.up));
};

VIEWS.overview = () => {
  const st = S.status, rt = S.runtime;
  const out = [];
  for (const [target, f] of Object.entries(st.failover || {})) {
    out.push(h("div", { class: "banner warn" }, h("span", {}, T("Секция "), h("b", {}, tagSection(target) || target), T(": сервер не отвечает с ") + fmtTime(f.since) + T(" — её трафик временно идёт напрямую. Вернётся сам, когда сервер ответит."))));
  }
  // 0.5.0: «Блокировать трафик секции»: nothing switches, the section's traffic is dropped until its server answers
  for (const [target, f] of Object.entries(st.blocked_down || {})) {
    out.push(h("div", { class: "banner warn" }, h("span", {}, T("Секция "), h("b", {}, tagSection(target) || target), T(": сервер не отвечает с ") + fmtTime(f.since) + T(" — её трафик блокируется («Блокировать трафик секции»). Заработает сам, когда сервер ответит."))));
  }
  if (st.dns_suspended) {
    out.push(h("div", { class: "banner warn" }, h("span", {}, T("DNS через sing-box не отвечает — устройства временно спрашивают DNS UniFi, FakeIP не выдаётся. Вернутся сами, когда DNS-сервер из настроек снова ответит. Если так подолгу — проверьте DNS-сервер или включите «DNS через секцию»."))));
  }
  // 0.7.1: «Не переключать»: the devices stay without answers, and nothing said so
  if (st.dns_failing) {
    out.push(h("div", { class: "banner warn" }, h("span", {}, T("DNS через sing-box не отвечает — у устройств не открываются сайты: в настройках выбрано «Не переключать». Проверьте DNS-сервер, включите «DNS через секцию» или разрешите на время сбоя DNS UniFi."), " ",
      h("a", { href: "#settings" }, T("Настройки")))));
  }
  if ((st.ipv6_lan || []).length) {
    out.push(h("div", { class: "banner warn" }, h("span", {},
      T("В сетях ") + st.ipv6_lan.join(", ") + T(" включён IPv6. Туннель unikop только IPv4, поэтому IPv6-трафик устройств идёт мимо секций и блокировок: YouTube, Google и сайты за Cloudflare часто открываются по IPv6 напрямую. Выключите IPv6 для сетей, которые направлены в unikop (Settings → Networks → сеть → IPv6 → Off)."), " ",
      helpLink("ipv6", T("IPv6")))));
  }
  out.push(serviceCard());
  out.push(flowCard());
  if (rt && !rt.error && rt.groups.length) out.push(groupsRuntimeCard());
  if (st.service === "active" || ((S.history && S.history.events) || []).length) out.push(eventsCard());
  const entries = h("table", { class: "fit" }, h("thead", {}, h("tr", {}, h("th", {}, T("Точка входа")), h("th", {}, T("VPN Client в UniFi")), h("th", { class: "hide-sm" }, T("Адрес")), h("th", { class: "num" }, h("span", { class: "visually-hidden" }, T("Действия"))))),
    h("tbody", {}, st.entries.map((e) => h("tr", {},
      h("td", {}, h("div", { class: "cell-main" }, rowIco("vpn", tunnelOf(e.id).state === "up" ? "blue" : ""), h("div", { class: "cell-text" }, h("div", {}, longName(e.name || e.id)), h("div", { class: "muted mono small" }, e.id)))),
      h("td", { class: "tunnel" }, tunnelCell(e.id)),
      h("td", { class: "mono hide-sm" }, "127.0.0.1:" + e.port),
      h("td", { class: "actions" }, h("a", { class: "btn small", href: "api/entries/" + encodeURIComponent(e.id) + "/conf", download: "unikop-" + e.id + ".conf", title: T("Скачать .conf"), "aria-label": T("Скачать .conf") + ": " + (e.name || e.id) },
        icon("download"), h("span", { class: "hide-sm" }, ".conf")))))));
  out.push(card(T("Точки входа в UniFi"), T("Загрузите .conf в Settings → VPN → VPN Client → WireGuard, затем направьте устройства в него через Policy Engine."), null, entries, { help: helpLink("setup", T("Точки входа в UniFi")) }));
  return out;
};

// 0.8.0: a section that does not go the way it is set up (unikop/bypass.py): why, and the page to mend it on.
// The kinds in full, not put together: each is a sentence of its own in the catalogue.
const BYPASS_TEXT = {
  empty: () => T("идёт мимо VPN: в ней нет ни одного сервера."),
  unloaded: () => T("идёт мимо VPN: её подписка не загружена. Загрузите серверы на странице «Серверы»."),
  order: () => T("идёт мимо VPN: в группах «По приоритету» выше шага «Напрямую» не осталось серверов. Возможно, провайдер их переименовал — выберите заново."),
  step: () => T("идёт мимо VPN: её серверы не отвечают, работает шаг «Напрямую». Вернётся сама, когда сервер ответит."),
  blocked: () => T("заблокирована: в ней нет ни одного сервера."),
  waiting: () => T("заблокирована: её подписка не загружена. Загрузите серверы на странице «Серверы»."),
  all: () => T("под ваш выбор серверов никто не подошёл — работают все, и исключённые тоже. Возможно, провайдер их переименовал — выберите заново."),
  missing: () => T("её подписка не загружена — вместо выбранных серверов работают другие. Загрузите серверы на странице «Серверы»."),
  group: (i) => T("в группе «По приоритету» не осталось серверов: ") + i.what + T(". Возможно, провайдер их переименовал — выберите заново."),
  lists: (i) => T("ещё не скачано: ") + i.what + T(". Этот трафик пока идёт по секциям ниже или напрямую."),
};
function bypassLines() {
  return (S.status.bypass || []).filter((i) => BYPASS_TEXT[i.kind]).map((i) => {
    const s = sectionByRunning(i.section), key = "bypass:" + i.section + ":" + i.kind;
    const mend = ["step", "unloaded", "waiting", "missing"].includes(i.kind) ? h("button", { class: "btn small", type: "button", "data-focus-key": key, onclick: () => go("servers") }, T("Серверы"))
      : i.kind === "lists" ? h("button", { class: "btn small", type: "button", "data-focus-key": key, onclick: () => { go("settings"); focusSoon("lists-now"); } }, T("Обновить списки"))
      : !s ? null
        : h("button", { class: "btn small", type: "button", "data-focus-key": key, onclick: () => { go("sections"); editSection(s, null, undefined, "route"); } },
          i.kind === "empty" || i.kind === "blocked" ? T("Добавить сервер") : T("Выбрать серверы"));
    return h("div", { class: "svc-warn" }, h("span", { class: "grow" }, T("Секция "), h("b", {}, i.section), i.kind === "all" || i.kind === "group" || i.kind === "lists" ? ": " : " ",
      BYPASS_TEXT[i.kind](i), i.kind === "lists" ? null : " " + T("Так с ") + fmtTime(i.since) + "."), " ", mend);
  });
}
// How much of today's traffic for the sections with servers went past the VPN: said also when all is well again
function bypassToday() {
  const by = Object.entries(S.status.bypass_today || {}).filter(([, n]) => n >= 1048576);
  if (!by.length) return null;
  return h("div", { class: "muted" }, T("Сегодня мимо VPN: ") + by.slice(0, 3).map(([name, n]) => fmtBytes(n) + T(" («") + name + T("»)")).join(", ")
    + (by.length > 3 ? " " + T("и ещё %s").replace("%s", by.length - 3) : "") + ".");
}

// 0.5.9: what «Обзор» warns about: the lines of its card, counted there and in the header of every page.
function serviceWarnings() {
  const out = bypassLines();
  // Sections set up so that they will not do what they say: named here, the reasons stand in the flow below.
  // One cause, one line: «Сохранять IP устройств» switched off says at once what it breaks, with one button.
  const probs = problemsOf(S.cfg).filter((p) => p.section.enabled !== false);
  const names = (list) => [...new Set(list.map((p) => p.section.name))];
  const broken = names(probs.filter((p) => p.key !== "srcip")), bySrc = names(probs.filter((p) => p.key === "srcip"));
  if (broken.length) out.push(h("div", { class: "svc-warn" }, T("Не всё сработает как задумано: ") + plural(broken.length, "секция", "секции", "секций") + " (" + firstN(broken, 3) + ")" + T(": причины ниже, в «Как идёт трафик».")));
  const set = S.cfg.settings || {}, excl = !set.preserve_source_ip && (set.excluded_devices || []).length;
  if (bySrc.length || excl) out.push(h("div", { class: "svc-warn" },
    T("Выключено «Сохранять IP устройств», поэтому не сработают: ") + [
      bySrc.length ? T("условия по устройствам") + " (" + firstN(bySrc, 3) + ")" : null,
      excl ? T("исключённые устройства") : null].filter(Boolean).join(T(" и ")) + ".", " ",
    h("button", { class: "btn small", type: "button", "data-focus-key": "srcip-run", onclick: () => srcipRun() }, T("Проверить и включить"))));
  const si = serviceInfo();
  if (si.install) out.push(h("div", { class: "svc-warn" }, si.detail, " ", installCoreButton("primary")));
  // 0.4.7: a plan that ends soon is said before its servers stop answering
  for (const a of quotaAlerts()) out.push(h("div", { class: "svc-warn" }, T("Подписка ") + q(a.name) + ": " + a.q.text.replace(/\.$/, "") + ". ",
    h("button", { class: "btn link-btn", type: "button", onclick: () => go("servers") }, T("Серверы"))));
  const keep = persistWarn();
  if (keep) out.push(keep);
  return out;
}
const issueCount = () => [directNote(), ...serviceWarnings()].filter((el) => el && !el.classList.contains("svc-note")).length
  + (S.connlog && !S.connlog.error ? problems().length : 0)
  // 0.8.0: the banners above the card too: «Работает» in green stood under «сервер не отвечает»
  + Object.keys((S.status || {}).failover || {}).length + Object.keys((S.status || {}).blocked_down || {}).length
  // 0.8.5: and the ones about DNS: it was green over «у устройств не открываются сайты»
  + ((S.status || {}).dns_suspended ? 1 : 0) + ((S.status || {}).dns_failing ? 1 : 0);

// One place for the service: its state, why it is so and the next step, or what it is carrying now.
function serviceCard() {
  const st = S.status, rt = S.runtime, si = serviceInfo();
  const live = st.service === "active";
  const head = h("div", { class: "svc-state" }, h("span", { class: "dot " + si.dot, "aria-hidden": "true" }), h("span", {}, si.label));
  const lines = [];
  if (si.offline) {
    lines.push(h("div", {}, si.detail), h("div", { class: "muted" }, T("На странице — то, что было до ") + fmtClock(S.offline.since) + "."), h("div", {}, retryLink("link-retry")));
  } else if (live) {
    // Right after an apply the way back is one click away, not three levels deep in Settings.
    const back = recentApply();
    lines.push(h("div", { class: "muted" }, T("применено ") + fmtAgo(st.applied_at)));
    // 0.8.5: with nothing changed there was no «Применить» to press after an update, and the core went on as it was
    if (st.rebuild && !dirty() && !st.config_changed) lines.push(h("div", { class: "svc-warn svc-note" },
      T("unikop обновлён, а ядро ещё работает с прежними настройками. Нажмите «Применить», чтобы исправления заработали: открытые соединения прервутся на пару секунд."), " ", applyNowButton(T("Применить"))));
    lines.push(directNote());  // 0.4.7: «Всё напрямую» from «Отладка» is never forgotten
    // 0.5.9: not twice: the result of «Применить» above carries the same button
    if (back && !S.busy && !(S.notice && S.notice.snapshot && !S.notice.mini)) lines.push(h("div", { class: "svc-undo" }, undoButton(back.snapshot, back.at, "svc-undo")));
    if (rt && rt.total) lines.push(h("div", {}, trafficLine(rt), " ", toTraffic()));
    else if (rt && rt.error) lines.push(h("div", { class: "muted" }, errorText(rt.error)));
    lines.push(failuresLine());
    lines.push(bypassToday());
    lines.push(...serviceWarnings());
  } else {
    if (si.detail) lines.push(h("div", {}, si.detail, si.cmd ? [" ", cmd(si.cmd)] : null));
    if (si.logs) lines.push(logsButtons());
    if (si.start) lines.push(h("div", {}, startServiceButton()));
    if (si.apply && st.applied_at) lines.push(h("div", {}, applyNowButton(T("Применить снова"))));
    if (!st.applied_at && S.cfg.sections.length && !si.start) lines.push(h("div", {}, applyNowButton(T("Применить"))));
    if (!S.cfg.sections.length) lines.push(h("div", {}, h("button", { class: "btn small primary", type: "button", onclick: () => go("sections") }, T("Создать секции"))));
    if (st.applied_at) lines.push(persistWarn());
  }
  // 0.4.8: «Работает» in green over two warnings read as «всё хорошо»: the count goes into the headline
  if (live && si.dot === "ok") {
    const n = issueCount();
    if (n) head.replaceChildren(h("span", { class: "dot warn", "aria-hidden": "true" }), h("span", {}, si.label + " · " + plural(n, "проблема", "проблемы", "проблем")));
  }
  return h("div", { class: "card svc" }, h("div", { class: "card-body", "data-focus-key": "svc", tabindex: "-1" }, head, lines));
}
// The service's own errors: the «Логи» page with them, and the command for SSH folded under it.
const logsButtons = () => h("div", { class: "toolbar" },
  h("button", { class: "btn small", type: "button", onclick: () => { S.logs.level = "error"; S.logs.source = ""; go("logs"); } }, icon("file"), T("Открыть логи")),
  h("details", { class: "ssh-fold" }, h("summary", {}, T("По SSH")), cmd("journalctl -u unikop -n 50")));

// «Служба работает» says nothing about whether traffic goes through: the last 15 minutes' failures
// stand under it, the same count the «Трафик» menu item and its card show.
const toTraffic = (label, hash) => h("button", { class: "link-btn go", type: "button", onclick: () => go(hash || "monitor") }, label || T("Трафик"), h("span", { "aria-hidden": "true" }, " →"));
function failuresLine() {
  const log = S.connlog;
  if (!log) return h("div", { class: "muted" }, T("Проверяю сбои за 15 минут…"));
  if (log.error) return h("div", { class: "muted" }, T("Сбои за 15 минут не проверены: история соединений не загрузилась."));
  const list = problems();
  if (!list.length) return h("div", { class: "svc-line" }, h("span", { class: "dot ok", "aria-hidden": "true" }), T("Сбоев за 15 минут нет"));
  // «2 проблемы за 15 мин · NL не ответил вовремя (Заблокированное) и ещё 1 →»: one separator, no nesting.
  const p = list[0];
  let first = problemTitle(p);
  if (p.outbound) {
    const r = connRoute(p.latest), what = errDiagnosis(p.latest).title.replace(/^Сервер «[^»]*» /, "").replace(/^Server "[^"]*" /, "");
    first = tagLabel(p.outbound) + " " + what + (r.sec ? " (" + r.sec.name + ")" : "");
  }
  return h("div", { class: "svc-line warn" }, h("span", { class: "dot " + (p.sev === "high" ? "err" : "warn"), "aria-hidden": "true" }),
    h("span", {}, h("b", {}, problemCount(list) + T(" за 15 мин")), " · " + first + (list.length > 1 ? " " + T("и ещё %s").replace("%s", list.length - 1) : ""), " ",
      toTraffic(T("Подробнее"), "monitor/conns?state=error&win=15")));
}
// Failures of the last 15 minutes by section: a section whose server fails is not «→ NL ● 87 мс».
function sectionFailures() {
  const by = {};
  if (!S.connlog || S.connlog.error) return by;
  for (const p of problems()) {
    if (!p.outbound) continue;
    const sec = connRoute(p.latest).sec;
    if (sec) (by[sec.name] = by[sec.name] || []).push(p);
  }
  return by;
}

// The README's picture, live: devices → UniFi → entry points → sections in order → the rest.
function flowCard() {
  const rt = S.runtime;
  const groupOf = (s) => rt && !rt.error ? (rt.groups || []).find((g) => sectionByRunning(g.section) === s) : null;  // 0.7.1: renamed in the draft, it still runs
  const where = (s, failing) => {
    if (s.action !== "connection") return actionChip(s);
    const g = groupOf(s);
    const chip = (text) => { const c = actionChip(s, text); if (failing) c.classList.add("warn"); return c; };
    if (!g) return chip(routeSummary(s));
    const now = g.members.find((m) => m.tag === g.now) || {};
    return chip(memberLabel(g, g.now || "") + (now.delay && !failing ? " · " + now.delay + T(" мс") : ""));
  };
  const fails = sectionFailures();
  // What would make a section not do what it says, and the servers that fail now: under its step,
  // with the fix, not only behind the click on «Секции».
  const issues = (s, i) => {
    const probs = sectionProblems(s, i), bad = fails[s.name] || [];
    if (!probs.length && !bad.length) return null;
    const errs = bad.reduce((a, p) => a + p.rows.length, 0);
    // «Сохранять IP устройств» is explained once, in the service card above, with its button: here only the chip.
    const srcipChip = (p) => h("div", { class: "flow-issue" }, h("button", { type: "button", class: "chip warn", onclick: () => focusKey("srcip-run") }, p.chip, h("span", { "aria-hidden": "true" }, "\u00a0→")));
    return h("div", { class: "flow-issues" },
      probs.map((p) => p.key === "srcip" ? srcipChip(p) : h("div", { class: "flow-issue" }, h("span", { class: "chip warn" }, T("не сработает")), h("span", { class: "grow" }, p.text),
        p.fix ? h("button", { class: "btn small", type: "button", "data-focus-key": "flow-fix:" + i + ":" + p.key, onclick: () => { p.fix.run(); render(); focusKey("apply"); } }, p.fix.label)
          : h("button", { class: "btn small", type: "button", onclick: () => { go("sections"); editSection(s, null, undefined, p.tab); } }, T("Добавить условия")))),
      bad.length ? h("div", { class: "flow-issue" }, h("span", { class: "chip warn" }, T("сбои")),
        h("span", { class: "grow" }, T("Сервер «") + tagLabel(bad[0].outbound) + T("»: ") + plural(errs, "ошибка", "ошибки", "ошибок") + T(" за 15 минут.")),
        toTraffic(T("Что случилось"), "monitor/conns?state=error&win=15&srv=" + encodeURIComponent(bad[0].outbound))) : null);
  };
  // 0.4.8: the draft is drawn (its fixes and its editor are here), and what is not running yet says so:
  // under «Работает · применено …» an unapplied change must not read as live.
  let running = null;
  try { running = JSON.parse(S.applied || S.saved || "null"); } catch (_) { /* nothing applied yet */ }
  const runSecs = running && Array.isArray(running.sections) && (dirty() || S.applied !== S.saved) ? running.sections : null;
  // key order is no change
  const sameJson = (v) => JSON.stringify(v, (k, x) => x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x);
  // Moved = its place among the sections both lists share: deleting or adding one does not move the rest.
  // 0.7.1: a renamed section is the same one, not a new one beside a deleted one
  const kept = runSecs ? runSecs.map((r) => sectionByRunning(r.name)).filter(Boolean) : [];
  const keptNow = S.cfg.sections.filter((s) => kept.includes(s));
  const pendingMark = (s) => {
    if (!runSecs) return null;
    const j = runSecs.findIndex((r) => sectionByRunning(r.name) === s);
    if (j < 0) return h("span", { class: "chip mark" }, T("новая · после «Применить»"));
    return kept.indexOf(s) !== keptNow.indexOf(s) || sameJson(runSecs[j]) !== sameJson(s) ? h("span", { class: "chip mark" }, T("изменена · после «Применить»")) : null;
  };
  const gone = runSecs ? runSecs.filter((r) => !sectionByRunning(r.name)).map((r) => "«" + r.name + "»") : [];
  const off = S.cfg.sections.filter((s) => s.enabled === false).length;
  // Entry names only: the ports are the router's business and live on «Точки входа».
  const entries = S.cfg.entries.map((e) => e.name || e.id).join(", ");
  const steps = [h("li", { class: "flow-src" }, h("span", { class: "muted" }, T("Устройства → правило UniFi (Policy Engine) → ")), entries || h("span", {}, T("точек входа нет · "), h("button", { class: "btn link-btn", type: "button", onclick: () => go("setup") }, T("Как подключить"))))];
  // Disabled sections keep their number, greyed: the order reads the same as on «Секции».
  S.cfg.sections.forEach((s, i) => {
    const isOff = s.enabled === false;
    steps.push(h("li", { class: isOff ? "off" : null }, h("button", { type: "button", class: "flow-step", "data-focus-key": "flow:" + i, onclick: () => { go("sections"); editSection(s); } },
      h("span", { class: "flow-n", style: isOff || i >= CAT_SLOTS ? null : "--sec:" + catInfo(s.name).color }, i + 1),
      h("span", { class: "flow-what" }, h("span", { class: "flow-name" }, s.name, pendingMark(s), isOff ? null : schedChip(s)), h("span", { class: "muted" }, isOff ? T("выключена — пропускается") : condSummary(s))),
      h("span", { class: "flow-to" }, isOff ? null : ["→ ", where(s, !!fails[s.name])])), isOff ? null : issues(s, i)));
  });
  steps.push(h("li", { class: "flow-rest" }, h("span", { class: "flow-what" }, h("span", { class: "flow-name" }, T("Всё остальное"))), h("span", { class: "flow-to" }, "→ ", h("span", { class: "chip" }, T("Напрямую")))));
  const desc = T("Секции проверяются сверху вниз, первая подходящая забирает соединение.") + (off ? " " + T("Выключено: ") + off + "." : "")
    + (gone.length ? " " + T("Удалены, работают до «Применить»: ") + gone.join(", ") + "." : "");
  return card(T("Как идёт трафик"), desc, null,
    h("ol", { class: "flow" }, steps), { help: helpLink("how", T("Как идёт трафик")) });
}

// A server's delay as a word and a dot: the dot carries the speed, the number stays in text colour.
// tested: this page's own check just now ({delay} or {delay: null} for no answer); else the core's last.
const DELAY_SLOW = 300, DELAY_BAD = 800;
function delayBadge(d, failed) {
  if (failed) return h("span", { class: "srv-delay bad" }, h("span", { class: "dot err", "aria-hidden": "true" }), T("нет ответа"));
  if (!d) return h("span", { class: "srv-delay none muted" }, T("не проверен"));
  const cls = d <= DELAY_SLOW ? "ok" : d <= DELAY_BAD ? "warn" : "err";
  return h("span", { class: "srv-delay " + cls }, h("span", { class: "dot " + cls, "aria-hidden": "true" }), d + T(" мс"));
}
// Servers checked from this page: {tag: {delay, at}}; the core's history catches up on the next refresh.
S.tested = S.tested || {};
S.openGroups = S.openGroups || {};
// One reading of a server's state everywhere (tiles, the server card): this page's check, else the core's
// last probe, where 0 with a probe time means it did not answer — not «не проверен».
const memberDelay = (m) => {
  const t = S.tested[m.tag];
  if (t && t.at > Date.now() - 60000) return { d: t.delay, failed: !t.delay };
  const rt = S.runtime && !S.runtime.error ? S.runtime : null;
  const last = rt && rt.delays && m.tag in rt.delays ? rt.delays[m.tag] : m.delay;
  return { d: last, failed: !last && !!(rt && rt.probed && rt.probed[m.tag]) };
};
const typeLabel = (t) => ({ URLTest: T(MODES.urltest), Selector: T("Группа"), Direct: T("Напрямую") })[t] || t || "";

async function selectMember(g, tag) {
  try {
    await api("groups/" + encodeURIComponent(g.tag) + "/select", { method: "POST", body: { name: tag } });
    await loadRuntime(); render(); focusKey("srv:" + g.tag + ":" + tag);
  } catch (er) { toast(plainError(er.message).text, "err"); }
}
// A group's check just now: sing-box answers with the servers that answered, the others get «нет ответа».
function noteTested(g, r) {
  const now = Date.now();
  g.members.forEach((m) => { if (!/^(ut|fb|s|fo):/.test(m.tag)) S.tested[m.tag] = { delay: (r || {})[m.tag] || null, at: now }; });
}
async function testMember(g, tag, btn) {
  if (btn && !hold(btn)) return;
  try {
    const r = await api("proxies/test", { method: "POST", body: { tag } });
    S.tested[tag] = { delay: r.delay || null, at: Date.now() };
    // 0.5.0: the tile's number changes in place; the reader hears it
    announce(memberLabel(g, tag) + ": " + (r.delay ? r.delay + T(" мс") : T("нет ответа")));
  } catch (er) { toast(plainError(er.message).text, "err"); }
  await loadRuntime(); render(); focusKey("srv-test:" + tag);
}
async function testGroup(g, btn) {
  if (btn && !hold(btn)) return;
  try {
    const r = await api("groups/" + encodeURIComponent(g.tag) + "/test", { method: "POST", body: {} }) || {};
    noteTested(g, r);
    const all = serversOf(g), ok = all.filter((m) => r[m.tag]).length;
    announce(T("Задержка проверена: отвечают ") + ok + T(" из ") + all.length);
  } catch (er) { toast(plainError(er.message).text, "err"); }
  await loadRuntime(); render(); focusKey("grp-test:" + g.tag);
}

// Every server of a group as a tile: name, protocol, delay; the current one framed. In «Вручную» a
// tile is the choice itself; in the automatic modes it only shows, and each can be checked alone.
function serversGrid(g) {
  const pickable = g.type === "selector";
  return h("div", { class: "srv-grid", role: pickable ? "group" : "list", "aria-label": T("Серверы секции ") + g.section },
    g.members.map((m) => {
      const cur = m.tag === g.now, md = memberDelay(m), name = memberLabel(g, m.tag);
      const main = h(pickable ? "button" : "div", Object.assign({ class: "srv-main" }, pickable
        ? { type: "button", "aria-pressed": String(cur), "data-focus-key": "srv:" + g.tag + ":" + m.tag, onclick: () => { if (!cur) selectMember(g, m.tag); } }
        : {}),
        h("span", { class: "srv-name" }, name, cur ? h("span", { class: "srv-now" }, T("сейчас")) : null),
        h("span", { class: "srv-meta" }, h("span", { class: "muted srv-fmt", title: m.format || null }, m.format || typeLabel(m.type)), delayBadge(md.d, md.failed)));
      const canTest = m.tag !== "direct" && !/^(ut|fb):/.test(m.tag);
      // 0.5.9: the whole tile is the item: a list may hold nothing else, and the check stood in it directly
      return h("div", { class: "srv-tile" + (cur ? " now" : "") + (md.failed ? " down" : ""), role: pickable ? null : "listitem" },
        main,
        canTest ? h("button", { class: "btn small ghost srv-test", type: "button", title: T("Проверить сервер"), "aria-label": T("Проверить сервер") + ": " + name,
          "data-focus-key": "srv-test:" + m.tag, onclick: (ev) => testMember(g, m.tag, ev.currentTarget) }, icon("refresh")) : null);
    }));
}

function groupsRuntimeCard() {
  const rt = S.runtime;
  // Rows, not a table: on a phone the row wraps under its name and the servers' tiles take the full width.
  const head = h("div", { class: "grp-row grp-head", "aria-hidden": "true" },
    h("span", {}, T("Секция")), h("span", {}, T("Сейчас")), h("span", { class: "num" }, T("Задержка")), h("span", { class: "hide-sm" }, T("6 часов"), h("span", { class: "spark-key" }, h("span", { class: "spark-miss", "aria-hidden": "true" }), T("нет ответа"))), h("span", {}));
  const rows = rt.groups.map((g, i) => {
    const now = g.members.find((m) => m.tag === g.now) || {};
    const open = !!S.openGroups[g.tag];
    const nd = memberDelay(now);
    const pick = g.type === "selector"
      ? select(g.now, g.members.map((m) => ({ v: m.tag, t: memberLabel(g, m.tag) + (m.delay ? " · " + m.delay + T(" мс") : "") })), { "aria-label": T("Сервер секции") + " " + g.section, onchange: (e) => selectMember(g, e.target.value) })
      : h("span", { class: "grp-now" }, longName(memberLabel(g, g.now || "")));
    const gridId = "srv-grid-" + i;
    return h("div", { class: "grp" + (open ? " open" : "") },
      h("div", { class: "grp-row" },
        h("span", { class: "grp-name" }, longName(g.section), " ", h("span", { class: "chip" }, groupName(g.tag) ? tagLabel(g.tag) : T(MODES[g.type]))),
        h("span", { class: "grp-pick" }, h("span", { class: "grp-lbl muted", "aria-hidden": "true" }, T("Сейчас:")), pick),
        h("span", { class: "num grp-delay" }, now.tag ? delayBadge(nd.d, nd.failed) : "—"),
        h("span", { class: "hide-sm" }, sparkMisses(sparkline(S.history && S.history.series ? S.history.series[g.tag] : null))),
        h("span", { class: "toolbar grp-act" },
          h("button", { class: "btn small", type: "button", "aria-expanded": String(open), "aria-controls": open ? gridId : null, "data-focus-key": "grp-open:" + g.tag,
            onclick: () => { S.openGroups[g.tag] = !open; render(); focusKey("grp-open:" + g.tag); } },
            (open ? T("Скрыть") : T("Серверы")) + " · " + serversOf(g).length),
          h("button", { class: "btn small", type: "button", "data-focus-key": "grp-test:" + g.tag, "aria-label": T("Проверить задержку") + ": " + g.section + (groupName(g.tag) ? " · " + groupName(g.tag) : ""), onclick: (ev) => testGroup(g, ev.currentTarget) }, T("Проверить")))),
      open ? h("div", { class: "grp-grid", id: gridId }, serversGrid(g)) : null);
  });
  return card(T("Выбор серверов"), T("Какой сервер работает сейчас и с какой задержкой; в режиме «Вручную» — выбор нажатием."), null,
    h("div", { class: "groups-rt" }, head, rows), { help: helpLink("groups", T("Выбор серверов")) });
}

function eventsCard() {
  const ev = (S.history && S.history.events) || [];
  // History is sampled once a minute: a switch and a switch back between two samples leave no trace,
  // so the newest entry can disagree with what is selected now. 0.4.6: the server selected now is the
  // top row («сейчас»), not a footnote explaining why the table looks wrong.
  const groups = (S.runtime && S.runtime.groups) || [], seen = new Set(), now = [];
  for (const e of ev) {
    if (seen.has(e.group)) continue;
    seen.add(e.group);
    const g = groups.find((x) => x.tag === e.group);
    if (g && g.now && g.now !== e.to) now.push({ group: e.group, to: g.now });
  }
  const row = (e, cur) => h("tr", { class: cur ? "ev-now" : null },
    h("td", { class: "muted" }, cur ? T("сейчас") : fmtTime(e.ts)), h("td", {}, longName(tagSection(e.group) || tagLabel(e.group)), groupName(e.group) ? h("div", { class: "muted small" }, longName(groupName(e.group))) : null),
    // 0.4.8: on a phone the reason (why it switched) stays, as a second line under the switch
    h("td", { class: "ev-switch" }, cur ? null : [longName(tagLabel(e.from)), h("span", { class: "muted" }, " → ")], longName(tagLabel(e.to)),
      !cur && e.reason ? h("div", { class: "muted show-sm" }, e.reason) : null),
    h("td", { class: "muted hide-sm" }, cur ? T("текущий выбор") : e.reason));
  const body = ev.length ? h("table", { class: "fit events" }, h("thead", {}, h("tr", {}, h("th", {}, T("Когда")), h("th", {}, T("Секция")), h("th", {}, T("Переключение")), h("th", { class: "hide-sm" }, T("Причина")))),
    h("tbody", {}, now.map((e) => row(e, true)), ev.slice(0, 20).map((e) => row(e, false))))
    : h("div", { class: "empty" }, T("Переключений пока нет. История пишется раз в минуту, пока работает панель."));
  return card(T("Переключения серверов"), null, null, h("div", { class: "table-wrap" }, body));
}

// ------------------------------------------------------------------ sections
const referenced = (s) => ST().dns_detour_section === s.name || ST().lists_via_section === s.name;
// What makes a section not do what it says, with the fix when there is one. Shared by the table's
// chips and the check before «Применить».
function sectionProblems(s, i) {
  if (s.enabled === false) return [];
  const out = [];
  if (!hasConditions(s) && !referenced(s)) out.push({ key: "empty", chip: T("нет условий"), text: T("Секция не ловит трафик: добавьте условия."), tab: "cond" });
  const cov = coverage(s, S.cfg.sections.slice(0, i));
  if (cov.all) {
    out.push({ key: "covered", chip: T("перекрыта ") + q(cov.all), text: T("Всё, что она ловит, раньше забирает секция ") + q(cov.all) + T(" выше."), tab: "place",
      fix: { label: T("Поставить перед ") + q(cov.all), run: () => {
        const list = S.cfg.sections, from = list.indexOf(s);
        list.splice(from, 1); list.splice(list.findIndex((x) => x.name === cov.all), 0, s);
      } } });
  }
  if (usesDevices(s) && !ST().preserve_source_ip) {
    out.push({ key: "srcip", chip: T("не сработает: условия по устройствам"), text: T("Условия по устройствам не сработают, пока выключено «Сохранять IP устройств»: роутер проверит, доходят ли адреса устройств, и включит его."),
      fix: { label: T("Проверить и включить"), run: () => srcipRun() } });
  }
  return out;
}
// Chips that open their explanation and the fix in place: hover is not the only way to read them.
let openWarn = null;
function warningChips(s, i) {
  const probs = sectionProblems(s, i);
  if (!probs.length) return null;
  const id = (p) => s.name + "|" + p.key;
  const shown = probs.find((p) => openWarn === id(p));
  const stop = (e) => e.stopPropagation();
  return h("div", { class: "warns", onclick: stop },
    probs.map((p) => h("button", { type: "button", class: "chip warn", "aria-expanded": String(shown === p), "data-focus-key": "warn:" + id(p),
      onclick: () => { openWarn = shown === p ? null : id(p); render(); focusKey("warn:" + id(p)); } }, p.chip)),
    shown ? h("div", { class: "note warn-note" }, h("div", {}, shown.text),
      h("div", { class: "toolbar wrap" }, shown.fix
        ? h("button", { class: "btn small", type: "button", onclick: () => { shown.fix.run(); openWarn = null; render(); } }, shown.fix.label)
        : h("button", { class: "btn small", type: "button", onclick: () => editSection(s, null, undefined, shown.tab) }, T("Добавить условия")))) : null);
}
function newSection(over) {
  return Object.assign({ name: "", enabled: true, action: "connection", connections: [], urltest: { enabled: false }, fallback: { enabled: false, groups: [] },
    destinations: "", lists: [], rule_sets: [], ports: "", devices: [], all_traffic_devices: [], entries: [], all_traffic: false }, over || {});
}
function uniqueName(base) {
  let name = base, n = 2;
  while (S.cfg.sections.some((s) => s.name === name)) name = base + " " + n++;
  return name;
}
// An empty list starts from the usual three: ads blocked, Russian services direct, the blocked rest through
// a server. The third needs the reader's server, so it opens in the editor; leaving it says what is missing.
function startTemplate() {
  const have = (id) => S.lists.some((l) => l.id === id);
  if (have("ads")) S.cfg.sections.push(tagUid(newSection({ name: uniqueName(T("Реклама")), action: "block", lists: ["ads"] })));
  if (have("ru_only")) S.cfg.sections.push(tagUid(newSection({ name: uniqueName(T("Российское")), action: "bypass", lists: ["ru_only"] })));
  const third = { name: uniqueName(T("Заблокированное")), lists: have("ru_blocked_all") ? ["ru_blocked_all"] : [] };
  // With a server in the shared list (the guide's «Ваш VPN» step) the third is complete at once.
  const vpn = (S.cfg.servers || [])[0];
  if (vpn) {
    S.cfg.sections.push(tagUid(newSection(Object.assign(third, { connections: [{ type: "server", name: vpn.name }] }))));
    render();
    toast(T("Добавлены три секции; «Заблокированное» идёт через ") + q(vpn.name) + T(". Осталось нажать «Применить»."), "ok");
    return;
  }
  render();
  const open = () => editSection(null, third, undefined, "route", { focus: "add-conn",
    onCancel: () => toast(T("Секция ") + q(third.name) + T(" не добавлена: ей нужен сервер."), "warn", { label: T("Открыть снова"), run: open }) });
  toast(T("Добавлены «Реклама» и «Российское». Осталось дать «Заблокированному» сервер."), "ok");
  open();
}
const isTyping = (e) => e.target.closest && e.target.closest("input,textarea,select,[contenteditable]");
// Failures stand as full-height marks on the line and, not by colour alone, as a number beside it.
function sparkMisses(svg) {
  const n = +svg.dataset.miss || 0;
  return h("span", { class: "spark-wrap" }, svg, n ? h("span", { class: "spark-n", title: T("Отрезков без ответа за 6 часов") }, "× " + n) : null);
}
VIEWS.sections = () => {
  const list = S.cfg.sections;
  if (!list.length) {
    return card(T("Секции"), null, null, h("div", { class: "empty" },
      h("p", {}, T("Секций пока нет. Секция — это правило: «такие сайты или устройства → через такой сервер / напрямую / блокировать».")),
      h("p", {}, T("Шаблон создаст три секции: «Реклама» блокируется, «Российское» идёт напрямую, «Заблокированное» — через ваш сервер.")),
      h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: startTemplate, "data-focus-key": "add-section" }, T("Начать с шаблона")),
        h("button", { class: "btn", onclick: () => editSection(null), title: "N", "aria-keyshortcuts": "N" }, T("Пустая секция")))));
  }
  const keys = (i) => (e) => {
    if (!e.altKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
    e.preventDefault();
    if (S.secFilter.trim()) return;
    const d = e.key === "ArrowUp" ? -1 : 1;
    if (i + d < 0 || i + d >= list.length) return;
    move(list, i, d); focusKey("sec:" + (i + d));
  };
  // Several sections at once: tick them, then switch them on or off or move them to an end of the list.
  const sel = S.secSel || (S.secSel = new Set());
  [...sel].forEach((u) => { if (!list.some((x) => x._uid === u)) sel.delete(u); });
  const tick = (s) => h("input", { type: "checkbox", class: "sec-tick", checked: sel.has(s._uid) || null, "aria-label": T("Выбрать: ") + s.name, "data-focus-key": "tick:" + s._uid,
    onclick: (e) => e.stopPropagation(), onchange: (e) => { if (e.target.checked) sel.add(s._uid); else sel.delete(s._uid); render(); focusKey("tick:" + s._uid); } });
  // 0.5.0: under a search «выбрать все» is all the found ones: it took the hidden rows too, and
  // «Выключить» then switched off sections nobody saw.
  const rowQ = (s) => (s.name + " " + condSummary(s) + " " + routeSummary(s)).toLowerCase();
  const shown = () => { const qs = S.secFilter.trim().toLowerCase(); return qs ? list.filter((s) => rowQ(s).includes(qs)) : list; };
  const tickAll = h("input", { type: "checkbox", class: "sec-tick", "aria-label": T("Выбрать все секции"), "data-focus-key": "tick:all",
    onchange: (e) => { shown().forEach((x) => (e.target.checked ? sel.add(x._uid) : sel.delete(x._uid))); render(); focusKey("tick:all"); } });
  const tickAllState = () => { const vis = shown(), on = vis.filter((x) => sel.has(x._uid)).length; tickAll.checked = !!vis.length && on === vis.length; tickAll.indeterminate = sel.size > 0 && !tickAll.checked; };
  tickAllState();
  // On a phone the row is the section and its switch: the ticks wait for «Выбрать», the arrows for the
  // editor's «Место в списке».
  const selecting = sel.size > 0 || S.secSelMode;
  const body = h("table", { class: "fit sec-table" + (selecting ? " selecting" : "") + (S.secOrderMode ? " ordering" : "") },
    h("thead", {}, h("tr", {}, h("th", { class: "tick" }, tickAll), h("th", { class: "num" }, h("span", { class: "visually-hidden" }, T("Порядок"))), h("th", { class: "order" }, h("span", { class: "visually-hidden" }, T("Переместить"))),
      h("th", {}, T("Секция")), h("th", { class: "hide-sm md-cond" }, T("Условия")), h("th", { class: "hide-sm" }, T("Действие")), h("th", { class: "num" }, T("Вкл.")))),
    h("tbody", {},
      list.map((s, i) => {
        const change = sectionChange(s);
        return h("tr", { class: "clickable" + (s.enabled === false ? " off" : "") + (sel.has(s._uid) ? " is-selected" : ""), onclick: () => editSection(s), "data-q": rowQ(s), "data-i": i },
          // The whole cell ticks: a finger rarely lands on a 22px box.
          h("td", { class: "tick", onclick: (e) => { e.stopPropagation(); if (e.target === e.currentTarget) e.currentTarget.querySelector("input").click(); } }, tick(s)),
          // The section's colour on «Трафик», so its bars there are found here.
          h("td", { class: "idx" }, i < CAT_SLOTS ? h("i", { class: "key sec-key " + catInfo(s.name).cls, style: "background-color:" + catInfo(s.name).color, "aria-hidden": "true" }) : null, i + 1),
          h("td", { class: "order shrink" }, orderButtons(list, i, null, s.name)),
          h("td", {}, h("div", { class: "cell-main" }, sectionIco(s), h("div", { class: "cell-text" }, rowLink(s.name, () => editSection(s), "sec:" + i, keys(i)),
            change ? h("span", { class: "chip mark" }, change === "new" ? T("новая") : T("изменена")) : null,
            s.enabled === false ? h("span", { class: "chip" }, T("выключена")) : null,
            s.enabled !== false ? schedChip(s) : null,
            h("div", { class: "show-sm muted" }, condSummary(s)),
            h("div", { class: "show-sm" }, actionChip(s), warningChips(s, i)),
            // 0.4.6: between phone and wide screen the conditions go under the name, so «Действие» and «Вкл.» stay in sight
            h("div", { class: "show-md muted" }, condSummary(s), warningChips(s, i))))),
          h("td", { class: "muted hide-sm md-cond" }, condSummary(s), warningChips(s, i)),
          h("td", { class: "hide-sm" }, actionChip(s)),
          h("td", { class: "actions" }, toggle(s.enabled !== false, (v) => { s.enabled = v; render(); }, { name: T("Секция включена") + ": " + s.name })));
      }),
      h("tr", { class: "rest" },
        h("td", { class: "tick" }), h("td", { class: "idx" }), h("td", { class: "order" }),
        h("td", {}, h("div", { class: "cell-main" }, rowIco("direct"), h("div", { class: "cell-text" }, T("Всё остальное"), h("div", { class: "show-sm muted" }, T("не подошло ни в одну секцию")), h("div", { class: "show-md muted" }, T("не подошло ни в одну секцию")), h("div", { class: "show-sm" }, h("span", { class: "chip" }, T("Напрямую")))))),
        h("td", { class: "hide-sm md-cond" }, T("не подошло ни в одну секцию")),
        h("td", { class: "hide-sm" }, h("span", { class: "chip" }, T("Напрямую"))),
        h("td", {}))));
  // A filter once the list grows, and switching all the found ones at once.
  const bulk = h("div", { class: "toolbar wrap bulk-bar" });
  const filterRows = () => {
    const qs = S.secFilter.trim().toLowerCase();
    const hit = [];
    body.querySelectorAll("tbody tr[data-q]").forEach((tr) => { const ok = !qs || tr.dataset.q.includes(qs); tr.classList.toggle("hidden-row", !ok); if (ok) hit.push(list[+tr.dataset.i]); });
    bulk.style.display = qs ? "" : "none";
    // 0.5.0: among the found rows «Ниже» swapped places with a hidden one and nothing seemed to move.
    body.classList.toggle("filtered", !!qs);
    tickAllState();
    if (!qs) return;
    const set = (v) => () => { hit.forEach((s) => { s.enabled = v; }); render(); };
    fill(bulk, h("span", { class: "muted" }, T("Найдено: ") + hit.length),
      hit.length ? h("button", { class: "btn small", type: "button", onclick: set(true) }, T("Включить найденные")) : null,
      hit.length ? h("button", { class: "btn small", type: "button", onclick: set(false) }, T("Выключить найденные")) : null);
  };
  const search = list.length >= 5 || S.secFilter ? h("input", { type: "search", value: S.secFilter, "aria-label": T("Найти секцию"), placeholder: T("Найти секцию"), "data-focus-key": "sec-filter",
    oninput: (e) => { S.secFilter = e.target.value; filterRows(); } }) : null;
  filterRows();
  const picked = list.filter((x) => sel.has(x._uid));
  const bulkSel = picked.length ? h("div", { class: "toolbar wrap sel-bar", role: "group", "aria-label": T("Действия с выбранными") },
    h("b", {}, T("Выбрано: ") + picked.length),
    h("button", { class: "btn small", type: "button", onclick: () => { picked.forEach((x) => { x.enabled = true; }); render(); } }, T("Включить")),
    h("button", { class: "btn small", type: "button", onclick: () => { picked.forEach((x) => { x.enabled = false; }); render(); } }, T("Выключить")),
    h("button", { class: "btn small", type: "button", onclick: () => { S.cfg.sections = [...picked, ...list.filter((x) => !sel.has(x._uid))]; render(); } }, T("В начало списка")),
    h("button", { class: "btn small", type: "button", onclick: () => { S.cfg.sections = [...list.filter((x) => !sel.has(x._uid)), ...picked]; render(); } }, T("В конец списка")),
    h("button", { class: "btn small ghost", type: "button", onclick: () => { sel.clear(); S.secSelMode = false; render(); focusKey("tick:all"); } }, T("Снять выбор")))
    : S.secSelMode ? h("div", { class: "toolbar wrap sel-bar", role: "group" }, h("span", { class: "muted grow" }, T("Отметьте секции, чтобы включить, выключить или переместить их вместе.")),
      h("button", { class: "btn small ghost", type: "button", onclick: () => { S.secSelMode = false; render(); focusKey("sec-select"); } }, T("Готово"))) : null;
  const selectBtn = h("button", { class: "btn show-sm-flex", type: "button", "aria-pressed": String(selecting), "data-focus-key": "sec-select",
    onclick: () => { S.secSelMode = !selecting; if (!S.secSelMode) sel.clear(); render(); } }, T("Выбрать"));
  // On a phone the arrows wait behind «Порядок»: then each row carries them at a finger's size.
  const orderBtn = list.length > 1 ? h("button", { class: "btn show-sm-flex", type: "button", "aria-pressed": String(!!S.secOrderMode), "data-focus-key": "sec-order",
    onclick: () => { S.secOrderMode = !S.secOrderMode; render(); focusKey("sec-order"); } }, S.secOrderMode ? T("Готово") : T("Порядок")) : null;
  const add = h("button", { class: "btn" + (changes().length ? "" : " primary"), onclick: () => editSection(null), "data-focus-key": "add-section", title: T("Клавиша N"), "aria-keyshortcuts": "N" }, icon("plus"), T("Добавить секцию"), kbd("N"));
  return card(T("Все секции"), [T("Проверяются сверху вниз, срабатывает первая подходящая."), " ",
      h("span", { class: "hide-sm-inline" }, T("Переместить: стрелки или Alt+↑/↓ на названии.")), h("span", { class: "show-sm-inline" }, T("Переместить: «Порядок»."))],
    h("div", { class: "sec-tools" }, search, add, selectBtn, orderBtn), [bulkSel, bulk, h("div", { class: "table-wrap" }, body)], { help: helpLink("how", T("Секции")) });
};

// ------------------------------------------------------------------ section editor
const PORTS_RE = /^\s*\d{1,5}(\s*-\s*\d{1,5})?(\s*,\s*\d{1,5}(\s*-\s*\d{1,5})?)*\s*$/;
const portsOk = (p) => !String(p || "").trim() || (PORTS_RE.test(p) && String(p).match(/\d+/g).every((n) => +n >= 1 && +n <= 65535));
// The editor is the rule as one sentence, then three steps that open in place: what it catches,
// where it sends, its place in the order. step: which one opens first (a new section: «Что попадает»;
// one that already catches something, like a copy or the template: «Куда отправлять»).
const STEPS = [["cond", "Что попадает"], ["route", "Куда отправлять"], ["place", "Место в списке"]];
// 0.5.0: a section on only on some days and hours. The router switches it (a rebuild: the core restarts
// for a few seconds at those moments); a window that ends before it starts runs past midnight.
const TIME_OK = (v) => /^([01]\d|2[0-3]):[0-5]\d$/.test(String(v || ""));
const DAY_NAMES = () => [T("Пн"), T("Вт"), T("Ср"), T("Чт"), T("Пт"), T("Сб"), T("Вс")];
// what a screen reader says for each: «Пн» alone is read letter by letter
const DAY_FULL = () => [T("понедельник"), T("вторник"), T("среда"), T("четверг"), T("пятница"), T("суббота"), T("воскресенье")];
function schedText(sch) {
  const d = [...(sch.days || [])].sort(), names = DAY_NAMES();
  // consecutive days as a range: Пн–Пт
  const runs = [];
  d.forEach((x) => { const r = runs[runs.length - 1]; if (r && r[1] === x - 1) r[1] = x; else runs.push([x, x]); });
  const days = d.length === 7 ? T("каждый день") : runs.map(([a, b]) => a === b ? names[a] : names[a] + (b === a + 1 ? ", " : "–") + names[b]).join(", ");
  return days + " " + (sch.from === sch.to ? T("весь день") : sch.from + "–" + sch.to);
}
const schedChip = (s) => (s.schedule ? h("span", { class: "chip sched-chip" }, h("span", { class: "visually-hidden" }, T("по расписанию") + ": "), schedText(s.schedule)) : null);
function scheduleField(w, paint, changed) {
  const on = !!w.schedule;
  const tg = toggle(on, (v) => {
    if (v) w.schedule = { days: [0, 1, 2, 3, 4], from: "09:00", to: "18:00" }; else delete w.schedule;
    paint(); focusKey(v ? "sched-days" : "sched-on");
  }, { inLabel: true });
  tg.querySelector("input").dataset.focusKey = "sched-on";
  const sw = h("label", { class: "checks" }, tg, T("Работает только по расписанию"));
  if (!on) return field(T("Расписание"), sw, T("Например, игровые сервисы — только по выходным, рабочие — по будням днём."));
  const sch = w.schedule, names = DAY_NAMES(), full = DAY_FULL();
  const days = h("div", { class: "checks sched-days", role: "group", "aria-label": T("Дни") }, names.map((n, i) => h("label", {},
    h("input", { type: "checkbox", checked: sch.days.includes(i), "aria-label": full[i], "data-focus-key": i ? null : "sched-days", "data-field": i ? null : "sched-days",
      onchange: (e) => { sch.days = sch.days.filter((x) => x !== i); if (e.target.checked) sch.days.push(i); sch.days.sort(); changed(); } }), n)));
  // «с» alone would be the seconds' unit in English: each time gets its own word
  const spans = () => (TIME_OK(sch.from) && TIME_OK(sch.to) && sch.to < sch.from ? T("Окно заходит за полночь: до ") + sch.to + T(" следующего дня. ")
    : sch.from === sch.to ? T("Начало и конец совпадают — весь день. ") : "");
  const said = h("span", {}, spans());
  // 0.8.5: a browser says «change» after every digit and arrow. The fields were drawn again each time, the caret
  // went back to the hours, and 22:30 typed became 00:00: the fields stay, only the words about them change.
  const time = (k, label) => h("label", { class: "sched-at" }, label, " ", h("input", { type: "time", value: sch[k], step: 60, "data-field": "sched-" + k, "data-focus-key": "sched-" + k,
    onchange: (e) => { sch[k] = e.target.value.slice(0, 5); said.textContent = spans(); changed(); } }));
  return field(T("Расписание"), h("div", { class: "sched" }, sw, days,
    h("div", { class: "sched-time" }, time("from", T("Начало")), time("to", T("Конец")))),
    [said, T("В другое время секции как будто нет. В момент переключения ядро перезапускается — связь прерывается на несколько секунд. Время — роутера.")]);
}

// 0.5.0: a field typed into and emptied again, or a filter left on «Все», is not a change: such values
// go back to the way the section was stored, so neither the editor nor the list calls it «изменена».
const blankVal = (v) => v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length);
const plainFilter = (f) => !f || f.mode === "all";
function settle(w, orig) {
  for (const k of Object.keys(w)) {
    const a = w[k], b = orig[k];
    if ((blankVal(a) && blankVal(b)) || (k === "filter" && plainFilter(a) && plainFilter(b))) { if (b !== undefined) w[k] = clone(b); else delete w[k]; }
    else if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) settle(a, b);
  }
  return w;
}
// 0.5.9: «Свои домены и IP» as the router reads them (model.parse_destinations): an address pasted from the
// browser becomes its host, several on a line go one per line, and what is no domain or address is named.
// Only what the router surely refuses counts as bad; a regex is left to it.
function destClean(text) {
  const out = [], bad = [];
  let urls = 0;
  const isUrl = (v) => /^[a-z][a-z0-9+.-]*:\/\/[^\s\/?#,;]+(?:[\/?#\s]|$)/i.test(v);
  const ip = (v) => {
    const m = /^(.+?)(?:\/(\d{1,3}|\d+\.\d+\.\d+\.\d+))?$/.exec(v);
    if (!m) return false;
    if (/^\d+(\.\d+){3}$/.test(m[1])) return m[1].split(".").every((x) => String(+x) === x && +x < 256) && (m[2] === undefined || m[2].includes(".") || +m[2] <= 32);
    if (!m[1].includes(":") || (m[2] !== undefined && !(+m[2] <= 128))) return false;
    try { return !!new URL("http://[" + m[1].replace(/%.*$/, "") + "]/"); } catch (_) { return false; }
  };
  const domain = (v) => {
    v = v.toLowerCase().replace(/[\u3002\uff0e\uff61]/g, ".").trim().replace(/\.+$/, "");
    return v.length < 254 && /^(?:[a-z0-9_\u0080-\uffff](?:[a-z0-9_\u0080-\uffff-]{0,61}[a-z0-9_\u0080-\uffff])?\.)*[a-z0-9_\u0080-\uffff-]{1,63}$/.test(v) && !/(^|\.)\d+$/.test(v);
  };
  const fine = (v) => {
    const p = /^(full|keyword|regex):\s*(.*)$/i.exec(v);
    if (p) return !!p[2] && (p[1].toLowerCase() !== "full" || domain(p[2]));
    return ip(v) || domain(v.replace(/^\.+/, ""));
  };
  // https://user@site:443/page → site; site/page → site
  const host = (v) => {
    const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^\s\/?#@]*@)?(\[[^\]\s]+\]|[^\s\/?#:]+)(?::\d+)?(?:[\/?#]\S*)?$/i.exec(v) || (ip(v) ? null : /^([^\s\/?#:]+\.(?!\d+[\/:])[^\s\/?#:.]+)(?::\d+)?\/\S*$/.exec(v));
    return m ? m[1].replace(/^\[|\]$/g, "") : null;
  };
  for (const line of String(text || "").split("\n")) {
    const raw = line.trim();
    if (!raw || /^(#|\/\/)/.test(raw)) { out.push(line); continue; }
    if (/^regex:/i.test(raw)) { if (!raw.slice(6).trim()) bad.push(raw); out.push(line); continue; }
    // a comment: from «#» or «//» on, as the router cuts it; in a link only after a space (…/page#part)
    let cut = -1;
    for (const m of raw.matchAll(/#|\/\//g)) {
      if (isUrl(raw) ? /\s/.test(raw[m.index - 1] || "") : m[0] === "#" || !/https?:$/i.test(raw.slice(0, m.index))) { cut = m.index; break; }
    }
    const body = cut < 0 ? raw : raw.slice(0, cut).trim(), note = cut < 0 ? "" : " " + raw.slice(cut);
    if (fine(body)) { out.push(line); continue; }
    // a comma inside a link is the link's own (maps/@55.75,37.61), before another link it divides them
    const parts = body.split(/\s+/).flatMap((v) => v.split(/[,;]+(?=[a-z][a-z0-9+.-]*:\/\/)/i))
      .flatMap((v) => (isUrl(v) ? [v.replace(/[,;]+$/, "")] : v.split(/[,;]+/))).filter(Boolean).map((v) => {
      const at = fine(v) ? null : host(v) || (/^\*\./.test(v) ? v.slice(2) : null);
      return at && fine(at) ? { v: at, url: v.includes("/") } : { v, url: false };
    });
    // several words are several addresses only when each looks like one, not a name with a space in it
    if (parts.length && parts.every((p) => fine(p.v) && (parts.length === 1 || /[.:]/.test(p.v)))) {
      urls += parts.filter((p) => p.url).length;
      parts.forEach((p, i) => out.push(p.v + (i ? "" : note)));
    } else { bad.push(body); out.push(line); }
  }
  return { text: out.join("\n"), bad, urls };
}
// 0.5.9: the step and the field a refusal of the router is about, so «Открыть секцию» opens on it.
function refusedAt(msg, name) {
  const m = msg.split(name).join("");  // a section may be called «Порты»
  if (/Домены и IP|Domains and IP/.test(m)) return ["cond", "dest"];
  if (/«Порты»|"Ports"/.test(m)) return ["cond", "ports"];
  if (msg.includes(name + "/") || /сервер|подписк|ссылк|outbound|server|subscription|link/i.test(m)) return ["route", "add-conn"];
  return ["cond", null];
}
function editSection(orig, preset, at, step, { onCancel, focus, err } = {}) {
  const isNew = !orig;
  const others = S.cfg.sections.filter((x) => x !== orig);
  const idx = isNew ? (at === undefined ? others.length : at) : S.cfg.sections.indexOf(orig);
  const w = clone(orig || newSection(preset));
  w.urltest = w.urltest || { enabled: false }; w.fallback = w.fallback || { enabled: false, groups: [] };
  w.rule_sets = w.rule_sets || []; w.lists = w.lists || [];
  const st = { open: step !== undefined ? step : isNew ? (hasConditions(w) ? "route" : "cond") : null, pos: idx, posTouched: at !== undefined, emptyOk: false,
    errs: {}, foldUt: null, foldMore: null, savedName: isNew ? null : orig.name, others, isNew };
  // A new section placed by the panel goes above the first section that would take all its traffic.
  st.place = () => {
    if (!st.isNew || st.posTouched) return st.pos;
    let p = st.pos;
    while (p > 0 && coverage(w, st.others.slice(0, p)).all) p--;
    return p;
  };
  let bodyEl, initial;
  const sig = () => JSON.stringify(isNew ? w : settle(clone(w), orig));
  // A new section nobody has touched yet: what is missing is a to-do, not an error (no red, no alert).
  st.fresh = () => st.isNew && (initial === undefined || sig() === initial);
  st.setStep = (k) => { st.open = k; paint(); };
  // 0.5.0: a server renamed from here keeps its place in this section; the rename is not the section's own change.
  st.onRename = (names, inFilters) => {
    const fix = (o) => renameServerRefs(o, names, inFilters);
    fix(w);
    if (initial !== undefined) { const o = JSON.parse(initial); fix(o); initial = JSON.stringify(o); }
  };
  // 0.5.9: a step marked by «Готово» stays red only while its mistake is there
  let refused = null;  // {step, msg, sig}: the router's word on the section as it was, until it is changed
  const recheck = () => {
    if (!Object.keys(st.errs).length) return;
    const now = {}, was = st.errs;
    for (const [k, , msg] of problems()) if (k && was[k] && !now[k]) now[k] = msg;
    if (refused && refused.sig === sig()) now[refused.step] = now[refused.step] || refused.msg;
    st.errs = now;
  };
  const paint = () => { recheck(); fill(bodyEl, ...sectionBody(w, st, paint)); };
  // Typing changes the words about the section only: a full repaint would take the caret away.
  st.refresh = () => {
    const el = bodyEl.querySelector(".sentence"); if (el) el.replaceWith(sectionSentence(w, st));
    // 0.8.5: the fold and the steps' own lines too: they said «для всех» of a section just limited to one device
    const fold = bodyEl.querySelector(".limits"); if (fold) fold.textContent = limitsText(w) || T("не заданы — для всех");
    recheck();
    STEPS.filter(([k]) => k !== "place" || st.others.length).forEach(([k], n) => {
      const head = bodyEl.querySelector("#step-h-" + k);
      if (!head) return;
      head.parentNode.classList.toggle("err", !!st.errs[k]);
      head.querySelector(".step-n").textContent = st.errs[k] ? "!" : n + 1;
      head.querySelector(".step-t > span").textContent = st.errs[k] || stepSummary(w, st, k);
    });
  };
  const badChecks = () => {
    const ut = w.urltest;
    return [["interval", "ut-interval", !durationOk(ut.interval) && T("Укажите целое число больше нуля")],
      ["idle_timeout", "ut-idle", !durationOk(ut.idle_timeout) && T("Укажите целое число больше нуля")],
      ["tolerance", "ut-tol", ut.tolerance !== undefined && !(ut.tolerance >= 0 && ut.tolerance <= 10000) && T("От 0 до 10000 мс")],
      ["url", "ut-url", !(orig && orig.urltest && orig.urltest.url === ut.url) && testUrlBad(ut.url)]].filter((x) => x[2]);
  };
  // Everything that stops «Готово», at once: each step says its own, the first one opens on its field.
  const problems = () => {
    const out = [], add = (step, key, msg) => out.push([step, key, msg]);
    const name = String(w.name || "").trim();
    if (!name) add(null, "name", T("Укажите название секции"));
    else if (/[\/:]/.test(name)) add(null, "name", T("В названии не может быть «/» и «:»"));
    else if (others.some((x) => x.name === name)) add(null, "name", T("Секция ") + q(name) + T(" уже есть"));
    // 0.5.9: said here, not after «Применить» by the router
    const bad = destClean(w.destinations).bad;
    if (bad.length) add("cond", "dest", T("Не похоже на домен или адрес: ") + firstN(bad.map(q), 3));
    if (!portsOk(w.ports)) add("cond", "ports", T("Порты от 1 до 65535 через запятую, диапазон через дефис: 443, 50000-65535"));
    if (w.schedule && !(w.schedule.days || []).length) add("cond", "sched-days", T("Выберите хотя бы один день расписания"));
    if (w.schedule && !(TIME_OK(w.schedule.from) && TIME_OK(w.schedule.to))) add("cond", "sched-from", T("Время — ЧЧ:ММ, например 09:00"));
    if (w.action === "connection") {
      // As in Forkop: a section «Через сервер» needs a server.
      if (!(w.connections || []).length) add("route", "add-conn", T("Добавьте сервер: ссылку, подписку, WireGuard или JSON sing-box"));
      if (checksShown(w)) badChecks().forEach(([, key, msg]) => add("route", key, msg));
      const fb = w.fallback;
      if (fb.enabled) {
        if (!fb.groups.length) add("route", "fb-add", T("Добавьте группу или выберите другой способ"));
        fb.groups.forEach((g, i) => {
          const gn = String(g.name || "").trim();
          if (!gn) add("route", "fb-name-" + i, T("Назовите группу"));
          else if (fb.groups.some((x, j) => j < i && String(x.name || "").trim() === gn)) add("route", "fb-name-" + i, T("Группа с таким именем уже есть"));
          if (g.mode === "only" && !(g.include || []).length && !String(g.include_regex || "").trim()) add("route", "fb-" + i, T("Выберите серверы группы или впишите регулярное выражение"));
        });
      }
    }
    return out;
  };
  bodyEl = drawer(isNew ? T("Новая секция") : T("Секция ") + q(orig.name), [], {
    draft: true,
    wide: true, onCancel, hash: isNew ? null : "sections/" + encodeURIComponent(orig.name),
    // A preset (template, copy) is work the reader has not kept yet: closing it asks too.
    isDirty: () => (isNew && preset) || sig() !== initial || st.place() !== idx,
    onDelete: isNew ? null : () => {
      const i = S.cfg.sections.indexOf(orig);
      S.cfg.sections.splice(i, 1);
      const reset = ["dns_detour_section", "lists_via_section"].filter((k) => ST()[k] === orig.name);
      reset.forEach((k) => { ST()[k] = ""; });
      toast(T("Секция ") + q(orig.name) + T(" удалена.") + (reset.length ? " " + reset.map((k) => q(T(SETTING_LABELS[k]))).join(", ") + T(" теперь «Напрямую».") : ""), "", {
        label: T("Вернуть"), draft: true, run: () => {
          // already back, from «Черновика». The name too: after a refused «Применить» the numbers are dealt again.
          if (S.cfg.sections.some((x) => x === orig || (x._uid === orig._uid && x.name === orig.name))) return;
          S.cfg.sections.splice(Math.min(i, S.cfg.sections.length), 0, orig); reset.forEach((k) => { if (!ST()[k]) ST()[k] = orig.name; }); render(); focusKey("sec:" + i);
        } });
    },
    onDuplicate: isNew ? null : () => {
      if (sig() !== initial) return showError(topDrawer(), new Error(T("Сначала нажмите «Готово»: дублируется сохранённая секция.")));
      closeDrawer();
      editSection(null, Object.assign(clone(orig), { name: uniqueName(orig.name + T(" (копия)")), color: undefined }), S.cfg.sections.indexOf(orig) + 1);
    },
    onSave: () => {
      const errs = problems();
      st.errs = {};
      for (const [k, , msg] of errs) if (k && !st.errs[k]) st.errs[k] = msg;
      if (errs.length) {
        const [k, key, msg] = errs[0];
        if (k) st.open = k;
        paint();
        throw new FieldError(key, msg);
      }
      paint();
      const dest = destClean(w.destinations);
      if (dest.text !== String(w.destinations || "")) {
        w.destinations = dest.text;
        if (dest.urls) toast(T("Из ссылок взяты только адреса сайтов: секция смотрит на домен, не на страницу."));
      }
      w.name = String(w.name || "").trim();
      // 0.8.5: a mistake in a field that is not on the form any more: the router would refuse it all the same
      if (!checksShown(w)) for (const [k] of badChecks()) { const was = ((orig || {}).urltest || {})[k]; if (was === undefined) delete w.urltest[k]; else w.urltest[k] = was; }
      if (w.fallback.enabled) w.fallback.groups.forEach((g) => { g.name = String(g.name || "").trim(); });
      // A section without conditions is allowed (it can still carry «DNS через секцию»): ask, with both ways as buttons.
      const answer = (fn) => () => { fn(); topDrawer()._save(); };
      if (!hasConditions(w) && (w.devices || []).length && !referenced(orig || w) && !st.emptyOk) {  // 0.8.5
        throw new Question(T("«Только для устройств» лишь сужает другие условия, а их нет: секция ничего не поймает."), [
          [T("Весь трафик этих устройств"), answer(() => { w.all_traffic_devices = w.devices; w.devices = []; }), true],
          [T("Добавить условия"), () => { clearErrors(topDrawer()); st.setStep("cond"); focusKey("dest"); }],
          [T("Сохранить без условий"), answer(() => { st.emptyOk = true; })]]);
      }
      if (!hasConditions(w) && !referenced(orig || w) && !st.emptyOk) {
        throw new Question(T("У секции нет условий: она не поймает трафик. Без условий её оставляют, только если она нужна для «DNS через секцию» или «Скачивать через секцию»."), [
          [T("Добавить условия"), () => { clearErrors(topDrawer()); st.setStep("cond"); focusKey("dest"); }, true],
          [T("Сохранить без условий"), () => { st.emptyOk = true; topDrawer()._save(); }]]);
      }
      // 0.8.5: ports do not narrow «Весь трафик»: a block of port 25 cut off everything
      const wholeDevs = (w.all_traffic_devices || []).length && !hasAddresses(w);
      if (hasPorts(w) && (w.all_traffic || wholeDevs) && !st.portsOk) {
        const some = (w.devices || []).length > 0;  // «Только для устройств»: the ports are taken of those alone
        const only = () => {
          // «Весь трафик этих точек входа» was everyone's: the ports stay everyone's, not of the devices listed beside it
          if (wholeDevs && (some || !w.all_traffic)) w.devices = [...new Set([...(w.devices || []), ...w.all_traffic_devices])];
          if (wholeDevs) w.all_traffic_devices = [];
          w.all_traffic = false;
        };
        throw new Question((w.all_traffic ? T("«Порты» не сужают «Весь трафик этих точек входа»: секция заберёт всё, а не только порты ")
          : some ? T("«Порты» не сужают «Весь трафик устройств»: от этих устройств секция заберёт всё, от устройств из «Только для устройств» — порты ")
            : T("«Порты» не сужают «Весь трафик устройств»: от этих устройств секция заберёт всё, от остальных — порты ")) + w.ports + ".", [
          [T("Только порты ") + w.ports + (w.all_traffic ? "" : T(" этих устройств")), answer(only), true],
          w.all_traffic ? [T("Весь трафик"), answer(() => { w.ports = ""; })] : [T("Оставить как есть"), answer(() => { st.portsOk = true; })]]);
      }
      // 0.4.6: a new section that would sit below one catching all of its traffic is not moved up silently:
      // the owner chooses, both ways as buttons.
      if (st.place() !== st.pos && !st.placeOk) {
        const above = st.others[st.place()].name;
        throw new Question(T("Ниже ") + q(above) + T(" секция не сработает: весь её трафик заберёт ") + q(above) + ".", [
          [T("Поставить выше ") + q(above), () => { st.placeOk = true; topDrawer()._save(); }, true],
          [T("Оставить как есть"), () => { st.posTouched = true; st.placeOk = true; topDrawer()._save(); }]]);
      }
      if (!isNew && orig.name !== w.name) for (const k of ["dns_detour_section", "lists_via_section"]) if (ST()[k] === orig.name) ST()[k] = w.name;
      if (!isNew) settle(w, orig);
      tagUid(w, isNew ? undefined : orig._uid);
      const pos = st.place();
      const list = S.cfg.sections.filter((x) => x !== orig);
      // a new section takes a free colour now, so the list and the chart show the one it will keep
      if (isNew && !w.color) w.color = sectionColors(list.concat([w])).get(w);
      list.splice(Math.min(pos, list.length), 0, w);
      S.cfg.sections = list;
    },
  });
  paint();
  initial = sig();
  if (err) {
    const [k, key] = refusedAt(err, orig.name);
    refused = { step: k, msg: T("Роутер не принял — причина ниже"), sig: initial };
    st.errs[k] = refused.msg; st.open = k; paint();
    const d = topDrawer();
    setTimeout(() => { if (topDrawer() === d) showError(d, key ? new FieldError(key, plainError(err).text) : new Error(err)); });  // after the drawer's own focus
  } else if (focus) focusKey(focus);
}

function hostPort(text) {
  const m = /^(.*?)(:\d+)?$/.exec(String(text));
  return h("div", { class: "muted mono conn-addr hp", title: text }, h("span", { class: "hp-host" }, m[1]), m[2] ? h("span", { class: "hp-port" }, m[2]) : null);
}
// «Как проверять самый быстрый» is on the form: for the section itself or for a group of «По приоритету»
const checksShown = (w) => (w.fallback.enabled ? w.fallback.groups.some((g) => g.urltest && g.mode !== "direct") : !!w.urltest.enabled);
const serverMode = (w) => (w.fallback && w.fallback.enabled ? "fallback" : w.urltest && w.urltest.enabled ? "urltest" : "selector");
const firstN = (names, n) => (names.length <= n ? names.join(", ") : names.slice(0, n).join(", ") + T(" и ещё ") + (names.length - n));
// The rule in words, with what is missing in red.
function sectionSentence(w, st) {
  const b = (t) => h("b", {}, t), bad = (t) => h("span", { class: st.fresh && st.fresh() ? "todo" : "bad" }, t);
  const join = (items, sep) => items.flatMap((x, i) => (i ? [sep, x] : [x]));
  const addr = [];
  // «адрес есть в RU Blocked или в 3 своих записях»: every source in the same case.
  if ((w.lists || []).length) addr.push([T("в "), b(firstN(w.lists.map(listTitle), 2))]);
  const d = condLines(w.destinations).length;
  if (d) addr.push([T("в "), b(plural(d, "своей записи", "своих записях", "своих записях"))]);
  if ((w.rule_sets || []).length) addr.push([T("в "), b(plural(w.rule_sets.length, "наборе правил", "наборах правил", "наборах правил"))]);
  // 0.8.5: each condition with what narrows it, as the generator does: ports alone are a condition, and they do
  // not narrow «весь трафик»; «только для устройств» does not narrow the devices whose traffic is all taken
  const what = [];
  const ports = hasPorts(w) ? T("порты ") + w.ports : null;
  const devs = (w.devices || []).length ? T("только с ") + plural(w.devices.length, "устройства", "устройств", "устройств") : null;
  const from = (w.entries || []).length ? T("только из ") + w.entries.map(entryName).join(", ") : null;
  const part = (text, ...limits) => { const l = limits.filter(Boolean); what.push([text, l.length ? " (" + l.join(", ") + ")" : null]); };
  if (addr.length) part([T("адрес есть "), join(addr, T(" или "))], ports, devs, from);
  else if (ports) part(b(ports), devs, from);
  if ((w.all_traffic_devices || []).length) part([T("весь трафик "), b(plural(w.all_traffic_devices.length, "устройства", "устройств", "устройств"))], from);
  if (w.all_traffic) part(b(T("весь трафик точек входа")), devs, from);
  const cond = what.length ? [T("Если "), join(what, T(" или "))] : [st.fresh && st.fresh() ? bad(T("Добавьте условия: что попадает в секцию")) : bad(T("Условий нет: секция ничего не поймает"))];
  let act;
  if (w.action === "bypass") act = w.tls_fragment ? [b(T("напрямую")), T(" с обходом DPI")] : b(T("напрямую"));
  else if (w.action === "block") act = b(T("блокировать"));
  else {
    // A subscription is many servers: it is named as one, so the choice among them reads right.
    const conns = (w.connections || []).map(resolveConn);
    const names = conns.map((c) => (c.type === "subscription" ? c.name + T(" (подписка)") : c.name));
    const mode = serverMode(w), many = conns.length > 1 || (conns[0] && conns[0].type === "subscription");
    const list = mode === "fallback" && st.names && st.names.list;
    if (list && list.length) {  // 0.8.5: in the order they are tried, not in that of the connections
      const own = groupServers(w.fallback.groups, list);
      names.splice(0, names.length, ...w.fallback.groups.flatMap((g, i) => (g.mode === "direct" ? [T("напрямую")] : g.urltest && own[i].length > 1 ? [q(g.name) + T(" (самый быстрый)")] : own[i])));
    }
    act = !names.length ? [b(T("через сервер")), " — ", bad(T("сервер не выбран"))]
      : !many ? [b(T("через сервер")), " " + names[0]]
      : [b(mode === "urltest" ? T("через самый быстрый из:") : mode === "fallback" ? T("через первый отвечающий из:") : T("через выбранный вручную из:")), " " + firstN(names, 3)];
  }
  const total = st.others.length + 1;
  return h("div", { class: "sentence", "aria-live": "polite" }, cond, " → ", act, ".",
    total > 1 ? " " + T("Место в списке: ") + (Math.min(st.place(), total - 1) + 1) + T(" из ") + total + "." : null);
}
function stepSummary(w, st, k) {
  if (k === "cond") return hasConditions(w) ? condSummary(w) : T("нет условий");
  if (k === "route") return w.action === "connection" ? T(ACTIONS.connection) + " · " + routeSummary(w) : T(ACTIONS[w.action]);
  const pos = Math.min(st.place(), st.others.length);
  return (pos + 1) + (pos === 0 ? T(" — первой") : " — " + T("после ") + q(st.others[pos - 1].name));
}
// The fold of narrowing conditions says what is set in it.
function limitsText(w) {
  const set = [];
  if (w.schedule) set.push(schedText(w.schedule));
  if (String(w.ports || "").trim()) set.push(T("порты ") + w.ports);
  if ((w.devices || []).length) set.push(plural(w.devices.length, "устройство", "устройства", "устройств"));
  if ((w.all_traffic_devices || []).length) set.push(T("весь трафик ") + plural(w.all_traffic_devices.length, "устройства", "устройств", "устройств"));
  if ((w.entries || []).length || w.all_traffic) set.push(T("точки входа"));
  return set.join(" · ");
}
function conditionCount(w) {
  return (w.all_traffic ? 1 : 0) + (w.lists || []).length + condLines(w.destinations).length + (w.rule_sets || []).length +
    (String(w.ports || "").trim() ? 1 : 0) + (w.devices || []).length + (w.all_traffic_devices || []).length;
}
function sectionBody(w, st, paint) {
  // The name sits above the steps: the whole rule belongs to it.
  const name = field(T("Название"), bText(w, "name", { placeholder: T("напр. Заблокированное"), "data-field": "name", maxlength: 64 }));
  const steps = STEPS.filter(([k]) => k !== "place" || st.others.length).map(([k, title], n) => {
    const open = st.open === k, err = st.errs[k];
    const body = !open ? null : h("div", { class: "step-body", id: "step-" + k, role: "group", "aria-labelledby": "step-h-" + k },
      k === "cond" ? condStep(w, st, paint) : k === "route" ? routeStep(w, st, paint) : placeStep(w, st, paint));
    return h("section", { class: "step" + (open ? " open" : "") + (err ? " err" : "") },
      h("button", { type: "button", class: "step-h", id: "step-h-" + k, "data-focus-key": "step:" + k, "aria-expanded": String(open), "aria-controls": open ? "step-" + k : null,
        onclick: () => { st.setStep(open ? null : k); focusKey("step:" + k); } },
        h("span", { class: "step-n", "aria-hidden": "true" }, err ? "!" : n + 1),
        h("span", { class: "step-t" }, h("b", {}, T(title)), h("span", {}, err || stepSummary(w, st, k))),
        h("span", { class: "step-act", "aria-hidden": "true" }, open ? T("Свернуть") : T("Изменить"))),
      body);
  });
  return [name, sectionSentence(w, st), steps];
}

// Names the section's connections give their servers: what URLTest filters and Fallback groups match.
// 0.8.5: numbered as the router does it (generator.build_members): the second «DE» of a provider is «DE #2», and
// could not be picked. more: how many a long subscription has beyond those the router names.
async function sectionServerNames(w, st) {
  const names = [], refs = [...(w.connections || [])];  // as they stand now: an arrow may move them while the list is on its way
  names.from = new Map();
  const lists = await Promise.all(refs.map((ref) => {
    const c = resolveConn(ref);
    return c.type === "missing" ? [] : c.type === "subscription" ? subNames(w, st, c) : [c.name];
  }));
  lists.forEach((own, i) => own.forEach((name, k) => {
    let x = name;
    for (let n = 2; names.from.has(x); n++) x = name + " #" + n;
    names.from.set(x, { ref: refs[i], k, name }); names.push(x);
  }));
  return names;
}
// A subscription not downloaded yet is asked of its provider: once in an open editor, not at every arrow pressed in it.
function subNames(w, st, c) {
  const body = { connection: subPayload(Object.assign({}, c, { shared: undefined })), cached_key: c.shared || st.savedName ? subKey(w, c, st.savedName) : null };
  const key = JSON.stringify(body), lists = st.subLists = st.subLists || new Map();
  if (!lists.has(key)) {
    lists.set(key, api("subscriptions/preview", { method: "POST", body }).then((r) => r.names));
    lists.get(key).catch(() => lists.delete(key));  // to be asked again
  }
  return lists.get(key);
}
// The number of a server changes with those before it: «DE #2» of a subscription is «DE» once the section's own «DE» is
// renamed or taken out. The groups and filters go on naming the same server. True when there was such.
function renumberRefs(w, was, now) {
  const at = new Map(), moved = new Map();
  now.from.forEach((x, n) => { if (!at.has(x.ref)) at.set(x.ref, []); at.get(x.ref)[x.k] = { name: x.name, n }; });
  was.from.forEach((x, n) => { const y = (at.get(x.ref) || [])[x.k]; if (y && y.name === x.name && y.n !== n) moved.set(n, y.n); });
  if (moved.size) renameServerRefs(w, new Map(), moved);
  return moved.size > 0;
}
// 0.8.5: a group of names picked one by one: they are its order themselves (generator.group_order)
const listedGroup = (g) => (g.mode || "only") === "only" && !g.include_regex;
const inGroup = (g, name) => nameFilterOk(Object.assign({}, g, { mode: (g.mode || "only") === "only" ? "only" : "except" }), name);
// The servers each group of «По приоритету» gets, in the order the router tries them (generator.build_section_target).
function groupServers(groups, names) {
  const left = new Set(names);
  return groups.map((g) => {
    if (g.mode === "direct") return [];
    const own = names.filter((n) => left.has(n) && inGroup(g, n)), at = new Map();
    own.forEach((n) => left.delete(n));
    ((listedGroup(g) ? g.include : g.order) || []).forEach((n) => { if (!at.has(n)) at.set(n, at.size); });
    const place = (n) => (at.has(n) ? at.get(n) : at.size);
    return own.sort((a, b) => place(a) - place(b));
  });
}
// Puts a group's servers in this order; the one of the section itself is not written down.
function setGroupOrder(g, order, names) {
  if (listedGroup(g)) g.include = [...order, ...(g.include || []).filter((n) => !order.includes(n))];
  else if (names.filter((n) => order.includes(n)).every((n, i) => n === order[i])) delete g.order;
  else g.order = order;
}
function subPayload(c) {
  const o = clone(c);
  if (o.patch_text !== undefined) {
    if (String(o.patch_text).trim()) { try { o.patch = JSON.parse(o.patch_text); } catch (e) { throw new FieldError("patch", T("JSON-правка: ") + e.message); } }
    else delete o.patch;
    delete o.patch_text;
  }
  return o;
}
// A list of server names, typed or picked from the servers the section really has.
function namesField(o, k, label, source, key, changed = () => {}) {
  const ta = bList(o, k, { class: "ta-2", placeholder: T("напр. NL") + "\nDE", "data-field": key, oninput: (e) => { o[k] = textLines(e.target.value); changed(); } });
  const pick = async (ev) => {
    const btn = ev.currentTarget;
    if (!hold(btn, T("Загружаю…"))) return;
    let names;
    try { names = await source(); } catch (e) { toast(plainError(e.message).text, "err"); }
    release(btn);
    if (!names) return;
    if (!names.length) return toast(T("Серверов пока нет: добавьте их в секцию."), "warn");
    picker(label, T("Имена после переименования и фильтров подписки — так их видят URLTest и Fallback."),
      names.map((n) => ({ value: n, label: n })), new Set(o[k] || []), (picked) => {
        // 0.8.5: those chosen before keep their places: in a group of «По приоритету» they are its order
        const was = o[k] || [];
        o[k] = [...was.filter((n) => !names.includes(n) || picked.includes(n)), ...picked.filter((n) => !was.includes(n))];
        ta.value = o[k].join("\n"); changed();
      });
  };
  return field(label, h("div", {}, ta, h("button", { class: "btn small mt-6", type: "button", onclick: pick }, T("Выбрать из серверов"))));
}
const rxField = (o, k, placeholder, changed) => bText(o, k, { placeholder, oninput: (e) => { o[k] = e.target.value; changed(); } });
function filterBox(o, k, title, source, changed = () => {}) {
  // 0.5.0: drawing the box wrote «Все» into the model, so a section only looked at became «изменена».
  const f = o[k] || { mode: "all" };
  const box = h("div", {});
  const paint = () => fill(box,
    field(title, bSelect(f, "mode", [{ v: "all", t: T("Все") }, { v: "except", t: T("Все, кроме") }, { v: "only", t: T("Только") }], () => { o[k] = f; paint(); changed(); })),
    f.mode === "all" ? null : h("div", { class: "row" },
      namesField(f, f.mode === "only" ? "include" : "exclude", T("Имена серверов"), source, undefined, changed),
      field(T("или регулярное выражение"), rxField(f, f.mode === "only" ? "include_regex" : "exclude_regex", "(?i)russia|🇷🇺", changed))));
  paint();
  return box;
}

// 0.8.5: every server of «По приоритету» in one line of steps, those of a subscription too, each with its arrows. They
// could only be moved as whole groups: a subscription's servers stood in the provider's order, whatever was typed.
// Returns a box for each group and refresh(), for what is typed beside them.
const ORDER_SHOWN = 8;
function serverOrder(w, st, paint) {
  const groups = w.fallback.groups, boxes = groups.map(() => h("div", { class: "srv-order-box" }));
  st.orderOpen = st.orderOpen || new WeakSet();
  const load = async () => {
    const key = JSON.stringify((w.connections || []).map(resolveConn)), had = st.names || {};
    if (had.key === key) return;
    const mine = st.names = { key, was: had.list || had.was };
    try { mine.list = await sectionServerNames(w, st); } catch (e) { mine.error = plainError(e.message).text; }
    if (st.names !== mine) return;
    // to whatever is on the screen by now: the step may have been drawn anew meanwhile
    if (mine.list && mine.was && renumberRefs(w, mine.was, mine.list)) {
      const at = document.activeElement && document.activeElement.dataset.focusKey;
      paint();
      if (at) focusKey(at);
    } else { st.drawOrder(); st.refresh(); }
  };
  // to the first arrow of group i, or of any: the button that was pressed is gone
  const toArrows = (i) => {
    const el = document.querySelector('.drawer .srv-order [data-focus-key^="ord:' + (i === undefined ? "" : i + ":") + '"]:not(:disabled)');
    focusKey(el ? el.dataset.focusKey : "mode:fallback");
  };
  const retry = async (ev) => {
    if (!hold(ev.currentTarget, T("Загружаю…"))) return;
    st.names = null;
    await load();
    const { error } = st.names || {}, lost = document.activeElement === document.body;
    announce(error ? T("Список серверов не загрузился: ") + error : T("Список серверов загружен"));
    if (lost) error ? focusKey("ord-retry") : toArrows();
  };
  const draw = () => {
    const { list, error } = st.names || {};
    if (error) return boxes.forEach((b, i) => fill(b, i ? null : note(T("Список серверов не загрузился: ") + error,
      h("button", { class: "btn small", type: "button", "data-focus-key": "ord-retry", onclick: retry }, T("Повторить")))));
    if (!list) return boxes.forEach((b) => fill(b, h("p", { class: "hint" }, T("Загружаю список серверов…"))));
    const f = w.urltest.filter || {}, takesPart = list.some((n) => nameFilterOk(f, n)) ? (n) => nameFilterOk(f, n) : () => true;
    const subs = w.connections.some((c) => resolveConn(c).type === "subscription");
    let step = 1;
    groupServers(groups, list).forEach((own, i) => {
      const g = groups[i], from = step, among = g.urltest ? own.filter(takesPart) : [], fastest = among.length > 1;
      const rest = fastest ? own.filter((n) => !among.includes(n)) : own;
      step += rest.length + (fastest ? 1 : 0);
      if (g.mode === "direct") { step++; return fill(boxes[i], null); }
      if (!own.length) {
        const blank = listedGroup(g) && !(g.include || []).length;  // nobody chosen yet
        return fill(boxes[i], blank || !list.length ? null : h("p", { class: "hint warn" }, list.some((n) => inGroup(g, n))
          ? T("Серверов не осталось: их уже забрали группы выше.") : T("Ни один сервер не подошёл: проверьте имена.")));
      }
      const put = (n, to) => {
        const next = rest.filter((x) => x !== n);
        next.splice(to, 0, n);
        if (to >= ORDER_SHOWN) st.orderOpen.add(g);
        let k = 0;  // those the group chooses among stay where they stood: moved there and back, nothing is written down
        setGroupOrder(g, own.map((x) => (rest.includes(x) ? next[k++] : x)), list);
        paint();
        focusKey("ord:" + i + ":" + (to === 0 ? "down" : to === next.length - 1 ? "up" : st.orderDir) + ":" + n);
      };
      const arrow = (n, dir, glyph, label, to, off) => h("button", { type: "button", title: label, "aria-label": label + ": " + n, disabled: off,
        "data-focus-key": "ord:" + i + ":" + dir + ":" + n, onclick: () => { st.orderDir = dir; put(n, to); } }, icon(glyph));
      const open = st.orderOpen.has(g) || rest.length <= ORDER_SHOWN + 2, shown = open ? rest : rest.slice(0, ORDER_SHOWN);
      fill(boxes[i],
        fastest ? h("p", { class: "hint" }, h("b", {}, from + ". "), T("Самый быстрый из ") + among.length + ": " + firstN(among, 6) + "." + (rest.length ? " " + T("Остальные — после него:") : "")) : null,
        rest.length ? h("ol", { class: "srv-order", "aria-label": T("Порядок серверов") + (g.name ? ": " + g.name : "") }, shown.map((n, k) => h("li", {},
          h("span", { class: "n", "aria-hidden": "true" }, from + (fastest ? 1 : 0) + k), h("span", { class: "nm" }, longName(n)),
          rest.length > 1 ? h("span", { class: "order" }, arrow(n, "top", "top", T("Сделать первым"), 0, k === 0),
            arrow(n, "up", "up", T("Выше"), k - 1, k === 0), arrow(n, "down", "down", T("Ниже"), k + 1, k === rest.length - 1)) : null))) : null,
        rest.length > ORDER_SHOWN + 2 ? h("button", { class: "btn small", type: "button", "aria-expanded": String(open), "data-focus-key": "ord-all:" + i, onclick: () => {
          if (open) st.orderOpen.delete(g); else st.orderOpen.add(g);
          draw(); focusKey("ord-all:" + i); } }, open ? T("Свернуть") : T("Показать все") + " · " + rest.length) : null,
        !listedGroup(g) && (g.order || []).length && rest.length > 1 ? h("p", { class: "hint" }, fastest || !subs ? null : T("Новые серверы подписки встанут после этих.") + " ",
          h("button", { class: "btn link-btn", type: "button", "data-focus-key": "ord-reset:" + i, onclick: () => { delete g.order; paint(); toArrows(i); } }, T("Вернуть порядок секции"))) : null);
    });
  };
  st.drawOrder = draw;
  load(); draw();
  return { boxes, refresh: draw };
}

function placeStep(w, st, paint) {
  const out = [];
  const total = st.others.length + 1;
  const pos = Math.min(st.place(), total - 1);
  const opts = Array.from({ length: total }, (_, i) => ({ v: String(i), t: (i + 1) + (i === 0 ? T(" — первой") : " — " + T("после ") + q(st.others[i - 1].name)) }));
  const cov = coverage(w, st.others.slice(0, pos));
  const moved = pos !== st.pos;
  out.push(field(T("Место в списке"), select(String(pos), opts, { onchange: (e) => { st.pos = +e.target.value; st.posTouched = true; paint(); focusKey("pos"); }, "data-focus-key": "pos" }),
    moved ? T("Встанет перед ") + q(st.others[pos].name) + T(": ниже её трафик забирала бы эта секция.") : T("Срабатывает первая подходящая секция: частные случаи ставьте выше общих.")));
  if (cov.all) {
    const at = st.others.findIndex((x) => x.name === cov.all);
    out.push(note(T("Сюда трафик не дойдёт: всё, что ловит секция, раньше забирает ") + q(cov.all) + ".",
      h("button", { class: "btn small", type: "button", onclick: () => { st.pos = at; st.posTouched = true; paint(); focusKey("pos"); } }, T("Поставить перед ") + q(cov.all))));
  }
  return out;
}

// What a section does with its traffic, then its servers, then how one of them is chosen.
function routeStep(w, st, paint) {
  const out = [];
  const seg = h("div", { class: "seg" }, Object.entries(ACTIONS).map(([k, t]) =>
    h("button", { type: "button", "aria-pressed": String(w.action === k), onclick: () => { w.action = k; paint(); focusKey("act:" + k); }, "data-focus-key": "act:" + k }, T(t))));
  out.push(field(T("Действие"), seg, { connection: T("Трафик секции идёт через её серверы."), bypass: T("Трафик секции идёт мимо прокси, через провайдера."), block: T("Соединения секции сбрасываются (например, реклама).") }[w.action]));
  if (w.action === "bypass") {
    // 0.4.8: some sites the provider's DPI cuts open directly once the TLS handshake is split
    const frag = select(w.tls_fragment || "", [{ v: "", t: T("Выключен") }, { v: "record", t: T("Включён (записи TLS)") }, { v: "tcp", t: T("Сильнее, если не помогло (TCP-сегменты)") }],
      { "data-focus-key": "tls-frag", onchange: (e) => { if (e.target.value) w.tls_fragment = e.target.value; else delete w.tls_fragment; paint(); focusKey("tls-frag"); } });
    out.push(field(T("Обход DPI"), frag, h("span", {}, T("Разбивает начало TLS-соединения, чтобы фильтр провайдера не узнал сайт по имени. Против полной блокировки не поможет; соединения медленнее — включайте только в секции с нужными сайтами. Сработало ли — откройте сайт с устройства после «Применить»; куда он идёт, покажет "),
      h("button", { class: "btn link-btn", type: "button", onclick: () => go("debug") }, T("Отладка")), ".")));
  }
  if (w.action !== "connection") return out;

  out.push(h("div", { class: "sub-h" }, T("Серверы")));
  // A section only points at servers of the shared list: one server, one place, whatever section uses it.
  out.push(h("div", { class: "list" }, w.connections.length ? w.connections.map((ref, i) => {
    const c = resolveConn(ref);
    const others = serverUsers(ref.name).filter((x) => x.name !== st.savedName).map((x) => x.name);
    return h("div", { class: "item" },
      orderButtons(w.connections, i, paint, c.name),
      h("div", { class: "grow" }, h("div", {}, c.name),
        // The address on its own line, cut in the middle of the host so the port stays readable.
        c.type === "missing" ? h("div", { class: "bad small" }, T("Этого сервера больше нет в «Серверах»: уберите его из секции.")) : [
          h("div", { class: "conn-meta" }, connFormats(w, c).map((f) => h("span", { class: "chip fmt" }, f))),
          c.type === "link" || c.type === "wireguard" ? hostPort(connSummary(w, c)) : h("div", { class: "muted conn-addr" }, connSummary(w, c)),
          others.length ? h("div", { class: "muted small" }, T("Ещё в секциях: ") + others.join(", ")) : null]),
      h("div", { class: "toolbar" },
        c.type === "missing" ? null : h("button", { class: "btn small", type: "button", "aria-label": T("Изменить") + ": " + c.name, "data-focus-key": "conn:" + i, onclick: () => editSharedServer(sharedServer(ref.name), paint, undefined, undefined, st.onRename) }, T("Изменить")),
        h("button", { class: "btn small", type: "button", "aria-label": T("Убрать из секции") + ": " + c.name, "data-focus-key": "unref:" + i, onclick: () => {
          w.connections.splice(i, 1); paint(); focusKey("add-conn");
          toast(T("Сервер ") + q(c.name) + T(" убран из секции; в «Серверах» он остался."), "", { label: T("Вернуть"), draft: true, run: () => { w.connections.splice(Math.min(i, w.connections.length), 0, ref); paint(); } });
        } }, T("Убрать"))));
  }) : h("div", { class: "empty" }, T("В секции пока нет серверов. Добавьте хотя бы один — или выберите «Напрямую»."))));
  // The servers not in the section yet go in with one click; a new one lands in «Серверы» and here.
  const pick = (S.cfg.servers || []).filter((x) => !w.connections.some((c) => c.name === x.name));
  const add = (c) => {
    w.connections.push({ type: "server", name: c.name });
    // 0.4.6: a second server meant a spare, but «Вручную» kept only the first working: nothing took over
    // when it failed. Unless the way of choosing was picked here, two servers start as «Самый быстрый».
    if (w.connections.length === 2 && serverMode(w) === "selector" && !st.modePicked) {
      w.urltest.enabled = true;
      toast(T("Два сервера: секция сама берёт самый быстрый из работающих. Изменить — в «Как выбирать сервер»."));
    }
    paint(); focusKey("conn:" + (w.connections.length - 1));
  };
  out.push(h("div", { class: "toolbar wrap add-conns my-tools" },
    pick.length ? [h("span", { class: "muted" }, T("Добавить:")), pick.map((x) => h("button", { class: "btn small", type: "button", "data-focus-key": "ref:" + x.name,
      onclick: () => add(x) }, icon("plus"), x.name))] : null,
    h("button", { class: "btn small" + (w.connections.length || pick.length ? "" : " primary"), type: "button", "data-field": "add-conn", "data-focus-key": "add-conn",
      onclick: () => editSharedServer(null, paint, "link", add) }, pick.length ? T("Новый сервер…") : T("+ Сервер"))),
    h("p", { class: "hint muted" }, T("Новый сервер появится и в «Серверах»: там его можно выбрать для других секций.")));

  const ut = w.urltest, fb = w.fallback, mode = serverMode(w);
  // Choosing makes sense from two servers on; a mode set earlier stays visible to be undone.
  // 0.8.5: a subscription alone is many servers: there was no way to choose among them
  if (w.connections.length < 2 && mode === "selector" && !w.connections.some((c) => resolveConn(c).type === "subscription")) return out;
  const setMode = (m) => {
    st.modePicked = true;
    if (m === "urltest") { ut.enabled = true; fb.enabled = false; }
    else if (m === "fallback") { fb.enabled = true; if (!fb.groups.length) fb.groups = [{ name: T("Все серверы"), mode: "rest" }]; }
    else { ut.enabled = false; fb.enabled = false; }
    paint(); focusKey("mode:" + m);
  };
  const modes = h("div", { class: "seg" }, ["selector", "urltest", "fallback"].map((m) =>
    h("button", { type: "button", "aria-pressed": String(mode === m), "data-focus-key": "mode:" + m, onclick: () => setMode(m) }, T(MODES[m]))));
  const hints = {
    selector: T("Работает первый сервер; другой выбирается вручную, пока служба работает."),
    urltest: T("Сам выбирает самый быстрый из работающих серверов секции."),
    fallback: T("Сверху вниз: работает первый сервер, который отвечает. Когда снова ответит тот, что выше, секция вернётся на него. Проверка каждые 30 секунд."),
  };
  out.push(field(h("span", {}, T("Как выбирать сервер"), " ", helpLink("groups", T("Как выбирать сервер"))), modes, hints[mode]));
  const names = () => sectionServerNames(w, st);
  const utFold = (title, changed) => {
    const custom = ut.interval || ut.tolerance !== undefined || ut.idle_timeout || ut.url || ut.interrupt || (ut.filter && ut.filter.mode !== "all");
    const det = h("details", { class: "fold", open: st.foldUt || (st.foldUt === null && custom) ? true : null, ontoggle: (e) => { st.foldUt = e.target.open; } },
      h("summary", {}, title, h("span", {}, custom ? T("изменены") : T("по умолчанию: раз в 3 мин, переход от 50 мс"))),
      h("div", { class: "in" },
        // Each label says what the number does; an empty field means the default, said in words under it
        // (a grey number in the box would read as a disabled value).
        h("div", { class: "row ut-row" },
          field(T("Проверять каждые"), durationInput(ut, "interval", "3m", "ut-interval"), ut.interval ? null : T("по умолчанию: 3 мин")),
          field(T("Запас скорости"), h("div", { class: "unit", "data-single": "1" }, bNumber(ut, "tolerance", { min: 0, max: 10000, field: "ut-tol" }), h("span", {}, T("мс"))), ut.tolerance !== undefined ? null : T("по умолчанию: 50 мс")),
          field(T("Не проверять, если нет трафика"), durationInput(ut, "idle_timeout", "30m", "ut-idle"), ut.idle_timeout ? null : T("по умолчанию: 30 мин"))),
        h("div", { class: "hint pull-up" }, T("Без запаса в скорости секция прыгала бы между почти равными серверами. Без трафика проверки не идут, чтобы не будить сервер зря."),
          custom ? [" ", h("button", { class: "btn link-btn", type: "button", "data-focus-key": "ut-reset", onclick: () => {
            ["interval", "tolerance", "idle_timeout", "url", "interrupt"].forEach((k) => delete ut[k]); ut.filter = { mode: "all" }; paint(); focusKey("ut-reset");
          } }, T("Вернуть всё по умолчанию"))] : null),
        field(T("Адрес проверки"), testUrlField(ut, "url", { field: "ut-url", inherit: T("Как в настройках") + " — " + String(ST().latency_test_url || TEST_URLS[0][0]).replace(/^https:\/\//, "") })),
        filterBox(ut, "filter", T("Какие серверы участвуют"), names, changed),
        bCheck(ut, "interrupt", T("Обрывать текущие соединения при смене сервера"))));
    return det;
  };
  if (mode === "selector") {
    // While the service runs, the choice is right here; otherwise on «Обзор».
    const g = st.savedName && S.runtime && !S.runtime.error ? (S.runtime.groups || []).find((x) => x.section === st.savedName && x.type === "selector") : null;
    if (g) out.push(field(T("Сейчас работает"), select(g.now, g.members.map((m) => ({ v: m.tag, t: memberLabel(g, m.tag) + (m.delay ? " · " + m.delay + T(" мс") : "") })), {
      onchange: async (e) => { try { await api("groups/" + encodeURIComponent(g.tag) + "/select", { method: "POST", body: { name: e.target.value } }); await loadRuntime(); toast(T("Сервер переключён"), "ok"); } catch (er) { toast(plainError(er.message).text, "err"); } } }),
      T("Переключается сразу, без «Применить».")));
  } else if (mode === "urltest") {
    out.push(utFold(T("Настройки проверки")));
  } else {
    const order = serverOrder(w, st, paint);
    out.push(h("div", { class: "list" }, fb.groups.map((g, i) => {
      const listKey = g.mode === "only" ? "include" : "exclude";
      const rx = g.mode === "only" ? "include_regex" : "exclude_regex";
      return h("div", { class: "item align-top" }, orderButtons(fb.groups, i, paint, g.name),
        h("div", { class: "grow" },
          h("div", { class: "row" }, field(T("Группа"), bText(g, "name", { placeholder: T("напр. Основные"), "data-field": "fb-name-" + i })),
            field(T("Серверы"), bSelect(g, "mode", [{ v: "only", t: T("Только выбранные") }, { v: "except", t: T("Все, кроме") }, { v: "rest", t: T("Остальные") }, { v: "direct", t: T("Напрямую") }], paint))),
          g.mode === "direct" ? null : h("div", { class: "row" },
            namesField(g, listKey, listKey === "include" ? T("Имена серверов") : T("Кроме этих серверов"), names, "fb-" + i, order.refresh),
            field(T("или регулярное выражение"), rxField(g, rx, "(?i)germany|🇩🇪", order.refresh))),
          order.boxes[i],
          g.mode === "direct" ? null : bCheck(g, "urltest", T("Внутри группы — самый быстрый"), () => { if (g.urltest) ut.enabled = true; paint(); })),
        h("button", { class: "btn small danger icon-only", type: "button", "aria-label": T("Удалить группу") + (g.name ? ": " + g.name : ""), onclick: () => { fb.groups.splice(i, 1); paint(); } }, icon("close")));
    })));
    out.push(h("div", { class: "toolbar wrap my-tools" }, h("button", { class: "btn small", type: "button", "data-field": "fb-add", onclick: () => { fb.groups.push({ name: "", mode: "only" }); paint(); } }, T("+ Группа")),
      bCheck(fb, "interrupt", T("Обрывать текущие соединения при переключении"))));
    if (checksShown(w)) out.push(utFold(T("Проверка самого быстрого"), order.refresh));
  }
  return out;
}

// Groups in the order the catalogue gives them (catalog.GROUPS); a source's own order within each.
const LIST_GROUP_ORDER = ["Сборные списки", "Сервисы", "Хостинги и CDN", "Реклама и трекеры"];
// Lists a chosen one already holds: offering them again is noise.
function coveredBy(ids) {
  const by = {};
  for (const l of S.lists) if (ids.includes(l.id)) for (const p of l.parts) if (!ids.includes(p)) by[p] = listTitle(l.id);
  return by;
}
// The list catalogue in a drawer above: a tab per source, search across all of them, grouped,
// covered ones last and greyed.
// Three sources that overlap: one is the place to start, and each says in a line when to take it.
const LIST_PICK = {
  forkop: "Рекомендуем начать с него: RU Blocked закрывает большинство блокировок одним списком.",
  itdog: "Если привыкли к podkop или нужны сервисы вместе с подсетями.",
  runetfreedom: "Самый полный реестр РКН: больше доменов, обновляется чаще.",
};
function listsPicker(w, st, paint) {
  const sel = new Set(w.lists);
  const sources = Object.keys(S.listSources || {});
  const first = S.lists.find((l) => sel.has(l.id));
  let q = "", src = (first && first.source) || sources[0] || "forkop";
  const grid = h("div", { class: "lists" });
  const about = h("p", { class: "muted lists-src" });
  const tabs = h("div", { class: "seg small lists-tabs", role: "group", "aria-label": T("Источник списков") });
  const search = h("input", { type: "search", class: "lists-search", placeholder: T("Найти список: YouTube, AI, Telegram…"), "aria-label": T("Найти список") });
  const draw = () => {
    const by = coveredBy([...sel]);
    fill(tabs, sources.map((k) => {
      const n = S.lists.filter((l) => l.source === k && sel.has(l.id)).length;
      return h("button", { type: "button", "aria-pressed": String(!q && src === k), "data-focus-key": "lsrc:" + k,
        onclick: () => { src = k; q = ""; search.value = ""; draw(); focusKey("lsrc:" + k); } }, S.listSources[k].title, k === "forkop" ? h("span", { class: "lists-rec" }, T("рекомендуем")) : null, n ? h("b", { class: "lists-n" }, String(n)) : null);
    }));
    const info = S.listSources[src] || {};
    fill(about, q ? T("Поиск по всем источникам.") : [LIST_PICK[src] ? h("span", { class: "lists-pick" }, T(LIST_PICK[src])) : null, LIST_PICK[src] ? " " : "", info.note, info.note ? ". " : "", info.url ? h("a", { href: info.url, target: "_blank", rel: "noopener" }, info.url.replace(/^https:\/\/github\.com\//, "github.com/")) : null]);
    const pool = S.lists.filter((l) => q ? (l.title + " " + (l.note || "") + " " + l.id).toLowerCase().includes(q) : l.source === src);
    const placed = new Set(), groups = [];
    const take = (title, ls) => { ls = ls.filter((l) => !placed.has(l.id)); ls.forEach((l) => placed.add(l.id)); if (ls.length) groups.push([title, ls]); };
    take(T("Выбранные"), (q ? pool : S.lists).filter((l) => sel.has(l.id)));
    for (const g of LIST_GROUP_ORDER) take(T(g), pool.filter((l) => l.group === g && !by[l.id]));
    take(T("Другие"), pool.filter((l) => !by[l.id]));
    take(T("Уже входят в выбранные"), pool.filter((l) => by[l.id]));
    const srcName = (l) => l.source !== src || q ? (S.listSources[l.source] || {}).title : null;
    const item = (l) => {
      const off = !sel.has(l.id) && by[l.id];
      return h("label", { class: sel.has(l.id) ? "on" : off ? "off" : "" },
        h("input", { type: "checkbox", checked: sel.has(l.id), disabled: !!off, "data-focus-key": "list:" + l.id,
          onchange: (e) => { if (e.target.checked) sel.add(l.id); else sel.delete(l.id); draw(); focusKey("list:" + l.id); } }),
        h("span", {}, l.title, l.ips ? h("span", { class: "chip lists-ip", title: T("Вместе с подсетями: ловит и приложения, которые ходят по IP") }, T("+ подсети")) : null,
          l.note ? h("small", {}, l.note) : null, srcName(l) ? h("small", { class: "lists-from" }, srcName(l)) : null,
          off ? h("small", {}, T("уже в ") + by[l.id]) : null));
    };
    fill(grid, groups.length ? groups.map(([title, ls]) => [h("div", { class: "lists-h" }, title), ls.map(item)])
      : h("p", { class: "muted" }, T("Ничего не нашлось.")));
  };
  search.addEventListener("input", () => { q = search.value.trim().toLowerCase(); draw(); });
  draw();
  const initial = [...sel].sort().join(",");
  drawer(T("Встроенные списки"), [h("p", { class: "muted mt-0" }, T("Готовые списки трёх проектов; роутер скачивает их сам и обновляет по расписанию из «Настройки → Списки и наборы правил». Чтобы YouTube или Telegram шли иначе, чем остальной большой список, вынесите их в отдельную секцию выше.")),
    tabs, about, search, grid], {
    level: 2, wide: true, saveLabel: T("Выбрать"),
    isDirty: () => [...sel].sort().join(",") !== initial,
    onSave: () => {
      // Kept in the order they were chosen; lists a new choice now covers drop out.
      const keep = w.lists.filter((id) => sel.has(id)), added = [...sel].filter((id) => !w.lists.includes(id));
      const all = [...keep, ...added], by = coveredBy(all);
      w.lists = all.filter((id) => !by[id]);
      paint(); focusKey("lists-add");
    },
  });
}

function condStep(w, st, paint) {
  const out = [];
  // community lists: the chosen ones as chips, the catalogue a click away
  const cov = coverage(w, st.others.slice(0, st.place()));
  const by = coveredBy(w.lists);
  const chips = w.lists.map((id) => {
    const caught = cov.by["l:" + id];
    return h("span", { class: "pick" + (caught ? " warn" : ""), title: caught ? T("Сюда не попадёт: раньше сработает ") + q(caught) : null }, listTitle(id),
      h("button", { type: "button", "aria-label": T("Убрать список") + ": " + listTitle(id), "data-focus-key": "unlist:" + id,
        onclick: () => { w.lists = w.lists.filter((x) => x !== id); paint(); focusKey("lists-add"); } }, icon("close")));
  });
  const caught = w.lists.filter((id) => cov.by["l:" + id]);
  const coveredN = Object.keys(by).length;
  out.push(field(h("span", {}, T("Встроенные списки"), " ", helpLink("how", T("Встроенные списки"))),
    h("div", { class: "picked", "data-field": "lists" }, chips, h("button", { class: "btn small", type: "button", "data-focus-key": "lists-add", onclick: () => listsPicker(w, st, paint) }, w.lists.length ? T("+ Список") : T("Выбрать списки"))),
    caught.length ? h("span", { class: "warn" }, firstN(caught.map((id) => q(listTitle(id))), 2) + T(": сюда не попадёт, раньше сработает ") + q(cov.by["l:" + caught[0]]) + ".")
      : coveredN ? plural(coveredN, "список", "списка", "списков") + T(" уже входят в ") + firstN([...new Set(Object.values(by))], 2) + T(" — добавлять их не нужно.") : null));
  out.push(field(T("Свои домены и IP"), bArea(w, "destinations", { class: "ta-3", "data-field": "dest", "data-focus-key": "dest", placeholder: "example.com\n149.154.160.0/20",
    oninput: (e) => { w.destinations = e.target.value; st.refresh(); } }),
    // 0.4.6: the syntax lived in the placeholder: cut off in the box and gone with the first letter
    h("span", { class: "dest-syntax" }, T("По одному на строку:"), " ",
      [["example.com", "с поддоменами"], [".ru", "вся зона"], ["full:api.x.com", "только этот домен"], ["keyword:google", "слово в домене"],
        ["regex:^ads\\.", "выражение"], ["1.1.1.1", "адрес"], ["10.0.0.0/8", "подсеть"], ["#", "комментарий"]]
        .map(([c, t], i) => [i ? " · " : null, h("code", {}, c), " ", T(t)]))));

  // rule sets
  out.push(field(T("Наборы правил"), h("div", {},
    w.rule_sets.length ? h("div", { class: "list mb-8" }, w.rule_sets.map((r, i) => h("div", { class: "item" },
      h("div", { class: "grow" }, bText(r, "url", { type: "url", placeholder: T("https://…/list.srs, .json или текстовый список"), "aria-label": T("Адрес набора правил"), "data-focus-key": "rs:" + i, "data-field": "rs:" + i })),
      h("label", { class: "checks", title: T("Использовать IP-адреса и подсети из набора") }, toggle(!!r.with_ips, (v) => { r.with_ips = v; }, { inLabel: true }), "IP"),
      h("button", { class: "btn small danger icon-only", type: "button", "aria-label": T("Удалить набор правил"), onclick: () => { w.rule_sets.splice(i, 1); paint(); } }, icon("close"))))) : null,
    h("button", { class: "btn small", type: "button", onclick: () => { w.rule_sets.push({ url: "", with_ips: false }); paint(); focusKey("rs:" + (w.rule_sets.length - 1)); } }, T("+ Набор"))),
    w.rule_sets.length ? null : T("Свои списки: sing-box .srs или .json, или текст — по домену или подсети на строку.")));

  // Narrowing and device conditions: most sections need none of them, so they wait folded.
  const limits = limitsText(w);
  const showEntries = S.cfg.entries.length > 1 || w.all_traffic || (w.entries || []).length;
  const inner = [
    field(T("Порты"), bText(w, "ports", { placeholder: "443, 50000-65535", "data-field": "ports", oninput: (e) => { w.ports = e.target.value; st.refresh(); } }), T("Пусто — любые. На «Весь трафик» не действуют.")),
    srcipNote(paint, w),
    devicesField(w, "devices", T("Только для устройств"), T("Условия выше действуют только для этих устройств."), "devices", st.refresh),
    devicesField(w, "all_traffic_devices", T("Весь трафик устройств"), T("Всё от этих устройств идёт по действию секции, без других условий."), "all-devices", st.refresh),
    scheduleField(w, paint, st.refresh),
  ];
  if (showEntries) {
    const box = h("div", { class: "checks mb-10" }, S.cfg.entries.map((e) => h("label", {},
      h("input", { type: "checkbox", checked: (w.entries || []).includes(e.id), onchange: (ev) => { w.entries = (w.entries || []).filter((x) => x !== e.id); if (ev.target.checked) w.entries.push(e.id); st.refresh(); } }), e.name || e.id)));
    inner.push(field(T("Только для точек входа"), box, T("Точка входа — VPN Client в UniFi. Пусто — для всех.")), bCheck(w, "all_traffic", T("Весь трафик этих точек входа (без условий)"), paint));
  }
  out.push(h("details", { class: "fold", open: st.foldMore || (st.foldMore === null && limits) ? true : null, ontoggle: (e) => { st.foldMore = e.target.open; } },
    h("summary", {}, showEntries ? T("Уточнить: порты, устройства, точки входа, расписание") : T("Уточнить: порты, устройства, расписание"), h("span", { class: "limits" }, limits || T("не заданы — для всех"))),
    h("div", { class: "in" }, inner)));
  return out;
}
