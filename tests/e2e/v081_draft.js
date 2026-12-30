// 0.8.5: a draft and a configuration changed elsewhere meanwhile (another tab, a phone, SSH, a rollback): only this
// draft's own edits stay in it, nothing of the other side is taken back or lost. The router is played here: nothing is
// applied or sent; what a merge gives is checked by the real validation.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_draft.js http://127.0.0.1:8800/ [scenario]
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const only = process.argv[3];
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (r, body, status = 200) => r.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
// an answer may come after its page is gone
const on = (page, pattern, fn) => page.route(pattern, async (r) => { try { await fn(r); } catch (e) { if (!/closed|disposed|handled/i.test(e.message)) fails.push(pattern + ": " + e.message); } });

// A page whose router keeps the configuration as the real one does: refuses a stale «Применить» (409), fills in the
// defaults and the colours. router.elsewhere(fn): another device changes it.
async function open(ctx, hash, lang) {
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push(hash + ": script error: " + e.message));
  page.setDefaultTimeout(8000);
  page.on("dialog", (d) => d.accept().catch(() => {}));
  const router = { cfg: null, applied: null, rev: 0, check: null, apply: null, missing: false, applies: 0, states: 0 };
  const same = () => JSON.stringify(router.applied) === JSON.stringify(router.cfg);
  router.save = (cfg) => { router.cfg = JSON.parse(JSON.stringify(cfg)); router.cfg.sections.forEach((s, i) => { if (!s.color) s.color = i % 8 + 1; if (s.urltest && s.urltest.tolerance === undefined) s.urltest.tolerance = 50; }); router.rev++; };
  router.take = (cfg) => { router.save(cfg); router.applied = router.cfg; };
  router.elsewhere = (fn) => { const c = JSON.parse(JSON.stringify(router.cfg)); fn(c); router.take(c); };
  const status = (st) => Object.assign(st, { config_changed: !same(), revision: "r" + router.rev, apply_check: router.check });
  await on(page, "**/api/state", async (r) => {
    router.states++;
    const st = await (await r.fetch()).json();
    if (!router.cfg) { router.cfg = router.applied = st.config; }
    if (lang) router.cfg.settings.language = lang;
    if (router.missing) st.core.available.forEach((c) => { c.installed = false; });
    Object.assign(st, { config: router.cfg, applied: router.applied, revision: "r" + router.rev });
    status(st.status);
    return json(r, st);
  });
  await on(page, "**/api/status", async (r) => json(r, status(await (await r.fetch()).json())));
  await on(page, "**/api/applycheck", (r) => json(r, { apply_check: router.check }));
  await on(page, "**/api/core", (r) => { router.missing = false; return json(r, { warnings: [] }); });
  await on(page, "**/api/apply", async (r) => {
    router.applies++;
    const body = r.request().postDataJSON();
    if (router.apply) return router.apply(r, body);
    if (body.base !== "r" + router.rev) return json(r, { error: "конфигурацию на роутере изменили" }, 409);
    router.take(body.config);
    return json(r, { ok: true, warnings: [], entries: 2, snapshot: "before", revision: "r" + router.rev });
  });
  await on(page, "**/api/groups/**", (r) => json(r, {}));
  await page.goto(URL + hash);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page && document.querySelector("#content .card"));
  return { page, router };
}
const list = (page) => page.evaluate(() => changes().map((c) => [c.text].concat(c.detail || []).join(" | ")));
const names = (page) => page.evaluate(() => S.cfg.sections.map((s) => s.name));
const done = (page) => page.waitForFunction(() => !S.busy, null, { timeout: 15000 });
const apply = async (page) => { await page.evaluate(() => { saveAndApply(true); }); await done(page); };
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const T = {};

// ------------------------------------------------------------------ the merge itself
// Each: what this draft did, what the other side saved, what comes out. The functions run in the page. Help there:
// sec, srv, ent — by name; ren (a server renamed with its places, as its card does it), add, drop.
const HELP = `
  const sec = (c, n) => c.sections.find((s) => s.name === n), srv = (c, n) => c.servers.find((s) => s.name === n), ent = (c, n) => c.entries.find((e) => e.id === n);
  const ren = (c, a, b) => { srv(c, a).name = b; c.sections.forEach((s) => renameServerRefs(s, new Map([[a, b]]))); if (c === S.cfg) noteRename(a, b); };
  const add = (c, over, at) => { const s = tagUid(newSection(over)); c.sections.splice(at === undefined ? c.sections.length : at, 0, s); return s; };
  const drop = (c, k, n) => { c[k] = c[k].filter((x) => (x.name !== n) && (x.id !== n)); if (k === "entries") keepEntries(c.sections, c.entries); if (k === "servers") c.sections.forEach((s) => { s.connections = s.connections.filter((x) => x.name !== n); }); };
  const link = (host) => "trojan://pw@" + host + ":443?security=tls&sni=" + host;
`;
const A = "Реклама", R = "Российское", Z = "Заблокированное", V = "ТВ";
const FOUR = (c) => Object.assign(sec(c, "Заблокированное"), { lists: [], destinations: "a.example\nb.example\nc.example\nd.example" });
const M = {
  "nothing here": [() => {}, (c) => { drop(c, "sections", "ТВ"); add(c, { name: "Игры", action: "bypass", destinations: "a.example" }, 0); c.settings.disable_quic = true; },
    { list: [], names: ["Игры", A, R, Z] }],
  "nothing there but its colour": [(c) => { sec(c, "ТВ").enabled = false; }, (c) => { c.sections[1].color = 7; }, { list: ["Изменена секция «ТВ» | выключена"], off: [V], names: [A, R, Z, V] }],
  "a section added there": [(c) => { sec(c, "Российское").enabled = false; }, (c) => add(c, { name: "Игры", action: "bypass", destinations: "a.example" }, 1),
    { list: ["Изменена секция «Российское» | выключена"], off: [R], names: [A, "Игры", R, Z, V] }],
  "a section deleted there": [(c) => { sec(c, "Российское").enabled = false; }, (c) => drop(c, "sections", "Реклама"), { list: ["Изменена секция «Российское» | выключена"], off: [R], names: [R, Z, V] }],
  "sections moved there": [(c) => { sec(c, "Российское").enabled = false; }, (c) => { c.sections.reverse(); }, { list: ["Изменена секция «Российское» | выключена"], off: [R], names: [V, Z, R, A] }],
  "a section renamed there, edited here": [(c) => { sec(c, "ТВ").destinations = "tv.example"; }, (c) => { sec(c, "ТВ").name = "Телевизор"; },
    { list: ["Изменена секция «Телевизор» | свои адреса: +1"], names: [A, R, Z, "Телевизор"] }],
  "a section switched off there, edited here": [(c) => { sec(c, "ТВ").destinations = "tv.example"; }, (c) => { sec(c, "ТВ").enabled = false; },
    { list: ["Изменена секция «ТВ» | свои адреса: +1"], names: [A, R, Z, V], off: [V] }],
  "added on both sides, in one place": [(c) => add(c, { name: "Моя", action: "block", destinations: "m.example" }, 1), (c) => add(c, { name: "Игры", action: "bypass", destinations: "a.example" }, 1),
    { list: ["Новая секция «Моя»"], names: [A, "Моя", "Игры", R, Z, V] }],
  "deleted here, others changed there": [(c) => drop(c, "sections", "ТВ"), (c) => { sec(c, "Реклама").enabled = false; add(c, { name: "Игры", action: "bypass", destinations: "a.example" }, 0); },
    { list: ["Удалена секция «ТВ»"], names: ["Игры", A, R, Z], off: [A] }],
  "deleted here, edited there": [(c) => drop(c, "sections", "ТВ"), (c) => { sec(c, "ТВ").destinations = "tv.example"; }, { list: ["Удалена секция «ТВ»"], names: [A, R, Z], said: "«ТВ»" }],
  "edited here, deleted there": [(c) => { sec(c, "ТВ").destinations = "tv.example"; }, (c) => drop(c, "sections", "ТВ"), { list: ["Новая секция «ТВ»"], names: [A, R, Z, V], said: "«ТВ»" }],
  "renamed here, deleted there": [(c) => { sec(c, "ТВ").name = "Кино"; }, (c) => drop(c, "sections", "ТВ"), { list: ["Новая секция «Кино»"], names: [A, R, Z, "Кино"], said: "«Кино»" }],
  "deleted on both sides": [(c) => drop(c, "sections", "ТВ"), (c) => drop(c, "sections", "ТВ"), { list: [], names: [A, R, Z] }],
  "moved here, added there": [(c) => { c.sections.unshift(c.sections.pop()); }, (c) => add(c, { name: "Игры", action: "bypass", destinations: "a.example" }, 1),
    { list: ["Изменён порядок секций"], names: [V, A, "Игры", R, Z] }],
  "moved here, deleted there": [(c) => { c.sections.unshift(c.sections.pop()); }, (c) => drop(c, "sections", "Российское"), { list: ["Изменён порядок секций"], names: [V, A, Z] }],
  "moved apart": [(c) => { c.sections.unshift(c.sections.pop()); }, (c) => { c.sections.reverse(); }, { list: ["Изменён порядок секций"], names: [V, A, R, Z], said: "Порядок секций" }],
  "moved the same way": [(c) => { c.sections.reverse(); }, (c) => { c.sections.reverse(); }, { list: [], names: [V, Z, R, A] }],
  "renamed here, edited there": [(c) => { sec(c, "ТВ").name = "Кино"; }, (c) => { sec(c, "ТВ").destinations = "tv.example"; }, { list: ["Изменена секция «Кино» | название: ТВ → Кино"], names: [A, R, Z, "Кино"], text: { Кино: "tv.example" } }],
  "renamed apart": [(c) => { sec(c, "ТВ").name = "Кино"; }, (c) => { sec(c, "ТВ").name = "Телевизор"; }, { list: ["Изменена секция «Кино» | название: Телевизор → Кино"], names: [A, R, Z, "Кино"], said: "«Кино»" }],
  "renamed the same way": [(c) => { sec(c, "ТВ").name = "Кино"; }, (c) => { sec(c, "ТВ").name = "Кино"; }, { list: [], names: [A, R, Z, "Кино"] }],
  "renamed here into what was added there": [(c) => { sec(c, "ТВ").name = "Кино"; }, (c) => add(c, { name: "Кино", action: "bypass", destinations: "k.example" }, 0),
    { list: ["Изменена секция «Кино 2» | название: ТВ → Кино 2"], names: ["Кино", A, R, Z, "Кино 2"] }],
  "two names swapped here, one edited there": [(c) => { const a = sec(c, "Реклама"), b = sec(c, "ТВ"); a.name = "ТВ"; b.name = "Реклама"; }, (c) => { sec(c, "ТВ").destinations = "tv.example"; },
    { list: ["Изменена секция «ТВ» | название: Реклама → ТВ", "Изменена секция «Реклама» | название: ТВ → Реклама"], names: [V, R, Z, A], text: { [A]: "tv.example" } }],
  "one name, two sections": [(c) => add(c, { name: "Игры", action: "block", destinations: "m.example" }), (c) => add(c, { name: "Игры", action: "bypass", destinations: "a.example" }),
    { list: ["Новая секция «Игры 2»"], names: [A, R, Z, V, "Игры 2", "Игры"], text: { Игры: "a.example", "Игры 2": "m.example" } }],
  "the same section on both sides": [(c) => add(c, { name: "Игры", action: "block", destinations: "m.example" }), (c) => { const s = add(c, { name: "Игры", action: "block", destinations: "m.example" }); s.color = 6; s.urltest.tolerance = 50; },
    { list: [], names: [A, R, Z, V, "Игры"] }],
  "one field on both sides": [(c) => { sec(c, "ТВ").ports = "443"; }, (c) => { sec(c, "ТВ").ports = "80"; }, { list: ["Изменена секция «ТВ» | порты — изменено"], names: [A, R, Z, V], said: "«ТВ»", see: (c) => sec(c, "ТВ").ports === "443" }],
  "one field, the same": [(c) => { sec(c, "ТВ").ports = "443"; }, (c) => { sec(c, "ТВ").ports = "443"; }, { list: [], names: [A, R, Z, V] }],
  "different fields of one section": [(c) => { sec(c, "ТВ").ports = "443"; }, (c) => { sec(c, "ТВ").action = "bypass"; sec(c, "ТВ").schedule = { days: [0, 1], from: "09:00", to: "18:00" }; },
    { list: ["Изменена секция «ТВ» | порты — изменено"], names: [A, R, Z, V], see: (c) => sec(c, "ТВ").action === "bypass" && sec(c, "ТВ").schedule.from === "09:00" }],
  "addresses added on both sides": [(c) => { sec(c, "Заблокированное").destinations += "\nmine.example"; }, (c) => { sec(c, "Заблокированное").destinations = "their.example\n" + sec(c, "Заблокированное").destinations.replace("example.org\n", ""); },
    { list: ["Изменена секция «Заблокированное» | свои адреса: +1"], names: [A, R, Z, V], text: { [Z]: "their.example\n# свои сайты\nkeyword:openai\n149.154.160.0/20\nmine.example" } }],
  "lists on both sides": [(c) => { sec(c, "Реклама").lists.push("ru_only"); }, (c) => { sec(c, "Реклама").lists = ["ru_blocked_all"]; }, { names: [A, R, Z, V], see: (c) => sec(c, "Реклама").lists.join() === "ru_only,ru_blocked_all", list: 1 }],
  "devices with their names": [(c) => { sec(c, "ТВ").all_traffic_devices.push("192.168.0.61 # Приставка"); }, (c) => { sec(c, "ТВ").all_traffic_devices = ["192.168.0.60 # Телевизор", "192.168.0.62 # Планшет"]; },
    { list: ["Изменена секция «ТВ» | весь трафик устройств — изменено"], names: [A, R, Z, V], see: (c) => sec(c, "ТВ").all_traffic_devices.join() === "192.168.0.60 # Телевизор,192.168.0.61 # Приставка,192.168.0.62 # Планшет" }],
  "a device named apart": [(c) => { c.settings.excluded_devices = ["192.168.0.250 # Камера"]; }, (c) => { c.settings.excluded_devices = ["192.168.0.250 # Касса", "192.168.0.9 # Принтер"]; },
    { list: ["Настройки | Исключённые устройства"], names: [A, R, Z, V], see: (c) => c.settings.excluded_devices.join() === "192.168.0.250 # Камера,192.168.0.9 # Принтер" }],
  // with no devices a section would catch everybody's traffic
  "each took away the other's last device": [(c) => { const s = sec(c, "ТВ"); s.all_traffic_devices = s.all_traffic_devices.slice(1); }, (c) => { const s = sec(c, "ТВ"); s.all_traffic_devices = s.all_traffic_devices.slice(0, 1); },
    { base: (c) => { sec(c, "ТВ").all_traffic_devices = ["192.168.0.60", "192.168.0.61"]; }, list: 1, names: [A, R, Z, V], said: "«ТВ»", see: (c) => sec(c, "ТВ").all_traffic_devices.join() === "192.168.0.61" }],
  // no devices means everybody: «для всех» on one side, one more device on the other; mine stays, said
  "all the devices here, one more there": [(c) => { sec(c, "Заблокированное").devices = []; }, (c) => { sec(c, "Заблокированное").devices.push("192.168.0.21"); },
    { base: (c) => { sec(c, "Заблокированное").devices = ["192.168.0.20"]; }, list: 1, names: [A, R, Z, V], said: "«Заблокированное»", see: (c) => !sec(c, "Заблокированное").devices.length }],
  "one more device here, all of them there": [(c) => { sec(c, "Заблокированное").devices.push("192.168.0.21"); }, (c) => { sec(c, "Заблокированное").devices = []; },
    { base: (c) => { sec(c, "Заблокированное").devices = ["192.168.0.20"]; }, list: 1, names: [A, R, Z, V], said: "«Заблокированное»", see: (c) => sec(c, "Заблокированное").devices.join() === "192.168.0.20,192.168.0.21" }],
  "all the entry points here, one more there": [(c) => { sec(c, "Заблокированное").entries = []; }, (c) => { sec(c, "Заблокированное").entries.push("tv"); },
    { base: (c) => { sec(c, "Заблокированное").entries = ["main"]; }, list: 1, names: [A, R, Z, V], said: "«Заблокированное»", see: (c) => !sec(c, "Заблокированное").entries.length }],
  "DNS for all the devices here, one more there": [(c) => { c.settings.dns_devices = []; }, (c) => { c.settings.dns_devices.push("192.168.0.21"); },
    { base: (c) => { c.settings.dns_devices = ["192.168.0.20"]; }, list: 1, names: [A, R, Z, V], said: "DNS только для устройств", see: (c) => !c.settings.dns_devices.length }],
  "all the devices here, an address there": [(c) => { sec(c, "Заблокированное").devices = []; }, (c) => { sec(c, "Заблокированное").destinations += "\nt.example"; },
    { base: (c) => { sec(c, "Заблокированное").devices = ["192.168.0.20"]; }, list: 1, names: [A, R, Z, V], see: (c) => !sec(c, "Заблокированное").devices.length && /t\.example/.test(sec(c, "Заблокированное").destinations) }],
  // …and ports with no address mean the whole port, for everybody
  "each took away the other's last address": [(c) => { sec(c, "Заблокированное").destinations = "b.example"; }, (c) => { sec(c, "Заблокированное").destinations = "a.example"; },
    { base: (c) => Object.assign(sec(c, "Заблокированное"), { destinations: "a.example\nb.example", lists: [], ports: "443" }), list: 1, names: [A, R, Z, V], said: "«Заблокированное»", text: { [Z]: "b.example" } }],
  "the last address removed here, the last list there": [(c) => { sec(c, "Заблокированное").destinations = ""; }, (c) => { sec(c, "Заблокированное").lists = []; },
    { base: (c) => Object.assign(sec(c, "Заблокированное"), { destinations: "a.example", lists: ["youtube"], ports: "443" }), names: [A, R, Z, V], said: "«Заблокированное»", see: (c) => sec(c, "Заблокированное").lists.join() === "youtube" && !sec(c, "Заблокированное").destinations }],
  "switched on here, its only entry point deleted there": [(c) => { sec(c, "Реклама").enabled = true; }, (c) => drop(c, "entries", "tv"),
    { base: (c) => Object.assign(sec(c, "Реклама"), { entries: ["tv"], enabled: false }), names: [A, R, Z, V], entries: "main:51821,tv:51822", said: "Реклама, ТВ-приставки", see: (c) => sec(c, "Реклама").entries.join() === "tv" }],
  // which section is which when the names were moved about there: an edit goes to the one it was made on
  "an old name given to another section there": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { sec(c, "Заблокированное").name = "Старое"; add(c, { name: "Заблокированное", action: "bypass", destinations: "new.example" }); },
    { list: ["Изменена секция «Старое» | выключена"], names: [A, R, "Старое", V, Z], off: ["Старое"], text: { [Z]: "new.example" } }],
  "copied there and then edited, edited here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { add(c, Object.assign(JSON.parse(JSON.stringify(sec(c, "Заблокированное"))), { name: "Копия" })); sec(c, "Заблокированное").ports = "443"; },
    { list: 1, names: [A, R, Z, V, "Копия"], off: [Z], said: "«Заблокированное»" }],
  // …also when a copy, or what was split off, has more of the old addresses than the section that kept its name
  "split there, switched off here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const s = sec(c, "Заблокированное"); s.destinations = "d.example"; add(c, Object.assign(JSON.parse(JSON.stringify(s)), { name: "Кино", destinations: "a.example\nb.example\nc.example" })); },
    { base: FOUR, list: 1, names: [A, R, Z, V, "Кино"], off: [Z], said: "«Заблокированное»", text: { [Z]: "d.example" } }],
  "copied there and then narrowed, switched off here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const s = sec(c, "Заблокированное"); add(c, Object.assign(JSON.parse(JSON.stringify(s)), { name: "Копия" })); s.destinations = "d.example"; },
    { base: FOUR, list: 1, names: [A, R, Z, V, "Копия"], off: [Z], said: "«Заблокированное»", text: { [Z]: "d.example" } }],
  "ports alone, copied there and then changed, switched off here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const s = sec(c, "Заблокированное"); add(c, Object.assign(JSON.parse(JSON.stringify(s)), { name: "Копия" })); s.ports = "51413"; },
    { base: (c) => Object.assign(sec(c, "Заблокированное"), { lists: [], destinations: "", ports: "6881-6889" }), list: 1, names: [A, R, Z, V, "Копия"], off: [Z], said: "«Заблокированное»", see: (c) => sec(c, "Заблокированное").ports === "51413" }],
  "a device's traffic, copied there and then changed, switched off here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const s = sec(c, "Заблокированное"); add(c, Object.assign(JSON.parse(JSON.stringify(s)), { name: "Копия" })); s.devices = ["192.168.0.60"]; },
    { base: (c) => Object.assign(sec(c, "Заблокированное"), { lists: [], destinations: "", all_traffic: true, devices: ["192.168.0.31"] }), list: 1, names: [A, R, Z, V, "Копия"], off: [Z], said: "«Заблокированное»", see: (c) => sec(c, "Заблокированное").devices.join() === "192.168.0.60" }],
  "its sites moved to another section there, deleted here": [(c) => drop(c, "sections", "Заблокированное"), (c) => { sec(c, "Заблокированное").destinations = "d.example"; sec(c, "ТВ").destinations = "a.example\nb.example\nc.example"; },
    { base: FOUR, list: ["Удалена секция «Заблокированное»"], names: [A, R, V], said: "«Заблокированное»", text: { [V]: "a.example\nb.example\nc.example" } }],
  // two edits, each for one device or for the night, are not «заблокировать всё и всем»
  "blocked here for one device, for all of them there": [(c) => { sec(c, "ТВ").action = "block"; }, (c) => { sec(c, "ТВ").devices = []; },
    { base: (c) => Object.assign(sec(c, "ТВ"), { action: "bypass", connections: [], all_traffic: true, all_traffic_devices: [], devices: ["192.168.0.60"] }), names: [A, R, Z, V], said: "«ТВ»", see: (c) => sec(c, "ТВ").action === "block" && sec(c, "ТВ").devices.join() === "192.168.0.60" }],
  "round the clock here, for all the devices there": [(c) => { delete sec(c, "ТВ").schedule; }, (c) => { sec(c, "ТВ").devices = []; },
    { base: (c) => Object.assign(sec(c, "ТВ"), { action: "block", connections: [], all_traffic: true, all_traffic_devices: [], devices: ["192.168.0.60"], schedule: { days: [0, 1], from: "23:00", to: "07:00" } }), names: [A, R, Z, V], said: "«ТВ»", see: (c) => !sec(c, "ТВ").schedule && sec(c, "ТВ").devices.join() === "192.168.0.60" }],
  "two names swapped there": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const a = sec(c, "Российское"), b = sec(c, "Заблокированное"); a.name = "Заблокированное"; b.name = "Российское"; },
    { list: ["Изменена секция «Российское» | выключена"], names: [A, Z, R, V], off: [R], see: (c) => sec(c, "Российское").lists.join() === "ru_blocked_all" }],
  "three names moved round there": [(c) => { sec(c, "Заблокированное").ports = "443"; sec(c, "Реклама").enabled = false; }, (c) => { const [a, b, d] = c.sections; a.name = "Российское"; b.name = "Заблокированное"; d.name = "Реклама"; },
    { list: ["Изменена секция «Российское» | выключена", "Изменена секция «Реклама» | порты — изменено"], names: [R, Z, A, V], off: [R], see: (c) => sec(c, "Реклама").ports === "443" && !sec(c, "Заблокированное").ports }],
  "one deleted there, another took its name": [(c) => { sec(c, "Заблокированное").ports = "443"; }, (c) => { drop(c, "sections", "Российское"); sec(c, "Заблокированное").name = "Российское"; },
    { list: ["Изменена секция «Российское» | порты — изменено"], names: [A, R, V], see: (c) => sec(c, "Российское").lists.join() === "ru_blocked_all" }],
  "both deleted and renamed there, both edited here": [(c) => { sec(c, "Заблокированное").ports = "443"; sec(c, "Российское").enabled = false; }, (c) => { drop(c, "sections", "Российское"); sec(c, "Заблокированное").name = "Российское"; },
    { list: ["Новая секция «Российское 2»", "Изменена секция «Российское» | порты — изменено"], names: [A, "Российское 2", R, V], off: ["Российское 2"], said: "«Российское 2»" }],
  "renamed and edited there in one card, edited here": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { Object.assign(sec(c, "Заблокированное"), { name: "Через VPN", ports: "443" }); },
    { list: ["Изменена секция «Через VPN» | выключена"], names: [A, R, "Через VPN", V], off: ["Через VPN"], see: (c) => sec(c, "Через VPN").ports === "443" }],
  "deleted here, renamed and edited there": [(c) => drop(c, "sections", "Заблокированное"), (c) => { Object.assign(sec(c, "Заблокированное"), { name: "Через VPN", ports: "443" }); },
    { list: ["Удалена секция «Через VPN»"], names: [A, R, V], said: "«Через VPN»" }],
  "another section under the old name there": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { drop(c, "sections", "Заблокированное"); add(c, { name: "Заблокированное", action: "bypass", destinations: "new.example" }); },
    { list: ["Изменена секция «Заблокированное» | выключена"], names: [A, R, V, Z], off: [Z], said: "«Заблокированное»", text: { [Z]: "new.example" } }],
  "another section much like it there": [(c) => { sec(c, "Заблокированное").enabled = false; }, (c) => { const s = sec(c, "Заблокированное"); drop(c, "sections", "Заблокированное"); add(c, { name: "Работа", action: "bypass", destinations: s.destinations + "\nwork.example" }); },
    { base: (c) => { sec(c, "Заблокированное").lists = []; }, list: ["Изменена секция «Работа» | выключена"], names: [A, R, V, "Работа"], off: ["Работа"], said: "«Работа»" }],
  "a section's servers moved apart": [(c) => { const l = sec(c, "Заблокированное").connections; l.unshift(l.pop()); }, (c) => { sec(c, "Заблокированное").connections.reverse(); },
    { base: (c) => { sec(c, "Заблокированное").connections = ["NL", "DE", "NL (ТВ)"].map((name) => ({ type: "server", name })); }, list: 1, names: [A, R, Z, V], said: "«Заблокированное»", see: (c) => sec(c, "Заблокированное").connections.map((x) => x.name).join() === "NL (ТВ),NL,DE" }],
  // servers
  "an old name given to another server there": [(c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), (c) => { ren(c, "DE", "Германия"); c.servers.push({ type: "link", name: "DE", link: link("other.example") }); },
    { list: ["Изменена секция «ТВ» | + сервер Германия"], servers: ["NL", "Германия", "Провайдер", "NL (ТВ)", "DE"], see: (c) => sec(c, "ТВ").connections[1].name === "Германия" && !/other/.test(srv(c, "Германия").link) }],
  "two servers' names swapped there": [(c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), (c) => { ren(c, "DE", "tmp"); ren(c, "NL", "DE"); ren(c, "tmp", "NL"); },
    { list: ["Изменена секция «ТВ» | + сервер NL"], servers: ["DE", "NL", "Провайдер", "NL (ТВ)"], see: (c) => sec(c, "ТВ").connections[1].name === "NL" }],
  "a server renamed and edited there, edited here": [(c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), (c) => { ren(c, "DE", "Германия"); srv(c, "Германия").reality_pq = true; },
    { list: ["Изменена секция «ТВ» | + сервер Германия"], servers: ["NL", "Германия", "Провайдер", "NL (ТВ)"], see: (c) => srv(c, "Германия").reality_pq === true }],
  "a server added there": [(c) => { sec(c, "ТВ").enabled = false; }, (c) => c.servers.push({ type: "link", name: "FR", link: link("fr.example") }), { list: ["Изменена секция «ТВ» | выключена"], off: [V], servers: ["NL", "DE", "Провайдер", "NL (ТВ)", "FR"] }],
  "servers added on both sides": [(c) => { c.servers.push({ type: "link", name: "SE", link: link("se.example") }); sec(c, "ТВ").connections.push({ type: "server", name: "SE" }); }, (c) => { c.servers.push({ type: "link", name: "FR", link: link("fr.example") }); sec(c, "ТВ").connections.unshift({ type: "server", name: "FR" }); },
    { list: ["Изменена секция «ТВ» | + сервер SE", "Серверы | + SE"], servers: ["NL", "DE", "Провайдер", "NL (ТВ)", "SE", "FR"], see: (c) => sec(c, "ТВ").connections.map((x) => x.name).join() === "FR,NL (ТВ),SE" }],
  "one name, two servers": [(c) => { c.servers.push({ type: "link", name: "FR", link: link("mine.example") }); sec(c, "ТВ").connections.push({ type: "server", name: "FR" }); sec(c, "ТВ").urltest = { enabled: true, filter: { mode: "only", include: ["FR"] } }; }, (c) => { c.servers.push({ type: "link", name: "FR", link: link("their.example") }); sec(c, "Заблокированное").connections.push({ type: "server", name: "FR" }); },
    { list: ["Изменена секция «ТВ» | + сервер FR 2 | выбор серверов — изменено", "Серверы | + FR 2"], see: (c) => /mine/.test(srv(c, "FR 2").link) && /their/.test(srv(c, "FR").link) && sec(c, "ТВ").connections[1].name === "FR 2" && sec(c, "ТВ").urltest.filter.include[0] === "FR 2" && sec(c, "Заблокированное").connections[3].name === "FR" }],
  "the same server on both sides": [(c) => c.servers.push({ type: "link", name: "FR", link: link("fr.example") }), (c) => c.servers.push({ type: "link", name: "FR", link: link("fr.example") }), { list: [], servers: ["NL", "DE", "Провайдер", "NL (ТВ)", "FR"] }],
  "a server renamed there, used here": [(c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), (c) => ren(c, "DE", "Германия"), { list: ["Изменена секция «ТВ» | + сервер Германия"], servers: ["NL", "Германия", "Провайдер", "NL (ТВ)"], see: (c) => sec(c, "ТВ").connections[1].name === "Германия" }],
  "a server renamed here, used and changed there": [(c) => ren(c, "DE", "Германия"), (c) => { sec(c, "ТВ").connections.push({ type: "server", name: "DE" }); srv(c, "DE").link = link("new.example"); },
    { servers: ["NL", "Германия", "Провайдер", "NL (ТВ)"], see: (c) => sec(c, "ТВ").connections[1].name === "Германия" && /new\.example/.test(srv(c, "Германия").link), list: 3 }],
  "a server renamed apart": [(c) => ren(c, "DE", "Германия"), (c) => ren(c, "DE", "Берлин"), { servers: ["NL", "Германия", "Провайдер", "NL (ТВ)"], said: "Германия", list: 2 }],
  "a server's link changed there, its place here": [(c) => { c.servers.unshift(c.servers.splice(1, 1)[0]); }, (c) => { srv(c, "DE").link = link("new.example"); }, { servers: ["DE", "NL", "Провайдер", "NL (ТВ)"], list: 1, see: (c) => /new\.example/.test(srv(c, "DE").link) }],
  "a server deleted there, taken here": [(c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), (c) => drop(c, "servers", "DE"), { servers: ["NL", "DE", "Провайдер", "NL (ТВ)"], list: ["Изменена секция «ТВ» | + сервер DE", "Серверы | + DE"], said: "DE", see: (c) => !!srv(c, "DE").link && !sec(c, "Заблокированное").connections.some((x) => x.name === "DE") }],
  "a server deleted here, taken there": [(c) => drop(c, "servers", "DE"), (c) => sec(c, "ТВ").connections.push({ type: "server", name: "DE" }), { servers: ["NL", "DE", "Провайдер", "NL (ТВ)"], list: ["Изменена секция «Заблокированное» | − сервер DE"], see: (c) => sec(c, "ТВ").connections[1].name === "DE" }],
  "a subscription changed on both sides": [(c) => { srv(c, "Провайдер").update_interval = "6h"; }, (c) => { srv(c, "Провайдер").url = "https://sub.example.com/s/NEW"; }, { list: ["Серверы | Провайдер изменён"], see: (c) => srv(c, "Провайдер").update_interval === "6h" && /NEW/.test(srv(c, "Провайдер").url) }],
  "a server of another kind there": [(c) => { srv(c, "DE").link = link("mine.example"); }, (c) => { c.servers[1] = { type: "subscription", name: "DE", url: "https://sub.example.com/s/DE" }; }, { list: ["Серверы | DE изменён"], said: "DE", see: (c) => eqv(srv(c, "DE"), { type: "link", name: "DE", link: link("mine.example") }) }],
  // entry points
  "an entry point added there": [(c) => { sec(c, "ТВ").enabled = false; }, (c) => c.entries.push({ id: "kids", name: "Дети", port: 51823 }), { list: ["Изменена секция «ТВ» | выключена"], off: [V], entries: "main:51821,tv:51822,kids:51823" }],
  "entry points added on both sides": [(c) => { c.entries.push({ id: "kids", name: "Мои дети", port: 51823 }); sec(c, "ТВ").entries = ["kids"]; }, (c) => { c.entries.push({ id: "kids", name: "Дети", port: 51823 }); sec(c, "Реклама").entries = ["kids"]; },
    { list: ["Изменена секция «ТВ» | точки входа — изменено", "Точки входа | + Мои дети"], entries: "main:51821,tv:51822,kids:51823,kids-2:51824", see: (c) => sec(c, "ТВ").entries.join() === "kids-2" && sec(c, "Реклама").entries.join() === "kids" }],
  "an entry point deleted there, its section edited here": [(c) => { sec(c, "Реклама").destinations = "ad.example"; }, (c) => drop(c, "entries", "tv"), { base: (c) => { sec(c, "Реклама").entries = ["tv"]; }, list: ["Изменена секция «Реклама» | свои адреса: +1"], entries: "main:51821", off: [A] }],
  "each deleted the other's last entry point": [(c) => drop(c, "entries", "tv"), (c) => drop(c, "entries", "main"), { list: ["Точки входа | + Основной | − ТВ-приставки"], entries: "main:51821", said: "Основной" }],
  "an entry point deleted there, taken here": [(c) => add(c, { name: "Игры", action: "bypass", destinations: "a.example", entries: ["tv"] }), (c) => drop(c, "entries", "tv"), { list: ["Новая секция «Игры»", "Точки входа | + ТВ-приставки"], entries: "main:51821,tv:51822", said: "ТВ-приставки" }],
  "an entry point's port and name": [(c) => { ent(c, "tv").name = "Приставки"; }, (c) => { ent(c, "tv").port = 51830; }, { entries: "main:51821,tv:51830", list: 1, see: (c) => ent(c, "tv").name === "Приставки" }],
  "the port chosen here is taken there": [(c) => { ent(c, "tv").port = 51830; }, (c) => c.entries.push({ id: "kids", name: "Дети", port: 51830 }), { entries: "main:51821,tv:51831,kids:51830", list: 1,
    tells: "Порт 51830 на роутере уже занят точкой входа «Дети»: в черновике у «ТВ-приставки» теперь порт 51831. Укажите его и в VPN Client." }],
  // settings
  "settings on both sides": [(c) => { c.settings.disable_quic = true; }, (c) => { c.settings.log_level = "info"; c.settings.static_hosts += "\n192.168.0.21 tv.home"; }, { list: ["Настройки | QUIC: выкл. → вкл."], see: (c) => c.settings.log_level === "info" && /tv\.home/.test(c.settings.static_hosts) }],
  "one setting on both sides": [(c) => { c.settings.log_level = "debug"; c.settings.dns_servers = ["https://9.9.9.9/dns-query"]; }, (c) => { c.settings.log_level = "info"; c.settings.dns_servers = ["https://8.8.8.8/dns-query"]; },
    { list: ["Настройки | DNS-серверы | Уровень логов: info → debug"], said: "DNS-серверы, Уровень логов", see: (c) => c.settings.dns_servers.join() === "https://9.9.9.9/dns-query" }],
  "a section of the settings renamed there": [(c) => { c.settings.dns_detour_section = "ТВ"; }, (c) => { sec(c, "ТВ").name = "Кино"; }, { names: [A, R, Z, "Кино"], list: 1, see: (c) => c.settings.dns_detour_section === "Кино" }],
  "a section of the settings deleted there": [(c) => { c.settings.dns_detour_section = "ТВ"; }, (c) => drop(c, "sections", "ТВ"), { names: [A, R, Z, V], list: ["Новая секция «ТВ»", "Настройки | DNS через секцию: по умолчанию → ТВ"], said: "ТВ" }],
  "a section of the settings deleted here": [(c) => drop(c, "sections", "ТВ"), (c) => { c.settings.lists_via_section = "ТВ"; }, { names: [A, R, Z, V], list: [] }],
  "the core and the language there": [(c) => { sec(c, "ТВ").enabled = false; }, (c) => { c.core = "sing-box"; c.settings.language = "en"; }, { list: ["Изменена секция «ТВ» | выключена"], off: [V], see: (c) => c.core === "sing-box" && c.settings.language === "en" }],
  "everything there": [(c) => { sec(c, "Российское").destinations += "\nmine.example"; }, (c) => { c.sections = []; c.servers = []; c.entries.pop(); c.settings.disable_quic = true; }, { names: [R], list: ["Новая секция «Российское»"], said: "«Российское»", servers: [] }],
};
const run = (page, fn, arg) => page.evaluate(`(async (arg) => { ${HELP} const eqv = (a, b) => canon(a) === canon(b); return (${fn})(arg); })(${JSON.stringify(arg === undefined ? null : arg)})`);
T.merge = async (ctx) => {
  const { page } = await open(ctx, "#sections");
  check(await page.evaluate(() => typeof mergeDraft === "function"), "merge: no merge at all");
  for (const [what, [mine, theirs, want]] of Object.entries(M)) {
    const r = await run(page, `async (mine) => {
      if (!window.demo) window.demo = S.saved;
      const start = JSON.parse(window.demo); (${want.base || (() => {})})(start);
      const base = JSON.stringify(start), now = JSON.parse(base), said = [];
      S.saved = base; S.cfg = JSON.parse(base); tagSections();
      (${mine})(S.cfg);
      const other = S.cfg; S.cfg = null; (${theirs})(now); S.cfg = other;
      const draft = JSON.stringify(S.cfg), pure = mergeDraft(S.cfg, JSON.parse(base), now, renamedServers.get(S.cfg));
      const out = { touched: JSON.stringify(S.cfg) !== draft };
      S.saved = JSON.stringify(now);
      rebase(S.cfg, base, (t) => said.push(t));
      const c = S.cfg;
      Object.assign(out, { cfg: clone(c), list: changes().map((x) => [x.text].concat(x.detail || []).join(" | ")), dirty: dirty(), said: said.join(), same: canon(pure.cfg) === canon(c) || !dirty(), see: (${want.see || (() => true)})(c) });
      // the real router takes it, and once more over the same changes nothing
      try { await api("validate", { method: "POST", body: c }); } catch (e) { out.refused = e.message; }
      const again = mergeDraft(S.cfg, now, now, renamedServers.get(S.cfg)); out.steady = canon(again.cfg) === canon(c);
      // every edit taken back one by one is the router's configuration
      for (let n = 0; changes().length && n < 20; n++) changes()[0].undo();
      out.left = changes().length ? changes().map((x) => x.text).join() : "";
      return out;
    }`);
    const c = r.cfg, at = "merge, " + what + ": ";
    check(!r.touched && r.same, at + "the function changed its arguments, or the page got something else");
    check(typeof want.list === "number" ? r.list.length === want.list : !want.list || eq(r.list, want.list), at + "the list says " + JSON.stringify(r.list));
    check(!want.list || want.list.length !== 0 || !r.dirty, at + "a draft with nothing in it");
    if (want.names) check(eq(c.sections.map((s) => s.name), want.names), at + "sections " + c.sections.map((s) => s.name));
    if (want.servers) check(eq(c.servers.map((s) => s.name), want.servers), at + "servers " + c.servers.map((s) => s.name));
    if (want.entries) check(c.entries.map((e) => e.id + ":" + e.port).join() === want.entries, at + "entry points " + JSON.stringify(c.entries));
    check(eq(c.sections.filter((s) => s.enabled === false).map((s) => s.name), want.off || []), at + "off: " + c.sections.filter((s) => s.enabled === false).map((s) => s.name));
    for (const [n, text] of Object.entries(want.text || {})) check((c.sections.find((s) => s.name === n) || {}).destinations === text, at + n + " has " + JSON.stringify((c.sections.find((s) => s.name === n) || {}).destinations));
    const told = (want.said || "").replace(/[«»]/g, "");
    check(want.tells ? r.said === want.tells : told ? r.said.includes(": " + told + ".") : !r.said, at + "said «" + r.said + "»");
    check(r.see, at + "not what was expected: " + JSON.stringify(c).slice(0, 1500));
    check(!r.refused, at + "the router refuses it: " + r.refused);
    check(r.steady, at + "a second merge changes it again");
    check(!r.left, at + "taken back one by one leaves " + r.left);
  }
};

// Many edits at random on both sides (the same ones every run): whatever they are, nothing of either side is lost,
// nothing comes twice, and the router takes the result.
T.random = async (ctx) => {
  const { page } = await open(ctx, "#sections");
  const bad = await run(page, async () => {
    let seed = window.seed || 81; const rnd = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; }, any = (l) => l[rnd(l.length)];
    const demo = S.saved, bad = [];
    const edit = (c, side, n) => {  // one edit of a configuration, marked with its side
      const s = any(c.sections), mark = side + n, keys = ["dns_detour_section", "lists_via_section"];
      switch (rnd(18)) {
        case 0: { const name = any(["Игры", "Кино", mark]); if (!sec(c, name)) add(c, { name, action: "bypass", destinations: mark + ".example" }, rnd(c.sections.length + 1)); return; }
        case 1: if (c.sections.length > 1) drop(c, "sections", s.name); keys.forEach((k) => { if (!sec(c, c.settings[k])) c.settings[k] = ""; }); return;
        case 2: { const to = any(["Имя " + mark, "Кино"]); if (sec(c, to)) return; keys.forEach((k) => { if (c.settings[k] === s.name) c.settings[k] = to; }); s.name = to; return; }
        case 3: s.enabled = !s.enabled; return;
        case 4: s.destinations = (s.destinations ? s.destinations + "\n" : "") + mark + ".example"; return;
        case 5: s.destinations = (s.destinations || "").split("\n").slice(1).join("\n"); return;
        case 6: s.ports = String(1000 + rnd(100)); return;
        case 7: { const x = c.sections.splice(rnd(c.sections.length), 1)[0]; c.sections.splice(rnd(c.sections.length + 1), 0, x); return; }
        case 8: { const name = any(["FR", "SE", mark]); if (!srv(c, name)) { c.servers.push({ type: "link", name, link: link(mark + ".example") }); s.connections.push({ type: "server", name }); } return; }
        case 9: { const x = any(c.servers); if (x) drop(c, "servers", x.name); return; }
        case 10: { const x = any(c.servers), to = any(["Имя " + mark, "SE"]); if (x && !srv(c, to)) ren(c, x.name, to); return; }
        case 11: { const x = any(c.servers.filter((x) => x.type === "link")); if (x) x.link = link(mark + ".example"); return; }
        case 12: { const x = any(c.servers); if (x && !s.connections.some((y) => y.name === x.name)) s.connections.push({ type: "server", name: x.name }); return; }
        case 13: { const id = any(["kids", "guest"]); let port = 51821; while (c.entries.some((e) => e.port === port)) port++; if (!ent(c, id) && c.entries.length < 3) { c.entries.push({ id, name: mark, port }); s.entries = (s.entries || []).concat(id); } return; }
        case 14: if (c.entries.length > 1) drop(c, "entries", any(c.entries).id); return;
        case 15: c.settings[any(["disable_quic", "bittorrent_direct"])] = !!rnd(2); c.settings.log_level = any(["info", "debug", "warn"]); return;
        case 16: { const x = any(c.sections.filter((y) => y.action === "connection")); if (x) c.settings[any(keys)] = x.name; return; }
        case 17: { const x = any(c.sections), of = keys.map((k) => c.sections.find((y) => y.name === c.settings[k])); [s.name, x.name] = [x.name, s.name]; keys.forEach((k, i) => { if (of[i]) c.settings[k] = of[i].name; }); }  // two names swapped
      }
    };
    for (let n = 0; n < 400; n++) {
      const now = JSON.parse(demo), said = [], flaw = (what) => bad.push(n + ": " + what);
      S.saved = demo; S.cfg = JSON.parse(demo); tagSections();
      for (let i = rnd(5); i >= 0; i--) edit(S.cfg, "m", i);
      const draft = S.cfg, mine = clone(draft);
      S.cfg = null; for (let i = rnd(5); i >= 0; i--) edit(now, "t", i);
      S.saved = JSON.stringify(now);
      try { rebase(draft, demo, (t) => said.push(t)); } catch (e) { flaw(e.stack.split("\n").slice(0, 3).join(" ")); continue; }
      const c = S.cfg, was = JSON.parse(demo), twice = (l) => l.find((x, i) => l.indexOf(x) !== i);
      for (const [k, key] of [["sections", "name"], ["servers", "name"], ["entries", "id"], ["entries", "port"]]) { const d = twice(c[k].map((x) => x[key])); if (d) flaw(k + " " + d + " twice"); }
      c.sections.forEach((s) => { const d = twice(s.connections.map((x) => x.name)); if (d) flaw(s.name + ": " + d + " twice"); });
      if (JSON.stringify(c).includes("\\u0001")) flaw("a mark is left");
      if (twice(c.sections.map((s) => s._uid))) flaw("two sections of one number");
      // what either side wrote is there once, and what neither touched is as it was, unless it was said
      const links = (x) => x.servers.map((y) => y.link || y.url), old = links(was), have = links(c);
      const words = (x) => x.sections.map((s) => s.destinations || "").join("\n").split("\n").filter((w) => /^[mt]\d/.test(w)), got = words(c);
      if (twice(have.filter((x) => !old.includes(x)))) flaw("a link twice: " + have);
      if (twice(got) && !twice(words(mine)) && !twice(words(now))) flaw("an address twice: " + got);
      for (const x of [mine, now]) {
        links(x).forEach((l) => { if (!old.includes(l) && !have.includes(l) && !said.length) flaw("a link is lost: " + l); });
        words(x).forEach((w) => { if (!got.includes(w) && !said.length) flaw("an address is lost: " + w); });
      }
      old.forEach((l) => { if (links(mine).includes(l) && links(now).includes(l) && !have.includes(l)) flaw("a link nobody touched is lost: " + l); });
      try { await api("validate", { method: "POST", body: c }); } catch (e) { flaw("refused: " + e.message); }
      if (canon(mergeDraft(c, now, now, renamedServers.get(c)).cfg) !== canon(c)) flaw("a second merge changes it again");
      for (let i = 0; changes().length && i < 40; i++) changes()[0].undo();
      if (changes().length) flaw("taken back leaves " + changes().map((x) => x.text));
    }
    return bad;
  });
  check(!bad.length, "random: " + bad.length + ":\n  " + bad.slice(0, 12).join("\n  "));
};

// ------------------------------------------------------------------ where the two meet
// What another device saved in all the flows below: a section off, one more on top, one gone, a setting, a server.
const phone = (router) => router.elsewhere((c) => {
  c.sections[0].enabled = false; c.sections = c.sections.filter((s) => s.name !== "ТВ");
  c.sections.unshift(Object.assign({}, c.sections[1], { name: "Игры", lists: [], destinations: "a.example", color: 6 }));
  c.settings.disable_quic = true; c.servers.push({ type: "link", name: "FR", link: "trojan://pw@fr.example:443" });
});
// …and that all of it is still on the router, with «Российское» as this tab left it
const kept = (router, what, off = true) => {
  const c = router.cfg, s = Object.fromEntries(c.sections.map((x) => [x.name, x]));
  check(eq(c.sections.map((x) => x.name), ["Игры", A, R, Z]) && s[A].enabled === false && c.settings.disable_quic && c.servers.some((x) => x.name === "FR"),
    what + ": the other device's change was taken back: " + c.sections.map((x) => x.name + (x.enabled === false ? "-" : "")) + ", QUIC " + c.settings.disable_quic + ", " + c.servers.map((x) => x.name));
  check((s[R].enabled === false) === off, what + ": this tab's edit is lost");
};
const mineOff = (page) => page.evaluate(() => { S.cfg.sections[1].enabled = false; render(); });
const ONE = ["Изменена секция «Российское» | выключена"];

// «Применить» refused: the list is this tab's edit alone, and the second one writes nothing over
T.refused = async (ctx) => {
  const { page, router } = await open(ctx, "#sections");
  await mineOff(page); phone(router); await apply(page);
  check(eq(await list(page), ONE), "refused: the list says " + JSON.stringify(await list(page)));
  check(/изменили в другом месте/.test(await page.locator("#content .banner").first().innerText()), "refused: not said");
  await apply(page);
  check(router.applies === 2, "refused: " + router.applies + " applies"); kept(router, "refused");
  check(await page.evaluate(() => !dirty()), "refused: a draft is left: " + await list(page));
  // both changed one thing: said by name, mine stays in the draft; the same thing: nothing is left and that is said
  await page.evaluate(() => { S.cfg.sections[2].ports = "443"; ST().log_level = "debug"; render(); });
  router.elsewhere((c) => { c.sections[2].ports = "80"; c.settings.log_level = "info"; }); await apply(page);
  let said = await page.locator("#content .banner").first().innerText();
  check(/Изменено и на роутере, и в черновике: Уровень логов, Российское\. В черновике остался ваш вариант\./.test(said), "refused: what both changed is not said: " + said);
  check(eq(await list(page), ["Изменена секция «Российское» | порты — изменено", "Настройки | Уровень логов: info → debug"]), "refused: both changed: " + JSON.stringify(await list(page)));
  router.elsewhere((c) => { c.sections[2].ports = "443"; c.settings.log_level = "debug"; }); await apply(page);
  said = await page.locator("#content .banner").first().innerText();
  check(/уже сохранено то же самое/.test(said) && !/Ваши правки остались/.test(said) && await page.evaluate(() => !dirty()), "refused: nothing left: " + said);
};

// The state read again under a draft: «Обновить состояние», the core switched and installed. One «Применить» after it
T.reload = async (ctx) => {
  for (const how of ["«Обновить состояние»", "the core switched", "the core installed"]) {
    const { page, router } = await open(ctx, "#sections");
    if (how === "the core installed") { router.missing = true; await page.evaluate(async () => { await load(); render(); }); }
    await mineOff(page); phone(router);
    if (how === "«Обновить состояние»") await page.evaluate(() => reloadState());
    else if (how === "the core installed") await page.evaluate(() => installCore(null));
    else {
      // the switch asks for no draft; the edit is made while the router works on it
      await page.evaluate(() => { S.cfg.sections[1].enabled = true; render(); go("settings/system"); });
      await on(page, "**/api/core", async (r) => { await page.evaluate(() => { S.cfg.sections[1].enabled = false; }); router.cfg.core = "sing-box"; return json(r, { warnings: [] }); });
      await page.locator('[data-focus-key="core-pick:sing-box"]').evaluate((b) => b.click()); await page.locator('[data-focus-key="core-yes"]').click();
      await page.waitForFunction(() => S.saved.includes('"FR"'));
      check(await page.evaluate(() => S.cfg.core) === "sing-box", how + ": the draft takes the core back");
    }
    check(eq(await list(page), ONE), how + ": the list says " + JSON.stringify(await list(page)));
    await apply(page); kept(router, how);
    check(router.applies === 1, how + ": " + router.applies + " applies");
    await page.close();
  }
};

// «Вернуть» in the list, «Сбросить все» and «Вернуть» in its toast, «Отменить» after a file: over the newer configuration
T.undo = async (ctx) => {
  const { page, router } = await open(ctx, "#sections");
  await page.evaluate(() => { S.cfg.sections[1].name = "Свои"; S.cfg.sections.splice(1, 0, tagUid(newSection({ name: "Моя", action: "block", destinations: "m.example" }))); ST().log_level = "info"; render(); });
  phone(router); await apply(page);
  check((await list(page)).length === 3 && eq(await names(page), ["Игры", A, "Моя", "Свои", Z]), "undo: before: " + JSON.stringify(await list(page)) + await names(page));
  for (const [left, what] of [[["Игры", A, "Свои", Z], "the new one"], [["Игры", A, R, Z], "the renamed one"], [["Игры", A, R, Z], "the setting"]]) {
    await page.evaluate(() => { changes()[0].undo(); render(); });
    check(eq(await names(page), left), "undo: " + what + " taken back: " + await names(page));
  }
  check(await page.evaluate(() => !dirty() && JSON.stringify(S.cfg) === S.saved), "undo: something is left: " + JSON.stringify(await list(page)));
  // everything thrown away, then the configuration changes, then the way back
  await page.evaluate(() => { S.cfg.sections[2].ports = "443"; render(); discard(); });
  router.elsewhere((c) => { c.sections.pop(); c.settings.log_level = "debug"; });
  await page.evaluate(() => beat()); await page.evaluate(() => loadKeeping().then(render));
  await page.locator("#toasts").getByRole("button", { name: "Вернуть" }).click({ timeout: 3000 }).catch(() => fails.push("undo: «Вернуть» of «Сбросить все» is gone with a change made elsewhere"));
  check(eq(await list(page), ["Изменена секция «Российское» | порты — изменено"]), "undo: «Вернуть» after «Сбросить все»: " + JSON.stringify(await list(page)));
  await apply(page);
  check(router.cfg.settings.log_level === "debug" && router.cfg.sections.length === 3 && router.cfg.sections[2].ports === "443", "undo: «Вернуть» took the other change back");
  // a deleted section's own «Вернуть» holds its old number: gone with a change made elsewhere, the list has it
  await page.evaluate(() => editSection(S.cfg.sections[0])); await page.locator(".drawer footer .btn.danger").click();
  router.elsewhere((c) => { c.sections.push(Object.assign({}, c.sections[0], { name: "Ещё", destinations: "b.example" })); }); await apply(page);
  check(!(await page.locator("#toasts button", { hasText: "Вернуть" }).count()), "undo: a deleted section can come back twice");
  check(eq(await list(page), ["Удалена секция «Игры»"]) && eq(await names(page), [A, R, "Ещё"]), "undo: a section deleted: " + JSON.stringify(await list(page)));
  await page.evaluate(() => { changes()[0].undo(); render(); });
  check(await page.evaluate(() => !dirty()) && eq(await names(page), ["Игры", A, R, "Ещё"]), "undo: a deleted section back: " + await names(page));
};

// «Есть черновик»: the configuration moves on while the offer stands there
T.offer = async (ctx) => {
  const { page, router } = await open(ctx, "#sections");
  await mineOff(page); await page.evaluate(() => { S.cfg.servers[0].reality_pq = true; render(); });
  await page.reload(); await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
  check(await page.evaluate(() => !!(S.notice && S.notice.draft)), "offer: no draft offered");
  phone(router); await page.evaluate(() => beat());
  check(eq(await names(page), ["Игры", A, R, Z]), "offer: the other change is not shown: " + await names(page));
  const links = await page.evaluate(() => JSON.parse(S.saved).servers.map((c) => c.link || c.url));
  await page.getByRole("button", { name: "Восстановить" }).click();
  check(eq(await list(page), [...ONE, "Серверы | NL изменён"]), "offer: restored as " + JSON.stringify(await list(page)));
  check(eq(await page.evaluate(() => S.cfg.servers.map((c) => c.link || c.url)), links), "offer: the servers' links are not the ones of the router");
  await apply(page); kept(router, "offer");
  check(router.cfg.servers[0].reality_pq === true, "offer: the server's edit is lost");
};

// The router puts the configuration before the apply back: an edit made since stays, what was put away does not become one
T.rollback = async (ctx) => {
  for (const how of ["an edit", "a card open", "a card saved"]) {
    const { page, router } = await open(ctx, "#sections"), before = JSON.parse(JSON.stringify(router.cfg));
    await page.evaluate(() => { S.cfg.sections[0].destinations = "broken.example"; ST().disable_quic = true; render(); }); await apply(page);
    router.check = { id: "a1", state: "failed", failed: ["core"], left: 60 }; await page.evaluate(() => beat());
    if (how === "an edit") await mineOff(page);
    else { await page.evaluate(() => editSection(S.cfg.sections[1])); await page.locator('.drawer [data-field="name"]').fill("Свои"); }
    router.take(before); router.check = { id: "a1", state: "rolled_back", at: 1, back_at: 1, by: "auto", failed: ["core"], bad: "bad" };
    await page.evaluate(() => beat());
    if (how === "a card open") await page.evaluate(() => { closeDrawer(); });
    if (how === "a card saved") await page.locator(".drawer footer .btn.primary").click();
    await page.waitForFunction(() => !S.saved.includes("broken.example")).catch(() => {});
    const want = how === "an edit" ? ONE : how === "a card open" ? [] : ["Изменена секция «Свои» | название: Российское → Свои"];
    check(eq(await list(page), want), "rollback, " + how + ": " + JSON.stringify(await list(page)));
    check(await page.evaluate(() => S.cfg.sections[0].destinations || "") === "", "rollback, " + how + ": the broken address is still here");
    router.check = null;
    if (want.length) { await apply(page); check(router.applies === 2 && !router.cfg.sections[0].destinations && !router.cfg.settings.disable_quic && !eq(router.cfg.sections[1], before.sections[1]), "rollback, " + how + ": what was put away came back, or the edit did not"); }
    await page.close();
  }
};

// A card open meanwhile keeps the objects it works on; its «Готово» goes over the newer configuration
T.card = async (ctx) => {
  for (const what of ["a section", "a server", "an entry point"]) {
    const { page, router } = await open(ctx, "#sections");
    await mineOff(page); phone(router); router.elsewhere((c) => { c.sections[2].ports = "80"; c.servers[0].reality_pq = true; c.entries[1].port = 51830; });
    await page.evaluate((w) => (w === "a section" ? editSection(S.cfg.sections[1]) : w === "a server" ? editSharedServer(S.cfg.servers[0], render) : editEntry(S.cfg.entries[1])), what);
    await page.evaluate(() => loadKeeping());
    check(eq(await list(page), ONE), "card, " + what + ": changed under it: " + JSON.stringify(await list(page)));
    const name = page.locator(what === "an entry point" ? ".drawer .field:nth-child(2) input" : '.drawer [data-field="name"]').first(); await name.fill("Свой");
    await on(page, "**/api/parse-link", (r) => json(r, { type: "vless", server: "nl.example.com", server_port: 443, name: "NL" }));
    await page.locator(".drawer footer .btn.primary").click();
    await page.waitForFunction(() => !document.querySelector(".drawer") && S.saved.includes('"FR"')).catch(() => {});
    await apply(page);
    const c = router.cfg;
    check(router.applies === 1 && c.sections.length === 4 && c.servers.length === 5 && c.entries.length === 2, "card, " + what + ": " + router.applies + " applies, " + c.sections.map((s) => s.name) + ", " + c.servers.map((s) => s.name) + ", " + c.entries.map((s) => s.name));
    check(c.sections[2].enabled === false && c.sections[2].ports === "80" && c.servers[0].reality_pq === true && c.entries[1].port === 51830 && c.settings.disable_quic, "card, " + what + ": the other device's change was taken back");
    check(({ "a section": c.sections[2], "a server": c.servers[0], "an entry point": c.entries[1] })[what].name === "Свой", "card, " + what + ": the edit is lost");
    if (what === "a server") check(c.sections[3].connections[0].name === "Свой", "card: the section lost its renamed server");
    await page.close();
  }
};

// No answer to «Применить»: whether the router took it, put the old one back or runs another tab's, the draft is right
T.lost = async (ctx) => {
  for (const how of ["not taken", "taken", "taken and edited since", "put back", "another tab's"]) {
    const { page, router } = await open(ctx, "#sections"), before = JSON.parse(JSON.stringify(router.cfg));
    await page.evaluate(() => { S.cfg.sections[1].enabled = false; S.cfg.sections.push(tagUid(newSection({ name: "Моя", action: "block", destinations: "m.example" }))); render(); });
    // saved, not running yet when the answer is lost
    router.apply = (r, body) => { if (how === "another tab's") phone(router); else if (how !== "not taken") router.save(body.config); return r.abort(); };
    await apply(page); router.apply = null;
    if (how !== "another tab's") check(/Результат неизвестен/.test(await page.locator("#content .banner").first().innerText()), "lost, " + how + ": " + await page.locator("#content .banner").first().innerText());
    check((await list(page)).length === 2, "lost, " + how + ": the edits are gone at once: " + JSON.stringify(await list(page)));
    if (/taken/.test(how) && how !== "not taken") router.applied = router.cfg;
    if (how === "taken and edited since") await page.evaluate(() => { S.cfg.sections[4].destinations = "other.example"; render(); });
    if (how === "put back") router.take(before);
    await page.evaluate(() => reloadState());
    const want = { "not taken": [...ONE, "Новая секция «Моя»"], taken: [], "taken and edited since": ["Изменена секция «Моя» | свои адреса: +1 −1"] }[how] || [...ONE, "Новая секция «Моя»"];
    check(eq(await list(page), want), "lost, " + how + ": " + JSON.stringify(await list(page)));
    if (how === "another tab's") { check(await page.evaluate(() => S.cfg.settings.disable_quic === true), "lost: the other tab's change is not here"); }
    await page.close();
  }
};

// Nothing edited, no card open: a change made elsewhere is on the page with the next question about the state
T.quiet = async (ctx, browser) => {
  for (const width of [1280, 390]) {
    const own = await browser.newContext({ viewport: { width, height: 500 }, hasTouch: width < 500 }), at = "quiet, " + width + ": ";
    const { page, router } = await open(own, "#sections");
    router.elsewhere((c) => { for (let i = 0; i < 9; i++) c.sections.push(Object.assign({}, c.sections[0], { name: "С" + i, lists: [], destinations: "s" + i + ".example" })); });
    await page.evaluate(() => beat());
    check((await names(page)).length === 13, at + "a change made elsewhere is not shown: " + await names(page));
    const row = (n) => page.locator("#content .row-link", { hasText: new RegExp("^" + n + "$") });
    const spot = () => page.evaluate(() => { const a = document.activeElement; return { text: a.textContent || a.tagName, top: Math.round(a.getBoundingClientRect().top), y: scrollY }; });
    await row("С5").focus(); await row("С5").evaluate((e) => window.scrollTo(0, scrollY + e.getBoundingClientRect().top - 250));
    const was = await spot(); check(was.y > 0, at + "the page does not scroll");
    router.elsewhere((c) => { const s = c.sections.pop(); c.sections.unshift(Object.assign(s, { name: "Сверху", destinations: "above.example" }), Object.assign({}, s, { name: "И ещё" })); });
    await page.evaluate(() => beat());
    const now = await spot();
    check((await names(page))[0] === "Сверху", at + "the second change is not shown");
    check(now.text === was.text && Math.abs(now.top - was.top) < 3, at + "the focus or the page moved: " + JSON.stringify([was, now]));
    // the arrows of a row and its tick, too: the next press is about the same section
    if (width > 500) {
      await page.locator('#content button[aria-label="Ниже: С5"]').focus();
      router.elsewhere((c) => { c.sections.shift(); }); await page.evaluate(() => beat());
      check(await page.evaluate(() => document.activeElement.getAttribute("aria-label")) === "Ниже: С5", at + "the focus went to " + await page.evaluate(() => document.activeElement.outerHTML.slice(0, 120)));
      // ticked sections stay ticked, not their neighbours
      await page.locator('#content input[aria-label="Выбрать: С2"]').check(); await page.evaluate(() => document.activeElement.blur());
      router.elsewhere((c) => { c.sections.splice(0, 2); }); await page.evaluate(() => beat());
      check(await page.evaluate(() => [...S.secSel].map((u) => S.cfg.sections.find((s) => s._uid === u).name).join()) === "С2", at + "another section is ticked");
      await page.evaluate(() => { S.secSel.clear(); render(); });
    }
    check(!(await page.locator("#toasts .toast, #content .banner").count()), at + "something is said about it");
    // asked for once, not on every beat
    const asked = router.states; await page.evaluate(() => beat()); await page.evaluate(() => beat());
    check(router.states === asked, at + "the state is asked for again and again");
    // in the middle of something it waits: a search being typed, a card, the list of changes, a draft
    const n = (await names(page)).length;
    router.elsewhere((c) => { c.sections.push(Object.assign({}, c.sections[0], { name: "Поздняя" })); });
    await page.locator('[data-focus-key="sec-filter"]').click(); await page.keyboard.type("С"); await page.evaluate(() => beat());
    check((await names(page)).length === n && await page.evaluate(() => document.activeElement.value) === "С", at + "drawn over while typing");
    await page.evaluate(() => { document.activeElement.blur(); S.secFilter = ""; render(); editSection(S.cfg.sections[1]); }); await page.evaluate(() => beat());
    check((await names(page)).length === n, at + "drawn under an open card");
    await page.evaluate(() => { closeDrawer(); }); await sleep(100);
    await page.evaluate(() => { S.cfg.sections[1].enabled = false; render(); return beat(); });
    check((await names(page)).length === n && (await list(page)).length === 1, at + "a draft was touched");
    await page.evaluate(() => { S.cfg.sections[1].enabled = true; render(); return beat(); });
    check((await names(page)).length === n + 1, at + "not shown once nothing is in the way: " + await names(page));
    // saved elsewhere, running only later: what runs is read again then
    router.save(Object.assign(JSON.parse(JSON.stringify(router.cfg)), { sections: router.cfg.sections.slice(1) })); await page.evaluate(() => beat());
    check(await page.evaluate(() => S.applied !== S.saved), at + "a saved change is not shown");
    router.applied = router.cfg; await page.evaluate(() => beat());
    check(await page.evaluate(() => S.applied === S.saved), at + "what runs now is not known");
    await own.close();
  }
};

// The router's answer is held back until go() is called; asked: how many questions are waiting
const hold = async (page, pattern) => { let go; const gate = new Promise((r) => { go = r; }), o = { asked: 0, go }; await on(page, pattern, async (r) => { o.asked++; await gate; await r.fallback(); }); return o; };
const beat = (page) => page.evaluate(() => beat());

// «Вернуть как было» undoes the last «Применить» of this tab: gone once another device has changed something after it,
// it would go too, without a word
T.back = async (ctx) => {
  const { page, router } = await open(ctx, "#overview"), way = page.locator('[data-focus-key="undo-apply"], [data-focus-key="svc-undo"]');
  const mine = async () => { await page.evaluate(() => { S.cfg.sections[1].enabled = S.cfg.sections[1].enabled === false; render(); }); await apply(page); };
  await mine(); check(await way.count() === 1, "back: not offered after an «Применить»");
  // the language and the core are switched at once and stay as they are: they take nothing away
  router.elsewhere((c) => { c.settings.language = "en"; c.core = "sing-box"; }); await beat(page);
  check(await page.evaluate(() => LANG) === "en" && await way.count() === 1, "back: gone with the language or the core");
  router.elsewhere((c) => { c.settings.language = "ru"; }); await beat(page);
  await page.evaluate(() => { S.notice = null; render(); }); check(await way.count() === 1, "back: not on the card of the service");
  phone(router); await beat(page);
  check(await way.count() === 0, "back: offered after another device's change, on the card");
  await mine(); check(await way.count() === 1, "back: not offered after the next one");
  const later = (n) => router.elsewhere((c) => { c.sections.push(Object.assign({}, c.sections[0], { name: "Ещё " + n, destinations: "l" + n + ".example" })); });
  later(1); await beat(page); check(await way.count() === 0, "back: offered after another device's change, in the banner");
  // …which came between the «Применить» and the question what is saved now
  router.apply = (r, body) => { router.take(body.config); const revision = "r" + router.rev; later(2); return json(r, { ok: true, warnings: [], entries: 2, snapshot: "before", revision }); };
  await mine(); check(await way.count() === 0, "back: offered for a configuration this tab did not write"); router.apply = null;
  // …with the question open: it goes with its button, and the page is not «busy» for good
  await mine(); await way.click(); later(3); await page.evaluate(() => loadKeeping().then(render));
  check(!(await page.locator(".undo-ask").count()) && await page.evaluate(() => calmPage()), "back: the question stays open for ever");
  // …while the old configuration was on its way: shown as a draft, not applied
  await mine(); const old = JSON.parse(JSON.stringify(router.cfg)), n = router.applies; old.sections[1].enabled = old.sections[1].enabled === false;
  await on(page, "**/api/snapshots/**", async (r) => { later(4); await beat(page); return json(r, { config: old }); });
  await way.click(); await page.locator('[data-focus-key$="-yes"]').click();
  await page.waitForFunction(() => changesOpen, null, { timeout: 3000 }).catch(() => {}); await done(page);
  check(router.applies === n && router.cfg.sections.some((s) => s.name === "Ещё 4") && (await list(page)).length === 2, "back: another device's change is undone: " + router.cfg.sections.map((s) => s.name) + " " + JSON.stringify(await list(page)));
};

// An open drop-down gives what was pressed in it, whatever the page has by then
T.listbox = async (ctx) => {
  for (const how of ["the mouse", "the keys"]) {
    const { page, router } = await open(ctx, "#settings"), rows = page.locator(".dd-pop > *");
    const sel = page.locator("#content .field", { hasText: "Скачивать через секцию" }).locator("select");
    const last = async () => { if (how === "the mouse") await rows.last().click(); else { await page.keyboard.press("End"); await page.keyboard.press("Enter"); } };
    const top = (name) => router.elsewhere((c) => { c.sections.unshift(Object.assign({}, c.sections.find((s) => s.name === "Заблокированное"), { name, lists: [], destinations: "w.example" })); });
    await sel.click(); const was = await rows.allInnerTexts();
    check(was[was.length - 1] === "ТВ", "listbox: the last is " + was);
    top("Работа"); await beat(page);
    check(!(await names(page)).includes("Работа"), "listbox, " + how + ": the page is drawn over under an open list");
    // drawn all the same: a rollback, an answer that was slow
    await page.evaluate(() => loadKeeping().then(render)); await last();
    check(await page.evaluate(() => ST().lists_via_section) === "ТВ", "listbox, " + how + ": pressed «ТВ», set " + await page.evaluate(() => ST().lists_via_section));
    check(await sel.evaluate((e) => e.value) === "ТВ", "listbox, " + how + ": the field says " + await sel.evaluate((e) => e.value));
    // what was pressed is gone: nothing is chosen instead of it
    await page.evaluate(() => { ST().lists_via_section = ""; render(); }); await sel.click();
    router.elsewhere((c) => { c.sections = c.sections.filter((s) => s.name !== "ТВ"); }); await page.evaluate(() => loadKeeping().then(render)); await last();
    check(await page.evaluate(() => ST().lists_via_section) === "" && !(await rows.count()), "listbox, " + how + ": «ТВ» is gone, set " + await page.evaluate(() => ST().lists_via_section));
    await page.close();
  }
};

// The section of a setting does not go through a server any more: the field said «Напрямую», and pressing that did nothing
T.stuck = async (ctx) => {
  const { page, router } = await open(ctx, "#sections");
  router.elsewhere((c) => { c.settings.lists_via_section = "ТВ"; }); await page.evaluate(() => beat());
  await page.evaluate(() => { S.cfg.sections.find((s) => s.name === "ТВ").action = "bypass"; go("settings"); });
  const sel = page.locator("#content .field", { hasText: "Скачивать через секцию" }).locator("select"), shown = await sel.evaluate((e) => e.selectedOptions[0].textContent);
  check(shown === "ТВ — не через сервер", "stuck: the field says «" + shown + "»");
  await sel.click(); await page.locator(".dd-pop > *").first().click();
  check(await page.evaluate(() => ST().lists_via_section) === "", "stuck: pressed «Напрямую», set " + await page.evaluate(() => ST().lists_via_section));
  check(!(await sel.evaluate((e) => [...e.options].some((o) => /ТВ/.test(o.textContent)))), "stuck: still offered");
};

// Saved elsewhere and not running: said, as after a reload, but not in the moment another device's «Применить» needs
T.unrun = async (ctx) => {
  const { page, router } = await open(ctx, "#sections"), note = page.locator("#content .banner", { hasText: "Сохранённые правки не запущены" });
  const ssh = (n) => { const c = JSON.parse(JSON.stringify(router.cfg)); c.sections[n].enabled = c.sections[n].enabled === false; router.save(c); };
  ssh(0); await beat(page); check(!(await note.count()) && await page.evaluate(() => S.cfg.sections[0].enabled === false), "unrun: said while the other device's «Применить» is under way");
  router.applied = router.cfg; await beat(page); await beat(page); check(!(await note.count()), "unrun: said of what runs");
  ssh(1); await beat(page); await beat(page);
  check(await note.count() === 1 && await note.getByRole("button", { name: "Вернуть работающую, правки — в черновик" }).count() === 1, "unrun: not said that the saved edit does not run");
  await page.getByRole("button", { name: "Скрыть сообщение" }).click(); await beat(page); await beat(page);
  check(!(await note.count()), "unrun: said again after it was put away");
  // in place of an old «Применено», and gone when it runs
  await page.evaluate(() => { S.cfg.sections[1].ports = "443"; render(); }); await apply(page); ssh(2); await beat(page); await beat(page);
  check(await note.count() === 1 && await page.locator("#content .banner").count() === 1, "unrun: «Применено» stays over it");
  router.applied = router.cfg; await beat(page); check(!(await note.count()), "unrun: stays though it runs now");
};

// The answer about the other device's change comes slowly, and the reader has begun something: it waits
T.slow = async (ctx) => {
  const { page, router } = await open(ctx, "#settings");
  await page.evaluate(() => { S.dnsMore = true; render(); });
  let other = () => router.elsewhere((c) => { c.sections[2].ports = c.sections[2].ports === "443" ? "80" : "443"; }), taken = () => page.evaluate(() => S.cfg.sections[2].ports) , run = async (then) => {
    other(); const h = await hold(page, "**/api/state"); await page.evaluate(() => { window.asking = beat(); });
    for (let i = 0; i < 80 && !h.asked; i++) await sleep(25);
    await then(); h.go(); await page.evaluate(() => window.asking);
  };
  await run(() => page.locator("#content h2, #content h3").first().evaluate((e) => { const r = document.createRange(); r.selectNodeContents(e); getSelection().removeAllRanges(); getSelection().addRange(r); }));
  check(await page.evaluate(() => String(getSelection())) !== "", "slow: the selected text is let go");
  await page.evaluate(() => getSelection().removeAllRanges()); await beat(page);
  check(await taken() === router.cfg.sections[2].ports, "slow: not shown once the reader is done");
  const field = page.locator('#content textarea[placeholder^="https://1.1.1.1"]'), was = await field.inputValue();
  await run(async () => { await field.click(); await page.keyboard.press("Control+End"); await page.keyboard.type("\n8.8.8.8\n"); }); await page.keyboard.type("9.9.9.9");
  const now = await page.evaluate(() => [document.activeElement.value, ST().dns_servers.join("\n")]);
  check(now[0] === was + "\n8.8.8.8\n9.9.9.9" && now[1] === now[0], "slow: what was being typed: " + JSON.stringify(now));
  // …and both are kept: refused once, then this tab's edit goes over the other's
  await page.evaluate(() => document.activeElement.blur()); await apply(page); await apply(page);
  check(router.cfg.settings.dns_servers.length === 3 && router.cfg.sections[2].ports === await taken() && router.applies === 2, "slow: then " + JSON.stringify([router.cfg.settings.dns_servers, router.cfg.sections[2].ports, router.applies]));
  // …also when the answer brings only that what was saved runs now
  const c = JSON.parse(JSON.stringify(router.cfg)); c.sections[2].ports = "8080"; router.save(c); await beat(page);
  other = () => { router.applied = router.cfg; };
  await run(async () => { await field.click(); await page.keyboard.press("Control+End"); await page.keyboard.type("\n1.0.0.1\n"); }); await page.keyboard.type("1.1.1.1");
  check(await taken() === "8080" && (await field.inputValue()).endsWith("\n9.9.9.9\n1.0.0.1\n1.1.1.1"), "slow: what was being typed, once it runs: " + JSON.stringify(await field.inputValue()));
};

// The language switched in another tab: the whole of the refusal is in it, and says what became of the draft
T.tongue = async (ctx) => {
  const { page, router } = await open(ctx, "#sections");
  await page.evaluate(() => { S.cfg.sections.unshift(S.cfg.sections.pop()); S.cfg.entries[1].port = 51830; render(); });
  router.elsewhere((c) => { c.settings.language = "en"; c.sections.reverse(); c.entries.push({ id: "kids", name: "Kids", port: 51830 }); }); await apply(page);
  const said = await page.locator("#content .banner").first().innerText();
  check(!/[а-яё]/i.test(said.replace("ТВ-приставки", "")), "tongue: two languages: " + said);
  check(/After you started editing/.test(said) && /: Section order\. The draft keeps/.test(said) && /Port 51830 is already used on the router by the entry point .Kids.: in the draft, .ТВ-приставки. now has port 51831\. Set it in VPN Client too\./.test(said), "tongue: said " + said);
  check(eq(router.cfg.entries.map((e) => e.port), [51821, 51822, 51830]) && eq(await page.evaluate(() => S.cfg.entries.map((e) => e.port)), [51821, 51831, 51830]), "tongue: the ports " + await page.evaluate(() => S.cfg.entries.map((e) => e.port).join()));
};

(async () => {
  const browser = await chromium.launch();
  // four at a time: a runner has two to four cores
  const todo = Object.keys(T).filter((k) => !only || k === only);
  await Promise.all([1, 2, 3, 4].map(async () => {
    for (let k; (k = todo.shift());) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
      try { await T[k](ctx, browser); } catch (e) { fails.push(k + ": " + e.message.split("\n")[0]); }
      await ctx.close();
    }
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
