// 0.7.1: the draft survives what is not «Применить» (a lost answer, a click elsewhere, another tab), a card
// closes only itself, and smaller promises of the panel are kept. The router's answers to «Применить» are
// played here: nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_panela.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const only = process.argv[3];
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (r, body, status = 200) => r.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
// an answer may come after its page is gone
const on = (page, pattern, fn) => page.route(pattern, async (r) => { try { await fn(r); } catch (e) { if (!/closed|disposed|handled/i.test(e.message)) fails.push(pattern + ": " + e.message); } });

// A page whose «Применить» goes to a router of its own: it keeps the config, fills in defaults as the real
// one does, and answers `state` with it. router.apply may be replaced by a scenario.
async function open(ctx, hash, setup) {
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push(hash + ": script error: " + e.message));
  page.setDefaultTimeout(8000);
  page.on("dialog", (d) => d.accept().catch(() => {}));
  const router = { cfg: null, rev: 0, snaps: {}, delay: 0, state: null, apply: null };
  router.take = (cfg) => {
    router.snaps.before = router.cfg;
    cfg = JSON.parse(JSON.stringify(cfg));
    cfg.sections.forEach((s, i) => { s.urltest = Object.assign({ enabled: false }, s.urltest); if (s.urltest.tolerance === undefined) s.urltest.tolerance = 50; if (!s.color) s.color = i + 1; });
    router.cfg = cfg; router.rev++;
  };
  await on(page, "**/api/state", async (r) => {
    if (router.state) return router.state(r);
    const st = await (await r.fetch()).json();
    router.cfg = router.cfg || st.config;
    Object.assign(st, { config: router.cfg, applied: router.cfg, revision: "r" + router.rev });
    st.status.config_changed = false;
    return json(r, st);
  });
  await on(page, "**/api/apply", async (r) => {
    if (router.apply) return router.apply(r);
    router.take(r.request().postDataJSON().config);
    await sleep(router.delay);
    return json(r, { ok: true, warnings: [], entries: 2, snapshot: "before", revision: "r" + router.rev });
  });
  await on(page, "**/api/snapshots/before", (r) => json(r, { config: router.snaps.before }));
  await on(page, "**/api/groups/**", (r) => json(r, {}));
  if (setup) await setup(page, router);
  await page.goto(URL + hash);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page && document.querySelector("#content .card"));
  return { page, router };
}
const list = (page) => page.evaluate(() => changes().map((c) => [c.text].concat(c.detail || []).join(" | ")));
const stored = (page) => page.evaluate(() => localStorage.getItem("unikop.draft") || sessionStorage.getItem("unikop.draft"));
const names = (page) => page.evaluate(() => S.cfg.sections.map((s) => s.name));
const flip = (page, i) => page.evaluate((n) => { const s = S.cfg.sections[n]; s.enabled = s.enabled === false; render(); }, i);
const done = (page) => page.waitForFunction(() => !S.busy, null, { timeout: 15000 });
const primary = (page) => page.locator(".drawer").last().locator("footer .btn.primary");

const T = {};

// «Обновить состояние» under «Правки остались в черновике» keeps them
T.reload = async (b) => {
  const { page, router } = await open(b, "#sections");
  router.apply = (r) => r.abort();
  await flip(page, 0);
  await page.evaluate(() => saveAndApply(true)); await done(page);
  await page.getByRole("button", { name: "Обновить состояние" }).click(); await sleep(800);
  check((await list(page)).length === 1, "reload: «Обновить состояние» dropped the draft");
  check(!!(await stored(page)), "reload: the kept draft is gone from the browser");
  // the router had taken it after all: nothing is left as a draft
  await page.evaluate(() => saveAndApply(true)); await done(page);
  router.take(await page.evaluate(() => S.cfg));
  await page.getByRole("button", { name: "Обновить состояние" }).click(); await sleep(800);
  check(await page.evaluate(() => !dirty()), "reload: a draft of 0 changes after the router took it: " + (await list(page)));
};

// Edited while «Применить» runs: that edit is the draft afterwards, and nothing else is
T.during = async (b) => {
  const { page, router } = await open(b, "#sections"); router.delay = 900;
  await page.evaluate(() => {  // a renamed section, a new one and another order go out together
    S.cfg.sections[2].name = "Через VPN"; S.cfg.sections.splice(1, 0, tagUid(newSection({ name: "Игры", action: "bypass", destinations: "a.example" })));
    render(); saveAndApply(true);
  });
  await sleep(250);
  check(await page.evaluate(() => S.busy), "during: the apply is not running");
  await page.locator("#content tbody .actions input[type=checkbox]").nth(2).evaluate((e) => e.click());
  await done(page); await sleep(200);
  const l = await list(page);
  check(l.length === 1 && /«Российское» \| выключена$/.test(l[0]), "during: the edit made while applying: " + JSON.stringify(l));
  check(JSON.stringify(await names(page)) === JSON.stringify(["Реклама", "Игры", "Российское", "Через VPN", "ТВ"]), "during: sections " + (await names(page)));
  check(!!(await stored(page)), "during: the edit is not kept in the browser");
  await page.locator('[data-focus-key="changes"]:visible').first().click();
  await page.locator('[data-focus-key="undo:0"]').click(); await sleep(200);
  check(await page.evaluate(() => !dirty()), "during: the edit taken back leaves a draft");
};
// A card open over it writes its section once
T.card = async (b) => {
  const { page, router } = await open(b, "#sections"); router.delay = 700;
  await flip(page, 0);
  for (const name of [null, "Моё"]) {
    await page.evaluate(() => { saveAndApply(true); editSection(S.cfg.sections[2]); });
    await done(page); await sleep(300);
    if (name) await page.locator('.drawer [data-field="name"]').fill(name);
    await primary(page).click(); await sleep(300);
    const n = await names(page), l = await list(page);
    check(n.length === 4, "card: «Готово» after the apply doubled the section: " + n);
    check(l.length === (name ? 1 : 0) && (!name || /Заблокированное → Моё$/.test(l[0])), "card: changes " + JSON.stringify(l));
    if (!name) await flip(page, 1);
  }
};
// Applied, but the state did not come: what was sent is saved, the edit made meanwhile is not
T.nostate = async (b) => {
  const { page, router } = await open(b, "#sections"); router.delay = 600;
  await page.evaluate(() => { S.cfg.sections[0].enabled = false; render(); saveAndApply(true); }); await sleep(200);
  router.state = (r) => r.abort();
  await flip(page, 1); await done(page);
  const l = await list(page);
  check(l.length === 1 && /«Российское»/.test(l[0]), "nostate: changes " + JSON.stringify(l));
};
// The answer was lost, the router runs the new one: the edit made meanwhile stays
T.lost = async (b) => {
  const { page, router } = await open(b, "#sections");
  router.apply = async (r) => { router.take(r.request().postDataJSON().config); await sleep(600); await r.abort(); };
  await page.evaluate(() => { S.cfg.sections[0].name = "Без рекламы"; render(); saveAndApply(true); }); await sleep(200);
  await flip(page, 1); await done(page);
  const l = await list(page);
  check(l.length === 1 && /«Российское» \| выключена$/.test(l[0]), "lost: changes " + JSON.stringify(l));
};

// A server's card cancelled while its check runs changes nothing and closes nothing
T.cancel = async (b) => {
  const { page } = await open(b, "#servers", (p) => on(p, "**/api/parse-link", async (r) => { await sleep(900); return json(r, { type: "vless", server: "x.example", server_port: 443, name: "X" }); }));
  const start = () => page.evaluate(() => editSharedServer(S.cfg.servers.find((x) => x.type === "link"), render));
  await start(); await page.locator('.drawer [data-field="name"]').fill("RENAMED"); await primary(page).click(); await sleep(150);
  await page.locator(".drawer footer").getByRole("button", { name: "Отмена" }).click(); await sleep(100);
  await page.evaluate(() => { go("sections"); }); await sleep(300);
  await page.evaluate(() => editSection(S.cfg.sections[1])); await page.locator('.drawer [data-field="name"]').fill("Набрано");
  await sleep(1300);
  check(await page.locator(".drawer").count() === 1 && await page.locator('.drawer [data-field="name"]').inputValue() === "Набрано", "cancel: the other card was closed");
  check((await list(page)).length === 0, "cancel: the cancelled edit is in the draft: " + (await list(page)));
  // not cancelled: it is saved, closes itself and leaves the section's card under it
  const n = await page.evaluate(() => S.cfg.servers.length);
  await page.evaluate(() => editSharedServer(null, () => {}, "link"));
  await page.locator('.drawer.l2 [data-field="link"]').fill("trojan://pw@x.example:443#X");
  await primary(page).click(); await primary(page).click().catch(() => {}); await sleep(1300);
  check(await page.evaluate(() => S.cfg.servers.length) === n + 1, "cancel: a second «Готово» while checking added the server twice, or it was not added");
  check(await page.locator(".drawer").count() === 1, "cancel: the wrong card was closed");
};

// «Вернуть и применить» says that a draft goes, and gives it back
T.undo = async (b) => {
  const { page } = await open(b, "#sections");
  await flip(page, 0); await page.evaluate(() => saveAndApply(true)); await done(page);
  const ask = page.locator(".undo-ask");
  await page.locator('[data-focus-key="undo-apply"]').click();
  check(!/Черновик/.test(await ask.innerText()), "undo: a draft is named without one");
  await ask.getByRole("button", { name: "Отмена" }).click();
  await flip(page, 1);
  await page.locator('[data-focus-key="undo-apply"]').click();
  check(/Черновик сбросится: 1 изменение/.test(await ask.innerText()), "undo: the draft is not named: " + (await ask.innerText()));
  await page.locator('[data-focus-key="undo-apply-yes"]').click(); await done(page);
  // the notice comes before the configuration is read again: on a busy machine more than 200 ms before
  for (let i = 0; i < 50 && (await list(page)).length; i++) await sleep(100);
  check((await list(page)).length === 0, "undo: not the configuration that ran before");
  await page.locator("#toasts").getByRole("button", { name: "Вернуть правки" }).click({ timeout: 2000 }).catch(() => fails.push("undo: no way back to the draft"));
  const l = await list(page);
  check(l.length === 2 && l.some((x) => /«Российское» \| выключена/.test(x)), "undo: the draft that came back: " + JSON.stringify(l));
};

// The draft on offer: closing the note, an edit beside it, a tab without edits
T.offer = async (b) => {
  const { page } = await open(b, "#sections");
  const again = async () => { await page.reload(); await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page); await sleep(100); };
  const offered = () => page.evaluate(() => (S.notice && S.notice.draft ? S.notice.draft.count : 0));
  await flip(page, 0); await again();
  check(await offered() === 1, "offer: no draft offered after a reload");
  await page.locator('.banner [aria-label="Скрыть сообщение"]').click(); await sleep(100);
  await page.evaluate(() => { go("overview"); }); await sleep(600);
  await again();
  check(await offered() === 1, "offer: «Скрыть сообщение» deleted the draft");
  // an edit made and taken back beside it: the offered one is still kept
  await flip(page, 1); await flip(page, 1); await again();
  check(await offered() === 1, "offer: an edit taken back deleted the offered draft");
  // an edit beside it is kept, «Восстановить» can be taken back
  await flip(page, 1); await flip(page, 2); await again();
  check(await offered() === 2, "offer: the edits made beside the offer are lost: " + (await offered()));
  await flip(page, 3);
  await page.getByRole("button", { name: "Восстановить" }).click();
  check((await list(page)).length === 2, "offer: not restored: " + (await list(page)));
  await page.locator("#toasts").getByRole("button", { name: "Вернуть" }).click({ timeout: 2000 }).catch(() => fails.push("offer: the edits given up for the restored draft have no way back"));
  check((await list(page)).length === 1, "offer: the newer edits did not come back");
  // applied or discarded, it is gone
  await page.evaluate(() => discard()); check(!(await stored(page)), "offer: a discarded draft is still kept");
  await flip(page, 0); await again();
  await page.getByRole("button", { name: "Удалить черновик" }).click(); check(!(await stored(page)), "offer: «Удалить черновик» kept it");
  await flip(page, 0); await page.evaluate(() => saveAndApply(true)); await done(page); check(!(await stored(page)), "offer: an applied draft is still kept");
};
T.tabs = async (b) => {
  const { page: other } = await open(b, "#overview"), { page } = await open(b, "#sections");
  await flip(page, 0);
  await other.evaluate(() => { go("sections"); }); await sleep(600);
  check(!!(await stored(page)), "tabs: a tab without edits deleted the draft of the other one");
};

// «По приоритету»: the first that answers in the owner's order, and no button that switches nothing
T.priority = async (b) => {
  const X = "Заблокированное", order = ["NL", "DE", "FI"].map((x) => X + "/" + x);
  const run = async (type, tag) => {
    const { page } = await open(b, "#sections", async (p) => {
      await on(p, "**/api/runtime", (r) => json(r, { groups: [{ tag, type, section: X, now: order[0], members: order.map((t) => ({ tag: t, type: "VLESS" })) }], failover: {}, delays: {}, probed: {}, formats: {}, connections: [], total: { up: 0, down: 0, count: 0 } }));
      await on(p, "**/api/groups/**", (r) => json(r, { [order[1]]: 200, [order[2]]: 50 }));
    });
    await flip(page, 0); await page.evaluate(() => saveAndApply(true)); await page.locator(".probe-next").waitFor({ timeout: 5000 });
    const out = await page.locator(".probe-next").innerText(); await page.close(); return out;
  };
  const fb = await run("fallback", "fb:" + X), ut = await run("urltest", "ut:" + X);
  check(/перейдёт на DE/.test(fb), "priority: says it goes to another server: " + fb);
  check(!/Переключить на/.test(fb) && /Проверить снова/.test(fb), "priority: a button that switches nothing: " + fb);
  check(/Переключить на FI/.test(ut), "priority: the fastest one is not offered for «Самый быстрый»: " + ut);
};

// Screenshot mode: names in any letters, zones that look like file names
T.shot = async (b) => {
  const { page } = await open(b, "#overview");
  const r = await page.evaluate(() => {
    const m = (x) => [x, shotMask(x), shotUnmask(shotMask(x))];
    return { hide: ["пример.рф", "нож.рф:443", "www.999.md", "get.sh", "shop.com.py", "my_nas.example.com", "_dmarc.сайт.онлайн", "https://почта.рф/x"].map(m),
      keep: ["README.md README.en.md CHANGELOG.md install.sh config.json unikop.service 0.4.8 22:24:05", "Готово.Дальше т.е. так", "unikop-0.7.1-dev.zip", "рядом, в config.json.broken."].map(m) };
  });
  for (const [x, y, z] of r.hide) check(/^(https:\/\/)?host\d+\.[^.]+$/.test(y) && z === x, "shot: " + x + " is shown as " + y + ", comes back as " + z);
  for (const [x, y] of r.keep) check(x === y, "shot: masked for nothing: " + x + " → " + y);
  await page.evaluate(() => { shotSet(true); document.getElementById("content").append(h("p", { id: "t" }, "сайт пример.рф открыт")); }); await sleep(100);
  check(/^сайт host\d+\.рф открыт$/.test(await page.locator("#t").innerText()), "shot: on the page: " + (await page.locator("#t").innerText()));
  await page.evaluate(() => shotSet(false));
  check(await page.locator("#t").innerText() === "сайт пример.рф открыт", "shot: the text did not come back");
};

// UniFi's client list: again after a while, and by every opening of the picker
T.clients = async (b) => {
  let n = 0, down = false, sent = 0;
  const tv = { ip: "192.168.0.99", name: "Новый ТВ", mac: "b" };
  const { page } = await open(b, "#monitor", async (p) => {
    await p.clock.install();
    await on(p, "**/api/notify/names", (r) => { sent++; return json(r, {}); });
    await on(p, "**/proxy/network/**", (r) => { n++; return down ? r.abort() : json(r, { data: [{ ip: "192.168.0.20", name: n > 1 ? "Телефон гостя" : "MacBook", mac: "a" }].concat(n > 1 ? [tv] : []) }); });
  });
  await page.waitForFunction(() => clientsCache);
  await page.evaluate(() => { go("sections"); go("monitor"); }); await sleep(300);
  check(n === 1, "clients: asked " + n + " times within a minute");
  await page.clock.fastForward(6 * 60000); await page.evaluate(() => { go("sections"); go("monitor"); });
  await page.waitForFunction(() => deviceName("192.168.0.20") === "Телефон гостя", null, { timeout: 3000 }).catch(() => fails.push("clients: an address that changed hands keeps the old name"));
  await page.clock.runFor(1000);
  check(/Телефон гостя/.test(await page.locator("#content").innerText()), "clients: the old name is still on «Трафике»");
  await page.evaluate(() => { go("sections"); }); await page.clock.runFor(1000);
  const pick = async () => {
    await page.evaluate(() => { editSection(S.cfg.sections[0], null, undefined, "cond"); topDrawer().querySelector(".body").append(devicesField({}, "devices", "x")); });
    await page.locator(".drawer .dev-list button").last().click(); await page.waitForFunction(() => document.querySelectorAll(".drawer").length === 2);
    const t = await page.locator(".drawer").last().innerText(); await page.evaluate(() => closeDrawer(true)); return t;
  };
  const was = n; check(/Новый ТВ/.test(await pick()) && n === was + 1, "clients: the picker opened on the old list");
  down = true; check(/Новый ТВ/.test(await pick()), "clients: no answer: the list it had is not offered");
  check(sent === 2, "clients: names sent to the router " + sent + " times for 2 different lists");
};

// The page of a new version comes once the card being filled in is closed
T.update = async (b) => {
  let job = {};
  const { page } = await open(b, "#sections", (p) => on(p, "**/api/update", async (r) => { const j = await (await r.fetch()).json(); j.job = job; return json(r, j); }));
  await page.evaluate(() => { window.mark = 1; updWatch(); editSection(S.cfg.sections[1]); });
  await page.locator('.drawer [data-field="name"]').fill("Моё");
  job = { running: false, rc: 0, version: "9", kind: "update", started_at: 1 };
  await sleep(4500);
  check(await page.evaluate(() => window.mark === 1 && !!topDrawer()), "update: the page reloaded over a card being filled in");
  check(/Страница обновится, когда/.test(await page.locator("#toasts").innerText()), "update: not said when the page reloads");
  await page.evaluate(() => { if (topDrawer()) closeDrawer(); });
  await page.waitForFunction(() => !window.mark, null, { timeout: 5000 }).catch(() => fails.push("update: the old page stays after the card is closed"));
};

// Telegram: a lost answer has a way out, a second quick click is not swallowed
T.telegram = async (b) => {
  const ntf = { set: true, bot: "1", bot_name: "home_bot", chat_id: "42", chat_name: "Owner", code: "123456", quiet: "", api: "", way: "direct", events: ["server", "subscription", "dns"], all_events: [],
    last_error: null, last_sent: null, menu: true, theme: "dark", bot_error: null, need_apply: false, control: false, can_control: true };
  let down = true, gets = 0, wait = 0;
  const { page } = await open(b, "#settings/system", (p) => on(p, "**/api/notify", async (r) => {
    if (r.request().method() === "POST") { await sleep(500); Object.assign(ntf, r.request().postDataJSON()); return json(r, ntf); }
    gets++; const now = JSON.parse(JSON.stringify(ntf)); await sleep(wait); return down ? r.abort() : json(r, now);
  }));
  const card = page.locator(".card", { has: page.locator('[data-focus-key="notify"]') });
  await card.getByRole("button", { name: "Повторить" }).click({ timeout: 3000 }).catch(() => fails.push("telegram: «нажмите «Повторить»» without the button"));
  await sleep(400);
  check(await page.evaluate(() => document.activeElement.dataset.focusKey) === "ntf-retry", "telegram: the focus left «Повторить» after another failure");
  down = false; await page.evaluate(() => { go("overview"); }); await sleep(600); await page.evaluate(() => { go("settings/system"); }); await sleep(900);
  check(/О чём писать/.test(await card.innerText()), "telegram: the card stays on the error after another visit");
  ntf.last_error = "HTTP 403: bot was blocked by the user"; const was = gets;
  await page.evaluate(() => { go("overview"); }); await sleep(600); await page.evaluate(() => { go("settings/system"); }); await sleep(900);
  check(gets === was + 1 && /Сообщения не доходят/.test(await card.innerText()), "telegram: the delivery state is as old as the tab");
  const ev = card.locator(".ntf-events input"); ntf.last_error = null;
  await ev.nth(0).focus(); await ev.nth(0).evaluate((e) => e.click()); await sleep(150);
  check(await ev.nth(1).isDisabled(), "telegram: the second switch takes a click it will drop");
  await sleep(700);
  check(!(await ev.nth(1).isDisabled()) && ntf.events.join() === "subscription,dns", "telegram: events on the router: " + ntf.events);
  check(await page.evaluate(() => document.activeElement.dataset.focusKey) === "ntf-ev-server", "telegram: the switch pressed lost the focus");
  await ev.nth(1).evaluate((e) => e.click()); await sleep(800); check(ntf.events.join() === "dns", "telegram: the second event was not saved: " + ntf.events);
  // an answer asked for before a save does not bring the old settings back
  wait = 1200; await page.evaluate(() => { loadNotify(); }); await sleep(100);
  await ev.nth(2).evaluate((e) => e.click()); await sleep(1600);
  check(!(await ev.nth(2).isChecked()), "telegram: an older answer took the place of the saved one");
};

// A phone: long text wraps and shortens inside its box
T.phone = async (b, browser) => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 800 } });
  const { page } = await open(ctx, "#sections");
  await page.evaluate(() => {
    const X = "Заблокированное", long = X + "/🇩🇪 Германия, Франкфурт | 10 Гбит/с | YouTube без рекламы";
    S.notice = { kind: "ok", title: "Применено", lines: [], warnings: [], probe: [{ section: X, groups: [], tags: [long, X + "/NL"], delays: { [long]: 80, [X + "/NL"]: 90 } }] }; render();
    toast("Набор правил https://raw.githubusercontent.com/runetfreedom/russia_v2ray_rules_dat/release/singbox/rule_set_geosite/geosite_ru_blocked_all.srs не скачался: HTTP 404", "err");
  }); await sleep(200);
  const m = await page.evaluate(() => ({ page: document.documentElement.scrollWidth, right: Math.max(...[...document.querySelectorAll(".toast *,.probe .ms")].map((e) => e.getBoundingClientRect().right)) }));
  check(m.page <= 390 && m.right <= 390, "phone: past the edge of 390: " + JSON.stringify(m));
  await ctx.close();
};

// «Всё идёт напрямую» goes when its time is over
T.direct = async (b) => {
  let until = Math.floor(Date.now() / 1000) + 600;
  // 0.8.1: the status says the revision too; another one than the state's (r0 here) is a configuration saved elsewhere
  const { page } = await open(b, "#debug", (p) => on(p, "**/api/status", async (r) => { const j = await (await r.fetch()).json(); Object.assign(j, { direct_until: until, revision: "r0" }); return json(r, j); }));
  await page.evaluate(() => beat()); await sleep(200);
  check(await page.locator(".direct-on").count() === 1, "direct: set from elsewhere, not shown");
  until = null; await page.evaluate(() => beat()); await sleep(200);
  check(await page.locator(".direct-on").count() === 0, "direct: still «Всё идёт напрямую» after its end");
};

// A ping without an answer gives the button back
T.ping = async (b) => {
  const { page } = await open(b, "#logs", (p) => p.clock.install());
  await on(page, "**/api/ping", () => {});
  await page.evaluate(() => { window.out = []; for (const o of [{ body: {} }, { raw: "x" }]) api("logs/clear", { method: "POST", ...o }).then(() => out.push("ok"), (e) => out.push(e.status)); });
  await sleep(100); await page.clock.fastForward(16000); await sleep(200);
  check(await page.evaluate(() => out.length) === 1, "ping: an upload waits for ever");
  await page.clock.fastForward(120000); await sleep(200);
  check(await page.evaluate(() => out.join()) === "0,0", "ping: a request waits for ever: " + await page.evaluate(() => out.join()));
};

// The list of changes in words, the colour not in it
T.labels = async (b) => {
  const { page } = await open(b, "#sections");
  const r = await page.evaluate(() => {
    const was = newSection({ name: "A" }), own = ["name", "enabled", "action", "connections", "lists"];  // these have words of their own
    const raw = Object.keys(was).concat("schedule", "tls_fragment").filter((k) => !own.includes(k) && sectionDiff(was, Object.assign(clone(was), { [k]: "x" })).some((t) => t.includes(k)));
    return { raw, color: sectionDiff(was, Object.assign(clone(was), { color: 3 })) };
  });
  check(!r.raw.length, "labels: fields named by their key: " + r.raw);
  check(!r.color.length, "labels: the colour is listed as a change: " + r.color);
};

(async () => {
  const browser = await chromium.launch();
  await Promise.all(Object.keys(T).filter((k) => !only || k === only).map(async (k, i) => {
    await sleep(i * 150);
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    try { await T[k](ctx, browser); } catch (e) { fails.push(k + ": " + e.message.split("\n")[0]); }
    await ctx.close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
