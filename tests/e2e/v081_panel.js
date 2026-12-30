// 0.8.1: what is typed and pressed in the panel is what it takes: a time typed on the keyboard, the first click
// after a field, a file without a part of it, a computer whose clock is off. The router's answers to
// «Применить» are played here: nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_panel.js http://127.0.0.1:8800/ [scenario]
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const only = process.argv[3];
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));  // a hand's own pace only: what the panel does next is waited for
const json = (r, body, status = 200) => r.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
// an answer may come after its page is gone
const on = (page, pattern, fn) => page.route(pattern, async (r) => { try { await fn(r); } catch (e) { if (!/closed|disposed|handled/i.test(e.message)) fails.push(pattern + ": " + e.message); } });
const shot = (page, name) => (process.env.SHOTS ? page.screenshot({ path: path.join(process.env.SHOTS, name + ".png") }) : null);

// A page whose «Применить» goes to a router of its own (as in v071_panela.js): it keeps the config and answers
// `state` with it. router.status changes the state, router.apply answers «Применить» instead.
async function open(ctx, hash, setup, lang = "ru") {
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push(hash + ": script error: " + e.message));
  page.setDefaultTimeout(15000);
  page.on("dialog", (d) => d.accept().catch(() => {}));
  // counted for press(): on a touch screen the click comes some time after the finger is up
  await page.addInitScript(() => { window.clicks = 0; addEventListener("click", () => { window.clicks++; }, true); });
  const router = { cfg: null, rev: 0, status: null, apply: null, applied: 0, asked: 0 };
  router.take = (cfg) => { router.cfg = JSON.parse(JSON.stringify(cfg)); router.cfg.sections.forEach((s, i) => { if (!s.color) s.color = i + 1; }); router.rev++; };
  await on(page, "**/api/state", async (r) => {
    router.asked++;
    const st = await (await r.fetch()).json();
    router.cfg = router.cfg || st.config;
    router.cfg.settings.language = lang;
    Object.assign(st, { config: router.cfg, applied: router.cfg, revision: "r" + router.rev });
    st.status.config_changed = false;
    if (router.status) router.status(st.status);
    return json(r, st);
  });
  await on(page, "**/api/apply", async (r) => {
    router.applied++;
    router.sent = r.request().postDataJSON().config;
    if (router.apply) return router.apply(r);
    router.take(router.sent);
    return json(r, { ok: true, warnings: [], entries: 2, snapshot: "before", revision: "r" + router.rev });
  });
  await on(page, "**/api/groups/**", (r) => json(r, {}));
  if (setup) await setup(page, router);
  await page.goto(URL + hash);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page && document.querySelector("#content .card"));
  // the demo serves the page of a Russian panel: the words come after it
  if (lang !== "ru") await page.evaluate(async (l) => { await useLang(l); render(); }, lang);
  return { page, router };
}
const done = (page) => page.waitForFunction(() => !S.busy, null, { timeout: 15000 });
const flat = (t) => t.replace(/\s+/g, " ").trim();
// Until it is so, or time is up: the check after it says what is wrong. Never «after 200 ms» on a loaded machine.
const until = (page, fn, arg) => page.waitForFunction(fn, arg).catch(() => {});
const reads = (page, sel, rx) => until(page, ([s, r, f]) => [...document.querySelectorAll(s)].some((el) => new RegExp(r, f).test(el.innerText.replace(/\s+/g, " "))), [sel, rx.source, rx.flags]);
// What the panel put off to the next turn (afterPress) is done
const settle = (page) => page.evaluate(() => new Promise((r) => setTimeout(() => setTimeout(r))));
// The page asked for is painted: the first paint waits for the router's answers (SETTLE_MS)
const visit = async (page, hash) => { await page.evaluate((x) => { go(x); }, hash); await until(page, () => !go.settling); };
// A press as a hand does it: the place is taken once, and the button is down for a moment.
async function press(page, el, touch) {
  await el.scrollIntoViewIfNeeded();
  const b = await el.boundingBox(), x = b.x + b.width / 2, y = b.y + b.height / 2, was = await page.evaluate(() => window.clicks);
  if (touch) await page.touchscreen.tap(x, y);
  else { await page.mouse.move(x, y); await page.mouse.down(); await sleep(60); await page.mouse.up(); }
  // no click at all is the very fault looked for (the element was replaced under the pointer): not waited for long
  await page.waitForFunction((n) => window.clicks > n, was, { timeout: 3000 }).catch(() => {});
  await settle(page);
}

const T = {};

// «Работает только по расписанию»: the time is typed on the keyboard, or changed with the arrows
T.schedule = async (ctx) => {
  const { page } = await open(ctx, "#sections");
  // the browser's own field says whether it is a 24-hour one here
  await page.evaluate(() => { const i = document.createElement("input"); i.type = "time"; i.id = "own"; i.value = "09:00"; document.body.prepend(i); i.focus(); });
  await page.keyboard.type("2230", { delay: 30 });
  const h24 = await page.locator("#own").inputValue() === "22:30";
  await page.evaluate(() => document.getElementById("own").remove());
  await page.evaluate(() => editSection(S.cfg.sections.find((s) => s.name === "Заблокированное"), undefined, undefined, "cond"));
  const card = page.locator(".drawer").last(), fold = card.locator("details.fold").last();
  if (!await fold.evaluate((d) => d.open)) await fold.locator("summary").click();
  await card.locator("label.checks", { hasText: "Работает только по расписанию" }).click();
  const from = page.locator('[data-focus-key="sched-from"]'), to = page.locator('[data-focus-key="sched-to"]');
  await from.focus();
  for (const k of h24 ? "2230" : "1030PM") { await page.keyboard.press(k); await sleep(60); }
  check(await from.inputValue() === "22:30", "schedule: 22:30 typed, the field says " + await from.inputValue());
  check(/Окно заходит за полночь: до 18:00/.test(flat(await card.innerText())), "schedule: past midnight is not said once the time is typed");
  // from the hours to the minutes, two presses up
  await to.focus(); await page.keyboard.press("ArrowRight");
  for (let i = 0; i < 2; i++) { await page.keyboard.press("ArrowUp"); await sleep(60); }
  check(await to.inputValue() === "18:02", "schedule: the arrows made 18:00 into " + await to.inputValue());
  check(/до 18:02 следующего дня/.test(flat(await card.innerText())), "schedule: the hint keeps the old time");
  check(/Пн–Пт 22:30–18:02/.test(flat(await fold.locator("summary").innerText())), "schedule: the heading keeps the old time: " + await fold.locator("summary").innerText());
  await shot(page, "schedule");
  await card.locator("footer .btn.primary").click(); await until(page, () => !topDrawer());
  const sch = await page.evaluate(() => S.cfg.sections.find((s) => s.name === "Заблокированное").schedule);
  check(sch && sch.from === "22:30" && sch.to === "18:02", "schedule: in the draft: " + JSON.stringify(sch));
};

// Settings: the first press after a field edited is taken: a button, the next field, a switch
for (const touch of [false, true]) T[touch ? "tap" : "click"] = async (_, browser) => {
  const ctx = await browser.newContext(touch ? { viewport: { width: 390, height: 800 }, hasTouch: true, isMobile: true } : { viewport: { width: 1280, height: 900 } });
  const who = touch ? "tap: " : "click: ";
  const { page, router } = await open(ctx, "#settings", (p, r) => { r.apply = (x) => json(x, { error: "нет" }, 400); });
  // two quick taps on a heading select its words, and the page waits for the reader who selected them
  await page.addStyleTag({ content: "#content h2{user-select:none}" });
  await page.evaluate(() => { S.dnsMore = true; S.cfg.settings.dns_mode = "singbox"; S.cfg.settings.dns_servers = ["https://1.1.1.1/dns-query"]; S.cfg.settings.preserve_source_ip = true; S.cfg.settings.static_hosts = ""; S.cfg.settings.bootstrap_dns = []; render(); });
  const dns = page.locator('textarea[placeholder^="https://1.1.1.1"]'), hosts = page.locator('textarea[placeholder*="nas.home"]'), boot = page.locator("textarea.ta-1");
  const apply = page.locator('button.primary:visible', { hasText: /^Применить/ }).first();
  await dns.focus(); await page.keyboard.press("Control+End"); await page.keyboard.type("\n9.9.9.9");
  await press(page, apply, touch); await done(page);
  check(router.applied === 1, who + "«Применить» after the DNS field: requests " + router.applied);
  check(router.sent && router.sent.settings.dns_servers.join() === "https://1.1.1.1/dns-query,9.9.9.9", who + "sent without the edit");
  await page.evaluate(() => { S.notice = null; render(); });

  // the next field takes the press and what is typed next
  await boot.focus(); await page.keyboard.type("77.88.8.8");
  await press(page, hosts, touch); await page.keyboard.type("192.168.0.20 nas.home");
  check(await page.evaluate(() => S.cfg.settings.static_hosts) === "192.168.0.20 nas.home", who + "typed into the next field and lost: " + await page.evaluate(() => S.cfg.settings.static_hosts + " | " + document.activeElement.tagName));
  await press(page, page.locator("#content h2").first(), touch);

  // the page is still drawn anew for what was edited: «Укажите DNS-сервер ниже»
  await dns.fill(""); await press(page, page.locator("#content h2").first(), touch);
  check(await page.getByText("Укажите DNS-сервер ниже").count() === 1, who + "the page is not redrawn after the field");

  // the list of a select stays open (a phone's own picker belongs to its element)
  await dns.fill("8.8.8.8");
  const mode = page.locator('[data-focus-key="set:dns_strategy"]');
  await mode.evaluate((el) => { window.sel = el; });
  await press(page, mode, touch);
  if (touch) check(await page.evaluate(() => sel.isConnected && document.activeElement === sel), who + "the select pressed was replaced under its picker");
  else { check(await page.locator(".dd-pop").count() === 1, who + "the select did not open"); await page.keyboard.press("Escape"); }
  await press(page, page.locator("#content h2").first(), touch);
  check(await page.getByText("Укажите DNS-сервер ниже").count() === 0, who + "the page is not redrawn once the select is left");

  // a help opened by the press stays open, and another tab opens
  await dns.fill("9.9.9.9"); await press(page, page.locator(".card-title button").first(), touch);
  check(await page.evaluate(() => !!helpOpen && helpOpen.isConnected && !helpOpen.hidden), who + "the help pressed did not stay");
  await page.evaluate(() => closeHelp());
  await dns.fill("8.8.4.4"); await press(page, page.locator('[data-focus-key="settab:system"]'), touch);
  check(await page.evaluate(() => S.setTab) === "system", who + "the tab «Система» did not open");
  await page.evaluate(() => { S.setTab = "routing"; render(); });

  // a custom latency address, left as it is
  await page.evaluate(() => { S.cfg.settings.latency_test_url = "https://a.example/204"; S.cfg.settings.disable_quic = false; render(); });
  await page.locator('[data-focus-key="latency-url-own"]').focus();
  await press(page, page.locator("label.checks", { hasText: "Отключить QUIC" }), touch);
  check(await page.evaluate(() => S.cfg.settings.disable_quic) === true, who + "the switch after the latency address does not turn");
  // «Свой адрес…» left empty goes back to the address in use
  await page.evaluate(() => { S.cfg.settings.latency_test_url = "https://cp.cloudflare.com/generate_204"; render(); });
  await page.locator('[data-focus-key="latency-url"]').evaluate((el) => { el.value = "*"; el.dispatchEvent(new Event("change", { bubbles: true })); });
  await press(page, page.locator("#content h2").first(), touch);
  check(await page.locator('[data-focus-key="latency-url"]').inputValue() === "https://cp.cloudflare.com/generate_204", who + "an empty address of one's own hides the one in use");
  await ctx.close();
};

// The same on the keyboard: Tab from an edited field comes to the next control
T.tab = async (ctx) => {
  const { page } = await open(ctx, "#settings");
  await page.evaluate(() => { S.dnsMore = true; S.cfg.settings.dns_mode = "singbox"; S.cfg.settings.latency_test_url = "https://a.example/204"; render(); });
  const at = () => page.evaluate(() => { const a = document.activeElement; return a.dataset.focusKey || a.placeholder || a.tagName; });
  for (const [name, el] of [["DNS", page.locator('textarea[placeholder^="https://1.1.1.1"]')], ["latency address", page.locator('[data-focus-key="latency-url-own"]')]]) {
    await el.focus(); await page.keyboard.press("Tab"); await settle(page); const next = await at();
    await el.focus(); await page.keyboard.press("Control+End"); await page.keyboard.type("1"); await page.keyboard.press("Tab"); await settle(page);
    check(await at() === next, "tab: from the " + name + " edited to " + await at() + ", not to " + next);
  }
};

// Settings → DNS → «Дополнительно»: open by itself for the one value set in it, and that value is taken out: what is
// pressed or tabbed to next is still there
T.fold = async (_, browser) => {
  for (const touch of [false, true]) {
    const ctx = await browser.newContext(touch ? { viewport: { width: 390, height: 800 }, hasTouch: true, isMobile: true } : { viewport: { width: 1280, height: 900 } });
    const { page } = await open(ctx, "#settings");
    const who = "fold, " + (touch ? "tap" : "click") + ": ", at = () => page.evaluate(() => { const a = document.activeElement; return a.dataset.focusKey || a.placeholder || a.tagName; });
    const fold = page.locator("#content details.more"), dns = page.locator('textarea[placeholder^="https://1.1.1.1"]'), hosts = page.locator('textarea[placeholder*="nas.home"]'), boot = page.locator("textarea.ta-1");
    const only = (set) => page.evaluate((x) => { S.dnsMore = undefined; Object.assign(S.cfg.settings, { dns_mode: "unifi", dns_servers: [], bootstrap_dns: [], static_hosts: "", dns_strategy: "prefer_ipv4", dns_detour_section: "" }, x); render(); }, set);
    const open_ = () => fold.evaluate((d) => d.open);
    await only({}); check(!await open_(), who + "open with nothing set in it");
    for (const [what, set, el] of [["DNS server", { dns_servers: ["9.9.9.9"] }, dns], ["bootstrap", { bootstrap_dns: ["77.88.8.8"] }, boot]]) {
      await only(set); check(await open_(), who + "closed over the " + what + " set in it");
      await el.fill(""); await press(page, hosts, touch); await page.keyboard.type("192.168.0.20 nas.home");
      check(await page.evaluate(() => S.cfg.settings.static_hosts) === "192.168.0.20 nas.home", who + "the " + what + " cleared: typed into the next field and lost, the focus is on " + await at());
      if (what === "DNS server") await shot(page, "fold-" + (touch ? "390" : "1280"));
      if (touch) continue;
      for (const key of ["Tab", "Shift+Tab"]) {
        await only(set); await el.focus(); await page.keyboard.press(key); await settle(page); const next = await at();
        await only(set); await el.fill(""); await page.keyboard.press(key); await settle(page);
        check(await at() === next, who + key + " from the " + what + " cleared to " + await at() + ", not to " + next);
      }
    }
    // a list set back to what it was, the same
    await only({ dns_strategy: "ipv4_only" });
    await page.locator('[data-focus-key="set:dns_strategy"]').focus(); await page.locator('[data-focus-key="set:dns_strategy"]').selectOption("prefer_ipv4"); await settle(page);
    check(await open_() && await at() === "set:dns_strategy", who + "a choice taken back folds it, the focus is on " + await at());
    // the reader's own press still closes it
    await press(page, fold.locator("summary"), touch); await page.evaluate(() => render());
    check(!await open_(), who + "closed by the reader and open again");
    await ctx.close();
  }
};

// A way back that belongs to the draft goes with it: used after «Применить» it broke every page
T.undo = async (ctx) => {
  const toasts = (page) => page.locator("#toasts button", { hasText: /Вернуть|Отменить/ });
  const pages = async (page, what) => {
    if (await toasts(page).count()) { await toasts(page).first().click(); await settle(page); }
    for (const p of ["overview", "servers", "sections"]) {
      const ok = await page.evaluate(async (x) => { try { await go(x); render(); return S.page === x && !!document.querySelector("#content .card"); } catch (e) { return e.message; } }, p);
      check(ok === true, "undo, " + what + ": " + p + ": " + ok);
    }
  };
  for (const [what, act] of [
    ["«Сбросить все»", () => { S.cfg.sections[0].enabled = false; render(); discard(); S.cfg.sections.pop(); render(); }],
    ["a file opened", () => { const c = JSON.parse(S.saved); c.sections.length = 1; openConfig(c, "Открыто."); showChanges(false); }],
    ["a server deleted", () => { S.cfg.servers.push({ type: "link", name: "Лишний", link: "trojan://p@h.example:443" }); render(); go("servers"); editSharedServer(S.cfg.servers[S.cfg.servers.length - 1], render); }],
  ]) {
    const { page } = await open(ctx, "#sections");
    await page.evaluate(act);
    if (what === "a server deleted") { await page.locator(".drawer footer .btn.danger").click(); await until(page, () => document.querySelector("#toasts button")); }
    check(await toasts(page).count() === 1, "undo, " + what + ": no way back at all");
    if (what === "a server deleted") await page.evaluate(() => { S.cfg.sections[0].enabled = false; render(); });
    await page.evaluate(() => saveAndApply(true)); await done(page);
    await until(page, () => ![...document.querySelectorAll("#toasts button")].some((b) => /Вернуть|Отменить/.test(b.textContent)));
    check(await toasts(page).count() === 0, "undo, " + what + ": the toast is up after «Применить»");
    await pages(page, what);
    await page.close();
  }
  // refused: another tab has saved fewer sections. The draft is still there, and so is its toast
  const { page, router } = await open(ctx, "#sections", (p, r) => { r.apply = (x) => { r.cfg.sections.length = 1; r.rev++; return json(x, { error: "изменена" }, 409); }; });
  await page.evaluate(() => { S.cfg.sections[0].enabled = false; render(); discard(); S.cfg.sections.pop(); render(); });
  await page.evaluate(() => saveAndApply(true)); await done(page);
  check(router.applied === 1, "undo: not applied");
  await pages(page, "«Применить» refused");
};

// «Открыть сервер» in the message about a subscription outlives an apply: it opens the server that is there now
T.server = async (ctx) => {
  const { page } = await open(ctx, "#servers", async (p, r) => {
    r.status = (st) => { st.subscriptions = {}; };
    await on(p, "**/api/subscriptions/refresh", (x) => json(x, { warnings: ["подписка «Мой» не скачалась: сервер ответил 404"], changed: false }));
    await on(p, "**/api/subscriptions/preview", (x) => json(x, { names: ["NL"], nodes: 1, links: 1, formats: {}, warnings: [] }));
  });
  await page.evaluate(async () => { S.cfg.servers.push({ type: "subscription", name: "Мой", url: "https://old.example/s" }); await saveAndApply(true); });
  await done(page);
  await page.evaluate(() => { S.notice = null; render(); });
  await page.locator("button.sub-load").last().click();
  const go = page.locator("#toasts button", { hasText: "Открыть сервер" }); await go.waitFor();
  await page.evaluate(async () => { S.cfg.settings.disable_quic = !S.cfg.settings.disable_quic; await saveAndApply(true); }); await done(page);
  check(await go.count() === 1, "server: an error went away by itself");
  if (await go.count()) await go.click();
  else await page.evaluate(() => editSharedServer(sharedServer("Мой"), render));
  const card = page.locator(".drawer").last();
  await card.locator('[data-field="url"]').evaluate((el) => { const i = el.matches("input") ? el : el.querySelector("input"); i.value = "https://new.example/s"; i.dispatchEvent(new Event("input", { bubbles: true })); });
  await card.locator("footer .btn.primary").click(); await until(page, () => !topDrawer());  // the router is asked about the address first
  check(await page.evaluate(() => S.cfg.servers.find((c) => c.name === "Мой").url) === "https://new.example/s", "server: an address mended from the message is lost");
};

// DNS that does not answer is counted in the headline, on «Обзор» and on the other pages
T.dns = async (ctx) => {
  for (const [lang, all] of [["ru", /Работает · (\d+)/], ["en", /Running · (\d+)/]]) {
    let mode = null;
    const { page } = await open(ctx, "#overview", async (p, r) => {
      r.status = (st) => { delete st.dns_failing; delete st.dns_suspended; if (mode) st[mode] = true; };
      await on(p, "**/api/connlog**", (x) => json(x, { closed: [], errors: [], cleared_at: null }));
    }, lang);
    const load = async () => { await page.evaluate(async () => { await load(); render(); refreshTop(); }); await settle(page); };
    const count = async (el) => +((flat(await el.innerText()).match(all) || [])[1] || 0);
    const card = page.locator(".card.svc .svc-state");
    await load(); const quiet = await count(card);
    for (const m of ["dns_failing", "dns_suspended"]) {
      mode = m; await load();
      check(await count(card) === quiet + 1, lang + " " + m + ": the card says " + flat(await card.innerText()));
      check(await card.locator(".dot.warn").count() === 1, lang + " " + m + ": a green dot over DNS that does not answer");
      if (m === "dns_failing") await shot(page, "dns-" + lang);
      await visit(page, "sections"); await reads(page, "#top-actions", all);
      check(await count(page.locator("#top-actions")) === quiet + 1, lang + " " + m + ": the header says " + flat(await page.locator("#top-actions").innerText()));
      await visit(page, "overview");
      mode = null; await load();
    }
    await page.close();
  }
};

// «Загрузить из файла…»: a file of sections alone opens, one that is no configuration says so, a damaged one says where
T.file = async (ctx) => {
  const ad = { name: "Из файла", action: "block", lists: ["ads"] };
  const choose = async (page, cfg) => {
    const chooser = page.waitForEvent("filechooser"); await page.locator("[data-focus-key=setup-import]").click();
    await (await chooser).setFiles({ name: "мой.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(cfg)) });
    await page.locator("#toasts > *").first().waitFor().catch(() => {});  // a file that breaks the pages says nothing
    return flat((await page.locator("#toasts > *").allInnerTexts()).join(" "));
  };
  const walk = (page) => page.evaluate(async () => { try { showChanges(false); for (const p of ["overview", "sections", "entries", "servers", "settings"]) { await go(p); render(); } return { names: S.cfg.sections.map((s) => s.name), entries: S.cfg.entries, saved: JSON.parse(S.saved).entries, secs: S.cfg.sections, version: S.cfg.version }; } catch (e) { return { error: e.message }; } });
  const load = async (what, make, opens) => {
    const { page } = await open(ctx, "#settings");
    const cfg = await page.evaluate(() => JSON.parse(S.saved));
    const said = await choose(page, make(cfg));
    check(opens ? /открыта как черновик/.test(said) : /Это не конфигурация unikop/.test(said), "file, " + what + ": says «" + said + "»");
    const r = await walk(page);
    check(!r.error, "file, " + what + ": the pages are dead: " + r.error);
    if (!r.error) check(opens === r.names.includes("Из файла"), "file, " + what + ": the draft holds " + r.names);
    await page.close();
    return r;
  };
  const r = await load("sections alone", () => ({ sections: [ad, Object.assign({}, ad, { name: "Чужая", entries: ["dacha"] })] }), true);
  check(JSON.stringify(r.entries) === JSON.stringify(r.saved), "file: the entries are not the router's: " + JSON.stringify(r.entries));
  check(r.secs && !r.secs[1].entries.length && r.secs[1].enabled === false, "file: a section for an entry the router has not: " + JSON.stringify(r.secs && r.secs[1]));
  await load("whole", (c) => Object.assign(c, { sections: c.sections.concat(ad) }), true);
  // written by hand: the router takes a section without an action for «через сервер», and a file without a version for
  // its first one, where «Блокировать» would come out as «Напрямую»
  const own = await load("no action", () => ({ sections: [{ name: "Из файла", destinations: "a.example" }, Object.assign({}, ad, { name: "Реклама2" })] }), true);
  check(own.secs && own.secs[0].action === "connection" && own.secs[1].action === "block" && own.version === 3, "file: by hand: " + JSON.stringify([own.version, own.secs]));
  for (const old of [{ version: 1, sections: [{ name: "Из файла", outbound: "nl" }] }, { sections: [{ name: "Из файла", outbound: "block" }] }]) {
    const { page } = await open(ctx, "#settings");
    const said = await choose(page, old), after = await walk(page);
    check(/слишком старого формата/.test(said) && !after.error && !after.names.includes("Из файла"), "file: version 1: " + said + " " + (after.error || after.names));
    await page.close();
  }
  await load("a null section", (c) => Object.assign(c, { sections: [null, ad] }), false);
  await load("a word for a section", (c) => Object.assign(c, { sections: ["ads"] }), false);

  // it is a configuration, and a part of it is not one: the part is named, nothing is opened
  for (const [lang, says] of [["ru", (w) => "Файл конфигурации повреждён: " + w + "."], ["en", (w) => "The configuration file is damaged: " + w + "."]]) {
    const { page } = await open(ctx, "#settings", null, lang), ru = lang === "ru";
    const cfg = await page.evaluate(() => JSON.parse(S.saved));
    const sec = ru ? "секция «Из файла»" : "the section \"Из файла\"", servers = ru ? "серверы" : "servers";
    for (const [what, more, where] of [
      ["a null server", { servers: [null] }, servers],
      ["servers that are no list", { servers: {} }, servers],
      ["a null entry", { entries: [null] }, ru ? "точки входа" : "entry points"],
      ["a word for a DNS list", { settings: Object.assign({}, cfg.settings, { dns_servers: "1.1.1.1" }) }, ru ? "настройки" : "settings"],
      ["a null connection", { sections: [ad, Object.assign({}, ad, { action: "connection", connections: [null] })] }, sec],
      ["a word for the lists", { sections: [Object.assign({}, ad, { lists: "ads" })] }, sec],
      ["a null rule set", { sections: [Object.assign({}, ad, { rule_sets: [null] })] }, sec],
      ["an action there is not", { sections: [{ name: "Из файла", action: "vpn" }] }, sec],
      ["a section without a name", { sections: [{ action: "block", devices: "192.168.0.2" }] }, ru ? "секция «№1»" : "the section \"№1\""],
    ]) {
      const said = await choose(page, Object.assign({}, cfg, { sections: cfg.sections.concat(ad) }, more));
      check(said.includes(says(where)), "file, " + lang + ", " + what + ": says «" + said + "», not «" + says(where) + "»");
      const r = await walk(page);
      check(!r.error && !r.names.includes("Из файла"), "file, " + lang + ", " + what + ": opened: " + (r.error || r.names));
      if (r.error || !said) break;  // the rest would fail over the same dead page
      if (what === "a null connection") await shot(page, "file-" + lang);
      await page.evaluate(() => { document.getElementById("toasts").replaceChildren(); go("settings"); }); await until(page, () => !go.settling);
    }
    await page.close();
  }
};

// A computer or a phone with a wrong clock reads the same page as one with the right one
T.clock = async (_, browser) => {
  const seen = {};
  for (const off of [0, 3600, -3600, 86400 * 3]) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } }), now = Math.floor(Date.now() / 1000);
    await ctx.addInitScript((o) => { const D = Date, real = D.now.bind(D); globalThis.Date = class extends D { constructor(...a) { if (a.length) super(...a); else super(real() + o * 1000); } static now() { return real() + o * 1000; } }; }, off);
    const { page } = await open(ctx, "#overview", async (p, r) => {
      r.status = (st) => { st.applied_at = now - 240; st.since = now - 7230; st.tunnels_known = true; st.entries.forEach((e) => { e.iface = "wgclt1"; e.handshake = now - 40; }); };
      await on(p, "**/api/connlog**", (x) => json(x, { cleared_at: null,
        closed: [{ id: "c1", host: "closed.example", port: 443, source: "192.168.0.31", chain: ["direct"], start: now - 400, end: now - 300, up: 1, down: 2, network: "tcp" }],
        errors: [["now.example", 120], ["old.example", 3000]].map(([host, ago]) => ({ ts: now - ago, host, port: 443, source: "192.168.0.20", outbound: "direct", level: "error", text: "i/o timeout" })) }));
    });
    await until(page, () => !go.settling && S.connlog && S.runtime);
    const o = seen[off] = {};
    const text = async () => flat(await page.locator("#content").innerText());
    o.applied = ((await text()).match(/применено [^.·]*?(назад|только что)/) || [])[0];
    o.tunnel = await page.evaluate(() => S.status.entries.map((e) => tunnelOf(e.id).state).join());
    o.handshake = ((await text()).match(/рукопожатие (только что|\d+ \S+ назад)/) || [])[0];
    o.failures = await page.evaluate(() => recentErrors().map((c) => c.host).join());
    await page.evaluate(() => { S.connState = "closed"; }); await visit(page, "monitor/conns");
    o.closed = await page.evaluate(() => connFiltered(connEntries(), false).filter((c) => c.state === "closed").map((c) => c.host + " " + Math.round(c.dur)).join());
    o.live = await page.evaluate(() => connEntries().filter((c) => c.state === "open").map((c) => Math.round(c.dur / 60)).join());
    o.stamp = /^\d\d:\d\d:\d\d$/.test(await page.evaluate((t) => fmtStamp(t), now)) || new Date(now * 1000).getHours() * 3600 + new Date(now * 1000).getMinutes() * 60 < 5;
    await visit(page, "settings/system"); await reads(page, "#content", /работает \d+ ч \d+ мин/);
    o.runs = ((await text()).match(/работает (\d+ ч \d+ мин)/) || [])[1];
    // what this browser counts by itself stays on its own clock
    o.undo = await page.evaluate(() => { rememberApply("before"); return !!recentApply(); });
    o.left = await page.evaluate(() => { const a = { state: "checking", left: 60 }; acSet(a); return acLeft(S.status.apply_check); });
    await ctx.close();
  }
  const right = seen[0];
  check(right.tunnel.startsWith("up") && right.failures === "now.example" && right.closed === "closed.example 100" && right.runs === "2 ч 0 мин" && right.undo && right.left >= 59 && right.stamp, "clock: with the right one: " + JSON.stringify(right));
  for (const off of [3600, -3600, 86400 * 3]) for (const k of Object.keys(right)) check(k === "left" ? Math.abs(seen[off][k] - right[k]) <= 1 : seen[off][k] === right[k], "clock " + (off > 0 ? "+" : "") + off / 3600 + " h, " + k + ": «" + seen[off][k] + "», not «" + right[k] + "»");
};

// «Применить» after the UniFi session has ended: the session is named, not the configuration
T.session = async (ctx) => {
  for (const [lang, title, bad] of [["ru", /войти в UniFi/, /не прошла проверку/], ["en", /sign in to UniFi/i, /failed validation/]]) for (const code of [401, 403]) {
    const { page, router } = await open(ctx, "#sections", (p, r) => { r.apply = (x) => x.fulfill({ status: code, contentType: "text/html", body: "<html>login</html>" }); }, lang);
    await page.evaluate(() => { S.cfg.sections[0].enabled = S.cfg.sections[0].enabled === false; render(); });
    const asked = router.asked;
    await page.evaluate(() => saveAndApply(true)); await done(page);
    const text = flat(await page.locator("#content .banner.err").first().innerText());
    check(title.test(text) && !bad.test(text), lang + " " + code + ": «" + text + "»");
    check(await page.evaluate(() => changes().length) === 1, lang + " " + code + ": the draft is gone");
    check(router.asked === asked, lang + " " + code + ": the state is asked for without a session");
    if (code === 401) await shot(page, "session-" + lang);
    await page.close();
  }
  // a refusal of the router's own is its words
  const { page } = await open(ctx, "#sections", (p, r) => { r.apply = (x) => json(x, { error: "нужны права администратора UniFi" }, 403); });
  await page.evaluate(() => { S.cfg.sections[0].enabled = false; render(); }); await page.evaluate(() => saveAndApply(true)); await done(page);
  const text = flat(await page.locator("#content .banner.err").first().innerText());
  check(/нужны права администратора/.test(text) && !/войти в UniFi/.test(text), "403 of the router: «" + text + "»");
};

// A phone: a long name of the server in use does not widen the page
T.width = async (_, browser) => {
  const long = "🇳🇱 Нидерланды, Амстердам | VLESS REALITY 10Гбит";
  for (const lang of ["ru", "en"]) for (const width of [390, 1280]) {
    const ctx = await browser.newContext({ viewport: { width, height: 844 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 });
    const { page } = await open(ctx, "#overview", (p) => on(p, "**/api/runtime", async (r) => {
      const t = JSON.stringify(await (await r.fetch()).json()).split("Заблокированное/NL").join("Заблокированное/" + long);
      await r.fulfill({ body: t, contentType: "application/json" });
    }), lang);
    const chip = page.locator(".flow-to .chip", { hasText: "Амстердам" }).first();
    await chip.waitFor().catch(() => {});
    check(await chip.count() === 1, "width: the name is not in the flow");
    const r = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
    check(r[0] <= r[1], "width " + lang + " " + width + ": the page is " + r[0] + " wide");
    await chip.scrollIntoViewIfNeeded(); await shot(page, "width-" + lang + "-" + width);
    await ctx.close();
  }
};

// «Что не работает» on a phone: a site that fails directly has four buttons, and the page is as wide as the screen;
// an error that came nine times is not called «разово»
T.failures = async (_, browser) => {
  for (const [lang, once, again] of [["ru", "разово", "повторяется"], ["en", "once", "repeats"]]) for (const width of [360, 390, 1280]) {
    const ctx = await browser.newContext({ viewport: { width, height: 844 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 }), now = Math.floor(Date.now() / 1000), where = "failures, " + lang + " " + width + ": ";
    const err = (host, port, more) => Object.assign({ ts: now - 5, first: now - 300, level: "error", host, port, outbound: "direct", source: "192.168.0.20", maybe: [], rule: "", repeat: 1,
      text: "connection: open connection to " + host + ":" + port + " using outbound/direct[direct]: dial tcp " + host + ":" + port + ": i/o timeout" }, more);
    let errors = [err("blocked.example", "443", { repeat: 4 })];
    const { page } = await open(ctx, "#monitor/conns", (p) => on(p, "**/api/connlog**", (x) => json(x, { closed: [], errors, peers: [], cleared_at: null })), lang);
    await until(page, () => !go.settling && S.connlog);
    if (width < 1000) await page.locator('[data-focus-key="fail-open"]').click();
    const row = page.locator("#fail-summary .problem").first(), buttons = row.locator(".toolbar .btn"); await row.waitFor();
    check(await buttons.count() === 4, where + "buttons: " + await buttons.allInnerTexts());
    const wide = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
    check(wide[0] <= wide[1], where + "the page is " + wide[0] + " wide");
    for (const b of await buttons.all()) { const x = await b.boundingBox(); check(x.x >= 0 && x.x + x.width <= width, where + "«" + await b.innerText() + "» is cut off: " + Math.round(x.x) + "+" + Math.round(x.width)); }
    await row.scrollIntoViewIfNeeded(); await shot(page, "failures-" + lang + "-" + width);

    errors = [["77.77.1.2", "51413", { lone: true, repeat: 9 }], ["5.45.3.4", "6881", { lone: true }], ["one.example", "443", { outbound: "Заблокированное/NL", repeat: 2 }]].map((x) => err(...x));
    await page.evaluate(async () => { S.connState = "error"; await loadConnlog(); render(); });
    const word = async (host) => { const c = page.locator("tr.err-row", { hasText: host }).locator(".st"); return [flat(await c.locator(".st-sev").innerText()), await c.getAttribute("title"), await c.evaluate((e) => e.classList.contains("sev-low"))]; };
    const [one, title] = await word("5.45.3.4");
    check(one === once, where + "an error of one time is «" + one + "»");
    for (const host of ["77.77.1.2", "one.example"]) {
      const w = await word(host);
      check(w[0] === again && w[1] !== title && w[2], where + host + ", an error of several times: " + w);
    }
    await page.locator("tr.err-row", { hasText: "77.77.1.2" }).scrollIntoViewIfNeeded(); await shot(page, "again-" + lang + "-" + width);
    await ctx.close();
  }
};

// A WireGuard server two sections share is one for the core, under the first section's name: the second one's card,
// list and check say its own name whole
T.shared = async (_, browser) => {
  for (const lang of ["ru", "en"]) for (const width of [390, 1280]) {
    const ctx = await browser.newContext({ viewport: { width, height: 900 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 }), where = "shared, " + lang + " " + width + ": ";
    const { page } = await open(ctx, "#overview", async (p, r) => {
      r.cfg = (await (await p.request.get(URL + "api/state")).json()).config;
      const by = (name, servers) => ({ name, enabled: true, action: "connection", lists: ["youtube"], connections: servers.map((x) => ({ type: "server", name: x })), urltest: { enabled: false }, fallback: { enabled: false, groups: [] } });
      r.cfg.servers = [{ type: "wireguard", name: "Дом", conf: "[Interface]" }, { type: "link", name: "NL", link: "trojan://p@h.example:443" }];
      r.cfg.sections = [by("Работа", ["Дом"]), by("Кино", ["Дом", "NL"])];
      await on(p, "**/api/runtime", async (x) => { const j = await (await x.fetch()).json(); j.groups = [{ tag: "s:Кино", type: "selector", section: "Кино", now: "Работа/Дом",
        members: [{ tag: "Работа/Дом", delay: 40, type: "WireGuard", format: "" }, { tag: "Кино/NL", delay: 60, type: "Trojan", format: "" }] }]; j.connections = []; return json(x, j); });
    }, lang);
    await page.locator(".grp-pick select").waitFor();
    const options = async (el) => (await el.locator("option").allTextContents()).map((x) => x.split(" · ")[0]).join();
    check(await options(page.locator(".grp-pick select")) === "Дом,NL", where + "the choice: " + await options(page.locator(".grp-pick select")));
    await page.locator('[data-focus-key="grp-open:s:Кино"]').click();
    const tiles = (await page.locator(".srv-grid .srv-name").allInnerTexts()).map((x) => flat(x).replace(/\s*(сейчас|current)$/, "")).join();
    check(tiles === "Дом,NL", where + "the tiles: " + tiles);
    await page.locator(".grp").scrollIntoViewIfNeeded(); await shot(page, "shared-" + lang + "-" + width);
    await page.evaluate(() => editSection(S.cfg.sections[1], undefined, undefined, "route"));
    const now = page.locator(".drawer select").filter({ has: page.locator('option[value="Работа/Дом"]') });
    check(await options(now) === "Дом,NL", where + "«Сейчас работает»: " + await options(now));
    // and what else a member may be is called as before
    const names = await page.evaluate(() => ["direct", "ut:Кино", "Кино/NL", ""].map((x) => memberLabel({ section: "Кино" }, x)).join("|"));
    check(names === (lang === "ru" ? "Напрямую|Самый быстрый|NL|" : "Direct|Fastest|NL|"), where + "the others: " + names);
    await ctx.close();
  }
};

// English: a hint names the button as the button is called
T.words = async (ctx) => {
  const { page } = await open(ctx, "#servers", null, "en");
  await page.evaluate(() => editSharedServer(null, render, "subscription"));
  const card = page.locator(".drawer").last();
  const button = flat(await card.locator(".check-row .btn").first().innerText());
  const hint = (flat(await card.innerText()).match(/Press "?(\w+)"?: the router downloads/) || [])[1];
  check(hint === button, "en: the hint says «" + hint + "», the button «" + button + "»");
  const more = card.locator("details.more"); if (await more.count()) await more.first().evaluate((d) => { d.open = true; });
  const id = await card.locator('[data-focus-key="sub-hwid"]').getAttribute("placeholder"), make = flat(await card.locator('[data-focus-key="sub-hwid-new"]').textContent());
  check(id.includes('"' + make + '"'), "en: «" + id + "» beside the button «" + make + "»");
  await shot(page, "words-en");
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
