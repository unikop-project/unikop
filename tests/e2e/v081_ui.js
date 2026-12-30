// 0.8.5: the panel on a narrow phone and on the keyboard: long names, the box of «Вид», the switch of «Трафик»,
// where the focus goes, the words about a section while it is typed. Nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_ui.js http://127.0.0.1:8800/ [scenario]
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const only = process.argv[3];
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const json = (r, body, status = 200) => r.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
// an answer may come after its page is gone
const on = (page, pattern, fn) => page.route(pattern, async (r) => { try { await fn(r); } catch (e) { if (!/closed|disposed|handled/i.test(e.message)) fails.push(pattern + ": " + e.message); } });
const shot = (page, name) => (process.env.SHOTS ? page.screenshot({ path: path.join(process.env.SHOTS, name + ".png") }) : null);

// width: a phone below 700 px. change(name, answer) may alter what the router says; embed: inside UniFi.
async function open(browser, hash, { width = 1280, lang = "ru", embed = false, change = null, setup = null } = {}) {
  const phone = width < 700;
  const ctx = await browser.newContext({ viewport: { width, height: phone ? 844 : 900 }, hasTouch: phone, isMobile: phone });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push(hash + ": script error: " + e.message));
  page.on("dialog", (d) => d.accept().catch(() => {}));
  page.setDefaultTimeout(15000);
  page.asked = [];
  for (const name of ["state", "status", "runtime", "connlog", "history", "clients"]) await on(page, "**/api/" + name + "*", async (r) => {
    page.asked.push(name);
    const res = await r.fetch(), body = await res.json();
    if (name === "state") body.config.settings.language = lang;
    return json(r, (change && change(name, body)) || body, res.status());
  });
  if (setup) await setup(page);
  await page.goto(URL + (embed ? "?embed=1" : "") + hash);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page && document.querySelector("#content .card"));
  // the demo serves the page of a Russian panel: the words come after it
  if (lang !== "ru") await page.evaluate(async (l) => { await useLang(l); render(); }, lang);
  return page;
}
const done = (page) => page.context().close();
const flat = (t) => t.replace(/\s+/g, " ").trim();
// Until it is so, or time is up: the check after it says what is wrong.
const until = (page, fn, arg) => page.waitForFunction(fn, arg, { timeout: 6000 }).catch(() => {});
// What the panel put off to the next turns (the focus it gives back) is done
const settle = (page) => page.evaluate(() => new Promise((r) => setTimeout(() => setTimeout(() => setTimeout(r)))));
const focus = (page) => page.evaluate(() => { const a = document.activeElement; return a === document.body ? "body" : a.dataset.focusKey || a.id.replace(/(drawer-title)-\d+/, "$1") || a.tagName.toLowerCase() + ":" + a.textContent.trim().slice(0, 40); });

// How far the page and its tables run past their right edge, and the words of the tables cut in two
const widths = (page) => page.evaluate(() => {
  const cut = [], over = [];
  const right = (el) => { const x = document.createRange(); x.selectNodeContents(el); return x.getBoundingClientRect().right; };
  document.querySelectorAll("#content .grp-now").forEach((e) => { const next = e.closest(".grp-row").querySelector(".grp-delay"), a = e.getBoundingClientRect(), b = next.getBoundingClientRect(); if (a.top < b.bottom && b.top < a.bottom && right(e) > b.left) over.push("the server under its delay"); });
  document.querySelectorAll("#content .table-wrap").forEach((e) => { if (e.getClientRects().length && e.scrollWidth - e.clientWidth > 1) over.push((e.querySelector("th") || e).textContent.trim() + " +" + (e.scrollWidth - e.clientWidth)); });
  const w = document.createTreeWalker(document.getElementById("content"), NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) {
    if (!n.parentElement.closest("td")) continue;
    for (const m of n.nodeValue.matchAll(/[\p{L}\d]{2,15}/gu)) {
      const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
      if (new Set([...r.getClientRects()].filter((x) => x.width > 1).map((x) => Math.round(x.top))).size > 1) cut.push(m[0]);
    }
  }
  return { page: Math.max(innerWidth, document.documentElement.scrollWidth) - screen.width, over: over.join(", "), cut: [...new Set(cut)].join(",") };
});

const T = {};

// A name without a space (a device's host name, a server of a subscription) breaks inside its column: the numbers
// beside it and the page stay on the phone. Ordinary names are never cut in the middle of a word.
T.names = async (browser) => {
  const swap = (body, was, now) => JSON.parse(JSON.stringify(body).replace(new RegExp('(["/:])' + was + '(?=["/])', "g"), "$1" + now));
  const device = (name) => (page) => on(page, "**/stat/sta", async (r) => { const b = await (await r.fetch()).json(); b.data[0].name = name; return json(r, b); });
  const cases = [
    ["a device", "Xiaomi_Mi_Robot_Vacuum_Mop", { setup: device("Xiaomi_Mi_Robot_Vacuum_Mop") }, ["monitor"]],
    ["a device", "android-3f2a1b9c4d5e6f70", { setup: device("android-3f2a1b9c4d5e6f70") }, ["monitor"]],
    ["a server", "NL_Amsterdam_VLESS_Reality", { change: (n, b) => swap(b, "NL", "NL_Amsterdam_VLESS_Reality") }, ["overview", "sections", "servers"]],
    ["a server", "Netherlands_Amsterdam_VLESS_Reality_gRPC_Premium", { change: (n, b) => swap(b, "NL", "Netherlands_Amsterdam_VLESS_Reality_gRPC_Premium") }, ["overview"]],
    ["a section", "Заблокированное_и_YouTube_и_ещё_много_всего_сразу", { change: (n, b) => swap(b, "Заблокированное", "Заблокированное_и_YouTube_и_ещё_много_всего_сразу") }, ["overview", "monitor"]],
    ["a section", "Заблокированное_и_YouTube", { change: (n, b) => swap(b, "Заблокированное", "Заблокированное_и_YouTube") }, ["overview", "sections", "servers"]],
    ["an entry point", "Гостевая_сеть_и_телевизоры", { change: (n, b) => swap(b, "Основной", "Гостевая_сеть_и_телевизоры") }, ["overview", "entries"]],
    ["ordinary names", "", {}, ["overview", "sections", "servers", "entries", "monitor"]],
  ];
  for (const [what, name, opts, pages] of cases) for (const width of [390, 768]) {
    const page = await open(browser, "#" + pages[0], { width, ...opts });
    for (const p of pages) {
      await page.evaluate((x) => { go(x); }, p);
      await until(page, ([x, n]) => !go.settling && render.page === x && (!n || document.getElementById("content").textContent.includes(n)), [p, name]);
      const w = await widths(page), where = what + " " + name + ", " + p + ", " + width + " px: ";
      check(await page.evaluate((n) => document.getElementById("content").textContent.includes(n), name), where + "the name is not on the page");
      check(w.page <= 0, where + "the page is wider than the screen by " + w.page);
      check(!w.over, where + "past the edge: " + w.over);
      if (!name) check(!w.cut, where + "cut in the middle: " + w.cut);
      await shot(page, "names-" + p + "-" + width + "-" + (name || "ordinary").slice(0, 8));
    }
    // a name drawn in pieces is masked as one
    if (what === "a device" && width === 390) {
      const row = await page.evaluate(() => { shotSet(true); return document.querySelector("table.devices .row-link").textContent; });
      check(/^Устройство \d+$/.test(row), "screenshot mode: the device reads " + row);
      const back = await page.evaluate(() => { shotSet(false); return document.querySelector("table.devices .row-link").textContent; });
      check(back === name, "after screenshot mode: " + back);
    }
    await done(page);
  }
};

// Phones of 360 and 375 px, ordinary data: every column of the tables is on the screen
T.narrow = async (browser) => {
  for (const lang of ["ru", "en"]) for (const width of [360, 375]) for (const embed of [false, true]) {
    const page = await open(browser, "#overview", { width, lang, embed });
    for (const p of ["overview", "servers", "monitor"]) {
      await page.evaluate((x) => { go(x); }, p);
      await until(page, (x) => !go.settling && render.page === x && document.querySelector("#content td"), p);
      const w = await widths(page), where = [lang, width + " px", embed ? "embedded" : "", p].filter(Boolean).join(", ") + ": ";
      check(w.page <= 0 && !w.over, where + "past the edge: page " + w.page + ", tables " + w.over);
      check(!w.cut, where + "cut in the middle: " + w.cut);
      await shot(page, "narrow-" + [lang, width, embed ? "embed" : "", p].filter(Boolean).join("-"));
    }
    await done(page);
  }
  // the heading for screen readers alone does not widen the page, even where a table has to scroll
  const page = await open(browser, "#overview", { width: 320 });
  check((await widths(page)).page <= 0, "320 px: the page is wider than the screen");
  await done(page);
};

// «Соединения» → «Вид»: the box is on the screen whole, and the page does not grow
T.view = async (browser) => {
  for (const lang of ["ru", "en"]) for (const width of [320, 360, 390, 1280]) {
    const page = await open(browser, "#monitor/conns", { width, lang });
    await page.evaluate(() => { S.connWindow = "15"; connFiltersOpen = true; paintMonitor(true); });
    await page.locator('[data-focus-key="cview"]').click();
    const box = page.locator(".view-pop-body"); await box.waitFor();
    const b = await box.boundingBox(), sel = await box.locator("select").boundingBox(), where = lang + ", " + width + " px: ";
    check(b.x >= 0 && b.x + b.width <= width && sel.x + sel.width <= width, where + "the box " + Math.round(b.x) + "-" + Math.round(b.x + b.width));
    check((await widths(page)).page <= 0, where + "the page is wider than the screen");
    await shot(page, "view-" + lang + "-" + width);
    await done(page);
  }
};

// «Устройства | Соединения 23 ош. · 15 мин»: inside the switch, clear of «Пауза», the count not torn apart
T.switch = async (browser) => {
  for (const lang of ["ru", "en"]) for (const width of [360, 375, 390, 412]) {
    const page = await open(browser, "#monitor", { width, lang });
    for (const n of [3, 23, 299]) {
      const m = await page.evaluate((k) => {
        clearInterval(monitorTimer);
        const tab = document.querySelector('[data-focus-key="mview:conns"]'), c = tab.querySelector(".count");
        fill(c, errCountText(k));
        const right = (el) => Math.round(el.getBoundingClientRect().right), words = document.createRange(); words.selectNodeContents(c);
        return { tab: right(tab), seg: right(tab.parentNode), pause: Math.round(document.querySelector(".mon-switch>.btn").getBoundingClientRect().left),
          rows: new Set([...words.getClientRects()].filter((r) => r.width > 1).map((r) => Math.round(r.top))).size };
      }, n);
      const where = lang + ", " + width + " px, " + n + " errors: ";
      check(m.tab <= m.seg && m.tab < m.pause, where + "the tab ends at " + m.tab + ", the switch at " + m.seg + ", «Пауза» begins at " + m.pause);
      check(m.rows === 1, where + "the count is on " + m.rows + " lines");
      await shot(page, "switch-" + lang + "-" + width + "-" + n);
    }
    await done(page);
  }
};

// Inside UniFi the heading is out of sight, and a page opened with the keyboard still puts the focus on it
T.embed = async (browser) => {
  // quiet: nothing is wrong, and below 900 px the header has no row of its own
  for (const [width, quiet] of [[1100, false], [860, false], [860, true], [390, false], [390, true]]) {
    const page = await open(browser, "#overview", { width, embed: true });
    if (quiet) await page.evaluate(() => { topState = () => ({ dot: "ok", label: "Работает", n: 0 }); });
    for (const p of ["monitor", "servers"]) {
      await page.locator('.nav [data-focus-key="nav:' + p + '"]').focus();
      await page.keyboard.press("Enter");
      await until(page, (x) => !go.settling && render.page === x, p); await settle(page);
      const at = await focus(page);
      check(at === "title", width + " px, " + p + (quiet ? ", quiet" : "") + ": the focus is on " + at);
      check(await page.evaluate(() => document.body.classList.contains("top-quiet")) === quiet, width + " px: the header is " + (quiet ? "not " : "") + "quiet");
      const box = await page.locator("#title").evaluate((el) => { const r = el.getBoundingClientRect(); return [r.width, r.height]; });
      check(box.every((x) => x <= 1), width + " px: the heading shows, " + box.join("x"));
      const gap = await page.evaluate(() => document.getElementById("content").getBoundingClientRect().top - document.querySelector(".side").getBoundingClientRect().bottom);
      if (quiet) check(gap < 2, width + " px, quiet: " + gap + " px between the menu and the page");
    }
    // nothing hidden is on the way of Tab: what comes next is what the eye sees next
    await page.keyboard.press("Tab");
    check(await page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(); return r.width > 1 && r.height > 1; }), width + " px: Tab goes to something unseen, " + await focus(page));
    await shot(page, "embed-" + width + (quiet ? "-quiet" : ""));
    await done(page);
  }
};

// The control just pressed is gone or drawn again: the focus stays on it, or goes to the page's heading, not to the
// start of the document
T.focus = async (browser) => {
  const ui = { enabled: false, active: false, installed: false };
  const page = await open(browser, "#sections", { setup: async (p) => {
    await on(p, "**/api/ui", async (r) => { await ui.wait; if (r.request().method() === "POST") ui.enabled = ui.active = r.request().postDataJSON().enable; return ui.fail && r.request().method() === "GET" ? json(r, { error: "нет ответа" }, 500) : json(r, ui); });
  } });
  const press = async (loc) => { await loc.focus(); await page.keyboard.press("Enter"); await settle(page); };
  const lands = async (what, ...ok) => { const at = await focus(page); check(ok.includes(at), what + ": the focus is on " + at); };
  const key = (k) => page.locator('[data-focus-key="' + k + '"]:visible').first();
  const card = () => page.locator(".drawer").last();
  const named = (box, name) => box.getByRole("button", { name, exact: true });
  await page.keyboard.press("Tab");

  await press(key("shot")); await lands("«Для скриншота»", "shot");
  await press(key("shot")); await lands("«Скриншот» off", "shot");
  // by its keys the mode is switched from anywhere: the focus stays there
  await key("sec:1").focus(); await page.keyboard.press("Alt+Shift+KeyS"); await settle(page); await lands("Alt+Shift+S", "sec:1");
  await page.keyboard.press("Alt+Shift+KeyS"); await settle(page);

  // a step of a section's card, folded and opened again
  await page.evaluate(() => editSection(S.cfg.sections[2], undefined, undefined, "cond")); await settle(page);
  await press(key("step:cond")); await lands("the open step, folded", "step:cond");
  check(await key("step:cond").getAttribute("aria-expanded") === "false", "the step did not fold");
  await press(key("step:cond")); await lands("the step, opened", "step:cond");
  // «Вернуть» in a toast over the card: the card keeps the focus
  await press(key("step:route"));
  await press(card().getByRole("button", { name: "Убрать из секции: NL", exact: true })); await lands("a server taken out of the section", "add-conn");
  await press(named(page.locator("#toasts"), "Вернуть")); await lands("the server back", "drawer-title");
  await page.keyboard.press("Escape"); await settle(page);

  // the last section: no other row takes its place
  const last = await page.evaluate(() => S.cfg.sections.length - 1);
  await press(key("sec:" + last)); await press(named(card(), "Удалить")); await lands("a section deleted", "title");
  await press(named(page.locator("#toasts"), "Вернуть")); await lands("the section back", "sec:" + last);

  await page.evaluate(() => { go("entries"); }); await until(page, () => !go.settling && render.page === "entries");
  const entry = await page.evaluate(() => "entry:" + S.cfg.entries[S.cfg.entries.length - 1].id);
  await press(key(entry)); await press(named(card(), "Удалить")); await lands("an entry point deleted", "title");
  await press(named(page.locator("#toasts"), "Вернуть")); await lands("the entry point back", "title", entry);

  // an error is closed: its button was the last thing there
  await page.evaluate(() => toast("ошибка", "err"));
  await press(named(page.locator("#toasts"), "Скрыть сообщение")); await lands("an error closed", "title");

  // «Правки из прошлого раза не применены»
  for (const name of ["Скрыть сообщение", "Восстановить", "Удалить черновик"]) {
    await page.evaluate(() => { S.notice = { kind: "warn", draft: { count: 1, data: { cfg: clone(S.cfg), uids: S.cfg.sections.map((s) => s._uid), saved: S.saved } }, title: "Есть неприменённые правки" }; render(); });
    await press(named(page.locator("#content .banner"), name));
    check(await page.evaluate(() => !S.notice), "«" + name + "»: the offer stays");
    await lands("«" + name + "»", "title");
  }

  // Settings → System: in UniFi and out of it, and an answer that did not come
  await page.evaluate(() => { go("settings/system"); }); await key("ui-embed").waitFor();
  await press(key("ui-embed"));
  await until(page, () => /Убрать/.test((document.querySelector('[data-focus-key="ui-embed"]') || {}).textContent)); await settle(page);
  check(/Убрать/.test(await key("ui-embed").textContent()), "«Встроить»: the button did not change"); await lands("«Встроить в интерфейс UniFi»", "ui-embed");
  ui.fail = true;
  await press(key("ui-embed")); await key("ui-retry").waitFor(); await settle(page); await lands("the state of the embedding did not come", "ui-retry");
  // a slow router, and the owner goes on to another field of the page: neither answer takes it from under what is typed
  await page.locator("details", { has: page.locator('[data-focus-key="upd-proxy"]') }).last().evaluate((d) => { d.open = true; });
  for (const [button, then] of [["ui-retry", "ui-embed"], ["ui-embed", "ui-retry"]]) {
    let answer; ui.wait = new Promise((r) => { answer = r; }); ui.fail = then === "ui-retry";
    await press(key(button));
    await key("upd-proxy").click(); await key("upd-proxy").fill(""); await page.keyboard.type("123");
    const y = await page.evaluate(() => scrollY);
    answer(); await key(then).waitFor(); await settle(page); await page.keyboard.type("456");
    await lands("typing while «" + button + "» waits", "upd-proxy");
    const got = await key("upd-proxy").inputValue(), at = await page.evaluate(() => scrollY);
    check(got === "123456" && Math.abs(at - y) < 60, "typing while «" + button + "» waits: «" + got + "», the page went from " + y + " to " + at);
  }
  await done(page);
};

// The sentence, the steps and the fold of a section's card follow what is typed, not the last step opened
T.summary = async (browser) => {
  const page = await open(browser, "#sections");
  await page.evaluate(() => { editSection(null, { name: "Проба" }, undefined, "cond"); });
  const card = page.locator(".drawer").last();
  const words = async () => ({ sentence: flat(await card.locator(".sentence").innerText()), step: flat(await card.locator("#step-h-cond .step-t > span").innerText()), fold: flat(await card.locator("details.fold summary > span").last().innerText()) });
  const says = async (what, k, rx) => { const w = await words(); check(rx.test(w[k]), what + ": the " + k + " says «" + w[k] + "»"); };
  await card.locator("details.fold").evaluate((d) => { d.open = true; });
  await says("nothing set", "fold", /^не заданы — для всех$/);
  const ports = card.locator('[data-field="ports"]');
  // on an iPhone «numeric» is the pad of digits alone: neither «443, 8443» nor «50000-65535» can be typed there
  check(await ports.getAttribute("inputmode") === null, "«Порты»: inputmode " + await ports.getAttribute("inputmode"));
  await ports.fill("443");
  await says("ports typed", "fold", /^порты 443$/); await says("ports typed", "step", /^порты 443$/);
  await card.locator('[data-field="devices"]').fill("192.168.0.42 # ТВ");
  await says("a device typed", "sentence", /порты 443 \(только с 1 устройства\)/); await says("a device typed", "fold", /^порты 443 · 1 устройство$/); await says("a device typed", "step", /только 1 устройство/);
  await card.locator('[data-field="all-devices"]').fill("192.168.0.43\n192.168.0.44");
  await says("all of two devices", "sentence", /весь трафик 2 устройств/); await says("all of two devices", "fold", /· весь трафик 2 устройств$/);
  await card.locator(".checks label", { hasText: "Основной" }).first().click();
  await says("an entry point ticked", "sentence", /только из Основной/); await says("an entry point ticked", "fold", /· точки входа$/);
  check(await ports.inputValue() === "443", "the card was drawn again under the typing");
  await shot(page, "summary");
  // picked from the clients of UniFi, not typed
  await card.locator('[data-field="devices"]').fill("");
  await says("the device taken out", "fold", /^порты 443 · весь трафик 2 устройств · точки входа$/);
  await card.locator(".dev-list", { has: page.locator('[data-field="devices"]') }).getByRole("button", { name: "Выбрать из клиентов UniFi" }).click();
  const picker = page.locator(".drawer.l2"); await picker.locator("input[type=checkbox]").first().check(); await picker.getByRole("button", { name: "Выбрать", exact: true }).click();
  await until(page, () => !document.querySelector(".drawer.l2"));
  await says("a client picked", "sentence", /только с 1 устройства/); await says("a client picked", "fold", /1 устройство/);
  await done(page);
};

// A router without wg: an entry point works if traffic comes through it, on whatever page it is asked first
T.entries = async (browser) => {
  const row = async (page) => flat(await page.locator("#content td.tunnel").first().innerText());
  let page = await open(browser, "#entries");
  await until(page, () => /Работает/.test(document.querySelector("#content td.tunnel").innerText));
  check(/^Работает идёт трафик: 3 соединения$/.test(await row(page)), "opened by its address: " + await row(page));
  await done(page);
  // the core gives no answer: not «нет» but unknown
  page = await open(browser, "#entries", { change: (n, b) => (n === "runtime" ? { error: "Clash API" } : b), setup: (p) => on(p, "**/api/runtime", (r) => json(r, { error: "Clash API не отвечает" }, 502)) });
  await until(page, () => S.runtime && S.runtime.error); await settle(page);
  check(/^Нет данных/.test(await row(page)), "the core does not answer: " + await row(page));
  await done(page);
  // with wg the tunnel says it itself: nothing more is asked
  page = await open(browser, "#entries", { change: (n, b) => { const st = n === "state" ? b.status : n === "status" ? b : null; if (st) { st.tunnels_known = true; st.entries.forEach((e) => { e.iface = "wgclt1"; e.handshake = Math.floor(Date.now() / 1000); }); } return b; } });
  check(/^Подключён/.test(await row(page)), "with wg: " + await row(page));
  check(!page.asked.includes("runtime"), "with wg the connections were asked for nothing");
  await done(page);
};

// The router does not answer: the message names no button that is not there
T.offline = async (browser) => {
  for (const lang of ["ru", "en"]) {
    const page = await open(browser, "#servers", { lang });
    await on(page, "**/api/groups/**", (r) => r.abort());
    await page.locator('[data-focus-key="srv-test-all"]').click();
    const t = page.locator("#toasts .toast.err"); await t.waitFor();
    const text = flat(await t.innerText()), buttons = await t.getByRole("button").evaluateAll((bs) => bs.map((b) => b.getAttribute("aria-label") || b.textContent.trim()));
    check(lang === "ru" ? /^Нет связи с роутером\. Проверьте сеть и повторите\.$/.test(text) : /^No connection to the router\. Check the network and try again\.$/.test(text), lang + ": " + text);
    const named = (text.match(/[«"]([^»"]+)[»"]/) || [])[1];
    check(!named || buttons.includes(named), lang + ": «" + named + "» is not among " + buttons.join(", "));
    await done(page);
  }
};

(async () => {
  const browser = await chromium.launch();
  // four at a time: a runner has two to four cores
  const todo = Object.keys(T).filter((k) => !only || k === only);
  await Promise.all([1, 2, 3, 4].map(async () => {
    for (let k; (k = todo.shift());) try { await T[k](browser); } catch (e) { fails.push(k + ": " + e.message.split("\n")[0]); }
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
