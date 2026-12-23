// 0.8.0: a section that goes past the VPN, or through servers left out on purpose, is said on «Обзор» with the
// way to mend it, and counted in the headline; how much of today's traffic went past the VPN.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v080.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const KINDS = {
  empty: [/идёт мимо VPN: в ней нет ни одного сервера/, /goes past the VPN: it has no servers/],
  unloaded: [/идёт мимо VPN: её подписка не загружена/, /goes past the VPN: its subscription is not loaded/],
  missing: [/её подписка не загружена — вместо/, /its subscription is not loaded, so other/],
  waiting: [/заблокирована: её подписка/, /is blocked: its subscription/],
  order: [/идёт мимо VPN: в группах «По приоритету»/, /goes past the VPN: the "By priority" groups above the "Direct" step/],
  step: [/идёт мимо VPN: её серверы не отвечают/, /goes past the VPN: its servers do not answer/],
  blocked: [/заблокирована: в ней нет/, /is blocked: it has no servers/],
  all: [/и исключённые тоже/, /the excluded ones too/],
  group: [/не осталось серверов: Европа\./, /has no servers left: Европа\./],
  lists: [/ещё не скачано: YouTube\./, /not downloaded yet: YouTube\./],
};

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ", now = Math.floor(Date.now() / 1000);
    let bypass = [], today = {}, failover = {};
    const page = await (await browser.newContext({ viewport: { width, height: 1100 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => { const j = await (await r.fetch()).json(); Object.assign(j.status, { bypass, bypass_today: today, failover }); j.config.settings.language = lang; return r.fulfill({ json: j }); });
    await page.route("**/api/connlog**", (r) => r.fulfill({ json: { closed: [], errors: [], cleared_at: null } }));
    await page.goto(URL + "#overview");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page && S.connlog);
    const load = async () => { await page.evaluate(async () => { await load(); render(); }); await page.waitForTimeout(100); };
    const card = page.locator(".card.svc"), warns = () => card.locator(".svc-warn").allInnerTexts();
    const count = async () => +(((await card.locator(".svc-state").innerText()).match(/· (\d+)/) || [])[1] || 0);
    const name = await page.evaluate(() => S.cfg.sections.find((s) => s.action === "connection").name);
    await load();
    const quiet = await count(), before = (await warns()).length;
    check(!/мимо VPN|past the VPN/i.test(await card.innerText()), where + "said with nothing to say");

    // each reason: its words, counted once
    for (const [kind, words] of Object.entries(KINDS)) {
      bypass = [{ section: name, kind, what: kind === "group" ? "Европа" : kind === "lists" ? "YouTube" : "", since: now - 3600 }];
      await load();
      const t = await warns();
      check(t.length === before + 1 && t.some((x) => words[ru ? 0 : 1].test(x.replace(/\s+/g, " ")) && x.includes(name)), where + kind + ": " + JSON.stringify(t));
      check(await count() === quiet + 1, where + kind + ": not counted in the headline");
      check(await card.locator(".svc-warn button").count() >= 1, where + kind + ": no way to mend it");
      if (!ru) check(!/[а-яё]/i.test(t[0].replace(name, "").replace("Европа", "")), where + kind + ": Russian: " + t);
    }

    // the whole card, with today's bytes: a megabyte and more
    bypass = [{ section: name, kind: "order", what: "", since: now - 7200 }, { section: name, kind: "all", what: "", since: now - 300 }];
    today = { [name]: 1300000000, Мелочь: 1000 };
    await load();
    const text = (await card.innerText()).replace(/\s+/g, " ");
    check(text.includes(ru ? "Сегодня мимо VPN: " : "Past the VPN today: ") && !text.includes("Мелочь"), where + "today's bytes: " + text);
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "bypass-" + lang + "-" + width + ".png") });

    // the button leads to the section's servers
    await card.locator('[data-focus-key="bypass:' + name + ':order"]').click();
    await page.waitForTimeout(200);
    check(await page.evaluate(() => S.page) === "sections" && await page.locator(".sheet, .editor, [role=dialog]").count() > 0, where + "the button does not open the section");
    if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "bypass-mend-" + lang + "-" + width + ".png") });
    await page.goto(URL + "#overview"); await page.reload();
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page && S.connlog);

    // a list: to where it can be downloaded
    bypass = [{ section: name, kind: "lists", what: "YouTube", since: now - 3600 }]; today = {};
    await load();
    await card.locator('[data-focus-key="bypass:' + name + ':lists"]').click();
    await page.waitForFunction(() => S.page === "settings" && document.activeElement && document.activeElement.dataset.focusKey === "lists-now", null, { timeout: 5000 }).catch(() => fails.push(where + "«Обновить списки» does not lead to the lists"));
    await page.evaluate(() => go("overview"));

    // a server that does not answer is counted too, though its banner stands above the card
    bypass = []; today = {}; failover = { ["ut:" + name]: { mode: "direct", since: now - 60 } };
    await load();
    check(await count() === quiet + 1, where + "«Работает» with a server down");
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})();
