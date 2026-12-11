// What 0.4.9 added to the panel, against tests/dev_server.py; nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v049.js http://127.0.0.1:8800/
const fs = require("fs");
const os = require("os");
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

async function open(browser, routes = {}, viewport = { width: 1280, height: 900 }) {
  const ctx = await browser.newContext({ viewport, acceptDownloads: true });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  for (const [pat, fn] of Object.entries(routes)) await page.route(pat, fn);
  return { ctx, page };
}
const settingsSystem = async (page) => {
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1500);
  if (!await page.locator('[data-focus-key="notify"]').count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); }); await page.waitForTimeout(1200); }
};

(async () => {
  const browser = await chromium.launch();

  // Telegram: the chat is bound by this router's code; the weekly summary is one more event, with
  // «Прислать сводку сейчас»; the panel hands the router the device names it got from UniFi
  let ntf = { set: true, bot: "123456789", bot_name: "my_home_bot", chat_id: "", code: "123456", quiet: "", api: "",
    events: ["server", "subscription", "dns", "service", "rollback", "update", "summary"], all_events: [], last_error: null, last_sent: null };
  const posts = [];
  let { ctx, page } = await open(browser, {
    "**/api/notify**": async (r) => {
      const req = r.request(), u = req.url().replace(/.*\/api\//, "");
      if (req.method() === "POST") {
        const b = req.postDataJSON() || {};
        posts.push([u, b]);
        if (u === "notify/find-chat") { ntf = Object.assign({}, ntf, { chat_id: "42", code: "654321" }); return r.fulfill({ json: Object.assign({ found: { chat_id: "42", name: "Owner" } }, ntf) }); }
        if (u === "notify/names") return r.fulfill({ json: { names: Object.keys(b.names || {}).length } });
        if (b.events) ntf = Object.assign({}, ntf, { events: b.events });
      }
      r.fulfill({ json: ntf });
    },
  });
  await settingsSystem(page);
  let card = await page.locator('[data-focus-key="notify"]').innerText();
  check(/123456/.test(card) && /Найти чат/.test(card), "telegram: no code to send the bot: " + card.slice(0, 200));
  check(await page.locator('a[href="https://t.me/my_home_bot?start=123456"]').count() === 1, "telegram: no t.me link that sends the code");
  // back from Telegram after «Запустить»: the chat is looked for without a click
  await ctx.route("https://t.me/**", (r) => r.fulfill({ body: "" }));
  const [tab] = await Promise.all([ctx.waitForEvent("page"), page.locator('[data-focus-key="ntf-link"]').click()]);
  await tab.close(); await page.evaluate(() => window.dispatchEvent(new Event("focus"))); await page.waitForTimeout(600);
  check(posts.some(([u]) => u === "notify/find-chat"), "telegram: back from Telegram, the chat was not looked for");
  check(await page.locator('[data-focus-key="ntf-test"]').count() === 1, "telegram: not on after the chat was found");
  // «Найти чат заново»: the code again, and «Найти чат» by hand
  await page.locator('[data-focus-key="ntf-refind"]').click(); await page.waitForTimeout(300);
  await page.locator('[data-focus-key="ntf-find"]').click(); await page.waitForTimeout(500);
  check(await page.locator('[data-focus-key="ntf-test"]').count() === 1, "telegram: not on after «Найти чат»");
  card = await page.locator('[data-focus-key="notify"]').innerText();
  check(/Сводка за неделю/.test(card), "telegram: no weekly summary among the events");
  await page.locator('[data-focus-key="ntf-summary"]').click(); await page.waitForTimeout(400);
  check(posts.some(([u]) => u === "notify/summary"), "telegram: «Прислать сводку сейчас» sent nothing");
  await page.locator(".ntf-events label.checks", { hasText: "Сводка за неделю" }).click(); await page.waitForTimeout(400);
  check(posts.some(([u, b]) => u === "notify" && Array.isArray(b.events) && !b.events.includes("summary")), "telegram: the summary switched off is not saved");
  check(await page.locator('[data-focus-key="ntf-summary"]').count() === 0, "telegram: «Прислать сводку сейчас» stays with the summary off");
  await page.goto(URL + "#monitor"); await page.waitForTimeout(2500);
  const names = posts.filter(([u]) => u === "notify/names").map(([, b]) => b.names);
  check(names.length && Object.values(names[0]).some((n) => /Apple TV в гостиной/.test(n)), "summary: the panel did not hand the router UniFi's device names");

  // Setup file: full, and without servers to share; the extras go along, the token never
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "unikop-e2e-"));
  await settingsSystem(page);
  if (!await page.locator('[data-focus-key="setup-share"]').count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "general"; render(); }); await page.waitForTimeout(1200); }
  const grab = async (key) => {
    const [dl] = await Promise.all([page.waitForEvent("download"), page.locator('[data-focus-key="' + key + '"]').click()]);
    const p = path.join(tmp, dl.suggestedFilename());
    await dl.saveAs(p);
    return [p, JSON.parse(fs.readFileSync(p, "utf-8"))];
  };
  if (!await page.locator('[data-focus-key="setup-share"]').count()) {
    // the card lives on another settings tab in some layouts: look for it
    for (const tab of ["general", "routing", "system", "advanced"]) {
      await page.evaluate((t) => { S.page = "settings"; S.setTab = t; render(); }, tab); await page.waitForTimeout(800);
      if (await page.locator('[data-focus-key="setup-share"]').count()) break;
    }
  }
  ntf = Object.assign({}, ntf, { api: "https://tg-proxy.example" });
  await page.evaluate(() => { S.ntf.data = null; S.ntf.loading = false; });
  const [fullPath, full] = await grab("setup-export");
  const [sharePath, share] = await grab("setup-share");
  check(full.kind === "unikop-setup" && full.servers === true && full.config.sections.some((s) => (s.connections || []).length), "setup: the full file has no servers");
  check(share.servers === false && share.config.sections.every((s) => !(s.connections || []).length) && !(share.config.servers || []).length, "setup: the shared file still has servers");
  check(!/vless:\/\/|hysteria2:\/\/|trojan:\/\/|ss:\/\/|private_key/.test(fs.readFileSync(sharePath, "utf-8")), "setup: a link or key in the shared file");
  check(share.telegram && Array.isArray(share.telegram.events) && !("token" in share.telegram) && !/AAH/.test(JSON.stringify(share)), "setup: Telegram settings missing, or the token in the file");
  check(fullPath && full.config.settings, "setup: no settings in the file");
  // review of 0.4.9: a file for others carries no Bot API address (the receiver's token would go there)
  check(full.telegram.api === "https://tg-proxy.example" && !("api" in share.telegram) && !share.download, "setup: an address in the shared file: " + JSON.stringify([share.telegram, share.download]));
  // back in: the sections take this router's servers, so nothing changes; the extras are offered
  const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.locator('[data-focus-key="setup-import"]').click()]);
  await chooser.setFiles(sharePath); await page.waitForTimeout(1200);
  const toasts = await page.locator(".toast").allInnerTexts();
  check(toasts.some((t) => /менять нечего/.test(t)), "setup: a shared file did not take this router's servers: " + JSON.stringify(toasts));
  check(toasts.some((t) => /Перенести/.test(t)), "setup: the alert settings in the file are not offered: " + JSON.stringify(toasts));
  fs.rmSync(tmp, { recursive: true, force: true });
  await ctx.close();

  // Overview: a server watched under «Блокировать трафик секции»
  ({ ctx, page } = await open(browser, {
    "**/api/state": async (r) => {
      const res = await r.fetch(), j = await res.json();
      j.status.blocked_down = { "s:Заблокированное": { since: Math.floor(Date.now() / 1000) - 600 } };
      r.fulfill({ response: res, json: j });
    },
  }));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1500);
  check(/её трафик блокируется/.test(await page.locator("#content").innerText()), "overview: no banner for a blocked section's server");
  await ctx.close();

  // «Замерить скорость» in a server's card, and against direct
  const speedAsked = [];
  ({ ctx, page } = await open(browser, {
    "**/api/proxies/speed": async (r) => {
      const b = r.request().postDataJSON();
      speedAsked.push(b.tag);
      r.fulfill({ json: b.tag === "direct" ? { tag: "direct", bytes: 25000000, seconds: 1, mbps: 200, ttfb_ms: 40 } : { tag: b.tag, bytes: 12500000, seconds: 1, mbps: 100, ttfb_ms: 90 } });
    },
  }));
  await page.goto(URL + "#overview"); await page.waitForTimeout(2000);
  await page.evaluate(() => serverDrawer("Заблокированное", "Заблокированное/NL")); await page.waitForTimeout(500);
  await page.locator('[data-focus-key="srv-speed"]').click(); await page.waitForTimeout(600);
  let drawer = await page.locator(".drawer").last().innerText();
  check(/Через сервер:\s*100\sМбит\/с/.test(drawer), "speed: the result is not shown: " + drawer.slice(0, 300));
  await page.locator('[data-focus-key="srv-speed-direct"]').click(); await page.waitForTimeout(600);
  drawer = await page.locator(".drawer").last().innerText();
  check(/напрямую:\s*200\sМбит\/с/.test(drawer), "speed: no comparison with direct");
  check(speedAsked.join(",") === "Заблокированное/NL,direct", "speed: asked for " + speedAsked.join(","));
  await ctx.close();

  // A section's schedule: on, days, a window past midnight; the list says it
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#sections"); await page.waitForTimeout(1500);
  await page.evaluate(() => editSection(S.cfg.sections.find((s) => s.name === "Заблокированное"), undefined, undefined, "cond")); await page.waitForTimeout(500);
  const fold = page.locator(".drawer details.fold").last();
  if (!await fold.evaluate((d) => d.open)) await fold.locator("summary").click();
  await page.locator(".drawer label.checks", { hasText: "Работает только по расписанию" }).click(); await page.waitForTimeout(300);
  check(await page.locator(".sched-days input[type=checkbox]").count() === 7, "schedule: not seven days");
  await page.locator('[data-focus-key="sched-from"]').fill("22:00");
  await page.locator('[data-focus-key="sched-from"]').dispatchEvent("change"); await page.waitForTimeout(200);
  await page.locator('[data-focus-key="sched-to"]').fill("07:00");
  await page.locator('[data-focus-key="sched-to"]').dispatchEvent("change"); await page.waitForTimeout(300);
  check(/заходит за полночь/.test(await page.locator(".drawer").last().innerText()), "schedule: a window past midnight is not said");
  await page.locator(".drawer .btn.primary").last().click(); await page.waitForTimeout(600);
  const sch = await page.evaluate(() => S.cfg.sections.find((s) => s.name === "Заблокированное").schedule);
  check(sch && sch.from === "22:00" && sch.to === "07:00" && sch.days.join() === "0,1,2,3,4", "schedule: not in the draft: " + JSON.stringify(sch));
  check(await page.locator("#content .sched-chip", { hasText: "Пн–Пт 22:00–07:00" }).count() === 1, "schedule: the sections list does not say it");
  // no day: «Готово» stops on the days
  await page.evaluate(() => editSection(S.cfg.sections.find((s) => s.name === "Заблокированное"), undefined, undefined, "cond")); await page.waitForTimeout(500);
  const fold2 = page.locator(".drawer details.fold").last();
  if (!await fold2.evaluate((d) => d.open)) await fold2.locator("summary").click();
  while (await page.locator(".sched-days input:checked").count()) await page.locator(".sched-days input:checked").first().uncheck();
  await page.locator(".drawer .btn.primary").last().click(); await page.waitForTimeout(500);
  check(/хотя бы один день/.test(await page.locator(".drawer").last().innerText()), "schedule: no day passed «Готово»");
  // review of 0.4.9: a connection is matched to its section by the list's rule-set name
  const found = await page.evaluate(() => {
    const keep = S.cfg.sections;
    S.cfg.sections = [{ name: "Гугл", lists: ["v2fly:google"] }, { name: "Свои", lists: ["ru"] }, { name: "Обход", action: "block", lists: ["ru-blocked"] }];
    try {
      return ["rule_set=[list-v2fly-google] => route(direct)", "rule_set=[list-v2fly-google-ip] => route(direct)",
        "rule_set=[list-ru-blocked] => reject", "rule_set=list-ru-ip => route(direct)"].map((r) => (ruleSection(r) || {}).name || null);
    } finally { S.cfg.sections = keep; }
  });
  check(found.join() === "Гугл,Гугл,Обход,Свои", "connections: lists matched as " + found.join());
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: 0.4.9 checks");
})().catch((e) => { console.error(e); process.exit(1); });
