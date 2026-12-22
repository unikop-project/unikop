// 0.5.11: Telegram the router cannot reach: the refusal names Telegram, another Bot API address can be set
// before the chat is bound, and the card says when the messages go through the VPN.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v0511.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const where = lang + " " + width + ": ", posts = [];
    const page = await (await browser.newContext({ viewport: { width, height: 900 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let ntf = { set: true, bot: "123456789", bot_name: "", chat_id: "", code: "123456", quiet: "", api: "", way: null, events: ["server"], all_events: [], last_error: null, last_sent: null };
    await page.route("**/api/notify**", (r) => {
      const u = r.request().url().replace(/.*\/api\//, "");
      if (r.request().method() === "POST") {
        const b = r.request().postDataJSON() || {};
        posts.push([u, b]);
        if (u === "notify/find-chat") return r.fulfill({ status: 400, json: { error: (lang === "ru" ? "нет связи с Telegram" : "cannot reach Telegram") + ": <urlopen error timed out>" } });
        if (b.api) ntf = Object.assign({}, ntf, { api: b.api });
      }
      return r.fulfill({ json: ntf });
    });
    await page.goto(URL + "#settings/system");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
    if (lang === "en") await page.evaluate(async () => { await useLang("en"); });
    await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); });
    await page.waitForSelector('[data-focus-key="ntf-find"]');
    await page.locator('[data-focus-key="ntf-find"]').click();
    const said = lang === "ru" ? "Нет связи с Telegram" : "Cannot reach Telegram";
    await page.getByText(said).first().waitFor({ timeout: 5000 }).catch(() => fails.push(where + "the refusal does not name Telegram"));
    await page.locator(".ntf-more summary").click({ timeout: 3000 }).catch(() => fails.push(where + "no other way to Telegram before the chat is bound"));
    const card = page.locator(".card", { has: page.locator('[data-focus-key="notify"]') });
    if (process.env.SHOTS) { await card.scrollIntoViewIfNeeded(); await page.screenshot({ path: path.join(process.env.SHOTS, "ntf-bind-" + lang + "-" + width + ".png") }); }
    const addr = page.locator('[data-focus-key="ntf-api"]');
    if (await addr.count()) {
      await addr.fill("https://tg.example.com"); await page.locator('[data-focus-key="ntf-api-save"]').click(); await page.waitForTimeout(400);
      check(posts.some(([u, b]) => u === "notify" && b.api === "https://tg.example.com"), where + "the address was not saved");
      check(await page.locator('[data-focus-key="ntf-find"]').count() === 1, where + "«Найти чат» is gone after the address was saved");
    }
    const text = async (way) => { ntf = Object.assign({}, ntf, { chat_id: "42", chat_name: "Owner", way }); await page.evaluate(async () => { S.ntf.data = null; await loadNotify(); render(); }); await page.waitForTimeout(200); return card.locator(".ntf-who").innerText(); };
    const vpn = lang === "ru" ? "через VPN" : "through VPN";
    check((await text("server")).includes(vpn), where + "not said that messages go through the VPN");
    if (process.env.SHOTS) { await card.scrollIntoViewIfNeeded(); await page.screenshot({ path: path.join(process.env.SHOTS, "ntf-on-" + lang + "-" + width + ".png") }); }
    check(!(await text("direct")).includes(vpn), where + "«через VPN» for the direct way");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (lang === "en") check(!/[а-яё]/i.test(await card.innerText()), where + "Russian text on the card");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
