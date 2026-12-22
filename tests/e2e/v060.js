// 0.6.0: the Telegram bot's settings on its card: answering on and off, the theme of the pictures, the one
// «Применить» it needs where Telegram is reachable only through the VPN, why it does not answer.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v060.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ", posts = [];
    const page = await (await browser.newContext({ viewport: { width, height: 1400 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let ntf = { set: true, bot: "123456789", bot_name: "home_bot", chat_id: "42", chat_name: "Owner", code: "123456", quiet: "", api: "", way: "server", events: ["server"], all_events: [],
      last_error: null, last_sent: null, menu: true, theme: "dark", bot_error: null, need_apply: true };
    await page.route("**/api/notify**", (r) => {
      if (r.request().method() === "POST") {
        const b = r.request().postDataJSON() || {};
        posts.push(b);
        if ("menu" in b || "theme" in b) ntf = Object.assign({}, ntf, b);
      }
      return r.fulfill({ json: ntf });
    });
    let applied = 0;
    await page.route("**/api/apply", async (r) => { applied++; ntf = Object.assign({}, ntf, { need_apply: false }); await r.fulfill({ json: { ok: true, warnings: [], revision: "x" } }); });
    await page.goto(URL + "#settings/system");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
    if (!ru) await page.evaluate(async () => { await useLang("en"); });
    await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); });
    await page.waitForSelector('[data-focus-key="ntf-theme"]');
    const card = page.locator(".card", { has: page.locator('[data-focus-key="notify"]') });
    const text = () => card.innerText();
    const shot = async (n) => { if (process.env.SHOTS) { await page.locator('[data-focus-key="ntf-menu"]').evaluate((e) => e.closest(".ntf-events").scrollIntoView({ block: "center" })); await page.screenshot({ path: path.join(process.env.SHOTS, "bot-" + n + "-" + lang + "-" + width + ".png") }); } };
    check(/\/status/.test(await text()), where + "not said what to write to the bot");
    check((await text()).includes(ru ? "боту нужен свой канал" : "the bot needs its own channel"), where + "not said that one «Применить» is needed");
    await shot("apply");
    await card.locator(".svc-warn button").click(); await page.waitForTimeout(700);
    check(applied === 1, where + "«Применить» on the card applied nothing");
    check(!(await text()).includes(ru ? "боту нужен свой канал" : "the bot needs its own channel"), where + "the notice stays after «Применить»");
    if (!ru) await page.evaluate(async () => { await useLang("en"); render(); }); // the demo config is Russian: it was read again
    ntf = Object.assign({}, ntf, { bot_error: (ru ? "нет связи с Telegram" : "cannot reach Telegram") + ": timed out" });
    await page.evaluate(async () => { S.ntf.data = null; await loadNotify(); render(); });
    check((await text()).includes(ru ? "Бот пока не отвечает" : "The bot is not answering yet"), where + "not said that the bot hears nothing");
    ntf.bot_error = null;
    await page.locator('[data-focus-key="ntf-theme"]').selectOption("light"); await page.waitForTimeout(300);
    check(posts.some((b) => b.theme === "light"), where + "the theme is not saved");
    check(await page.locator('[data-focus-key="ntf-theme"]').inputValue() === "light", where + "the chosen theme is not shown");
    await shot("on");
    await page.locator('[data-focus-key="ntf-menu"]').evaluate((e) => e.click()); await page.waitForTimeout(300);
    check(posts.some((b) => b.menu === false), where + "turning the answers off is not saved");
    check(!/Напишите боту \/status|Send the bot \/status/.test(await text()), where + "«Напишите боту» with the answers off");
    check((await text()).includes(ru ? "заведите для unikop отдельного" : "make a separate one for unikop"), where + "not said that another program may read this bot");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (!ru) check(!/[а-яё]/i.test(await text()), where + "Russian text on the card");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
