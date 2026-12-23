// 0.7.1: a failed check keeps the known release on offer (Telegram and the panel share it): the failure is said below it.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_telegram.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1400 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let known = true, error = "HTTP 503";
    await page.route("**/api/update", async (r) => {
      const d = await (await r.fetch()).json(), latest = { version: "99.0.0", label: "99.0.0", url: "https://example.org/", notes: "" };
      d.check = { checked_at: Date.now() / 1000, channel: d.channel, current: d.current, latest: known ? latest : null, newer: known, error };
      return r.fulfill({ json: d });
    });
    await page.goto(URL + "#settings/system");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
    if (!ru) await page.evaluate(async () => { await useLang("en"); });
    const show = async () => { await page.evaluate(async () => { S.page = "settings"; S.setTab = "system"; await loadUpdate(); render(); }); return page.locator('[data-focus-key="update"]').innerText(); };
    const offer = ru ? "Доступна unikop 99.0.0" : "unikop available: 99.0.0", failed = (ru ? "Не удалось проверить: " : "Could not check: ") + "HTTP 503";
    let text = await show();
    check(text.includes(offer), where + "the known release is not offered");
    check(text.includes(failed), where + "the failed check is not said: " + text);
    if (process.env.SHOTS) { await page.locator('[data-focus-key="update"]').evaluate((e) => e.scrollIntoView()); await page.screenshot({ path: path.join(process.env.SHOTS, "upd-" + lang + "-" + width + ".png") }); }
    if (!ru) check(!/[а-яё]/i.test(text), where + "Russian text on the card");
    known = false; text = await show();
    check(!text.includes(offer) && text.split(failed).length === 2, where + "with no release known the failure is not said once");
    error = null; text = await show();
    check(!text.includes(failed), where + "a failure that did not happen");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
