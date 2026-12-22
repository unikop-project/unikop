// 0.7.0: «Управление из чата» on the Telegram card: off until said, only for a private chat, gone with the menu.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v070.js http://127.0.0.1:8800/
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
    let ntf = { set: true, bot: "123456789", bot_name: "home_bot", chat_id: "42", chat_name: "Owner", code: "123456", quiet: "", api: "", way: "direct", events: ["server"], all_events: [],
      last_error: null, last_sent: null, menu: true, theme: "dark", bot_error: null, need_apply: false, control: false, can_control: true };
    await page.route("**/api/notify**", (r) => {
      if (r.request().method() === "POST") {
        const b = r.request().postDataJSON() || {};
        posts.push(b);
        ntf = Object.assign({}, ntf, b, b.menu === false ? { control: false } : {});
      }
      return r.fulfill({ json: ntf });
    });
    await page.goto(URL + "#settings/system");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
    if (!ru) await page.evaluate(async () => { await useLang("en"); });
    await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); });
    const box = page.locator('[data-focus-key="ntf-control"]');
    await box.waitFor({ state: "attached" });
    const card = page.locator(".card", { has: page.locator('[data-focus-key="notify"]') });
    const text = () => card.innerText();
    const reload = () => page.evaluate(async () => { S.ntf.data = null; await loadNotify(); render(); });
    const shot = async (n) => { if (process.env.SHOTS) { await box.evaluate((e) => e.closest(".ntf-events").scrollIntoView({ block: "center" })); await page.screenshot({ path: path.join(process.env.SHOTS, "ctl-" + n + "-" + lang + "-" + width + ".png") }); } };
    check(!(await box.isChecked()), where + "on before it is said");
    check((await text()).includes(ru ? "двухэтапную" : "two-step"), where + "not said who else could control the VPN");
    await box.evaluate((e) => e.click()); await page.waitForTimeout(300);
    check(posts.some((b) => b.control === true), where + "not saved");
    check(await box.isChecked(), where + "not shown as on");
    await shot("on");
    ntf.api = "https://bot.example"; await reload();
    check((await text()).includes(ru ? "его владелец" : "whoever runs it"), where + "not said about the Bot API address of one's own");
    ntf = Object.assign(ntf, { api: "", chat_id: "-100", control: false, can_control: false }); await reload();
    check(await box.isDisabled(), where + "can be turned on for a group");
    check((await text()).includes(ru ? "только в личном чате" : "Only in a private chat"), where + "not said why");
    await shot("group");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (!ru) check(!/[а-яё]/i.test(await text()), where + "Russian text on the card");
    await page.locator('[data-focus-key="ntf-menu"]').evaluate((e) => e.click()); await page.waitForTimeout(300);
    check(await box.count() === 0, where + "offered with the answers off");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
