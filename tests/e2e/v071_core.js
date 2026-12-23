// 0.7.1: «Обновить серверы» says who takes the new list: the router itself, when the subscription is in the config
// that runs (there is no «Применить» to press then), or nobody yet.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_core.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1200 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let answer = {};
    await page.route("**/api/subscriptions/refresh", (r) => r.fulfill({ json: Object.assign({ warnings: [], info: { nodes: 2, updated: Date.now() / 1000, formats: {}, stale: false } }, answer) }));
    await page.goto(URL + "#servers");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
    if (!ru) await page.evaluate(async () => { await useLang("en"); });
    // a subscription the page offers to renew (its last download failed), used by a section
    const name = await page.evaluate(() => {
      const c = { type: "subscription", name: "Проба071", url: "https://sub.example/s", update_interval: "1h", filter: { mode: "all" }, user_agent: "Happ/3.6.0" };
      S.cfg.servers = [c].concat(S.cfg.servers || []);
      const sec = S.cfg.sections.find((s) => (s.connections || []).length);
      sec.connections.push({ type: "server", name: c.name });
      S.saved = JSON.stringify(S.cfg);
      S.status.subscriptions[":servers/" + c.name] = { nodes: 2, updated: Date.now() / 1000 - 9000, formats: {}, stale: true, error: "x" };
      S.page = "servers"; render();
      return c.name;
    });
    const said = async (press, a) => {
      answer = a;
      await page.evaluate((n) => { document.querySelectorAll(".toast").forEach((t) => t.remove()); S.status.subscriptions[":servers/" + n] = { nodes: 2, updated: Date.now() / 1000 - 9000, formats: {}, stale: true, error: "x" }; render(); }, name);
      await press();
      await page.waitForSelector(".toast");
      return page.locator(".toast").first().innerText();
    };
    const row = () => page.locator(".sub-load").first().evaluate((e) => e.click());
    const self = ru ? "сам в течение минуты" : "by itself within a minute", none = ru ? "изменений нет" : "no changes", apply = ru ? "«Применить»" : "\"Apply\"";
    let t = await said(row, { changed: true, auto: true });
    check(t.includes(self) && !t.includes(apply), where + "row, taken by the router: " + t);
    t = await said(row, { changed: false, auto: true });
    check(t.includes(none), where + "row, nothing new: " + t);
    t = await said(row, { changed: true, auto: false });
    check(t.includes(apply), where + "row, saved and not applied: " + t);
    await page.waitForFunction((n) => !S.status.subscriptions[":servers/" + n], name);  // the row has read the state again
    await page.evaluate((n) => {
      S.status.subscriptions[":servers/" + n] = { nodes: 2, updated: Date.now() / 1000 - 9000, formats: {}, stale: true, error: "x" };
      editSharedServer(S.cfg.servers.find((c) => c.name === n), render);
    }, name);
    const card = () => page.locator("[role=dialog]").getByRole("button", { name: ru ? "Обновить серверы" : "Update servers" }).evaluate((e) => e.click());
    t = await said(card, { changed: true, auto: true });
    check(t.includes(self) && !t.includes(apply), where + "card, taken by the router: " + t);
    t = await said(card, { changed: true, auto: false });
    check(!t.includes(apply) && !t.includes(self), where + "card, not in what runs: " + t);
    if (!ru) check(!/[а-яё]/i.test(t), where + "Russian text: " + t);
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
