// Keyboard and screen reader paths the audit of 0.5.0 found broken, against tests/dev_server.py;
// nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/a11y.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

async function open(browser, routes = {}, viewport = { width: 1280, height: 900 }) {
  const ctx = await browser.newContext({ viewport });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  for (const [pat, fn] of Object.entries(routes)) await page.route(pat, fn);
  return { ctx, page };
}
const focused = (page) => page.evaluate(() => { const a = document.activeElement; return a === document.body ? "BODY" : (a.dataset.focusKey || a.id || a.tagName); });
// role=alert elements put into the page from now on
const watchAlerts = (page) => page.evaluate(() => { window.__alerts = 0; new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => {
  if (n.nodeType === 1) window.__alerts += (n.matches('[role="alert"]') ? 1 : 0) + n.querySelectorAll('[role="alert"]').length; }))).observe(document.body, { childList: true, subtree: true }); });

(async () => {
  const browser = await chromium.launch();

  // The skip link: to the page's content, and the page stays (it went to the overview)
  let { ctx, page } = await open(browser);
  await page.goto(URL + "#servers"); await page.waitForTimeout(1500);
  await page.keyboard.press("Tab"); await page.keyboard.press("Enter"); await page.waitForTimeout(500);
  check(await page.evaluate(() => S.page) === "servers", "skip link: left the page for " + await page.evaluate(() => S.page));
  check(await focused(page) === "content", "skip link: the focus is on " + await focused(page));
  await ctx.close();

  // The check after «Применить» failed: the countdown is not read out every second; the time left is
  // said at 60 s, and the banner takes the focus once
  let ac = { state: "checking", id: "a1", left: 62, failed: ["core"] };
  ({ ctx, page } = await open(browser, { "**/api/applycheck**": (r) => r.fulfill({ json: { apply_check: ac } }) }));
  await page.goto(URL + "#sections"); await page.waitForTimeout(1500);
  await page.evaluate((a) => { acSet(a); acWatch(); render(); }, ac);
  ac = { state: "failed", id: "a1", left: 62, failed: ["core"] };
  await page.waitForTimeout(3600);
  check(await page.locator("#ac-left").getAttribute("aria-hidden") === "true", "rollback countdown: ticking inside the alert");
  check(await focused(page) === "notice-ac", "rollback countdown: the banner did not take the focus: " + await focused(page));
  await page.waitForTimeout(2200);
  check(/вернётся через 60 с/.test(await page.locator("#sr-status").innerText()), "rollback countdown: 60 s left not said: " + await page.locator("#sr-status").innerText());
  await ctx.close();

  // The router silent on «Трафик»: the failure is said once, not on every redraw, and asked less often
  let asked = 0;
  const down = (r) => { asked++; r.fulfill({ status: 502, body: "Bad Gateway" }); };
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor"); await page.waitForTimeout(1500);
  await page.route("**/api/runtime**", down); await page.route("**/api/clients**", down); await page.route("**/api/connlog**", down);
  await watchAlerts(page);
  await page.evaluate(async () => { await Promise.all([loadClients(), loadConnlog(), loadRuntime()]); render(); });
  asked = 0;
  await page.waitForTimeout(19000);
  const alerts = await page.evaluate(() => window.__alerts);
  check(alerts <= 3, "router silent: " + alerts + " alerts in 19 s");
  check(asked <= 4, "router silent: asked " + asked + " times in 19 s");
  await ctx.close();

  // «Через сервер»: a toggle or a choice in the dialog keeps the focus on it
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
  await page.evaluate(() => routeViaDrawer(["203.0.113.7", "blocked.example"])); await page.waitForTimeout(500);
  if (await page.locator('[data-focus-key="via-on:1"]').count()) {
    await page.locator('[data-focus-key="via-on:1"]').focus(); await page.keyboard.press("Space"); await page.waitForTimeout(300);
    check(await focused(page) === "via-on:1", "via drawer: a toggle lost the focus to " + await focused(page));
  } else check(false, "via drawer: its toggles have no focus key");
  await page.locator('[data-focus-key="via-mode:0"]').focus(); await page.locator('[data-focus-key="via-mode:0"]').selectOption("net"); await page.waitForTimeout(300);
  check(await focused(page) === "via-mode:0", "via drawer: the address choice lost the focus to " + await focused(page));
  await ctx.close();

  // A server's card: «Проверить все» keeps the focus, «Проверить сейчас» says its result
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#servers"); await page.waitForTimeout(1500);
  await page.evaluate(() => serverDrawer("Заблокированное", "Заблокированное/NL")); await page.waitForTimeout(500);
  const all = page.locator('.srv-group .sub-h button').first();
  if (await all.count()) {
    await all.focus(); await page.keyboard.press("Enter"); await page.waitForTimeout(1500);
    check(await page.evaluate(() => !!document.activeElement.closest(".srv-group")), "server card: «Проверить все» lost the focus to " + await focused(page));
  } else check(false, "server card: no «Проверить все» in the demo");
  await page.locator('[data-focus-key="srv-test"]').focus(); await page.keyboard.press("Enter"); await page.waitForTimeout(1500);
  check(/мс|Не отвечает/.test(await page.locator("#sr-status").innerText()), "server card: «Проверить сейчас» result not said: " + await page.locator("#sr-status").innerText());
  await ctx.close();

  // A step to another page: the focus goes to its heading, not to the start of the document
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1500);
  await page.locator('.nav [data-page="servers"]').focus(); await page.keyboard.press("Enter"); await page.waitForTimeout(800);
  check(await page.evaluate(() => S.page) === "servers" && await focused(page) === "title", "menu: the focus after the step is on " + await focused(page));
  // the language: the list keeps the focus while it switches, and after
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1500);
  if (!await page.locator('[data-focus-key="lang"]').count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); }); await page.waitForTimeout(800); }
  const langSel = page.locator(".card", { hasText: "Язык интерфейса" }).locator("select");
  await langSel.focus(); await langSel.selectOption("en"); await page.waitForTimeout(1500);
  check(await page.evaluate(() => document.activeElement.tagName === "SELECT" && document.activeElement.value === "en"), "language: the focus after the switch is on " + await focused(page));
  await page.locator(".card", { hasText: "Interface language" }).locator("select").selectOption("ru"); await page.waitForTimeout(1500);
  // a button waiting on its request keeps the focus (disabled dropped it to the page)
  await page.route("**/api/update/check", async (r) => { await new Promise((ok) => setTimeout(ok, 1500)); r.fulfill({ json: {} }); });
  const upd = page.locator('[data-focus-key="upd-check"]');
  if (await upd.count()) {
    await upd.focus(); await page.keyboard.press("Enter"); await page.waitForTimeout(500);
    check(await focused(page) === "upd-check", "busy button: the focus while it waits is on " + await focused(page));
    check(await upd.getAttribute("aria-disabled") === "true", "busy button: not marked as waiting");
    await page.waitForTimeout(1600);
  } else check(false, "no «Проверить обновления» on Settings → System");
  await ctx.close();

  // A save the router refused: what was typed stays, the refusal stands under the field it names
  ({ ctx, page } = await open(browser));
  await page.route("**/api/notify", (r) => r.request().method() === "POST" ? r.fulfill({ status: 400, json: { error: "Telegram не принял токен" } }) : r.fulfill({ json: { set: false } }));
  await page.route("**/api/update/source", (r) => r.fulfill({ status: 400, json: { error: "Прокси не отвечает" } }));
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1500);
  if (!await page.locator('[data-focus-key="ntf-token"]').count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); }); await page.waitForTimeout(1000); }
  const tok = page.locator('[data-focus-key="ntf-token"]');
  if (await tok.count()) {
    await tok.fill("123:ABC"); await page.locator('[data-focus-key="ntf-token-save"]').click(); await page.waitForTimeout(1200);
    const t = page.locator('[data-focus-key="ntf-token"]');
    check(await t.inputValue() === "123:ABC", "draft: the token typed is gone after the refusal");
    check(await t.getAttribute("aria-invalid") === "true", "draft: the token's field is not marked");
    check(/не принял/.test(await t.locator("xpath=ancestor::*[contains(@class,'field')][1]").innerText().catch(() => "")), "draft: the refusal is not under the token");
    check(await focused(page) === "ntf-token", "draft: the focus after the refusal is on " + await focused(page));
  } else check(false, "draft: no token field on Settings → System");
  await page.evaluate(() => { const d = document.querySelector("details.upd-source"); if (d && !d.open) { d.open = true; d.dispatchEvent(new Event("toggle")); } }); await page.waitForTimeout(300);
  const mir = page.locator('[data-focus-key="upd-mirror"]'), prx = page.locator('[data-focus-key="upd-proxy"]');
  if (await mir.count() && await prx.count()) {
    await mir.fill("https://mirror.example/"); await prx.fill("http://192.0.2.1:3128");
    await page.locator('[data-focus-key="upd-source-save"]').click(); await page.waitForTimeout(1200);
    check(await page.evaluate(() => { const d = document.querySelector("details.upd-source"); return !!(d && d.open); }), "draft: «Источник обновлений» closed after the refusal");
    check(await page.locator('[data-focus-key="upd-mirror"]').inputValue() === "https://mirror.example/", "draft: the mirror typed is gone after the refusal");
    check(await page.locator('[data-focus-key="upd-proxy"]').getAttribute("aria-invalid") === "true", "draft: the refusal of the proxy is not under the proxy");
  } else check(false, "draft: no mirror and proxy fields");
  // typed and not saved: another page drops it (back on Settings it passed for the router's value)
  await page.goto(URL + "#overview"); await page.waitForTimeout(800);
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1200);
  await page.evaluate(() => { const d = document.querySelector("details.upd-source"); if (d && !d.open) { d.open = true; d.dispatchEvent(new Event("toggle")); } }); await page.waitForTimeout(300);
  check(await page.locator('[data-focus-key="upd-mirror"]').inputValue() === "", "draft: the unsaved mirror came back on another visit");
  await ctx.close();

  // The GitHub token in its fold: a refused save keeps the fold open with the refusal in it
  ({ ctx, page } = await open(browser));
  await page.route("**/api/update", async (r) => { const resp = await r.fetch(); const j = await resp.json(); j.token = { set: false }; j.check = null; r.fulfill({ json: j }); });
  await page.route("**/api/update/token", (r) => r.fulfill({ status: 400, json: { error: "GitHub не принял токен" } }));
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1800);
  const fold = page.locator("details.upd-token-fold");
  if (await fold.count()) {
    await fold.locator("summary").click(); await page.waitForTimeout(200);
    await page.locator('[data-focus-key="upd-token"]').fill("github_pat_x"); await page.locator('[data-focus-key="upd-token-save"]').click(); await page.waitForTimeout(1200);
    check(await page.evaluate(() => { const d = document.querySelector("details.upd-token-fold"); return !!(d && d.open); }), "draft: the token's fold closed on the save");
    check(await focused(page) === "upd-token", "draft: the focus after the refused token is on " + await focused(page));
  } else check(false, "draft: no GitHub token fold");
  await ctx.close();

  // «Повторить» that failed the same way is said again
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor"); await page.waitForTimeout(1500);
  await page.route("**/api/runtime**", down); await page.route("**/api/clients**", down); await page.route("**/api/connlog**", down);
  await page.evaluate(async () => { S.monPaused = true; await Promise.all([loadClients(), loadConnlog(), loadRuntime()]); render(); });
  await page.waitForTimeout(500);
  const retryBtn = page.locator('#monitor-failed [data-focus-key="retry"]');
  if (await retryBtn.count()) {
    await retryBtn.focus(); await page.keyboard.press("Enter"); await page.waitForTimeout(1200);
    check(await page.locator('#monitor-failed [role="alert"]').count() > 0, "retry: the same failure again is not said");
  } else check(false, "retry: no «Повторить»");
  await ctx.close();

  // Only the journal failing: the live numbers are still asked every 3 s
  let rt = 0;
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
  await page.route("**/api/connlog**", down);
  await page.route("**/api/runtime**", (r) => { rt++; r.continue(); });
  await page.waitForTimeout(400); rt = 0;
  await page.waitForTimeout(18000);
  check(rt >= 5, "journal down: the live numbers asked only " + rt + " times in 18 s");
  await ctx.close();

  // «Трафик» → «Устройства»: the 9-second repaint does not rebuild the table (the focus on a row stayed only by a
  // refocus, which a screen reader reads out again)
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor/devices"); await page.waitForTimeout(2000);
  const rowBtn = page.locator("table.devices .row-link").first();
  if (await rowBtn.count()) {
    await rowBtn.focus();
    await page.evaluate(() => { window.__churn = 0; const el = document.activeElement; el.addEventListener("blur", () => window.__churn++); window.__table = document.querySelector("table.devices"); });
    await page.evaluate(async () => { for (let i = 0; i < 3; i++) { await loadClients(); paintMonitor(); } });
    await page.waitForTimeout(500);
    check(await page.evaluate(() => window.__churn) === 0, "devices: the focused row lost the focus " + await page.evaluate(() => window.__churn) + " times");
    check(await page.evaluate(() => window.__table === document.querySelector("table.devices")), "devices: the table was rebuilt");
  } else check(false, "devices: no table in the demo");
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: keyboard and screen reader checks");
})().catch((e) => { console.error(fails.join("\n")); console.error(e); process.exit(1); });
