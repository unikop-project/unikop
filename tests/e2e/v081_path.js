// 0.8.5: what is edited of an entry point leaves the rest of it alone: an "mtu" set by hand was lost with a new name.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_path.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["en", 1280]].map(async ([lang, width]) => {
    const where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1000 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => {
      const j = await (await r.fetch()).json();
      j.config.settings.language = lang;
      j.config.entries = [{ id: "main", name: "Main", port: 51821, mtu: 1500 }, { id: "tv", name: "TV", port: 51822 }];
      return r.fulfill({ json: j });
    });
    await page.goto(URL + "#entries");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page);
    const entries = () => page.evaluate(() => JSON.stringify(S.cfg.entries));
    const sheet = page.locator(".sheet, .editor, [role=dialog]").last();
    const edit = async (key, fill) => {
      await page.locator('[data-focus-key="' + key + '"]').click();
      for (const [i, v] of fill) await sheet.locator("input").nth(i).fill(v);
      await sheet.locator(".btn.primary").last().click();
      await page.waitForFunction(() => !document.querySelector(".sheet"), null, { timeout: 5000 }).catch(() => {});
    };
    await edit("entry:main", [[1, "Home"], [2, "51830"]]);
    check(await entries() === '[{"id":"main","name":"Home","port":51830,"mtu":1500},{"id":"tv","name":"TV","port":51822}]', where + "an edited entry point: " + await entries());
    await edit("entry:tv", [[1, ""]]);
    check((await entries()).endsWith('{"id":"tv","name":"tv","port":51822}]'), where + "one without: " + await entries());
    await edit("add-entry", [[0, "kids"], [1, "Kids"]]);
    check((await entries()).endsWith(',{"id":"kids","name":"Kids","port":51821}]'), where + "a new one: " + await entries());
    await page.unrouteAll({ behavior: "ignoreErrors" });  // the page's own requests are still on their way
  }));
  // After an update the core goes on with the older config: with nothing changed there was no «Применить» at all.
  await Promise.all([["ru", 390, "Применить"], ["en", 1280, "Apply"]].map(async ([lang, width, apply]) => {
    const where = "after an update, " + lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1000 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let rebuild = true;
    const applied = [];
    await page.route("**/api/state", async (r) => {
      const j = await (await r.fetch()).json();
      j.config.settings.language = lang; j.applied = j.config; j.status.config_changed = false; j.status.rebuild = rebuild;
      return r.fulfill({ json: j });
    });
    await page.route("**/api/apply*", (r) => { applied.push(r.request().method()); rebuild = false; return r.fulfill({ json: { ok: true, warnings: [] } }); });
    await page.goto(URL + "#overview");
    const note = page.locator(".svc .svc-note", { hasText: lang === "ru" ? "unikop обновлён" : "unikop is updated" });
    await note.waitFor({ timeout: 8000 }).catch(() => fails.push(where + "nothing says to apply"));
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    check(wide <= 0, where + "wider than the screen by " + wide);
    if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + "/rebuild-" + lang + width + ".png" });
    await note.getByRole("button", { name: apply, exact: true }).click().catch((e) => fails.push(where + e.message));
    await note.waitFor({ state: "detached", timeout: 8000 }).catch(() => fails.push(where + "it stays after the apply"));
    for (let i = 0; i < 50 && !applied.length; i++) await page.waitForTimeout(100);
    check(applied.length === 1, where + "applies sent: " + applied.length);
  }));
  // A refused «Применить» names the section and the list: by its reason the panel took it for a dead server.
  await Promise.all([
    ["ru", 390, "Применить", "секция 'Реклама': набор правил не скачан(ы), а без них секция не действует (блокировка) — применение отменено, работает прежняя конфигурация. Проверьте загрузку списков или уберите их из секции. ads.srs: сервер не ответил вовремя"],
    ["en", 1280, "Apply", "section 'Ads': rule set not downloaded, and without them the section does nothing (block) — apply cancelled, the previous configuration keeps running. Check the list downloads or remove them from the section. ads.srs: could not verify the server's certificate (TLS)"],
  ].map(async ([lang, width, apply, refusal]) => {
    const where = "a refusal, " + lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1000 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => {
      const j = await (await r.fetch()).json();
      j.config.settings.language = lang; j.applied = j.config; j.status.config_changed = false; j.status.rebuild = true;
      return r.fulfill({ json: j });
    });
    await page.route("**/api/apply*", (r) => r.fulfill({ status: 400, json: { error: refusal } }));
    await page.goto(URL + "#overview");
    await page.locator(".svc .svc-note").getByRole("button", { name: apply, exact: true }).click({ timeout: 8000 }).catch((e) => fails.push(where + e.message));
    const said = page.locator(".banner.err").filter({ hasText: "ads.srs" }).first();
    await said.waitFor({ timeout: 8000 }).catch(async () => fails.push(where + "says: " + (await page.locator(".banner").allInnerTexts()).join(" | ")));
    check((await said.innerText().catch(() => "")).includes(refusal), where + "not in full: " + await said.innerText().catch(() => ""));
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + "/refusal-" + lang + width + ".png" });
  }));
  // «Куда пойдёт?» for a device the core takes for itself
  {
    const page = await (await browser.newContext({ viewport: { width: 390, height: 1000 } })).newPage();
    page.on("pageerror", (e) => fails.push("own: script error: " + e.message));
    await page.goto(URL + "#debug");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page);
    const text = await page.evaluate(() => routeVerdict({ host: "192.168.0.42", ips: ["192.168.0.42"], port: 443, applied: true, trail: [],
      verdict: { kind: "own", action: "reject", section: null, outbound: null } }).textContent);
    check(/само ходит через туннель/.test(text) && /доступно как обычно/.test(text) && /^192\.168\.0\.42 → Блокируется/.test(text), "a device the core takes for itself: " + text);
  }
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})();
