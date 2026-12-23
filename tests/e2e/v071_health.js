// 0.7.1: the address of the latency check is looked at where it is typed; a DNS that does not answer under
// «Не переключать» is said on «Обзор».
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_health.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ";
    let applies = 0, failing = false;
    const page = await (await browser.newContext({ viewport: { width, height: 1100 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/apply", (r) => { applies++; return r.fulfill({ status: 400, json: { error: "stop here" } }); });
    await page.route("**/api/state", async (r) => { const j = await (await r.fetch()).json(); j.status.dns_failing = failing; return r.fulfill({ json: j }); });
    const shot = async (n) => { if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "health-" + n + "-" + lang + "-" + width + ".png") }); };
    await page.goto(URL + "#settings");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page);
    if (!ru) await page.evaluate(async () => { await useLang("en"); });
    const own = page.locator('[data-focus-key="latency-url-own"]');
    const type = async (v) => {
      await page.evaluate((x) => { ST().latency_test_url = x || TEST_URLS[0][0]; render(); }, "https://own.example/204");
      await own.fill(v); await own.blur(); await page.waitForTimeout(80);
    };
    const err = () => own.evaluate((e) => { const m = e.dataset.errorId && document.getElementById(e.dataset.errorId); return m && e.getAttribute("aria-invalid") === "true" ? m.textContent : ""; });
    const value = () => page.evaluate(() => ST().latency_test_url);

    // no scheme: https:// is meant, and put there
    await type("cp.example/generate_204");
    check(await value() === "https://cp.example/generate_204" && await own.inputValue() === await value(), where + "https:// not added: " + await value());
    check(await err() === "", where + "a good address is refused");
    for (const v of ["https://1.1.1.1/cdn-cgi/trace", "https://[2606:4700:4700::1111]/x", "https://a.example:8443", "https://a.example?x=1"]) { await type(v); check(await err() === "", where + "refused: " + v); }
    for (const v of ["https://", "https://проверка.рф/204", "ftp://a.example/x", "https://a b.example/"]) { await type(v); check((await err()).includes("https://"), where + "taken: " + v); }

    // http://: said under the field, and «Применить» stops on it
    await type("http://cp.example/204");
    check((await err()).includes("http://"), where + "http:// not refused: " + await err());
    check(await own.evaluate((e) => (e.getAttribute("aria-describedby") || "").includes(e.dataset.errorId)), where + "the error does not describe the field");
    await own.scrollIntoViewIfNeeded(); await shot("field");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    await page.evaluate(() => go("sections")); await page.waitForTimeout(100);
    await page.evaluate(() => saveAndApply()); await page.waitForTimeout(900);
    check(applies === 0, where + "applied with an address no check can use");
    check(await page.evaluate(() => S.page === "settings" && document.activeElement && document.activeElement.dataset.focusKey === "latency-url-own"), where + "«Применить» does not lead to the field");
    check(await err() !== "", where + "the field it leads to is not marked");
    const banner = page.locator(".banner.err");
    check((await banner.innerText()).includes(ru ? "адрес проверки задержки" : "latency test address"), where + "not said why nothing was applied");
    if (!ru) check(!/[а-яё]/i.test(await banner.innerText()), where + "Russian in the banner");
    await shot("apply");
    // one saved before this version does not stand in the way of other edits
    await page.evaluate(() => { const o = JSON.parse(S.saved); o.settings.latency_test_url = "http://cp.example/204"; S.saved = JSON.stringify(o); S.notice = null; return saveAndApply(); });
    await page.waitForTimeout(200);
    check(applies === 1 || await page.evaluate(() => !!(S.notice && S.notice.preflight)), where + "an address saved before stops every «Применить»");

    // a section's own address: the same words, by «Готово»
    await page.evaluate(async () => { S.notice = null; go("sections"); const s = S.cfg.sections.find((x) => (x.connections || []).length); s.urltest = Object.assign({}, s.urltest, { enabled: true, url: "https://own.example/204" }); s.fallback = { enabled: false, groups: [] }; render(); editSection(s, null, undefined, "route"); });
    const ut = page.locator('.drawer [data-field="ut-url"]');
    await ut.waitFor({ state: "attached" });
    await ut.evaluate((e) => { e.closest("details").open = true; });
    await ut.fill("http://own.example/204");
    await page.evaluate(() => { document.querySelector(".drawer")._save(); }); await page.waitForTimeout(150);
    check(await page.locator(".drawer").count() === 1 && (await page.locator(".drawer .field-error").allInnerTexts()).join().includes("http://"), where + "a section takes http://");
    check(await page.locator(".drawer .field-error").count() === 1, where + "the error stands there twice");
    await shot("section");
    await ut.fill("own.example/205"); await ut.blur();
    check(await ut.inputValue() === "https://own.example/205", where + "a section: https:// not added");
    await page.evaluate(() => { closeDrawer(true); });

    // DNS that stays on sing-box and does not answer
    failing = true;
    await page.evaluate(async (en) => { await load(); if (en) await useLang("en"); go("overview"); render(); }, !ru); await page.waitForTimeout(300);
    const dns = page.locator(".banner.warn", { hasText: ru ? "у устройств не открываются сайты" : "sites do not open on the devices" });
    check(await dns.count() === 1, where + "a DNS that does not answer is not said");
    if (await dns.count()) {
      if (!ru) check(!/[а-яё]/i.test(await dns.innerText()), where + "Russian in the DNS banner");
      await dns.scrollIntoViewIfNeeded();
      await shot("dns");
    }
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "«Обзор» wider than the screen");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
