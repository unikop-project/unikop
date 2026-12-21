// 0.5.9: what the review of the panel found: a lost router and a fallen core go unnoticed, a mistyped address
// waits for «Применить», «Открыть секцию» opens a folded editor without the error, a mended step stays red,
// the header is green over problems. And «Логи» with the 500 records full: as many leave at the bottom as come in above, and the record
// being read moved away from under the eyes; and the whole list was built again for each new record.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v059.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function logs(browser, viewport) {
  const ctx = await browser.newContext({ viewport });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  let last = 500;  // the number of the newest record; the router sends the last 500, oldest first
  const t0 = Math.floor(Date.now() / 1000) - 5000;
  await page.route("**/api/logs?*", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify({ cleared_at: null, sources: ["core"], level: "info", truncated: true,
    entries: Array.from({ length: 500 }, (_, i) => last - 499 + i).map((n) => ({ ts: t0 + n, source: "core", level: n % 7 ? "info" : "error", text: "record " + n + (n % 5 ? "" : " a longer one: " + "dial tcp i/o timeout ".repeat(6)) })) }) }));
  await page.goto(URL + "#logs"); await page.waitForSelector("ol.logs li");
  await page.evaluate(() => { S.logs.paused = true; });  // the ticks are ours
  const tick = (n) => { last += n; return page.evaluate(() => loadLogs().then(paintLogs)); };
  const phone = viewport.width < 600, where = viewport.width + " ";
  // the record at the middle of the screen, scrolled into the list
  await page.evaluate((ph) => { const b = document.getElementById("logs-body"), li = document.querySelectorAll("ol.logs li")[200];
    if (ph) window.scrollTo(0, li.getBoundingClientRect().top + scrollY - 300); else b.scrollTop = li.offsetTop - b.offsetTop - 100; }, phone);
  await sleep(200);
  const at = (text) => page.evaluate((t) => { const li = [...document.querySelectorAll("ol.logs li")].find((x) => x.querySelector(".log-text").textContent.includes(t)); return li && Math.round(li.getBoundingClientRect().top); }, text);
  await page.evaluate(() => { document.querySelectorAll("ol.logs li")[200]._mine = true; });
  const y = await at("record 300");
  check(y > 0 && y < viewport.height, where + "the case is not set up: record 300 at " + y);
  for (const n of [5, 40]) {
    await tick(n); await sleep(200);
    const now = await at("record 300");
    check(Math.abs(now - y) <= 2, where + "the record being read moved from " + y + " to " + now + " when " + n + " came in");
  }
  check(await page.evaluate(() => [...document.querySelectorAll("ol.logs li")].some((x) => x._mine)), where + "the list was built again for a new record");
  const order = await page.evaluate(() => [...document.querySelectorAll("ol.logs li .log-text")].map((x) => +/record (\d+)/.exec(x.textContent)[1]));
  check(order.length === 500 && order.every((n, i) => n === 545 - i), where + "records out of order: " + order.length + " " + order.slice(0, 4));
  // the search and back
  await page.evaluate(() => { S.logs.q = "a longer"; paintLogs(); });
  check(await page.evaluate(() => document.querySelectorAll("ol.logs li").length) === 100, where + "the search");
  await page.evaluate(() => { S.logs.q = "nothing like it"; paintLogs(); });
  check(await page.evaluate(() => !document.querySelector("ol.logs") && !!document.querySelector("#logs-body .empty")), where + "the search with no result");
  await page.evaluate(() => { S.logs.q = ""; paintLogs(); });
  check(await page.evaluate(() => document.querySelectorAll("ol.logs li").length) === 500, where + "the search cleared");
  // a reader at the top keeps seeing the newest
  await page.evaluate(() => { window.scrollTo(0, 0); document.getElementById("logs-body").scrollTop = 0; });
  await tick(3); await sleep(200);
  const top = await page.evaluate(() => [scrollY, document.getElementById("logs-body").scrollTop, document.querySelector("ol.logs li .log-text").textContent]);
  check(top[0] === 0 && top[1] === 0 && /record 548/.test(top[2]), where + "at the top: " + top);
  await ctx.close();
}

async function open(browser, viewport, hash, lang) {
  const ctx = await browser.newContext({ viewport, locale: lang || "ru-RU" });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  await page.goto(URL + "#" + hash);
  await page.waitForFunction(() => typeof render === "function" && render.page && !go.settling);
  return page;
}
const text = (page, sel) => page.evaluate((s) => { const el = document.querySelector(s); return el ? el.textContent : ""; }, sel);

// The router gone and back; the core fallen while the page is open.
async function link(browser, viewport) {
  const where = viewport.width + " ";
  const page = await open(browser, viewport, "overview");
  const card = () => text(page, '[data-focus-key="svc"]'), top = () => text(page, "#top-actions .state");
  check(/Работает/.test(await card()), where + "the case is not set up: " + await card());
  const off = (r) => r.abort();
  await page.route("**/api/**", off);
  await page.evaluate(() => beat());
  check(/Работает/.test(await card()), where + "one lost request is said as an outage");
  await page.evaluate(() => Promise.all([loadRuntime(), loadConnlog(), loadRuntime()]));
  check(/Работает/.test(await card()), where + "several requests lost at once are said as an outage");
  await page.waitForFunction(() => /Нет связи с роутером/.test(document.querySelector('[data-focus-key="svc"]').textContent), null, { timeout: 9000 }).catch(() => fails.push(where + "the router is gone, «Обзор» says nothing"));
  check(!/проблем|Работает/.test((await card()).split("Проверьте")[0]), where + "a count of problems without a router: " + await card());
  await page.evaluate(() => go("sections")); await sleep(600);
  check(/Нет связи с роутером/.test(await top()), where + "the header without a router: " + await top());
  await page.evaluate(() => go("monitor")); await sleep(600);
  check(/Нет связи с роутером/.test(await text(page, "#content .conn-down")), where + "«Трафик» without a router");
  await page.evaluate(() => go("overview")); await sleep(600);
  await page.unroute("**/api/**", off);
  await page.click('[data-focus-key="link-retry"]');
  await page.waitForFunction(() => /Работает/.test(document.querySelector('[data-focus-key="svc"]').textContent), null, { timeout: 4000 }).catch(() => fails.push(where + "«Повторить» did not bring the state back"));
  check(await page.evaluate(() => document.activeElement.dataset.focusKey) === "svc", where + "«Повторить» left the keyboard nowhere");
  // the link comes back under an open card: the banner of «Трафик» goes once the card is closed
  await page.evaluate(() => go("monitor")); await sleep(600);
  await page.route("**/api/**", off);
  await page.evaluate(async () => { await beat(); await beat(); }); await sleep(200);
  await page.evaluate(() => document.querySelector("#content tr.clickable").click());
  await page.unroute("**/api/**", off);
  await page.evaluate(() => beat()); await sleep(500);
  await page.evaluate(() => closeDrawer()); await sleep(500);
  check(await page.evaluate(() => !document.querySelector(".conn-down")), where + "«Нет связи» stays on «Трафик» after the card is closed");
  await page.evaluate(() => go("overview")); await sleep(600);
  // the session over: 401, or UniFi's login page with 200
  for (const how of [{ status: 401, contentType: "application/json", body: "{}" }, { status: 200, contentType: "text/html", body: "<!doctype html><title>UniFi</title>" }]) {
    const out = (r) => r.fulfill(how);
    await page.route("**/api/**", out);
    await page.evaluate(async () => { await beat(); await beat(); }); await sleep(200);
    check(/Сессия UniFi истекла/.test(await card()) && /Обновить страницу/.test(await card()), where + "a session over (" + how.status + "): " + await card());
    await page.unroute("**/api/**", out);
    await page.evaluate(() => beat()); await sleep(500);
  }
  // nginx answers for a panel service that is down
  const bad = (r) => r.fulfill({ status: 502, contentType: "text/html", body: "<html>502</html>" });
  await page.route("**/api/**", bad);
  await page.evaluate(async () => { await beat(); await beat(); }); await sleep(200);
  check(/Панель на роутере не отвечает/.test(await card()) && /systemctl restart unikop-api/.test(await card()), where + "502 of nginx: " + await card());
  await page.unroute("**/api/**", bad);
  await page.evaluate(() => beat()); await sleep(600);
  // the core falls: the traffic's own error comes first, the state follows without a reload
  const st = await page.evaluate(() => api("status"));
  await page.route("**/api/status", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(Object.assign({}, st, { service: "failed", unit: { result: "exit-code", exit: "1" } })) }));
  await page.route("**/api/runtime", (r) => r.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "Clash API недоступен: <urlopen error [Errno 111] Connection refused>" }) }));
  check(/Ядро не отвечает/.test(await page.evaluate(() => plainError("Clash API недоступен: <urlopen error [Errno 111] Connection refused>").text)), where + "a dead core reads as a server not reached");
  await page.evaluate(() => loadRuntime());
  await page.waitForFunction(() => /Служба упала/.test(document.querySelector('[data-focus-key="svc"]').textContent), null, { timeout: 4000 }).catch(() => fails.push(where + "the core fell, «Обзор» says nothing"));
  await page.context().close();
}

// The addresses of a section: the table the router's parser is tested with (tests/test_059.py).
async function addresses(browser, viewport) {
  const where = viewport.width + " ";
  const page = await open(browser, viewport, "sections");
  const table = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "../fixtures/destinations.json"), "utf8"));
  const wrong = await page.evaluate((t) => [
    ...t.ok.filter((x) => { const r = destClean(x); return r.bad.length || r.text !== x; }).map((x) => "refused or changed: " + x),
    ...t.bad.filter((x) => !destClean(x).bad.length).map((x) => "taken: " + x),
    ...t.clean.filter(([a, b]) => { const r = destClean(a); return r.bad.length || r.text !== b; }).map(([a]) => "not cleaned: " + a + " → " + destClean(a).text)], table);
  check(!wrong.length, where + wrong.join("; "));
  const name = await page.evaluate(() => { const s = S.cfg.sections.find((x) => x.action === "connection"); editSection(s, null, undefined, "cond"); return s.name; });
  const box = page.locator('.drawer [data-field="dest"]'), save = page.locator(".drawer footer .btn.primary");
  await box.fill("example.com\n1.2.3.256"); await save.click();
  check(/Не похоже на домен или адрес: «1\.2\.3\.256»/.test(await text(page, ".drawer .field-error")), where + "a mistyped address passes «Готово»");
  check(await page.evaluate(() => !!document.querySelector(".drawer .step.err")), where + "its step is not marked");
  await box.fill("example.com\n1.2.3.25");
  check(await page.evaluate(() => !document.querySelector(".drawer .step.err") && document.querySelector("#step-h-cond .step-n").textContent === "1"), where + "the step stays red after the mistake is mended");
  await box.fill("https://example.com/watch?v=1\na.com, b.com"); await save.click(); await sleep(300);
  check(await page.evaluate((n) => !topDrawer() && S.cfg.sections.find((s) => s.name === n).destinations, name) === "example.com\na.com\nb.com", where + "a pasted link did not become its domain");
  check(/Из ссылок взяты/.test(await text(page, "#toasts")), where + "the change of a link is not said");

  // the router refuses the draft: «Открыть секцию» opens on the step and the field, with its words
  let why = "секция '" + name + "', «Домены и IP-адреса»: не похоже на домен или адрес: 'x y'";
  await page.route("**/api/apply", (r) => r.fulfill({ status: 400, contentType: "application/json", body: JSON.stringify({ error: why }) }));
  const refused = async () => {
    await page.evaluate(() => saveAndApply(true));
    await page.locator(".banner.err .toolbar .btn", { hasText: "Открыть секцию" }).click();
    await sleep(300);
    return page.evaluate(() => { const d = topDrawer(), f = document.activeElement; return { step: (d.querySelector(".step.open .step-h") || {}).id, err: !!d.querySelector(".step.open.err"), field: f.dataset.field || "", msg: (d.querySelector(".field-error,.form-error") || {}).textContent || "" }; });
  };
  let r = await refused();
  check(r.step === "step-h-cond" && r.err && r.field === "dest" && r.msg.includes("'x y'"), where + "a refused address: " + JSON.stringify(r));
  await box.fill("example.com");
  check(await page.evaluate(() => !document.querySelector(".drawer .step.err")), where + "the refused step stays red after the edit");
  // the mistake mended and kept: the old refusal is not about this section any more
  await save.click(); await sleep(200);
  await page.locator(".banner.err .toolbar .btn", { hasText: "Открыть секцию" }).click(); await sleep(300);
  check(await page.evaluate(() => !document.querySelector(".drawer .step.err,.drawer .field-error")), where + "a mended section opens with the old error");
  await page.evaluate(() => closeDrawer(true));
  why = "секция '" + name + "', «Порты»: '99999' — порт вне 1–65535";
  r = await refused();
  check(r.step === "step-h-cond" && r.field === "ports" && r.msg.includes("99999"), where + "refused ports: " + JSON.stringify(r));
  await page.evaluate(() => closeDrawer(true));
  why = name + "/NL: сервер не принят ядром";
  r = await refused();
  check(r.step === "step-h-route" && r.err && r.msg.includes("не принят"), where + "a refused server: " + JSON.stringify(r));
  await page.context().close();
}

// The check after an apply (from another tab or this one), first seen by the question about the state.
async function applyCheck(browser, viewport) {
  const where = viewport.width + " ";
  const page = await open(browser, viewport, "sections");
  const now = Math.floor(Date.now() / 1000);
  let ac = { id: "a1", state: "checking", at: now, deadline: now + 90 };
  const real = await page.evaluate(() => api("status"));
  await page.route("**/api/status", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify(Object.assign({}, real, { apply_check: ac })) }));
  await page.route("**/api/applycheck", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify({ apply_check: ac }) }));
  await page.route("**/api/state", async (r) => { const got = await r.fetch(), body = await got.json(); body.status.apply_check = ac; await r.fulfill({ response: got, json: body }); });
  // an edit of this tab, not applied
  await page.evaluate(() => { S.cfg.sections[1].destinations = "mine.example"; render(); return beat(); });
  check(/Проверяю, что после применения/.test(await text(page, "#content")), where + "the check is not shown");
  ac = Object.assign({}, ac, { state: "failed", failed: ["core"], left: 80 });
  await page.evaluate(() => beat());
  check(/Вернуть сейчас/.test(await text(page, "#content")), where + "the choice after a failed check is not shown when the state's question saw it first");
  ac = { id: "a1", state: "rolled_back", at: now, back_at: now, by: "auto", failed: ["core"] };
  const again = page.waitForRequest((r) => /api\/state$/.test(r.url()), { timeout: 4000 }).then(() => true, () => false);
  await page.evaluate(() => beat());
  check(await again, where + "the configuration put back was not read again");
  await sleep(300);
  check(/Прежняя конфигурация возвращена/.test(await text(page, "#content")), where + "the return is not said");
  check(await page.evaluate(() => dirty() && S.cfg.sections[1].destinations) === "mine.example", where + "an apply from another tab threw this tab's draft away");
  await page.context().close();
}

// The router puts the configuration before the apply back: what this tab holds then.
async function rolledBack(browser, viewport) {
  const where = viewport.width + " ";
  for (const how of ["nothing open", "a device card open", "a section card open", "an edit while the state loads"]) {
    const page = await open(browser, viewport, "monitor");
    await page.waitForSelector("#content tr.clickable");
    let ac = { id: "a1", state: "failed", failed: ["core"], left: 60 }, wait = 0;
    await page.route("**/api/applycheck", (r) => r.fulfill({ contentType: "application/json", body: JSON.stringify({ apply_check: ac }) }));
    await page.route("**/api/state", async (r) => { const got = await r.fetch(), body = await got.json(); body.status.apply_check = ac; await sleep(wait); await r.fulfill({ response: got, json: body }); });
    // this tab has applied a broken configuration: it is the saved one here
    await page.evaluate((c) => { S.cfg.sections[0].destinations = "broken.example"; S.saved = S.applied = JSON.stringify(S.cfg); S.busy = true; acSet(c); }, ac);
    if (how === "a device card open") await page.evaluate(() => document.querySelector("#content tr.clickable").click());
    if (how === "a section card open") await page.evaluate(() => editSection(S.cfg.sections[0]));
    if (/edit/.test(how)) wait = 700;
    ac = { id: "a1", state: "rolled_back", at: 1, back_at: 1, by: "auto", failed: ["core"] };
    const turn = page.evaluate((c) => acTurn(acState(), c).then(() => { S.busy = false; }), ac);
    if (wait) { await sleep(250); await page.evaluate(() => { S.cfg.sections[1].destinations = "mine.example"; }); }
    await turn; await sleep(200);
    if (/card/.test(how)) { await page.evaluate(() => closeDrawer()); await sleep(200); }
    const r = await page.evaluate(() => ({ dirty: !!dirty(), first: S.cfg.sections[0].destinations || "", second: S.cfg.sections[1].destinations || "" }));
    if (wait) check(r.dirty && r.second === "mine.example", where + how + ": the edit is lost");
    else check(!r.dirty && r.first !== "broken.example", where + how + ": the broken configuration became a draft");
    await page.context().close();
  }
}

// The header's count and the result of «Применить» on the next page.
async function header(browser, viewport) {
  const where = viewport.width + " ";
  const page = await open(browser, viewport, "overview");
  await page.evaluate(async () => { ST().preserve_source_ip = false; ST().excluded_devices = ["192.168.1.9"]; await loadConnlog(); render(); });
  const n = /(\d+) проблем/.exec(await text(page, '[data-focus-key="svc"] .svc-state'));
  check(n, where + "the case is not set up: no problems on «Обзор»");
  await page.evaluate(() => go("sections")); await sleep(600);
  const st = await page.evaluate(() => { const b = document.querySelector("#top-actions .state"); return { tag: b.tagName, text: b.textContent, warn: !!b.querySelector(".dot.warn") }; });
  check(n && st.tag === "BUTTON" && st.warn && st.text.includes(n[0]), where + "the header is not of one mind with «Обзор»: " + JSON.stringify(st) + " / " + (n && n[0]));
  // a page that does not ask for the journal itself: asked along with the state
  const asked = page.waitForRequest((r) => /api\/connlog/.test(r.url()), { timeout: 3000 }).then(() => true, () => false);
  await page.evaluate(() => beat());
  check(await asked, where + "the header's count is not refreshed on «Секции»");
  await page.click("#top-actions .state"); await sleep(600);
  check(await page.evaluate(() => S.page) === "overview", where + "the count leads nowhere");

  await page.evaluate(() => { S.notice = { kind: "ok", title: "Применено в 12:00 — служба работает", lines: ["строка итога"], warnings: [], snapshot: "x", snapshotAt: Date.now() / 1000 }; rememberApply("x"); render(); });
  const undo = () => page.evaluate(() => [...document.querySelectorAll("#content .btn")].filter((b) => /Вернуть как было/.test(b.textContent)).length);
  check(await undo() === 1, where + "«Вернуть как было» twice on one page: " + await undo());
  await page.evaluate(() => go("servers")); await sleep(600);
  check(/Применено в 12:00/.test(await text(page, ".banner.mini")) && !/строка итога/.test(await text(page, "#content")), where + "the result is not one line on the next page");
  await page.click('[data-focus-key="notice-more"]');
  check(/строка итога/.test(await text(page, "#content .banner")), where + "«Подробнее» does not open the result");
  await page.evaluate(() => go("overview")); await sleep(600);
  check(await undo() === 1, where + "no way back on «Обзор»: " + await undo());
  await page.context().close();
}

(async () => {
  const browser = await chromium.launch();
  await Promise.all([{ width: 1280, height: 800 }, { width: 390, height: 844 }].map((v) => logs(browser, v)));
  for (const v of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) await Promise.all([link, addresses, header, applyCheck, rolledBack].map((f) => f(browser, v)));
  await browser.close();
  if (fails.length) { console.log("FAIL\n" + fails.join("\n")); process.exit(1); }
  console.log("v059: ok");
})();
