// Checks of what the 0.4.6 critique changed in the panel, against tests/dev_server.py; nothing is applied.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/ux.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

async function open(browser, viewport, { persist, extraServers } = {}) {
  const ctx = await browser.newContext({ viewport });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  if (persist) await page.route("**/api/update", async (r) => {
    const res = await r.fetch(); const j = await res.json(); j.persist = { state: persist }; r.fulfill({ response: res, json: j });
  });
  if (extraServers) await page.route("**/api/state", async (r) => {
    const res = await r.fetch(); const j = await res.json();
    for (let i = 0; i < extraServers; i++) j.config.servers.push({ type: "link", name: "Extra" + i, link: "trojan://pw@x" + i + ".example.com:443#Extra" + i });
    r.fulfill({ response: res, json: j });
  });
  return { ctx, page };
}

(async () => {
  const browser = await chromium.launch();
  const desk = { width: 1280, height: 900 }, phone = { width: 390, height: 844 };

  // F1: unikop not coming back after a firmware update is said on the overview, with the one-click fix
  let { ctx, page } = await open(browser, desk, { persist: "off" });
  await page.goto(URL + "#overview"); await page.waitForTimeout(1500);
  check(await page.locator('[data-focus-key="persist-warn"] [data-focus-key="persist-fix-ov"]').count() === 1, "overview: no firmware-update warning with «Настроить»");
  // F3: the menu counts errors, the same number the overview says
  const nav = await page.locator('.nav [data-page="monitor"] .count').innerText().catch(() => "");
  const line = await page.locator(".svc-line b").first().innerText().catch(() => "");
  // (the demo's errors age out of the 15 minutes: then neither says a number)
  check(nav ? line.startsWith(nav + " ") : !/^\d/.test(line), "menu count «" + nav + "» differs from the overview «" + line + "»");
  // F4: a section keeps its colour when another one is taken out
  const same = await page.evaluate(() => {
    const name = S.cfg.sections[2].name, before = catInfo(name).color, was = S.cfg.sections.slice();
    S.cfg.sections.splice(0, 1); const after = catInfo(name).color; S.cfg.sections = was; return before === after;
  });
  check(same, "a section's colour changed when the first section was removed");
  // F25: an error toast stays until it is closed
  await page.evaluate(() => toast("e2e", "err"));
  await page.waitForTimeout(9500);
  check(await page.locator("#toasts .toast.err").count() === 1, "error toast went away by itself");
  await page.locator("#toasts .toast.err button").click();
  check(await page.locator("#toasts .toast.err").count() === 0, "error toast does not close");
  await ctx.close();

  // F22: the servers search filters in place
  ({ ctx, page } = await open(browser, desk, { extraServers: 4 }));
  await page.goto(URL + "#servers"); await page.waitForTimeout(1200);
  await page.fill('[data-focus-key="srv-q"]', "extra1");
  check(await page.locator("table.servers tbody tr:not([hidden])").count() === 1, "servers search does not filter");
  await ctx.close();

  // F15, F13: logs and the section editor on a phone
  ({ ctx, page } = await open(browser, phone));
  await page.goto(URL + "#logs"); await page.waitForTimeout(1200);
  check(await page.locator(".log-src-sel").isVisible(), "phone logs: no source list");
  check(!(await page.locator(".log-src-seg").isVisible()), "phone logs: source buttons still shown");
  await page.click('[data-focus-key="logs-menu"]');
  const box = await page.locator(".log-acts .menu-pop").boundingBox();
  check(box && box.x >= 0 && box.x + box.width <= phone.width, "phone logs: the «⋯» menu leaves the screen");
  await page.goto(URL + "#sections"); await page.waitForTimeout(800);
  await page.locator("table tbody tr .row-link").nth(1).click(); await page.waitForTimeout(500);
  check(await page.locator(".drawer .side-act.danger .lbl").isVisible(), "phone editor: «Удалить» has no word");
  await ctx.close();

  // Audit: a mid-width screen folds «Условия» into the name cell instead of scrolling the table sideways
  ({ ctx, page } = await open(browser, { width: 1024, height: 800 }));
  await page.goto(URL + "#sections"); await page.waitForTimeout(1000);
  check(!(await page.locator(".sec-table th.md-cond").first().isVisible()), "1024 px: the «Условия» column still shows");
  check(await page.locator(".sec-table .show-md").first().isVisible(), "1024 px: no conditions under the section name");
  check(await page.locator(".sec-table tr.rest .show-md").isVisible(), "1024 px: «Всё остальное» lost its explanation");
  // a check box clicked with the mouse gets no frame (the keyboard one is :focus-visible)
  await page.locator(".sec-table tbody input[type=checkbox]").first().click();
  check(await page.locator(".sec-table tbody input[type=checkbox]").first().evaluate((el) => getComputedStyle(el).boxShadow) === "none", "a clicked check box is framed");
  const wide = await page.locator(".sec-table").evaluate((t) => { const w = t.closest(".table-wrap"); return w ? w.scrollWidth > w.clientWidth + 1 : false; });
  check(!wide, "1024 px: the sections table scrolls sideways");
  // a count after a word is a separate word for a screen reader, not «Все4»
  await page.goto(URL + "#monitor"); await page.waitForTimeout(1200);
  check(await page.getByRole("button", { name: /^Все \d/ }).count() === 1, "segment names run into their counts");
  // the settings tabs name the panel they switch
  await page.goto(URL + "#settings"); await page.waitForTimeout(1000);
  check(await page.locator('[role=tabpanel][aria-labelledby="settab-routing"]').count() === 1, "settings: no tab panel");
  // a focused field is framed by 2 px, not a 1 px colour change
  const f = page.locator('[data-focus-key="latency-url"]').first();
  await f.focus();
  check(/0px 0px 0px 1px/.test(await f.evaluate((el) => getComputedStyle(el).boxShadow)), "focused field has no 2 px frame");
  await ctx.close();

  // Audit: a sideways strip follows the keyboard (a focused settings link stayed off-screen)
  ({ ctx, page } = await open(browser, phone));
  await page.goto(URL + "#settings"); await page.waitForTimeout(1200);
  // the fade on the edge, now set once a frame after render, still marks a strip with more to scroll
  check(await page.locator(".settings-toc.more").count() === 1, "phone settings: no fade on the contents strip");
  const last = page.locator(".settings-toc a, .settings-toc button").last();
  if (await last.count()) {
    await last.evaluate((el) => el.focus({ preventScroll: true })); await page.waitForTimeout(400);  // only the panel may bring it in
    const b = await last.boundingBox();
    check(b && b.x >= 0 && b.x + b.width <= phone.width, "phone settings: the focused contents link is off-screen");
  }
  await ctx.close();

  // A Russian page comes without the English dictionary; choosing English fetches it: no reload,
  // no «leave the page?» question, and an unsaved edit stays
  ({ ctx, page } = await open(browser, desk));
  let asked = false; page.on("dialog", (d) => { asked = true; d.dismiss(); });
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1200);
  check(await page.evaluate(() => Object.keys(enStrings()).length) === 0, "a Russian page carries the English dictionary");
  await page.evaluate(() => { S.cfg.sections[0].enabled = !(S.cfg.sections[0].enabled !== false); });
  const marker = await page.evaluate(() => { window.__same = 1; return changes().length; });
  await page.evaluate(() => { const s = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.value === "en")); s.value = "en"; s.dispatchEvent(new Event("change", { bubbles: true })); });
  await page.waitForTimeout(2500);
  check(await page.textContent("#title") === "Settings", "English chosen: the page is still Russian");
  check(await page.evaluate(() => window.__same === 1), "choosing English reloaded the page");
  check(!asked, "choosing English asked to leave the page");
  check(marker > 0 && await page.evaluate(() => changes().length) === marker, "choosing English lost the unsaved edit");
  await page.evaluate(() => api("language", { method: "PUT", body: { language: "ru" } }));
  await ctx.close();

  // Tables fit the width they are given between a phone and a wide screen, beside the menu or not
  for (const width of [640, 821, 1024]) {
    ({ ctx, page } = await open(browser, { width, height: 800 }));
    for (const hash of ["#sections", "#monitor", "#servers", "#entries"]) {
      await page.goto(URL + hash); await page.waitForTimeout(900);
      const wide = await page.evaluate(() => [...document.querySelectorAll(".table-wrap")].some((w) => w.scrollWidth > w.clientWidth + 1));
      check(!wide, width + " px " + hash + ": a table scrolls sideways");
    }
    await ctx.close();
  }

  // 0.4.6: the menu strip keeps as many pages as fit; «Логи» and «Отладка» are the first to go to «Ещё»
  for (const [width, q, least] of [[900, "?embed=1", 6], [700, "?embed=1", 4], [360, "?embed=1", 3], [390, "", 4]]) {
    ({ ctx, page } = await open(browser, { width, height: 700 }));
    await page.goto(URL + q + "#logs"); await page.waitForTimeout(1000);
    const shown = await page.$$eval(".nav > a.nav-i", (els) => els.filter((e) => e.offsetParent).map((e) => e.dataset.page));
    check(shown.length >= least, width + " px " + q + ": " + shown.length + " pages on the menu strip, " + least + " fit");
    check(!shown.includes("logs") && !shown.includes("debug"), width + " px " + q + ": «Логи»/«Отладка» on the strip while it is short");
    check(await page.evaluate(() => { const s = document.querySelector(".side"); return s.scrollWidth <= s.clientWidth + 1; }), width + " px " + q + ": the menu scrolls sideways");
    await page.click(".nav-more-btn"); await page.waitForTimeout(200);
    const more = await page.$$eval("#nav-more .nav-i", (els) => els.map((e) => e.getAttribute("href")));
    check(more.includes("#logs") && more.includes("#debug") && more.every((h) => !shown.includes(h.slice(1))), width + " px " + q + ": «Ещё» holds " + more.join(" "));
    check(await page.getAttribute(".nav-more-btn", "aria-current") === "page", width + " px " + q + ": «Ещё» not marked while «Логи» is open");
    await ctx.close();
  }

  // 0.4.6: «Применить» appears while a field is typed into, not only once the focus leaves it
  for (const vp of [desk, phone]) {
    ({ ctx, page } = await open(browser, vp));
    await page.goto(URL + "#settings"); await page.waitForTimeout(1000);
    // 0.4.7: with DNS UniFi the field waits under «Дополнительно»
    await page.evaluate(() => { const d = document.querySelector('textarea[placeholder^="https://1.1.1.1"]').closest("details"); if (d) d.open = true; });
    const area = page.locator('textarea[placeholder^="https://1.1.1.1"]');
    await area.focus(); await page.keyboard.type("9.9.9.9 "); await page.waitForTimeout(200);
    check(await area.evaluate((el) => el === document.activeElement), vp.width + " px: the DNS field lost the focus while typing");
    check(await page.locator("#savebar").isVisible() || await page.locator("#top-actions .draft-btn").isVisible(), vp.width + " px: no «Применить» while the field is typed into");
    await ctx.close();
  }

  // 0.4.6 critique: a help near the right edge of a phone stays on the screen
  ({ ctx, page } = await open(browser, phone));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1200);
  for (const b of await page.$$(".help > button")) {
    if (!(await b.isVisible())) continue;
    await b.scrollIntoViewIfNeeded(); await b.click(); await page.waitForTimeout(80);
    const off = await page.evaluate(() => { const p = document.querySelector(".help-pop:not([hidden])").getBoundingClientRect(); return Math.max(p.right - innerWidth, document.documentElement.scrollWidth - innerWidth); });
    check(off <= 0, "phone: a help popover runs " + off + " px off the screen");
    await b.click();
  }
  await ctx.close();

  // 0.4.6 critique: a second server is a spare, not a manual choice nobody makes
  ({ ctx, page } = await open(browser, desk));
  await page.goto(URL + "#sections"); await page.waitForTimeout(900);
  await page.evaluate(() => editSection(null, null, undefined, "route")); await page.waitForTimeout(300);
  for (let k = 0; k < 2; k++) await page.locator(".add-conns button[data-focus-key^='ref:']").first().click();
  await page.waitForTimeout(200);
  check(await page.getAttribute("[data-focus-key='mode:urltest']", "aria-pressed") === "true", "two servers in a new section: not «Самый быстрый»");
  check(await page.locator(".add-conns .btn.primary").count() === 0, "server chips in «Добавить:» are primary buttons");
  await ctx.close();

  // 0.4.7 critique: the rest of the findings
  ({ ctx, page } = await open(browser, desk));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1200);
  // F9: a technical cause reads in plain words, the original under «Подробности»
  const np = await page.evaluate(() => [noteParts("подписка «X» не обновлена: прокси, заданный роутеру (HTTPS_PROXY), не пропустил запрос (ответ 403)"),
    noteParts("IP устройств не сохраняются: ip rule add fwmark 0x1: RTNETLINK answers: File exists"), noteParts("подписка «X» не скачалась: сервер ответил 404"), noteParts("список x не обновлён: [Errno 28] No space left on device")]);
  check(np[0].lead === "подписка «X» не обновлена: прокси в системе роутера не пропустил запрос." && /HTTPS_PROXY/.test(np[0].raw), "F9: HTTPS_PROXY note: " + JSON.stringify(np[0]));
  check(np[1].lead === "IP устройств не сохраняются: роутер не принял сетевое правило." && /RTNETLINK/.test(np[1].raw), "F9: netlink note: " + JSON.stringify(np[1]));
  check(np[2].raw === null && np[3].raw === null, "F9: a plain note got «Подробности»");
  // F14: the overview says the speed now, not the bytes of the open connections
  check(/сейчас ↓/.test(await page.locator("#content").innerText()), "F14: no speed now on the overview");
  // F12: one click tests every server
  await page.goto(URL + "#servers"); await page.waitForTimeout(900);
  check(await page.locator("[data-focus-key='srv-test-all']").count() === 1, "F12: no «Проверить все» on «Серверы»");
  // F11: the result of a check sits under the link, above the name
  await page.evaluate(() => editSharedServer(null, render, "link")); await page.waitForTimeout(300);
  const order = await page.evaluate(() => { const d = document.querySelector(".drawer"), l = d.querySelector('[data-field="link"]'), p = d.querySelector(".check-row"), n = d.querySelector('[data-field="name"]');
    return !!(l && p && n) && !!(l.compareDocumentPosition(p) & 4) && !!(p.compareDocumentPosition(n) & 4); });
  check(order, "F11: the check result is not between the link and the name");
  await page.keyboard.press("Escape");
  // F16: with DNS UniFi the routing tab keeps the rare DNS fields folded
  await page.goto(URL + "#settings"); await page.waitForTimeout(900);
  const hidden = () => page.evaluate(() => { const t = document.querySelector('textarea[placeholder^="https://1.1.1.1"]'); return !t || !t.checkVisibility(); });
  check(!(await hidden()), "F16: «Дополнительно» closed while the demo has static records in it");
  await page.evaluate(() => { S.cfg.settings.static_hosts = ""; render(); }); await page.waitForTimeout(150);
  check(await hidden(), "F16: DNS servers in sight with DNS UniFi and the default server");
  await ctx.close();

  await browser.close();
  for (const f of fails) console.log("FAIL " + f);
  console.log(fails.length ? fails.length + " problem(s)" : "ok: ux checks");
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
