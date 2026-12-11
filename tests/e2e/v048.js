// What 0.4.8 added to the panel, against tests/dev_server.py; nothing is applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v048.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

async function open(browser, routes = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  for (const [pat, fn] of Object.entries(routes)) await page.route(pat, fn);
  return { ctx, page };
}

(async () => {
  const browser = await chromium.launch();

  // Screenshot mode: addresses, sites and device names go, the same one gets the same stand-in, and
  // they all come back when it is turned off
  let { ctx, page } = await open(browser);
  await page.goto(URL + "#monitor"); await page.waitForTimeout(1800);
  const before = await page.locator("#content").innerText();
  check(/\b\d{1,3}(\.\d{1,3}){3}\b/.test(before) && /googlevideo\.com/.test(before), "monitor: the demo shows no addresses to hide");
  check(/Apple TV в гостиной|iPhone Ани/.test(before), "monitor: no device names from UniFi's list in the demo");
  await page.keyboard.press("Alt+Shift+KeyS"); await page.waitForTimeout(400);
  const masked = await page.locator("#content").innerText();
  check(!/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(masked), "screenshot mode: an IPv4 address is still on screen");
  check(!/googlevideo\.com/.test(masked), "screenshot mode: a site is still on screen");
  check(!/Apple TV в гостиной|iPhone Ани|MacBook-Pro/.test(masked) && /Устройство \d/.test(masked), "screenshot mode: a device name is still on screen");
  check(/IP-\d/.test(masked) && /host\d+\./.test(masked), "screenshot mode: no stand-ins");
  check(await page.locator('[data-focus-key="shot"][aria-pressed="true"]').count() === 1, "screenshot mode: the header does not say it is on");
  await page.goto(URL + "#debug"); await page.waitForTimeout(1200);  // another page, new content: masked too
  check(!/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(await page.locator("#content").innerText()), "screenshot mode: debug page not masked");
  await page.goto(URL + "#monitor"); await page.waitForTimeout(1500);
  await page.locator('[data-focus-key="shot"]').click(); await page.waitForTimeout(400);
  const after = await page.locator("#content").innerText();
  check(/\b\d{1,3}(\.\d{1,3}){3}\b/.test(after) && !/IP-\d/.test(after), "screenshot mode: off does not bring the text back");
  // the time of day is no IPv6 address, a file name no site
  const kept = await page.evaluate(() => shotMask("22:24:05 config.json 0.4.8 sing-box 1.13.21"));
  check(kept === "22:24:05 config.json 0.4.8 sing-box 1.13.21", "screenshot mask over-reaches: " + kept);
  // review of 0.4.8: whole IPv6 addresses; device names as words; a field's text never masked (it is the
  // value that gets saved); a copy of masked text comes back with the original
  const v6 = await page.evaluate(() => shotMask("2001:db8::1, 2a00:1450:4010:c05::64"));
  check(/^IPv6-\d+, IPv6-\d+$/.test(v6), "screenshot mode: IPv6 masked in part: " + v6);
  const words = await page.evaluate(() => { const was = clientsCache; clientsCache = [{ name: "TV" }]; try { return shotMask("TVbox TV"); } finally { clientsCache = was; } });
  check(/^TVbox \S+ \d+$/.test(words), "screenshot mode: a device name replaced inside a word: " + words);
  const field = await page.evaluate(async () => {
    shotSet(true);
    const ta = h("textarea", {}, "example.org\n10.1.2.3"), copy = h("div", {}, shotMask("example.org"));
    document.body.append(ta, copy);
    await new Promise((r) => setTimeout(r, 50));
    const during = [ta.value, copy.textContent];
    shotSet(false);
    const out = [...during, copy.textContent];
    ta.remove(); copy.remove();
    return out;
  });
  check(field[0] === "example.org\n10.1.2.3", "screenshot mode changed a field's value: " + JSON.stringify(field[0]));
  check(/^host\d+\.org$/.test(field[1]) && field[2] === "example.org", "screenshot mode: a copy of masked text: " + JSON.stringify(field));
  // critique of 0.4.8: an address with its port is no IPv6; hosts drawn in pieces (<wbr>) on «Соединения»;
  // no toast in the picture
  const port = await page.evaluate(() => shotMask("dial tcp 203.0.113.9:443: i/o timeout"));
  check(/^dial tcp IP-\d+:443: i\/o timeout$/.test(port), "screenshot mode: IPv4:port garbled: " + port);
  // review: an IPv6 after «-» or «addr.»; one with an IPv4 tail is one address and comes back whole
  const v6b = await page.evaluate(() => [shotMask("fe80::1-fe80::2"), shotMask("addr.2001:db8::1"), shotUnmask(shotMask("64:ff9b::1.2.3.4"))]);
  check(/^IPv6-\d+-IPv6-\d+$/.test(v6b[0]) && /^addr\.IPv6-\d+$/.test(v6b[1]) && v6b[2] === "64:ff9b::1.2.3.4", "screenshot mode: IPv6 leaks: " + JSON.stringify(v6b));
  const v6port = await page.evaluate(() => destCell({ host: "", ip: "2001:db8::7", port: 443 }).textContent.replace(/\s/g, ""));
  check(v6port === "—[2001:db8::7]:443", "connections: an IPv6 and its port without brackets: " + v6port);
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1800);
  const connsBefore = await page.locator("#content").innerText();
  await page.keyboard.press("Alt+Shift+KeyS"); await page.waitForTimeout(500);
  const conns = await page.locator("#content").innerText();
  check(/github\.com|ya\.ru|youtube\.com/.test(connsBefore), "connections: the demo shows no sites");
  check(!/github\.com|ya\.ru|youtube\.com|googlevideo\.com/.test(conns), "screenshot mode: a site is still on «Соединения»");
  check(!await page.locator(".toast", { hasText: "Режим скриншота" }).count(), "screenshot mode: a toast lands in the screenshot");
  await page.keyboard.press("Alt+Shift+KeyS"); await page.waitForTimeout(400);
  check(/github\.com|ya\.ru|youtube\.com/.test(await page.locator("#content").innerText()), "connections: sites not back after screenshot mode");
  // the shortcuts sheet lists it; English plural rules only for English words
  await page.evaluate(() => shortcutsSheet()); await page.waitForTimeout(300);
  check(/Alt\s*\+\s*Shift\s*\+\s*S/.test(await page.locator(".drawer").last().innerText()), "shortcuts: no Alt+Shift+S");
  const pl = await page.evaluate(() => { const was = LANG; LANG = "en"; try { return plural(5, "ошибка", "ошибки", "ошибок"); } finally { LANG = was; } });
  check(pl === "5 ошибок", "plural: English rules on Russian words: " + pl);
  await ctx.close();

  // audit of 0.4.8: the screenshot button is named by its visible word; no table header without text
  for (const [w, page2] of [[1280, "overview"], [390, "entries"]]) {
    const c = await browser.newContext({ viewport: { width: w, height: 844 } }), p = await c.newPage();
    await p.goto(URL + "#" + page2); await p.waitForTimeout(1500);
    const a = await p.evaluate(() => {
      const b = document.querySelector('[data-focus-key="shot"]');
      return { label: b && b.getAttribute("aria-label"), text: b && b.textContent.trim(), empty: [...document.querySelectorAll("#content th")].filter((th) => !th.textContent.trim() && !th.querySelector("input,button")).length };
    });
    check(!a.label && await p.getByRole("button", { name: "Для скриншота", exact: true }).count() === 1, page2 + " " + w + ": the screenshot button's name is not its word: " + JSON.stringify(a));
    check(a.empty === 0, page2 + " " + w + ": " + a.empty + " table header(s) without text");
    await c.close();
  }

  // the overview: problems in the headline; a draft change marked as not running yet; DPI named
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#overview"); await page.waitForTimeout(2500);
  const head = await page.locator(".card.svc .svc-state").first().innerText();
  check(/Работает · \d+ пробл/.test(head), "overview: «Работает» says nothing of the problems: " + head);
  await page.evaluate(() => { const s = S.cfg.sections.find((x) => x.action === "bypass"); s.tls_fragment = "record"; render(); });
  await page.waitForTimeout(300);
  const flow = await page.locator("ol.flow").innerText();
  check(/обход DPI/.test(flow), "overview: DPI bypass not named in the flow");
  check(/изменена · после «Применить»/.test(flow), "overview: a draft change is drawn as running");
  // review: deleting the first section moves no other one
  const marks = await page.evaluate(() => { S.cfg = JSON.parse(S.applied || S.saved); S.cfg.sections.shift(); render(); return document.querySelectorAll("ol.flow .chip.mark").length; });
  check(marks === 0, "overview: deleting a section marks the others as changed (" + marks + ")");
  await ctx.close();

  // «Напрямую» can split the TLS handshake; the sentence says so
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#sections"); await page.waitForTimeout(1200);
  await page.evaluate(() => editSection(S.cfg.sections.find((s) => s.action === "bypass"), null, undefined, "route"));
  await page.waitForTimeout(500);
  const frag = page.locator('[data-focus-key="tls-frag"]');
  check(await frag.count() === 1, "section editor: no «Обход DPI» for a direct section");
  if (await frag.count()) {
    await frag.selectOption("record"); await page.waitForTimeout(200);
    check(/обходом DPI/.test(await page.locator(".sentence").first().innerText()), "section editor: the sentence does not say «с обходом DPI»");
  }
  await ctx.close();

  // optimize of 0.4.8: the header's buttons come with the state; the page under it must not jump (phone, slow CPU)
  {
    const c = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const p = await c.newPage();
    await (await c.newCDPSession(p)).send("Emulation.setCPUThrottlingRate", { rate: 4 });
    await p.addInitScript(() => { window.__cls = 0; new PerformanceObserver((l) => l.getEntries().forEach((e) => { if (!e.hadRecentInput) window.__cls += e.value; })).observe({ type: "layout-shift", buffered: true }); });
    await p.goto(URL + "#overview"); await p.waitForTimeout(2500);
    const cls = await p.evaluate(() => window.__cls);
    check(cls < 0.02, "overview on a phone: the layout jumps after load (CLS " + cls.toFixed(3) + ")");
    await c.close();
  }

  // «Сохранять IP устройств»: one switch, and switching it on runs the check
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#settings"); await page.waitForTimeout(1500);
  await page.evaluate(() => { ST().preserve_source_ip = false; render(); }); await page.waitForTimeout(300);
  const sw = page.locator("label.checks", { hasText: "Сохранять IP устройств" });
  check(await sw.count() === 1, "settings: «Сохранять IP устройств» is not one switch");
  check(!await page.locator("#content button", { hasText: "Проверить и включить" }).count(), "settings: a second control beside the switch");
  const asked = page.waitForRequest((r) => r.url().includes("/api/srcip/check"), { timeout: 3000 }).then(() => true, () => false);
  await sw.locator(".switch").click();
  check(await asked, "settings: switching «Сохранять IP» on does not run the check");
  // review: on while it checks; switched off meanwhile, the verdict does not turn it back on
  check(await sw.locator("input").isChecked(), "settings: the switch springs back off while it checks");
  check(await page.locator('[data-toast="srcip"][role="status"]').count() === 1, "settings: nothing says the check is running");
  await sw.locator(".switch").click(); await page.waitForTimeout(300);
  check(!await sw.locator("input").isChecked(), "settings: the switch did not go off during the check");
  await page.waitForTimeout(4000);  // the demo answers in 3 s
  check(await page.evaluate(() => !ST().preserve_source_ip), "settings: the check turned «Сохранять IP» back on after it was switched off");
  // on, a redraw, off, on again: every click counts, and the check's verdict stands
  await page.evaluate(() => { ST().preserve_source_ip = false; render(); }); await page.waitForTimeout(300);
  await sw.locator(".switch").click(); await page.waitForTimeout(200);
  await page.evaluate(() => render()); await page.waitForTimeout(200);
  await sw.locator(".switch").click(); await page.waitForTimeout(200);
  check(!await sw.locator("input").isChecked(), "settings: after a redraw the switch cannot be turned off during the check");
  await sw.locator(".switch").click(); await page.waitForTimeout(4000);
  check(await page.evaluate(() => ST().preserve_source_ip === true), "settings: switched on again during the check, the verdict was ignored");
  await ctx.close();

  // Updates: the mirror and proxy, folded while unset
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1500);
  if (!await page.locator(".upd-source").count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); }); await page.waitForTimeout(1200); }
  check(await page.locator("details.upd-source:not([open])").count() === 1, "updates: no folded «Если GitHub недоступен»");
  await ctx.close();

  // Telegram: token → find the chat → on, with the events; the token is never shown
  let ntf = { set: false, bot: null, chat_id: "", events: ["server", "subscription", "dns", "service", "rollback", "update"], quiet: "", api: "", all_events: [], last_error: null, last_sent: null };
  const posts = [];
  ({ ctx, page } = await open(browser, {
    "**/api/notify**": async (r) => {
      const req = r.request();
      if (req.method() === "POST") {
        const b = req.postDataJSON() || {}, u = req.url();
        posts.push([u.replace(/.*\/api\//, ""), b]);
        if (b.token) ntf = Object.assign({}, ntf, { set: true, bot: "123456789" });
        if (u.endsWith("/find-chat")) { ntf = Object.assign({}, ntf, { chat_id: "42" }); return r.fulfill({ json: Object.assign({ found: { chat_id: "42", name: "Owner" } }, ntf) }); }
        if (b.events) ntf = Object.assign({}, ntf, { events: b.events });
      }
      r.fulfill({ json: ntf });
    },
  }));
  await page.goto(URL + "#settings/system"); await page.waitForTimeout(1500);
  if (!await page.locator('[data-focus-key="ntf-token"]').count()) { await page.evaluate(() => { S.page = "settings"; S.setTab = "system"; render(); }); await page.waitForTimeout(1200); }
  await page.locator('[data-focus-key="ntf-token"]').fill("123456789:AAH" + "x".repeat(32));
  await page.locator('[data-focus-key="ntf-token-save"]').click(); await page.waitForTimeout(500);
  await page.locator('[data-focus-key="ntf-find"]').click(); await page.waitForTimeout(500);
  check(await page.locator('[data-focus-key="ntf-test"]').count() === 1, "telegram: not on after the chat was found");
  check(!(await page.locator("#content").innerText()).includes("AAH" + "x".repeat(32)), "telegram: the token is on screen");
  check(!/\bnull\b|undefined/.test(await page.locator('[data-focus-key="notify"]').innerText()), "telegram: «null» on the card");
  await page.locator(".ntf-events label.checks").first().click(); await page.waitForTimeout(400);
  check(posts.some(([u, b]) => u === "notify" && Array.isArray(b.events) && !b.events.includes("server")), "telegram: an event switched off is not saved");
  // failing delivery: not green, the reason in words
  ntf = Object.assign({}, ntf, { last_error: "Telegram ответил 403: Forbidden: bot was blocked by the user", bot_name: "my_home_bot", chat_name: "Owner" });
  await page.evaluate(() => { S.ntf.data = null; S.ntf.loading = false; render(); }); await page.waitForTimeout(800);
  const card = await page.locator('[data-focus-key="notify"]').innerText();
  check(/Сообщения не доходят/.test(card) && /Разблокируйте/.test(card) && !/Forbidden/.test(card), "telegram: a failing delivery reads as fine: " + card.slice(0, 200));
  check(/@my_home_bot/.test(card) && /«Owner»/.test(card), "telegram: the bot and the chat are not named");
  // review: with «Блокировать» the server alert never comes, and the card says so
  await page.evaluate(() => { ST().on_failure = "block"; render(); }); await page.waitForTimeout(300);
  check(/«Сервер секции не отвечает» не приходит: в «Поведение трафика»/.test(await page.locator('[data-focus-key="notify"]').innerText()), "telegram: «Блокировать» and the server alert that never comes");
  await page.evaluate(() => { ST().on_failure = "direct"; render(); }); await page.waitForTimeout(300);
  // review: «Другой бот» with an empty field asks for the token; it does not turn alerts off
  const postsBefore = posts.length;
  await page.locator('[data-focus-key="ntf-other"]').click(); await page.waitForTimeout(400);
  await page.locator('[data-focus-key="ntf-token-save"]').click(); await page.waitForTimeout(400);
  check(posts.length === postsBefore, "telegram: an empty token was sent (it deletes the setup): " + JSON.stringify(posts.slice(postsBefore)));
  check(await page.locator('[data-focus-key="ntf-token"][aria-invalid="true"]').count() === 1, "telegram: no error under an empty token");
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: 0.4.8 checks");
})().catch((e) => { console.error(e); process.exit(1); });
