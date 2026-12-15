// Logic errors the audit of 0.5.0 found: what a table counts against what its rows show, edits that
// were not edits, undo on a draft that has moved on. Against tests/dev_server.py; nothing is applied.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/logic.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function open(browser, routes = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  for (const [pat, fn] of Object.entries(routes)) await page.route(pat, fn);
  return { ctx, page };
}
// /api/state with something added to the saved configuration
const stateWith = (add) => async (r) => {
  const res = await r.fetch(), j = await res.json();
  for (const c of [j.config, j.applied]) if (c) add(c);
  r.fulfill({ response: res, json: j });
};
const extraServers = (n) => (c) => { for (let i = 1; i <= n; i++) c.servers.push({ type: "link", name: "Extra " + i, link: "vless://11111111-1111-1111-1111-111111111111@ex" + i + ".example.com:443?security=tls#Extra" + i }); };
const refsOk = (page) => page.evaluate(() => S.cfg.sections.every((s) => (s.connections || []).every((c) => c.type !== "server" || S.cfg.servers.some((x) => x.name === c.name))));
const draft = (page) => page.evaluate(() => changes().map((c) => c.text + (c.detail && c.detail.length ? " [" + c.detail.join("; ") + "]" : "")));

(async () => {
  const browser = await chromium.launch();
  let ctx, page;

  // 1. A server renamed from inside an open section editor: the section follows
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#sections"); await sleep(1300);
  {
    const i = await page.evaluate(() => S.cfg.sections.findIndex((s) => (s.connections || []).some((c) => c.type === "server")));
    const was = await page.evaluate((i) => S.cfg.sections[i].connections.find((c) => c.type === "server").name, i);
    await page.click('[data-focus-key="sec:' + i + '"]'); await sleep(400);
    await page.click('[data-focus-key="step:route"]').catch(() => {}); await sleep(300);
    await page.locator('.drawer [data-focus-key="conn:0"]').click(); await sleep(500);
    await page.locator('.drawer [data-field="name"]').last().fill(was + "-new");
    await page.locator(".drawer").last().locator("footer .btn.primary").click(); await sleep(1500);
    check(await page.locator(".drawer").count() === 1, "rename: the server card did not close");
    check(!(await page.locator(".drawer .list .bad").count()), "rename: the open section lists the server as gone");
    check(await page.evaluate(() => !topDrawer()._dirty()), "rename: the section editor counts the rename as its own change");
    await page.locator(".drawer footer .btn.primary").click(); await sleep(500);
    check(await refsOk(page), "rename: the section was saved with a server that is not in «Серверы»");
  }
  await ctx.close();

  // 2. «Выбрать все» under a search takes the found rows only; the order arrows wait for the full list
  ({ ctx, page } = await open(browser, { "**/api/state": stateWith((c) => c.sections.push({ name: "Игры", action: "bypass", lists: [], destinations: "steampowered.com", enabled: true, connections: [], urltest: { enabled: false }, fallback: { enabled: false, groups: [] }, rule_sets: [] })) }));
  await page.goto(URL + "#sections"); await sleep(1300);
  {
    await page.fill('[data-focus-key="sec-filter"]', "игры"); await sleep(250);
    const visible = await page.locator(".sec-table tbody tr[data-q]:not(.hidden-row)").count();
    await page.locator('[data-focus-key="tick:all"]').check(); await sleep(250);
    const picked = await page.evaluate(() => S.secSel.size);
    check(visible === 1 && picked === 1, "sections: «выбрать все» under a search picked " + picked + " with " + visible + " in sight");
    await page.locator(".sel-bar button", { hasText: "Выключить" }).click(); await sleep(250);
    const off = await page.evaluate(() => S.cfg.sections.filter((s) => s.enabled === false).map((s) => s.name));
    check(off.join() === "Игры", "sections: «Выключить» switched off " + off.join(", "));
    const arrows = await page.evaluate(() => { const b = document.querySelector(".sec-table tbody tr[data-q]:not(.hidden-row) td.order .order"); return b ? getComputedStyle(b).visibility : "none"; });
    check(arrows !== "visible", "sections: the order arrows work under a search (they swap with hidden rows)");
  }
  await ctx.close();

  // 3a. «Вернуть» of a deleted section after the draft was thrown away: no second copy
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#sections"); await sleep(1300);
  {
    await page.locator('[data-focus-key="sec:1"]').click(); await sleep(400);
    await page.locator(".drawer .side-act.danger").click(); await sleep(300);
    await page.evaluate(() => discard()); await sleep(300);
    const t = page.locator("#toasts .toast", { hasText: "удалена" });
    if (await t.count()) { await t.locator("button").click(); await sleep(300); }
    const names = await page.evaluate(() => S.cfg.sections.map((s) => s.name));
    check(new Set(names).size === names.length, "undo: a deleted section came back twice: " + names.join(", "));
    check(await page.evaluate(() => !dirty() || changes().length > 0), "undo: the draft is changed with nothing in the list of changes");
  }
  await ctx.close();

  // 3b. «Вернуть» of «Убрать неиспользуемые» after a rename keeps the rename; 10. the search of «Серверы»
  // does not hide rows once its box is gone
  ({ ctx, page } = await open(browser, { "**/api/state": stateWith(extraServers(3)) }));
  await page.goto(URL + "#servers"); await sleep(1300);
  {
    const used = await page.evaluate(() => S.cfg.servers.find((c) => serverUsers(c.name).length).name);
    await page.fill('[data-focus-key="srv-q"]', used); await sleep(200);
    await page.locator("button", { hasText: "Убрать неиспользуемые" }).click(); await sleep(400);
    const hidden = await page.locator(".card tbody tr[hidden]").count(), box = await page.locator('[data-focus-key="srv-q"]').count();
    check(box === 1 || hidden === 0, "servers: " + hidden + " rows stay hidden by a search whose box is gone");
    await page.evaluate(() => { S.srvQ = ""; render(); }); await sleep(200);
    await page.locator(".card tbody .row-link", { hasText: new RegExp("^" + used + "$") }).click(); await sleep(500);
    await page.locator('.drawer [data-field="name"]').fill(used + "2");
    await page.locator(".drawer footer .btn.primary").click(); await sleep(1300);
    const t = page.locator("#toasts .toast", { hasText: "не используются" });
    if (await t.count()) { await t.locator("button").click(); await sleep(300); }
    check(await refsOk(page), "undo: «Вернуть» of the unused servers undid a rename made since: a section points at a server that is gone");
  }
  await ctx.close();

  // 4. Looking at a section, or typing into a field and emptying it, is not a change
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#sections"); await sleep(1300);
  {
    const i = await page.evaluate(() => S.cfg.sections.findIndex((s) => s.action === "connection"));
    await page.locator('[data-focus-key="sec:' + i + '"]').click(); await sleep(400);
    await page.click('[data-focus-key="step:route"]'); await sleep(300);
    check(await page.evaluate(() => !topDrawer()._dirty()), "section: opening «Куда отправлять» made the card changed");
    await page.locator(".drawer footer .btn.primary").click(); await sleep(400);
    check((await draft(page)).length === 0 && await page.evaluate(() => !dirty()), "section: «Готово» with nothing touched left a change: " + (await draft(page)).join(" | "));
    await page.evaluate(() => { discard(); render(); }); await sleep(200);
    await page.locator('[data-focus-key="sec:0"]').click(); await sleep(400);
    await page.click('[data-focus-key="step:cond"]'); await sleep(200);
    await page.locator(".drawer details.fold summary").first().click().catch(() => {}); await sleep(150);
    await page.fill('.drawer [data-field="ports"]', "443"); await page.fill('.drawer [data-field="ports"]', "");
    check(await page.evaluate(() => !topDrawer()._dirty()), "section: a port typed and removed made the card changed");
    await page.locator(".drawer footer .btn.primary").click(); await sleep(400);
    check((await draft(page)).length === 0 && await page.evaluate(() => !dirty()), "section: a port typed and removed left a change: " + (await draft(page)).join(" | "));
  }
  await ctx.close();

  // 5. The language is written into config.json: the panel takes the new revision
  let lang = null;
  ({ ctx, page } = await open(browser, {
    "**/api/language": (r) => { lang = r.request().postDataJSON().language; r.fulfill({ json: { language: lang } }); },
    "**/api/state": async (r) => {
      const res = await r.fetch(), j = await res.json();
      if (lang) { for (const c of [j.config, j.applied]) if (c) c.settings.language = lang; j.revision = "rev-after-language"; }
      r.fulfill({ response: res, json: j });
    } }));
  await page.goto(URL + "#settings/system"); await sleep(1300);
  await page.locator('[data-focus-key="lang"]').selectOption("en"); await sleep(1800);
  check(await page.evaluate(() => S.revision) === "rev-after-language", "language: the panel kept the old revision (the next «Применить» is refused)");
  // 14. English: the quotes pair up, and a hint names the option as the list does
  check(await page.evaluate(() => T("Сервер «") + "NL" + T("»: ")) === 'Server "NL": ', "en: " + await page.evaluate(() => T("Сервер «") + "NL" + T("»: ")));
  check(await page.evaluate(() => T("Сколько пишет служба. «Всё и отладка» — для разбора проблем: журнал быстро растёт.").includes(T("Всё и отладка"))), "en: the hint names a log level the list does not have");
  await ctx.close();

  // 6. «Что не работает»: a card and its «Показать» count the same rows; 15. no two rows share a key
  ({ ctx, page } = await open(browser, { "**/api/connlog": async (r) => {
    const res = await r.fetch(), j = await res.json(), now = Date.now() / 1000;
    const e = (ago, host, outbound, text, source) => ({ ts: now - ago, first: now - ago, level: "error", source: source || "192.168.0.20", host, port: "443", outbound, chain: outbound ? [outbound] : [], text });
    j.errors.push(e(100, "same.example.com", "", "dial tcp 1.2.3.4:443: i/o timeout"), e(100, "same.example.com", "", "dial tcp 1.2.3.4:443: connection reset by peer", "192.168.0.31"),
      e(90, "a.example.org", "", "dns: exchange4: context deadline exceeded"), e(80, "b.example.org", "", "process DNS packet: timeout"),
      e(70, "rutracker.org", "direct", "outbound/direct: dial tcp 5.5.5.5:443: i/o timeout"), e(60, "c.example.org", "direct", "dns: lookup c.example.org: no such host"));
    r.fulfill({ response: res, json: j });
  } }));
  await page.goto(URL + "#monitor"); await sleep(1800);
  {
    await page.evaluate(() => { S.monPaused = true; });
    const dups = await page.evaluate(() => { const seen = new Set(), d = []; connEntries().forEach((c) => { if (seen.has(c.key)) d.push(c.key); seen.add(c.key); }); return d.length; });
    check(dups === 0, "journal: " + dups + " rows share a key with another (they open and close together)");
    const probs = await page.evaluate(() => problems().map((p) => [p.key, p.rows.length, problemTitle(p)]));
    check(!probs.some(([k]) => k === "srv:direct"), "problems: a DNS failure on the way out directly is titled as a server: " + probs.map((p) => p[2]).join(" | "));
    for (const [key, n, title] of probs) {
      await page.evaluate(() => { resetFilters(); S.monView = "devices"; showAllProblems = true; failOpen = true; render(); }); await sleep(250);
      const btn = page.locator('[data-focus-key="prob:' + key + '"]');
      if (!(await btn.count())) { check(false, "problems: no «Показать» for " + title); continue; }
      await btn.click(); await sleep(350);
      const shown = await page.locator("#monitor-body tr.err-row").count();
      check(shown === n, "problems: «" + title + "» counts " + n + ", «Показать» lists " + shown);
    }
  }
  await ctx.close();

  // 7–9. «Трафик»: the menu counter, a group against its rows, «за 15 мин» under a filter
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#overview"); await sleep(1500);
  {
    const nav = () => page.evaluate(() => { const c = document.querySelector('#nav [data-page="monitor"] .count'); return c && !c.hidden ? c.textContent.trim() : ""; });
    await page.waitForFunction(() => S.connlog && !S.connlog.error, null, { timeout: 8000 }).catch(() => {});
    await page.evaluate(() => render());
    const elsewhere = await nav();
    await page.goto(URL + "#monitor/conns?win=all"); await sleep(1500);
    await page.evaluate(() => { S.monPaused = true; paintCounts(); });
    check(await nav() === elsewhere, "menu: «Трафик» counts " + elsewhere + " on other pages and " + await nav() + " on its own");
    for (const group of ["host", "device"]) {
      const keys = await page.evaluate((g) => { resetFilters(); S.connWindow = "all"; S.connGroup = g; render(); return [...document.querySelectorAll("table.connlog.grouped .row-link")].map((b) => b.dataset.focusKey); }, group);
      for (const k of keys) {
        await page.evaluate((g) => { resetFilters(); S.connWindow = "all"; S.connGroup = g; render(); }, group); await sleep(120);
        const row = page.locator('table.connlog.grouped tr:has([data-focus-key="' + k.replace(/"/g, '\\"') + '"])');
        const cells = await row.locator("td.num").allInnerTexts(), n = +cells[0], errs = cells[1].trim() === "—" ? 0 : +cells[1];
        await row.locator(".row-link").click(); await sleep(200);
        const got = await page.evaluate(() => { const all = connFiltered(connEntries()); return [all.length, all.filter((c) => c.state === "error").length]; });
        check(got[0] === n && got[1] === errs, "groups: " + k + " counts " + n + " with " + errs + " errors, opens " + got[0] + " with " + got[1]);
      }
    }
    // a device, then an address inside it: the two narrow together
    {
      const want = await page.evaluate(() => { resetFilters(); S.connWindow = "all"; const all = connFiltered(connEntries());
        const dev = all.find((c) => c.source && c.host && all.some((x) => x.host === c.host && x.source && x.source !== c.source)) || all.find((c) => c.source && c.host);
        S.connGroup = "device"; render(); return { dev: dev.source, host: dev.host, n: all.filter((c) => c.source === dev.source && (c.host || c.ip || "") === dev.host).length }; });
      await page.locator('table.connlog.grouped [data-focus-key="grp:' + want.dev + '"]').click(); await sleep(200);
      await page.evaluate(() => { S.connGroup = "host"; render(); }); await sleep(200);
      await page.locator('table.connlog.grouped [data-focus-key="grp:' + want.host + '"]').click(); await sleep(200);
      const got = await page.evaluate(() => connFiltered(connEntries()).length);
      check(got === want.n, "groups: a device and then an address open " + got + " rows, " + want.n + " are of both");
      check(await page.locator(".chips-row .filter-chip").count() === 2, "groups: after two picks the chips are " + await page.locator(".chips-row .filter-chip").count());
      await page.reload(); await sleep(1500);
      check(await page.evaluate(() => S.connOnly.split("\n").length) === 2, "groups: the address of the page does not keep both picks");
      await page.evaluate(() => { S.monPaused = true; });
    }
    await page.evaluate(() => { resetFilters(); S.connWindow = "60"; S.connGroup = "none"; const d = deviceList().find((x) => !connEntries().some((c) => c.state === "error" && touches(c, x.ip))); S.connDev = d ? d.ip : ""; render(); }); await sleep(300);
    const sub = await page.locator(".states .count-sub").innerText().catch(() => "");
    check(await page.evaluate(() => !S.connDev) || !sub, "journal: beside «Ошибки 0» of one device: " + sub);
  }
  await ctx.close();

  // 11. Logs: the counter is the records in the list; a slow answer for another service is dropped
  const mk = (n, source, text) => Array.from({ length: n }, (_, i) => ({ ts: 1797300000 + i * 5, source, level: "info", text: text + " " + i }));
  ({ ctx, page } = await open(browser, { "**/api/logs?**": async (r) => {
    const src = new (require("url").URL)(r.request().url()).searchParams.get("source") || "";
    if (src === "core") { await sleep(1200); return r.fulfill({ json: { entries: mk(7, "core", "core line") } }); }
    if (src === "api") return r.fulfill({ json: { entries: mk(3, "api", "panel line") } });
    r.fulfill({ json: { entries: mk(20, "maint", "check done").concat([
      { ts: 1797300200, source: "api", level: "error", text: "Traceback (most recent call last):" },
      { ts: 1797300200, source: "api", level: "error", text: '  File "/x/y.py", line 3, in f' },
      { ts: 1797300200, source: "api", level: "error", text: "ValueError: boom" }]) } });
  } }));
  await page.goto(URL + "#logs"); await sleep(1300);
  {
    const count = async () => parseInt(await page.locator("#logs-count").innerText(), 10), rows = () => page.locator("ol.logs li").count();
    check(await count() === await rows(), "logs: the counter says " + await count() + ", the list has " + await rows());
    await page.fill('[data-focus-key="log-q"]', "done 1"); await sleep(250);
    check(await count() === await rows(), "logs: under a search the counter says " + await count() + ", the list has " + await rows());
    check((await page.locator("#logs-count").innerText()).startsWith("11 из 21 записи"), "logs: the counter under a search reads: " + await page.locator("#logs-count").innerText());
    await page.fill('[data-focus-key="log-q"]', ""); await sleep(200);
    await page.click('[data-focus-key="log-src:core"]'); await sleep(100);
    await page.click('[data-focus-key="log-src:api"]'); await sleep(1700);
    const srcs = [...new Set(await page.locator("ol.logs .log-src").allInnerTexts())];
    check(srcs.join() === "Панель", "logs: «Панель» is picked, the records are of: " + srcs.join(", "));
  }
  await ctx.close();

  // 12. «Забыть неактивные» names what goes; 13. the same port typed again is not an edit
  ({ ctx, page } = await open(browser));
  await page.goto(URL + "#monitor"); await sleep(1800);
  {
    const btn = page.locator('[data-focus-key="dev-forget"]');
    if (await btn.count() && await btn.isEnabled()) {
      await btn.click(); await sleep(300);
      const ip = await page.evaluate(() => S.devForget.ips[0]), name = await page.evaluate((ip) => deviceName(ip) || ip, ip);
      check((await page.locator("#devices-foot").innerText()).includes(name), "devices: the confirmation of «Забыть неактивные» does not name " + name);
      await page.click('[data-focus-key="dev-forget-no"]');
    } else check(false, "devices: the demo has no idle device to test «Забыть неактивные» with");
    await page.goto(URL + "#entries"); await sleep(900);
    await page.locator(".card tbody .row-link").first().click(); await sleep(400);
    const port = await page.locator('.drawer [data-field="port"]').inputValue();
    await page.fill('.drawer [data-field="port"]', ""); await page.fill('.drawer [data-field="port"]', port);
    check(await page.evaluate(() => !topDrawer()._dirty()), "entry: the same port typed again made the card changed");
  }
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error("FAIL\n- " + fails.join("\n- ")); process.exit(1); }
  console.log("ok: logic checks");
})().catch((e) => { console.error(e); process.exit(1); });
