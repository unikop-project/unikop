// 0.5.6: a refresh of a page paints it once. The strip of «Настройки» sections was filled a task after
// render() and the fade of sideways strips set a frame later: every refresh first showed the page
// without them, then moved it — the page blinked on each update.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v056.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PAGES = ["overview", "sections", "servers", "entries", "settings", "settings/system", "setup"];

(async () => {
  const browser = await chromium.launch();
  for (const viewport of [{ width: 1280, height: 900 }, { width: 900, height: 800 }, { width: 390, height: 844 }]) {
    const ctx = await browser.newContext({ viewport });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.goto(URL); await sleep(1300);
    for (const p of PAGES) {
      await page.evaluate((p) => go(p), p); await sleep(1200);
      // what render() leaves at once is what the page still shows a moment later
      const r = await page.evaluate(async () => {
        const snap = () => document.getElementById("content").innerHTML + document.getElementById("nav").innerHTML;
        render();
        const now = snap();
        await new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(ok, 30))));
        const later = snap();
        let i = 0;
        while (i < now.length && now[i] === later[i]) i++;
        return { same: now === later, at: later.slice(Math.max(0, i - 80), i + 80) };
      });
      check(r.same, viewport.width + " #" + p + ": the page changes after render() returned: …" + r.at + "…");
    }
    // the strip of sections is there at once, not a task later
    await page.evaluate(() => go("settings")); await sleep(800);
    const toc = await page.evaluate(() => { render(); return document.querySelectorAll("#settings-toc .toc-link").length; });
    check(toc > 2, viewport.width + ": «Настройки» rendered without its strip of sections: " + toc);
    await ctx.close();
  }

  // --- 0.5.6, the audit of the panel's redraws ---
  const PLACEHOLDERS = ["Проверяю…", "Загрузка…", "Загрузка списков…", "Загружаю…", "Проверяю сбои…"];
  // A router answering within the settle time: a page opened is painted once, with its data — no placeholder
  // replaced a moment later (everything below it moved).
  {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.route("**/api/**", async (r) => { await sleep(120); try { await r.fallback(); } catch (_) {} });
    await page.goto(URL + "#sections"); await sleep(2500);
    for (const p of ["overview", "servers", "settings", "settings/system", "logs", "monitor", "sections"]) {
      const first = await page.evaluate((p) => new Promise((done) => {
        const box = document.getElementById("content"), was = box.innerHTML;
        const mo = new MutationObserver(() => { if (box.innerHTML === was) return; mo.disconnect(); done(box.textContent); });
        mo.observe(box, { childList: true, subtree: true, characterData: true });
        go(p);
      }), p);
      for (const w of PLACEHOLDERS) check(!first.includes(w), "#" + p + ": its first paint shows «" + w + "» (the data came later)");
      await sleep(1200);
    }
    // the second visit of «Система» shows what the first one had while it asks again (a slow answer: past
    // the settle time, the page is painted before it comes)
    await page.evaluate(() => go("settings/system")); await sleep(1500);
    await page.evaluate(() => go("overview")); await sleep(800);
    await page.route("**/api/ui*", async (r) => { await sleep(1500); try { await r.fallback(); } catch (_) {} });
    const again = await page.evaluate(() => { go("settings/system"); return new Promise((r) => setTimeout(() => r(document.getElementById("content").textContent), 800)); });
    check(again.includes("Ядро") || again.includes("Core"), "«Система» again: not painted 0.8 s after the visit");
    check(!again.includes("Проверяю…"), "«Система» again: the UniFi UI card went back to «Проверяю…»");
    await page.unroute("**/api/ui*"); await sleep(1500);
    await ctx.close();
  }
  // The guide opens on the first step not done, also when its data came after the first paint.
  {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.route("**/api/state*", async (r) => { const res = await r.fetch(); const j = await res.json(); j.config.servers = []; await r.fulfill({ response: res, json: j }); });
    await page.route("**/api/runtime*", async (r) => { await sleep(2500); try { await r.fallback(); } catch (_) {} });
    await page.goto(URL + "#setup"); await sleep(1700);
    const early = await page.evaluate(() => S.setupStep);
    await sleep(2500);
    const r = await page.evaluate(() => [S.setupStep, Math.max(0, SETUP_STEPS.findIndex(([k]) => !setupChecks()[k]))]);
    check(r[0] === r[1], "#setup opened on step " + r[0] + ", the first not done is " + r[1] + " (before the runtime: " + early + ")");
    await ctx.close();
  }
  // Keyboard and refreshes: the focus stays on what it was on.
  {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.goto(URL + "#settings"); await sleep(1500);
    // a switch, with a banner coming in above it: not the neighbouring switch
    const sw = await page.evaluate(async () => {
      const el = document.querySelector('#content .checks input[type=checkbox]');
      el.focus(); const want = el.closest("label").textContent;
      S.notice = { kind: "warn", title: "x", pending: true }; render();
      if (!document.querySelector("#content .banner button")) return ["the banner has no controls", ""];
      const got = document.activeElement.closest("label");
      S.notice = null; render();
      return [want, got && got.textContent];
    });
    check(sw[0] === sw[1], "a switch focused, a banner came: the focus went to «" + sw[1] + "» from «" + sw[0] + "»");
    // the caret of a text field
    const caret = await page.evaluate(() => {
      const ta = document.querySelector("#content textarea"); if (!ta) return null;
      ta.focus(); ta.setSelectionRange(3, 3); render();
      const a = document.activeElement; return a.tagName === "TEXTAREA" ? a.selectionStart : -1;
    });
    check(caret === 3, "a re-render moved the caret of a text field: " + caret);
    // a menu item
    const nav = await page.evaluate(() => {
      const a = document.querySelector('#nav a[data-page="servers"]'); a.focus(); render();
      return document.activeElement.getAttribute("data-page");
    });
    check(nav === "servers", "a re-render took the focus off the menu: " + nav);
    // «Логи»: another level keeps the list, dimmed, until the new one comes
    await page.evaluate(() => go("logs")); await sleep(1500);
    const logs = await page.evaluate(() => {
      const sel = document.getElementById("log-level");
      sel.value = [...sel.options].find((o) => o.value !== sel.value).value; sel.dispatchEvent(new Event("change"));
      const b = document.getElementById("logs-body");
      return [!!b.querySelector("ol.logs, .empty"), b.classList.contains("stale"), b.textContent.includes("Загрузка…")];
    });
    check(logs[0] && logs[1] && !logs[2], "«Логи», another level: the list emptied to «Загрузка…» " + JSON.stringify(logs));
    await sleep(1500);
    check(await page.evaluate(() => !document.getElementById("logs-body").classList.contains("stale")), "«Логи»: the list stayed dimmed after the answer");
    // «Трафик»: the help of «Что не работает» stays open through the refreshes
    await page.evaluate(() => go("monitor")); await sleep(1500);
    const opened = await page.evaluate(() => { const b = document.querySelector("#fail-summary .help button"); if (!b) return false; b.focus(); b.click(); return b.getAttribute("aria-expanded") === "true"; });
    if (opened) {
      await sleep(7000);
      const still = await page.evaluate(() => { const b = document.querySelector("#fail-summary .help button"); return [b && b.getAttribute("aria-expanded"), document.activeElement === b]; });
      check(still[0] === "true" && still[1], "«Трафик»: the help of «Что не работает» closed by itself " + JSON.stringify(still));
    } else check(false, "«Трафик»: no help in «Что не работает» to test");
    // «Открыть «Секции»» in a device's card (the demo's 192.168.0.60): the new page takes the card's step,
    // «Назад» twice goes back two pages and does not stop once on «Трафик» again
    await page.evaluate(() => go("overview")); await sleep(600);
    await page.evaluate(() => go("monitor")); await sleep(1500);
    await page.evaluate(() => deviceDrawer("192.168.0.60")); await sleep(500);
    const hint = await page.evaluate(() => { const b = document.querySelector(".drawer .order-hint button"); if (b) b.click(); return !!b; });
    check(hint, "the demo device 192.168.0.60 has no «Открыть «Секции»» in its card");
    await sleep(800);
    await page.goBack(); await sleep(900);
    const b1 = await page.evaluate(() => [S.page, !!topDrawer()]);
    await page.goBack(); await sleep(900);
    const b2 = await page.evaluate(() => S.page);
    check(b1[0] === "monitor" && !b1[1] && b2 === "overview", "«Назад» from a page opened over a card: " + JSON.stringify([b1, b2]));
    await ctx.close();
  }
  // The review of these changes.
  {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.goto(URL + "#overview"); await sleep(1800);
    // a page picked in the menu: the focus goes to its heading, not back onto the menu link
    for (const p of ["sections", "settings"]) {
      await page.focus('#nav a[data-page="' + p + '"]'); await page.keyboard.press("Enter"); await sleep(900);
      const at = await page.evaluate(() => document.activeElement.id || document.activeElement.getAttribute("data-focus-key"));
      check(at === "title", "menu → «" + p + "»: the focus is on " + at + ", not the page's heading");
    }
    // refill() replaces an equal-looking card: a select's choice is not in its markup
    const sel = await page.evaluate(() => {
      const mk = () => h("div", { id: "rf-probe" }, select("a", [{ v: "a", t: "A" }, { v: "b", t: "B" }], {}));
      document.getElementById("content").append(mk());
      document.querySelector("#rf-probe select").value = "b";
      refill("rf-probe", mk());
      const v = document.querySelector("#rf-probe select").value; document.getElementById("rf-probe").remove(); return v;
    });
    check(sel === "a", "refill() kept a choice the new card does not have: " + sel);
    // the device names arriving do not repaint «Обзор» under an open help
    await page.evaluate(() => go("overview")); await sleep(1200);
    const help = await page.evaluate(async () => {
      const b = document.querySelector("#content .help button"); if (!b) return "no help";
      b.click(); clientsAsk = null; await loadDeviceNames();
      const now = document.querySelector("#content .help button[aria-expanded=true]"); return !!now;
    });
    check(help === true, "«Обзор»: the device names repainted the page under an open help: " + help);
    await page.mouse.click(5, 5);
    // «Повторить» on the UniFi UI card keeps the focus on the card
    await page.route("**/api/ui**", (r) => r.fulfill({ status: 502, contentType: "application/json", body: '{"error":"x"}' }));
    await page.evaluate(() => { S.uiEmbed = null; go("settings/system"); }); await sleep(1500);
    await page.focus('[data-focus-key="ui-retry"]'); await page.keyboard.press("Enter"); await sleep(800);
    const rf = await page.evaluate(() => document.activeElement.getAttribute("data-focus-key"));
    check(rf === "ui-retry", "«Повторить» on the UniFi UI card: the focus went to " + rf);
    await page.unroute("**/api/ui**");
    // an answer asked before «Встроить»/«Убрать» does not overwrite the one asked after it
    let n = 0;
    await page.route("**/api/ui**", async (r) => {
      if (r.request().method() !== "GET") return r.fallback();
      const first = ++n === 1;
      if (first) await sleep(1200);
      await r.fulfill({ contentType: "application/json", body: JSON.stringify({ enabled: !first, active: !first }) });
    });
    const ui = await page.evaluate(async () => { const old = loadUi(true); await loadUi(true); await old; return S.uiEmbed && S.uiEmbed.st && S.uiEmbed.st.enabled; });
    check(ui === true, "the UniFi UI card shows an answer asked before the newer one: " + ui);
    await page.unroute("**/api/ui**");
    // «Настройки → Система» opened over a card: one step, «Назад» goes back where it was
    await page.evaluate(() => go("overview")); await sleep(1000);
    await page.evaluate(() => shortcutsSheet()); await sleep(300);
    await page.evaluate(() => go("settings/system")); await sleep(1200);
    const h1 = await page.evaluate(() => location.hash);
    await page.goBack(); await sleep(1000);
    const back = await page.evaluate(() => [S.page, S.setTab]);
    check(h1 === "#settings/system" && back[0] === "overview", "«Система» over a card, then «Назад»: " + JSON.stringify([h1, back]));
    await ctx.close();
  }

  await browser.close();
  if (fails.length) { console.log("FAIL\n- " + fails.join("\n- ")); process.exit(1); }
  console.log("v056: ok");
})().catch((e) => { console.error(e); process.exit(1); });
