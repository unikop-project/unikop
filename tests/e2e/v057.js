// 0.5.7: a reload (the panel itself after an update of unikop, F5) comes back to where the reader was.
// The page is drawn once the router's data is in, too late for the browser's own restoring: it stayed at
// the top.
// And the focus the panel moves itself (a check done, a drawer closed) no longer scrolls the page under
// a finger or a mouse: a table row takes no focus, so a drawer opened from it went back to the page's
// heading and the page jumped to the top; Safari does not focus a tapped button, so after a check
// focus() pulled the page to the button the reader had scrolled away from.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v057.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch();
  for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) {
    for (const p of ["settings/system", "overview"]) {
      const ctx = await browser.newContext({ viewport });
      const page = await ctx.newPage();
      page.on("pageerror", (e) => fails.push("script error: " + e.message));
      await page.goto(URL + "#" + p); await sleep(2000);
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight - innerHeight - 100)); await sleep(300);
      const was = await page.evaluate(() => Math.round(window.scrollY));
      await page.reload(); await sleep(2500);
      const now = await page.evaluate(() => Math.round(window.scrollY));
      check(was > 200 && Math.abs(now - was) < 30, viewport.width + " #" + p + ": scrolled to " + was + ", after a reload at " + now);
      await ctx.close();
    }
  }
  for (const viewport of [{ width: 1280, height: 700 }, { width: 390, height: 700 }]) {
    const ctx = await browser.newContext({ viewport });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.route("**/api/groups/*/test", async (r) => { await sleep(1200); await r.fallback(); });
    const y = () => page.evaluate(() => Math.round(window.scrollY));
    // Трафик: reached from the menu (the heading takes the focus), a device row tapped, the card closed
    await page.goto(URL + "#overview"); await sleep(2000);
    await page.locator('a[href="#monitor"]:visible').first().click(); await sleep(2000);
    check(await page.evaluate(() => document.activeElement.id === "title"), viewport.width + " Трафик: the heading did not take the focus, the case is not set up");
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight)); await sleep(300);
    const y1 = await y();
    // a tap in Safari leaves the focus where it was (on the heading); a click from the script does the same
    await page.evaluate(() => [...document.querySelectorAll("#content tr.clickable")].filter((x) => x.offsetParent).pop().click()); await sleep(400);
    await sleep(1500);
    await page.locator(".drawer .drawer-close, .drawer [aria-label='Закрыть']").first().click(); await sleep(1500);
    const y2 = await y();
    check(y1 > 200 && Math.abs(y2 - y1) < 30, viewport.width + " Трафик: card of a device closed, the page went from " + y1 + " to " + y2);
    // Обзор: a section's check pressed (Safari leaves the focus where it was), the page scrolled away meanwhile
    await page.evaluate(() => go("overview")); await sleep(2000);
    const grp = page.locator('#content [data-focus-key^="grp-test:"]:visible').last();
    await grp.click();
    await page.evaluate(() => { document.activeElement.blur(); window.scrollTo(0, 0); });
    await sleep(2500);
    const y3 = await y();
    check(y3 < 30, viewport.width + " Обзор: after a check the page went from the top to " + y3);
    // The keyboard still sees where the focus went: Tab to a device, Enter, Escape
    await page.evaluate(() => go("monitor")); await sleep(2000);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.keyboard.press("Tab");
    await page.evaluate(() => { const b = [...document.querySelectorAll('#content .row-link[data-focus-key^="dev:"]')].filter((x) => x.offsetParent).pop(); b.focus(); });
    await page.keyboard.press("Enter"); await sleep(800);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.keyboard.press("Escape"); await sleep(800);
    const k = await page.evaluate(() => { const a = document.activeElement, r = a.getBoundingClientRect(); return { key: a.dataset.focusKey || a.tagName, seen: r.bottom > 0 && r.top < innerHeight }; });
    check(/^dev:/.test(k.key) && k.seen, viewport.width + " keyboard: after the card the focus is on " + k.key + (k.seen ? "" : ", out of view"));
    // Focus sent somewhere else still brings it into view after a click: the footer's «О программе»
    await page.evaluate(() => go("logs")); await sleep(2000);
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight)); await sleep(300);
    await page.locator("footer.page-foot button:visible", { hasText: "О программе" }).click(); await sleep(2500);
    const about = await page.evaluate(() => { const a = document.activeElement, r = a.getBoundingClientRect(); return { key: a.dataset.focusKey, seen: r.top < innerHeight && r.bottom > 0 }; });
    check(about.key === "about" && about.seen, viewport.width + " «О программе»: focus on " + about.key + (about.seen ? "" : ", out of view"));
    // ...and the result of «Применить» (here: it cannot start, the core file is missing)
    await page.evaluate(() => go("settings")); await sleep(2000);
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight)); await sleep(300);
    await page.evaluate(() => document.body.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true })));
    await page.evaluate(() => { S.core = { current: "x", available: [{ name: "x", installed: false }] }; saveAndApply(); }); await sleep(800);
    const note = await page.evaluate(() => { const a = document.activeElement, r = a.getBoundingClientRect(); return { key: a.dataset.focusKey, seen: r.top < innerHeight && r.bottom > 0 }; });
    check(note.key === "notice" && note.seen, viewport.width + " «Применить»: its result has the focus " + (note.key === "notice") + (note.seen ? "" : ", out of view"));
    await ctx.close();
  }
  // On a phone: «Проверить» tapped (Safari leaves no focus on it), the page swiped on while the check
  // runs. The swipe touches other controls; only a tap counts as pressing one.
  {
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.route("**/api/groups/*/test", async (r) => { await sleep(2500); await r.fallback(); });
    await page.goto(URL + "#overview"); await sleep(2500);
    const btn = page.locator('#content [data-focus-key^="grp-test:"]:visible').last();
    await btn.scrollIntoViewIfNeeded(); await btn.tap();
    await page.evaluate(() => document.activeElement.blur());
    const cdp = await ctx.newCDPSession(page);
    // a finger down the screen: the page scrolls up, «Проверить» goes below
    const touch = (type, y) => cdp.send("Input.dispatchTouchEvent", { type, touchPoints: type === "touchEnd" ? [] : [{ x: 200, y }] });
    await touch("touchStart", 200);
    for (let y = 220; y <= 760; y += 20) { await touch("touchMove", y); await sleep(20); }
    await touch("touchEnd"); await sleep(600);
    const off = await btn.evaluate((b) => { const r = b.getBoundingClientRect(); return r.bottom < 0 || r.top > innerHeight; });
    const y0 = await page.evaluate(() => Math.round(window.scrollY));
    await sleep(3500);
    const y1 = await page.evaluate(() => Math.round(window.scrollY));
    check(off && Math.abs(y1 - y0) < 30, "390 touch: swiped away from «Проверить» (" + (off ? "out of view" : "still in view, the case is not set up") + ") at " + y0 + ", after the check at " + y1);
    // A card opened by a tap and closed with Esc: the focus goes back without pulling the page to it
    await page.evaluate(() => go("monitor")); await sleep(2000);
    await page.evaluate(() => { document.querySelector('#content [data-focus-key^="dev:"]').focus(); window.scrollTo(0, document.documentElement.scrollHeight); });
    await sleep(300);
    const y2 = await page.evaluate(() => Math.round(window.scrollY));
    // tapped as in Safari: the focus stays on the device button pressed before, which becomes the opener
    await page.evaluate(() => { const td = [...document.querySelectorAll("#content tr.clickable")].filter((x) => x.offsetParent).pop().querySelector("td:last-child");
      td.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, pointerType: "touch" })); td.click(); });
    await sleep(800);
    await page.evaluate(() => { if (document.activeElement.closest(".drawer")) document.activeElement.blur(); });
    await page.keyboard.press("Escape"); await sleep(800);
    const y3 = await page.evaluate(() => Math.round(window.scrollY));
    check(y2 > 200 && Math.abs(y3 - y2) < 30, "390 touch: a card closed with Esc moved the page from " + y2 + " to " + y3);
    await ctx.close();
  }
  // A slow router after an update: the first paint is placeholders, the place is reached once the data is in
  for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 844 }]) {
    const ctx = await browser.newContext({ viewport });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    await page.goto(URL + "#overview"); await sleep(2000);
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight - innerHeight - 100)); await sleep(300);
    const was = await page.evaluate(() => Math.round(window.scrollY));
    await page.route("**/api/{runtime,connlog}*", async (r) => { await sleep(2500); await r.fallback(); });
    await page.reload(); await sleep(4500);
    const now = await page.evaluate(() => Math.round(window.scrollY));
    check(was > 200 && Math.abs(now - was) < 30, viewport.width + " slow router: scrolled to " + was + ", after a reload at " + now);
    // the reader who moved the page meanwhile keeps it where they put it
    await page.reload(); await sleep(1900);  // the placeholders are painted, the data is not in yet
    await page.mouse.click(5, 5); await page.evaluate(() => window.scrollTo(0, 0)); await sleep(4000);
    const kept = await page.evaluate(() => Math.round(window.scrollY));
    check(kept < 30, viewport.width + " slow router: moved to the top during the wait, the page went back to " + kept);
    // a section's card open (#sections/<name>): the page under it comes back to its place too (on a
    // phone: on a computer the sections fit the window)
    if (viewport.width < 600) {
    await page.unroute("**/api/{runtime,connlog}*");
    await page.goto(URL + "#sections"); await sleep(2000);
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight - innerHeight - 50)); await sleep(300);
    await page.evaluate(() => { location.hash = "#sections/" + encodeURIComponent(S.cfg.sections[0].name); }); await sleep(300);
    const was2 = await page.evaluate(() => Math.round(window.scrollY));
    await page.reload(); await sleep(2500);
    const now2 = await page.evaluate(() => Math.round(window.scrollY));
    check(was2 > 100 && Math.abs(now2 - was2) < 30, "#sections/<name>: scrolled to " + was2 + ", after a reload at " + now2);
    }
    await ctx.close();
  }
  await browser.close();
  if (fails.length) { console.log("FAIL\n- " + fails.join("\n- ")); process.exit(1); }
  console.log("v057: ok");
})().catch((e) => { console.error(e); process.exit(1); });
