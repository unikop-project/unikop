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
  check(nav && line.startsWith(nav + " "), "menu count «" + nav + "» differs from the overview «" + line + "»");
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

  await browser.close();
  for (const f of fails) console.log("FAIL " + f);
  console.log(fails.length ? fails.length + " problem(s)" : "ok: ux checks");
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
