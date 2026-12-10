// What 0.4.7 added to the panel, against tests/dev_server.py; nothing is applied (the router's answers
// are put in place in the browser).
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v047.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const now = () => Math.floor(Date.now() / 1000);

async function open(browser, status, applycheck) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  await page.route("**/api/state", async (r) => {
    const res = await r.fetch(); const j = await res.json();
    j.status = Object.assign(j.status, typeof status === "function" ? status(j.status) : status);
    r.fulfill({ response: res, json: j });
  });
  if (applycheck) await page.route("**/api/applycheck**", (r) => r.fulfill({ json: { apply_check: applycheck() } }));
  return { ctx, page };
}

(async () => {
  const browser = await chromium.launch();

  // Quick fixes on «Отладка»: three of them and «Всё напрямую» for a while
  let { ctx, page } = await open(browser, {});
  await page.goto(URL + "#debug"); await page.waitForTimeout(1200);
  for (const k of ["conntrack", "dns", "connections", "direct-15", "direct-120"]) {
    check(await page.locator('[data-focus-key="fix-' + k + '"]').count() === 1, "debug: no quick fix «" + k + "»");
  }
  await ctx.close();

  // «Всё напрямую» is never forgotten: the overview says so, with the way back
  ({ ctx, page } = await open(browser, { direct_until: now() + 1500 }));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1200);
  check(await page.locator('.direct-on [data-focus-key="fix-direct-off"]').count() === 1, "overview: «Всё напрямую» not said");
  await ctx.close();

  // A subscription running out: the overview names it, «Серверы» shows what is left
  ({ ctx, page } = await open(browser, (st) => {
    const subs = st.subscriptions || {};
    for (const k of Object.keys(subs)) Object.assign(subs[k], { nodes: 12, updated: now() - 600, userinfo: { used: 95e9, total: 100e9, expire: now() + 20 * 86400 } });
    return { subscriptions: subs };
  }));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1200);
  check(/Провайдер/.test(await page.locator(".svc-warn").allInnerTexts().then((t) => t.join(" "))), "overview: a running-out subscription not named");
  await page.goto(URL + "#servers"); await page.waitForTimeout(1000);
  check(await page.locator(".sub-quota.fail-text").count() >= 1, "servers: no quota line");
  await ctx.close();

  // An app's link in the subscription field: the address inside it is taken
  ({ ctx, page } = await open(browser, {}));
  await page.goto(URL + "#servers"); await page.waitForTimeout(1000);
  const got = await page.evaluate(() => [appLinkUrl("happ://add/https://sub.example.com/abc#Мой"), appLinkUrl("happ://crypt3/AAAA").error, linkKind("v2raytun://import/https://x.example/s")]);
  check(got[0].url === "https://sub.example.com/abc" && got[0].name === "Мой", "appLinkUrl: " + JSON.stringify(got[0]));
  check(got[1] && got[2] === "app", "app link errors/kind: " + JSON.stringify(got));
  await ctx.close();

  // The check after «Применить»: a countdown and two ways, then the rollback said with the way to the edits
  let ac = { state: "failed", id: "x1", at: now() - 10, failed: ["core"], deadline: now() + 80 };
  ({ ctx, page } = await open(browser, () => ({ apply_check: ac }), () => ac));
  await page.goto(URL + "#overview"); await page.waitForTimeout(1500);
  const left1 = Number(await page.locator("#ac-left").innerText().catch(() => "0"));
  check(left1 > 60 && left1 <= 80, "apply check: countdown " + left1);
  check(await page.locator('[data-focus-key="ac-rollback"]').count() === 1 && await page.locator('[data-focus-key="ac-keep"]').count() === 1,
    "apply check: no «Вернуть сейчас» / «Оставить новую»");
  await page.waitForTimeout(2100);
  const left2 = Number(await page.locator("#ac-left").innerText().catch(() => "0"));
  check(left2 < left1, "apply check: the countdown does not run");
  ac = { state: "rolled_back", id: "x1", at: ac.at, failed: ["core"], bad: "123", back_at: now(), by: "auto" };
  await page.waitForTimeout(4000);
  check(await page.locator('[data-focus-key="ac-reopen"]').count() === 1, "apply check: rollback not said / no «Открыть правки снова»");
  await page.locator('[data-focus-key="notice-ac"] .icon-only').click();
  check(await page.locator('[data-focus-key="notice-ac"]').count() === 0, "apply check: the message does not close");
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: 0.4.7 checks");
})().catch((e) => { console.error(e); process.exit(1); });
