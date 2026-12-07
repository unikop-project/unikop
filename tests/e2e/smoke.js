// Panel smoke test: every page, Russian and English, desktop and phone, against tests/dev_server.py.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/smoke.js http://127.0.0.1:8800/
// Fails on a script error, a failed request or a page wider than the screen.
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const PAGES = ["#overview", "#monitor", "#sections", "#servers", "#entries", "#settings", "#logs", "#setup"];
const SIZES = [{ width: 1280, height: 900 }, { width: 390, height: 844 }];

(async () => {
  const browser = await chromium.launch();
  const problems = [];
  for (const lang of ["ru", "en"]) {
    for (const viewport of SIZES) {
      const ctx = await browser.newContext({ viewport });
      await ctx.addInitScript(l => { try { localStorage.setItem("unikop.lang", l); } catch (e) {} }, lang);
      const page = await ctx.newPage();
      const where = () => lang + " " + viewport.width + " " + page.url().replace(/^[^#]*/, "");
      page.on("pageerror", e => problems.push("script error (" + where() + "): " + e.message));
      // a failed request is judged by its answer below, not by the console line it leaves
      page.on("console", m => {
        if (m.type() === "error" && !/^Failed to load resource/.test(m.text())) problems.push("console (" + where() + "): " + m.text());
      });
      // UniFi's own API (device names) is not there outside a gateway: the panel does without it
      page.on("response", r => {
        if (r.status() >= 400 && !r.url().includes("/proxy/network/api/")) problems.push(r.status() + " " + r.url());
      });
      await page.goto(URL);
      await page.waitForTimeout(1000);
      // the language as the panel saves it: a Russian config serves the page without the English dictionary
      await page.evaluate((l) => api("language", { method: "PUT", body: { language: l } }), lang);
      await page.reload(); await page.waitForTimeout(1000);
      if (lang === "en" && !(await page.evaluate(() => Object.keys(enStrings()).length))) problems.push("en: the page came without the English dictionary");
      for (const hash of PAGES) {
        await page.goto(URL + hash);
        await page.waitForTimeout(800);
        const wide = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
        if (wide) problems.push("horizontal scroll (" + where() + ")");
        // the page's own content, not the menu around it: blank or still loading is a failure
        const empty = await page.evaluate(() => { const c = document.getElementById("content");
          return !c || !c.innerText.trim() || !!c.querySelector(":scope > .loading"); });
        if (empty) problems.push("empty or still loading (" + where() + ")");
      }
      if (lang === "en") await page.evaluate(() => api("language", { method: "PUT", body: { language: "ru" } }));
      await ctx.close();
    }
  }
  await browser.close();
  for (const p of problems) console.log("FAIL " + p);
  console.log(problems.length ? problems.length + " problem(s)" : "ok: " + PAGES.length * 4 + " page views");
  process.exit(problems.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
