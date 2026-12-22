// 0.5.10: /refresh with a browser that ignores Clear-Site-Data. A small server plays UniFi: its own chunks come
// with a year of cache, then the router serves the embedded copies at the same addresses. The page must get
// the browser to forget the old ones, and must not open the card's address when the router has no copy.
//   node tests/e2e/v0510.js     (needs no dev_server; PYTHON: the interpreter, python3 by default)
const { chromium } = require("playwright");
const http = require("http");
const path = require("path");
const { execFileSync } = require("child_process");

const JS = "/app-assets/network/react/js/", CHUNKS = [JS + "settings.0123.js", JS + "settings-vpn-layout.4567.js"];
const CARD = "/network/default/settings/vpn/sections", REFRESH = "/proxy/network/unikop/refresh";
const refreshPage = (lang) => execFileSync(process.env.PYTHON || "python3", ["-c",
  "import sys; from unikop import i18n, uipatch; i18n.set_language(sys.argv[1]); sys.stdout.buffer.write(uipatch._refresh_page(sys.argv[2:]).encode())", lang, ...CHUNKS],
  { cwd: path.join(__dirname, "..", "..") }).toString();
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  let serve = "vendor";  // vendor | embedded | half (one of the two) | 401
  const pages = { ru: refreshPage("ru"), en: refreshPage("en") };
  let lang = "ru";
  const srv = http.createServer((q, r) => {
    const url = q.url.split("?")[0], n = CHUNKS.indexOf(url);
    if (n >= 0) {
      if (serve === "401") { r.writeHead(401); r.end(); return; }
      const ours = serve === "embedded" || (serve === "half" && n === 0);
      r.writeHead(200, { "Content-Type": "application/javascript", "Cache-Control": ours ? "no-store" : "public, max-age=31536000, immutable" });
      r.end((ours ? "/*UNIKOP-UI*/" : "") + "(window.got = window.got || []).push(" + ours + ");");
      return;
    }
    r.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });  // no Clear-Site-Data: the browser that ignores it
    r.end(url === REFRESH ? pages[lang] : "<!DOCTYPE html><title>UniFi</title>" + CHUNKS.map((c) => '<script src="' + c + '"></script>').join(""));
  });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
  const base = "http://127.0.0.1:" + srv.address().port;
  const browser = await chromium.launch();
  const open = async (viewport) => {
    const page = await (await browser.newContext({ viewport })).newPage();
    page.on("pageerror", (e) => fails.push("script error: " + e.message));
    return page;
  };
  const got = (page) => page.evaluate(() => window.got.join());

  let page = await open({ width: 1280, height: 800 });
  serve = "vendor";
  await page.goto(base + CARD);
  check(await got(page) === "false,false", "the case is not set up: UniFi's own chunks");
  serve = "embedded";
  await page.goto(base + CARD);
  check(await got(page) === "false,false", "the case is not set up: the browser did not keep the old chunks");
  await page.goto(base + REFRESH);
  await page.waitForURL("**" + CARD, { timeout: 5000 }).catch(() => fails.push("the card did not open"));
  await page.waitForLoadState();
  check(await got(page).catch(() => "") === "true,true", "the browser still runs the old chunks after /refresh");

  for (const [mode, id] of [["vendor", "vendor"], ["half", "vendor"], ["401", "failed"]]) {
    for (const [l, width] of [["ru", 390], ["en", 390], ["ru", 1280], ["en", 1280]]) {
      serve = mode; lang = l;
      page = await open({ width, height: 700 });
      await page.goto(base + REFRESH);
      const where = [mode, l, width].join(" ") + ": ";
      await page.waitForSelector("#" + id + ":not([hidden])", { timeout: 5000 }).catch(() => fails.push(where + "no explanation"));
      check(page.url() === base + REFRESH, where + "went to " + page.url());
      check(await page.locator("#wait").isHidden(), where + "still says it is updating");
      check(await page.locator("#" + id + " a").count() === 2, where + "no way on");
      check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
      if (l === "en") check(!/[а-яё]/i.test(await page.locator("body").innerText()), where + "Russian text");
      if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, [mode, l, width].join("-") + ".png") });
      await page.context().close();
    }
  }
  await browser.close(); srv.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
