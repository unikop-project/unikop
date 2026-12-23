// 0.7.1: an app's import link with a subscription converter's address in it: the panel takes the converter's
// address, as the router does (links.app_link_url), not the one inside its url=.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_links.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  await page.goto(URL);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
  const conv = "https://conv.example/sub?target=v2ray&url=https%3A%2F%2Fprov.example%2Fs%2Ftok";
  for (const [link, url, name] of [
    ["happ://add/" + conv, conv, ""],
    ["happ://add/" + encodeURIComponent(conv) + "#My", conv, "My"],
    ["clash://install-config?url=" + encodeURIComponent(conv), conv, ""],
    ["clash://install-config?url=https%3A%2F%2Fa.example%2Fsub&name=x", "https://a.example/sub", ""],
    ["hiddify://import/https://s.example/sub?x=1#Мой", "https://s.example/sub?x=1", "Мой"],
  ]) {
    const got = await page.evaluate((x) => appLinkUrl(x), link);
    check(got.url === url && got.name === name, link + " → " + JSON.stringify(got));
  }
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
