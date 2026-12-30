// 0.8.1: what is edited of an entry point leaves the rest of it alone: an "mtu" set by hand was lost with a new name.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_path.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["en", 1280]].map(async ([lang, width]) => {
    const where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1000 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => {
      const j = await (await r.fetch()).json();
      j.config.settings.language = lang;
      j.config.entries = [{ id: "main", name: "Main", port: 51821, mtu: 1500 }, { id: "tv", name: "TV", port: 51822 }];
      return r.fulfill({ json: j });
    });
    await page.goto(URL + "#entries");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page);
    const entries = () => page.evaluate(() => JSON.stringify(S.cfg.entries));
    const sheet = page.locator(".sheet, .editor, [role=dialog]").last();
    const edit = async (key, fill) => {
      await page.locator('[data-focus-key="' + key + '"]').click();
      for (const [i, v] of fill) await sheet.locator("input").nth(i).fill(v);
      await sheet.locator(".btn.primary").last().click();
      await page.waitForFunction(() => !document.querySelector(".sheet"), null, { timeout: 5000 }).catch(() => {});
    };
    await edit("entry:main", [[1, "Home"], [2, "51830"]]);
    check(await entries() === '[{"id":"main","name":"Home","port":51830,"mtu":1500},{"id":"tv","name":"TV","port":51822}]', where + "an edited entry point: " + await entries());
    await edit("entry:tv", [[1, ""]]);
    check((await entries()).endsWith('{"id":"tv","name":"tv","port":51822}]'), where + "one without: " + await entries());
    await edit("add-entry", [[0, "kids"], [1, "Kids"]]);
    check((await entries()).endsWith(',{"id":"kids","name":"Kids","port":51821}]'), where + "a new one: " + await entries());
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})();
