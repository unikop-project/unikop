// 0.8.1: «Логи» beside a torrent: what the router left out is one calm row over the list, with an honest number; an
// address that is searched for is asked of the router; the saved file says it too.
//   python3 tests/dev_server.py 9020 &  node tests/e2e/v081_logs.js http://127.0.0.1:9020/
const fs = require("fs");
const path = require("path");
const { chromium } = require("playwright");

const URL_ = process.argv[2] || "http://127.0.0.1:9020/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ", cyr = /[а-яё]/i, now = Math.floor(Date.now() / 1000);
    const page = await (await browser.newContext({ viewport: { width, height: 900 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1, acceptDownloads: true })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => { const j = await (await r.fetch()).json(); j.config.settings.language = lang; return r.fulfill({ json: j }); });
    // the router's answer (logs.read): a server that failed, the torrent's lines only when their address is asked for
    const asked = [], line = (ago, text) => ({ ts: now - ago, source: "core", level: "error", text: "[1 5.0s] connection: open connection to " + text });
    const real = [line(170, "www.site.example:443 using outbound/vless[NL]: dial tcp 203.0.113.7:443: i/o timeout"),
      line(160, "www.site.example:443 using outbound/vless[NL]: dial tcp 203.0.113.7:443: i/o timeout"), line(20, "77.77.8.8:443 using outbound/direct[direct]: dial tcp 77.77.8.8:443: i/o timeout")];
    const peer = line(30, "45.130.1.2:51413 using outbound/direct[direct]: dial tcp 45.130.1.2:51413: i/o timeout");
    let peers = { lines: 4871, since: now - 900, more: true };
    await page.route("**/api/logs?**", (r) => {
      const q = new URL(r.request().url()).searchParams, find = q.get("find") || "";
      asked.push(q.get("level") + ":" + find);
      const debug = q.get("level") === "debug", entries = debug || (find && peer.text.includes(find)) ? [...real.slice(0, 2), peer, real[2]] : real;
      return r.fulfill({ json: { entries, cleared_at: null, sources: ["core"], level: q.get("level"), truncated: false, peers: debug ? null : peers } });
    });
    await page.goto(URL_ + "#logs");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.logs.data && document.querySelector("#logs-body ol.logs"));
    const row = page.locator("#logs-peers"), said = async () => (await row.count()) && await row.isVisible() ? (await row.innerText()).replace(/\s+/g, " ") : "";
    const rows = () => page.locator("#logs-body ol.logs > li").count();

    const t = await said();
    check((ru ? /^Попытки торрентов, на которые никто не ответил, здесь не показаны: не меньше 4871 строки, с .*\d\d:\d\d.*поиске по адресу.*«Всё и отладка»/
      : /^A torrent's attempts that nobody answered are not shown here: at least 4871 lines, since .*\d\d:\d\d.*search for the address.*"Everything and debug"/).test(t), where + "the row: " + t);
    if (!ru) check(!cyr.test(t), where + "Russian: " + t);
    check(await rows() === 3 && t && await row.evaluate((e) => !e.closest("#logs-body") && !e.querySelector(".chip")), where + "it looks like a record, or a record is missing: " + await rows());
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "logs-" + lang + "-" + width + ".png") });

    // the number goes on without a repaint of the list
    await page.evaluate(() => { document.querySelector("#logs-body li").mine = true; });
    peers = { lines: 1, since: now - 40, more: false };
    await page.waitForTimeout(6000);
    check((ru ? /не показаны: 1 строка, с / : /not shown here: 1 line, since /).test(await said()), where + "the number after a refresh: " + await said());
    check(await page.evaluate(() => document.querySelector("#logs-body li").mine === true), where + "the list was painted again");

    // the search: an address is asked of the router, other words are not
    const q = page.locator('[data-focus-key="log-q"]');
    await page.evaluate(() => { S.logs.paused = true; });  // no refresh of the timer's own in the counts below
    await page.waitForTimeout(300);
    asked.length = 0;
    await q.fill("timeout");
    await page.waitForTimeout(700);
    check(asked.length === 0 && await rows() === 3, where + "a word is asked of the router: " + asked.join());
    await q.pressSequentially("x");
    await q.fill("45.130.1");
    await page.waitForFunction(() => document.querySelectorAll("#logs-body ol.logs > li").length === 1, null, { timeout: 3000 }).catch(() => {});
    check(asked.join() === "info:45.130.1" && await rows() === 1 && /45\.130\.1\.2:51413/.test(await page.locator("#logs-body").innerText()), where + "the address: " + asked.join() + " / " + await page.locator("#logs-body").innerText());
    check(await page.evaluate(() => document.activeElement && document.activeElement.dataset.focusKey === "log-q"), where + "the search field lost the focus");
    await q.fill("");
    await page.waitForTimeout(900);
    check(asked.join() === "info:45.130.1,info:" && await rows() === 3, where + "after the search: " + asked.join() + " " + await rows());

    // the saved file
    const save = page.locator(".log-acts button.hide-sm-flex");
    if (await save.isVisible()) {
      const [d] = await Promise.all([page.waitForEvent("download"), save.click()]), text = fs.readFileSync(await d.path(), "utf8").split("\n");
      check((ru ? /^Попытки торрентов/ : /^A torrent's attempts/).test(text[0]) && text.length === 5, where + "the file: " + text[0]);
    }
    // everything: no row; nothing left out: no row
    await page.locator("#log-level").selectOption("debug");
    await page.waitForFunction(() => document.querySelectorAll("#logs-body ol.logs > li").length === 4, null, { timeout: 3000 }).catch(() => {});
    check(await rows() === 4 && await said() === "", where + "everything: " + await rows() + " " + await said());
    peers = null;
    await page.locator("#log-level").selectOption("error");
    await page.waitForFunction(() => document.querySelectorAll("#logs-body ol.logs > li").length === 3, null, { timeout: 3000 }).catch(() => {});
    check(await said() === "" && await rows() === 3, where + "without a torrent: " + await said());
  }));
  await browser.close();
  if (fails.length) { console.error("FAIL\n" + fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
