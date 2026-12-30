// 0.8.5: a torrent's unanswered addresses are one calm line under the failures, in no count and no badge; an address
// without a name on an unusual port is not called blocked by the provider; what did fail stays as it was.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_hist.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ", cyr = /[а-яё]/i;
    let change = (j) => j;
    const page = await (await browser.newContext({ viewport: { width, height: 1100 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    await page.route("**/api/state", async (r) => { const j = await (await r.fetch()).json(); j.config.settings.language = lang; return r.fulfill({ json: j }); });
    await page.route("**/api/connlog**", async (r) => { const j = await (await r.fetch()).json(); change(j); return r.fulfill({ json: j }); });
    await page.goto(URL + "#monitor/conns");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page && S.connlog && document.querySelector("#fail-summary"));
    const load = async (fn) => { change = fn; await page.evaluate(async () => { await loadConnlog(); render(); }); };
    const text = async (sel) => (await page.locator(sel).allInnerTexts()).join(" | ").replace(/\s+/g, " ");
    const badge = () => page.evaluate(() => { const c = navCount(PAGES.find((x) => x[0] === "monitor")); return c ? c.textContent.trim() : ""; });
    const line = page.locator("#fail-summary .fail-peers");

    // the demo has a torrent: 1500 addresses in four minutes, the way the router journals them
    const torrent = await page.evaluate(() => (S.connlog.peers || [])[0]);
    check(torrent && torrent.outbound === "direct" && torrent.addresses > 1000 && torrent.attempts > torrent.addresses, where + "no torrent in the demo: " + JSON.stringify(torrent));
    check(await line.count() === 1, where + "lines of the torrent: " + await line.count());
    const said = await text("#fail-summary .fail-peers");
    check((ru ? /^Торренты \(.+\): без ответа .*\d адрес.*попыт.* за 15 минут/ : /^Torrents \(.+\): .*\d addresses.*attempts/).test(said), where + "the line: " + said);
    if (!ru) check(!cyr.test(said), where + "Russian: " + said);
    const there = await line.count() > 0;
    check(there && await line.evaluate((e) => !e.closest(".problems, .banner, [class*=sev-]") && !e.querySelector(".st-error, .badge, .chip, [class*=sev-]")), where + "the torrent looks like a failure");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "torrent-" + lang + "-" + width + ".png") });
    if (there) await line.locator("button").first().click();
    await page.locator("[role=dialog]").first().waitFor().catch(() => {});
    check(await page.locator("[role=dialog]").count() > 0, where + "the device does not open");
    await page.keyboard.press("Escape");

    // the same errors without it: the same numbers everywhere
    const counted = async () => [await badge(), await page.evaluate(() => [recentErrors().length, problems().length, errorTotal(problems())].join())].join(" / ");
    const with_ = await counted();
    await load((j) => { j.peers = []; });
    check(await line.count() === 0, where + "the line without a torrent");
    check(await counted() === with_ && with_.length > 6, where + "the torrent is counted: " + with_ + " and " + await counted());
    await load((j) => { j.errors = []; });
    check(/Сбоев за 15 минут нет|No failures/i.test(await text("#fail-summary .fail-ok")) && await line.count() === 1 && await badge() === "", where + "only a torrent: " + await text("#fail-summary") + " " + await badge());

    // what the errors are called
    const now = Math.floor(Date.now() / 1000), section = await page.evaluate(() => S.cfg.sections.find((s) => s.action === "connection").name);
    const err = (host, port, more) => Object.assign({ ts: now - 5, first: now - 60, level: "error", host, port, outbound: "direct", source: "192.168.0.20", maybe: [], rule: "", repeat: 3,
      text: "connection: open connection to " + host + ":" + port + " using outbound/direct[direct]: dial tcp " + host + ":" + port + ": i/o timeout" }, more);
    const problems = async (...errors) => {
      await load((j) => { j.errors = errors; j.peers = []; });
      const open = page.locator('[data-focus-key="fail-open"]');  // a phone has them folded
      if (await open.count()) await open.click();
      const t = await text("#fail-summary .problems");
      if (!ru) check(!cyr.test(t.split(section).join("")), where + "Russian: " + t);
      return [t, await page.locator("#fail-summary .problems > li").count()];
    };
    const blocks = /провайдер блокирует этот адрес|provider (is )?block/i, via = '[data-focus-key="prob-via:direct"]';
    let [t] = await problems(err("77.77.1.2", "51413", { lone: true }), err("5.45.3.4", "6881", { lone: true }));
    check(!blocks.test(t) && t.includes("77.77.1.2") && (ru ? /необычном порту/ : /unusual port/).test(t), where + "lone addresses: " + t);
    check(await page.locator(via).count() === 0, where + "a torrent's peers are offered a server");
    if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "lone-" + lang + "-" + width + ".png") });
    [t] = await problems(err("149.154.167.51", "443"));
    check(blocks.test(t) && await page.locator(via).count() === 1, where + "a blocked service: " + t);
    // beside each other: each under its own name
    let n;
    [t, n] = await problems(err("77.77.1.2", "51413", { lone: true }), err("149.154.167.51", "443"));
    check(n === 2 && await page.locator(via).count() === 1, where + "together: " + n + " " + t);
    // a refusal through WireGuard came from the address
    const wg = section + "/Home";
    [t] = await problems(err("151.101.1.1", "443", { outbound: wg, text: "connection: open connection to 151.101.1.1:443 using outbound/wireguard[" + wg + "]: connect tcp 151.101.1.1:443: connection was refused" }));
    check((ru ? /Адрес отказал в соединении/ : /address refused/i).test(t) && !(ru ? /не пускает к этому сайту/ : /does not let|overloaded/i).test(t), where + "WireGuard's refusal: " + t);
    // and one of any other server is the server's, as before
    [t] = await problems(err("151.101.1.1", "443", { outbound: section + "/NL", text: "connection: open connection to 151.101.1.1:443 using outbound/vless[" + section + "/NL]: dial tcp 203.0.113.7:443: connect: connection refused" }));
    check((ru ? /Сервер «NL».* отказал/ : /Server "NL".* refused/).test(t), where + "a server's refusal: " + t);
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen with failures");
    // the server itself failed under a torrent: the count is of all its addresses, not of the one in the row
    const dead = err("188.144.71.63", "6881", { outbound: section + "/NL", repeat: 2453, others: true, text: "connection: open connection to 188.144.71.63:6881 using outbound/vless[" + section + "/NL]: dial tcp 203.0.113.7:443: i/o timeout" });
    for (const [e, others] of [[dead, true], [Object.assign({}, dead, { others: undefined }), false]]) {
      await load((j) => { j.errors = [e]; j.peers = []; });
      const row = page.locator("tr.err-row", { hasText: "188.144.71.63" }).first();
      const short = (await row.innerText().catch(() => "")).replace(/\s+/g, " ");
      if (width > 1000) check((ru ? /×2453 с .+ разные адреса/ : /×2453 from .+ various addresses/).test(short) === others, where + "the row of " + others + ": " + short);
      await row.locator(".row-toggle").click().catch((x) => fails.push(where + x.message.split("\n")[0]));
      const all = await text("tr.detail");
      check((ru ? /вместе с другими адресами/ : /includes other addresses/).test(all) === others, where + "the details of " + others + ": " + all.slice(0, 200));
      if (!ru) check(!cyr.test(all.split(section).join("")), where + "Russian: " + all);
      if (others && process.env.SHOTS) { await row.scrollIntoViewIfNeeded(); await page.screenshot({ path: path.join(process.env.SHOTS, "others-" + lang + "-" + width + ".png") }); }
      await row.locator(".row-toggle").click().catch(() => {});
    }
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen with a dead server");
    await page.unrouteAll({ behavior: "ignoreErrors" });  // the page's own requests are still on their way
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})();
