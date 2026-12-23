// 0.7.1: a config.json that cannot be read is said on every page and nothing is saved over it; the core's download
// outliving its request; «Отладка»: a silent target of a trace, a section off by its schedule, whose DNS answered.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_api.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const WHY = "/data/unikop/config.json: некорректный JSON — Expecting property name: line 12 column 1 (char 300)";

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const ru = lang === "ru", where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1400 } })).newPage();
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    const writes = [];
    let change = (st) => st;
    const inLang = (st) => { st.config.settings.language = lang; if (st.applied) st.applied.settings.language = lang; return st; };
    await page.route("**/api/state", async (r) => { const res = await r.fetch(); return r.fulfill({ response: res, json: change(inLang(await res.json())) }); });
    await page.route("**/api/apply", (r) => { writes.push(["apply", r.request().postDataJSON()]); return r.fulfill({ status: 400, json: { error: "x" } }); });
    await page.route("**/api/config", (r) => { writes.push(["config", r.request().postDataJSON()]); change = (st) => st; return r.fulfill({ json: { warnings: [], revision: "r2" } }); });
    const shot = async (n) => { if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "api-" + n + "-" + lang + "-" + width + ".png") }); };
    const open = async (hash) => {
      await page.goto("about:blank"); await page.goto(URL + hash);
      await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
      if (!ru) await page.evaluate(async () => { await useLang("en"); render(); });
    };
    const fits = async (what) => check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + what + ": wider than the screen");

    // the file cannot be read: what runs is shown, nothing can be applied, the way out is asked for by name
    const broken = (applied) => (st) => Object.assign(st, { config_error: WHY, revision: "broken", applied: applied ? st.config : null, status: Object.assign(st.status, { config_changed: true }) });
    change = broken(true);
    await open("#sections");
    const banner = page.locator('[data-focus-key="cfg-error"]');
    check(await banner.count() === 1, where + "not said that config.json cannot be read");
    if (await banner.count()) {
      check((await banner.innerText()).includes("line 12 column 1"), where + "the line of the error is not named");
      if (!ru) check(!/[а-яё]/i.test((await banner.innerText()).replace(WHY, "")), where + "Russian text in the banner");
      check(await page.locator('[data-focus-key="apply"]').count() === 0, where + "«Применить» offered over a broken file");
      await shot("broken"); await fits("the banner");
      await page.evaluate(() => { S.cfg.sections[0].name += "2"; render(); });
      await page.keyboard.press("Control+s"); await page.waitForTimeout(150);
      await page.locator('[data-focus-key="apply"]:visible').first().click(); await page.waitForTimeout(150);
      check(writes.length === 0, where + "saved over a broken file");
      check(await page.evaluate(() => dirty()), where + "the draft is gone");
      await page.evaluate(() => go("overview")); await page.waitForTimeout(200);
      check(await banner.count() === 1, where + "not said on the next page");
      await page.locator('[data-focus-key="cfg-recheck"]').click(); await page.waitForTimeout(400);
      check(await banner.count() === 1 && await page.evaluate(() => dirty()), where + "checked again: the banner or the draft is gone");
      await page.locator('[data-focus-key="cfg-replace"]').click(); await page.waitForTimeout(500);
      check(writes.length === 1 && writes[0][0] === "config" && writes[0][1].replace_broken === true && writes[0][1].base === "broken", where + "not replaced as asked");
      check(!writes[0][1].config.sections[0].name.endsWith("2"), where + "the draft was written instead of what runs");
      check(await banner.count() === 0 && await page.evaluate(() => dirty()), where + "after the replacement: the banner stays or the draft is gone");
    }
    change = broken(false);
    await page.evaluate(() => { S.cfg = JSON.parse(S.saved); dropDraft(); });
    await open("#sections");
    check((await page.locator('[data-focus-key="cfg-replace"]').innerText()) === (ru ? "Начать с пустой" : "Start with an empty one"), where + "nothing ever ran: what it is replaced with is not said");

    // the download of the core goes on after nginx gave the request up
    let core = { busy: false, installed: false, failed: null };
    change = (st) => { const c = st.core.available.find((x) => x.name === st.core.current); c.installed = core.installed; Object.assign(st.core, { busy: core.busy, failed: core.failed }); return st; };
    await page.route("**/api/core", (r) => { core.busy = true; return r.fulfill({ status: 504, contentType: "text/html", body: "<html>504</html>" }); });
    const install = async (end) => {
      core = { busy: false, installed: false, failed: null };
      await open("#settings/system");
      await page.locator('[data-focus-key="core-install"]').first().click(); await page.waitForTimeout(500);
      const text = await page.evaluate(() => document.body.innerText);
      check(!/systemctl restart/.test(text), where + "advised the restart that kills the download");
      check(text.includes(ru ? "Ядро ещё скачивается" : "The core is still downloading"), where + "not said that it goes on");
      check(await page.locator('[data-focus-key="core-install"]').first().getAttribute("aria-disabled") === "true", where + "a second download offered");
      core = Object.assign({ busy: false, installed: false, failed: null }, end);
      await page.waitForFunction(() => !S.coreBusy && $("toasts").children.length, null, { timeout: 9000 });
      return page.locator("#toasts").innerText();
    };
    check((await install({ installed: true })).includes(ru ? "Ядро установлено" : "Core installed"), where + "its end is not said");
    check((await install({ failed: "SHA-256" })).includes("SHA-256"), where + "why it failed is not said");
    await shot("core");

    // a switch that takes minutes: what is edited meanwhile stays, and does not undo the switch
    core = { busy: false };
    change = (st) => { st.core.available.forEach((x) => { x.installed = true; }); Object.assign(st.core, { busy: core.busy, failed: null });
      if (core.done) { st.core.current = "sing-box"; st.config.core = "sing-box"; } return st; };
    await open("#settings/system");
    await page.evaluate(() => { S.cfg = JSON.parse(S.saved); dropDraft(); render(); });
    await page.evaluate(() => { for (let d = document.querySelector('[data-focus-key="core-pick:sing-box"]'); d; d = d.parentElement) if (d.tagName === "DETAILS") d.open = true; });
    await page.locator('[data-focus-key="core-pick:sing-box"]').click(); await page.locator('[data-focus-key="core-yes"]').click(); await page.waitForTimeout(400);
    await page.evaluate(() => { S.cfg.sections[0].name += "2"; render(); });
    core = { busy: false, done: true };
    await page.waitForFunction(() => !S.coreBusy && $("toasts").children.length, null, { timeout: 9000 }); await page.waitForTimeout(300);
    const after = await page.evaluate(() => ({ name: S.cfg.sections[0].name, core: S.cfg.core, dirty: dirty(), current: S.core.current }));
    check(after.name.endsWith("2") && after.dirty && after.current === "sing-box", where + "the draft made during the switch is gone: " + JSON.stringify(after));
    check(after.core === "sing-box", where + "the draft would switch the core back");
    await page.evaluate(() => { S.cfg = JSON.parse(S.saved); dropDraft(); });

    // «Отладка»
    change = (st) => st;
    await open("#debug");
    await page.evaluate(() => {
      S.dbg.tool = "traceroute";
      S.dbg.out = { tool: "traceroute", ok: false, hops: 2, output: "x", rows: [{ n: 1, addr: "192.168.1.1", ms: 1 }, { n: 2, addr: "10.0.0.1", ms: 3 }, { n: 3, addr: null, ms: null }] };
      S.dbg.route = { host: "a.example", shown: "a.example", domain: "a.example", ips: ["203.0.113.80"], ips_via: "singbox", port: 443, applied: true, unchecked: [], device_sections: [],
        verdict: { index: null, kind: "final", section: null, action: "route", outbound: "direct" }, trail: [{ section: S.cfg.sections[0].name, state: "paused" }] };
      render();
    });
    const out = await page.evaluate(() => document.getElementById("content").innerText);
    check(out.includes(ru ? "Цель не ответила" : "The target did not answer"), where + "a silent target reads as an answer");
    check(!out.includes(ru ? "до цели" : "to the target"), where + "«до цели» though it was not reached");
    check(out.includes(ru ? "сейчас выключена по расписанию" : "off now by its schedule"), where + "a paused section is not named so");
    check(out.includes(ru ? "Адрес по DNS sing-box" : "Address from sing-box's DNS"), where + "whose DNS answered is not said");
    await shot("debug"); await fits("«Отладка»");
    await page.context().close();
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
