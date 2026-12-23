// 0.7.1: entry points, renamed servers and sections, schedules, silent servers, the check after «Применить» on «Подключение».
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v071_panelb.js http://127.0.0.1:8800/
const path = require("path");
const os = require("os");
const fs = require("fs");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const now = () => Math.floor(Date.now() / 1000);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const SEC = "Заблокированное";

async function open(browser, hash, routes = {}, width = 1280) {
  const page = await (await browser.newContext({ viewport: { width, height: 1000 }, acceptDownloads: true })).newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  for (const [url, fn] of Object.entries(routes)) await page.route(url, fn);
  await page.goto(URL + hash);
  await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && render.page);
  await page.waitForTimeout(700);
  return page;
}
// The router's answer about itself with a second entry point, saved.
const twoEntries = async (r) => {
  const res = await r.fetch(), j = await res.json();
  j.config.entries = [{ id: "main", name: "Основной", port: 51821 }, { id: "tv", name: "ТВ-приставки", port: 51822 }];
  r.fulfill({ response: res, json: j });
};
const toasts = (page) => page.locator(".toast").allInnerTexts().then((t) => t.join(" | "));
const shot = async (page, n) => { if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "b-" + n + ".png") }); };
async function rename(page, was, now) {
  await page.evaluate((n) => editSharedServer(S.cfg.servers.find((c) => c.name === n), render), was);
  await page.locator('.drawer [data-field="name"]').last().fill(now);
  await page.locator(".drawer .btn.primary").last().click();
  await page.waitForFunction(() => !document.querySelector(".drawer"), null, { timeout: 8000 }).catch(() => fails.push("the card did not close after the rename to " + now));
}

(async () => {
  const browser = await chromium.launch();
  const jobs = [];

  // A deleted entry point: a section that worked only through it is off, not «for everybody»
  jobs.push((async () => {
    const page = await open(browser, "#entries", { "**/api/state": twoEntries });
    const secs = () => page.evaluate(() => S.cfg.sections.map((s) => [s.name, s.enabled, s.entries]));
    await page.evaluate(() => {
      S.cfg.sections.push(tagUid(newSection({ name: "ТВ весь трафик", action: "block", all_traffic: true, entries: ["tv"] })), tagUid(newSection({ name: "Обе", action: "bypass", lists: ["ads"], entries: ["tv", "main"] })));
      render(); editEntry(S.cfg.entries[1]);
    });
    const before = await secs();
    await page.locator(".drawer .btn.danger").first().click(); await page.waitForTimeout(300);
    const yes = page.locator(".drawer .btn.danger"); if (await yes.count()) await yes.first().click();
    await page.waitForTimeout(400);
    const after = await secs(), tv = after.find((s) => s[0] === "ТВ весь трафик");
    check(tv && tv[1] === false && !tv[2].length, "entries: the section is left on for everybody: " + JSON.stringify(tv));
    check(same(after.find((s) => s[0] === "Обе"), ["Обе", true, ["main"]]), "entries: a section with another entry point changed: " + JSON.stringify(after));
    check(/Выключено, иначе ловило бы трафик всех точек входа: «ТВ весь трафик»/.test(await toasts(page)), "entries: not said: " + await toasts(page));
    await shot(page, "entry-toast");
    await page.locator(".toast button", { hasText: "Вернуть" }).first().click(); await page.waitForTimeout(300);
    check(same(await secs(), before), "entries: «Вернуть» gave " + JSON.stringify(await secs()));
    // a section switched off by hand since stays off
    await page.evaluate(() => editEntry(S.cfg.entries[1]));
    await page.locator(".drawer .btn.danger").first().click(); await page.waitForTimeout(300);
    await page.evaluate(() => { S.cfg.sections.find((s) => s.name === "Обе").enabled = false; });
    await page.locator(".toast button", { hasText: "Вернуть" }).last().click(); await page.waitForTimeout(300);
    const again = await secs();
    check(same(again.find((s) => s[0] === "Обе"), ["Обе", false, ["tv", "main"]]) && same(again.find((s) => s[0] === "ТВ весь трафик"), ["ТВ весь трафик", true, ["tv"]]), "entries: «Вернуть» switched on more than it had switched off: " + JSON.stringify(again));
    // the same in the list of changes, for a new entry point
    const undo = await page.evaluate(() => {
      S.cfg = JSON.parse(S.saved); tagSections();
      S.cfg.entries.push({ id: "kids", name: "Дети", port: 51823 });
      S.cfg.entries[0].port = 51830;
      S.cfg.sections.push(tagUid(newSection({ name: "Дети", action: "block", all_traffic: true, entries: ["kids"] })));
      const c = changes().find((x) => x.go === "entries"), detail = c.detail; c.undo(); render();
      return { detail, s: S.cfg.sections[S.cfg.sections.length - 1], n: S.cfg.entries.length };
    });
    check(undo.s.enabled === false && undo.n === 2, "changes: the undo left " + JSON.stringify(undo));
    check(same(undo.detail, ["+ Дети", "Основной: порт 51821 → 51830"]), "changes: entry points said as " + JSON.stringify(undo.detail));
    await page.context().close();
  })());

  // «Без серверов»: the router keeps its own entry points
  jobs.push((async () => {
    const page = await open(browser, "#settings/system", { "**/api/state": twoEntries });
    await page.evaluate(() => { S.page = "settings"; S.setTab = "routing"; render(); });
    const file = await page.evaluate(() => {
      const config = JSON.parse(S.saved);
      config.entries = [{ id: "main", name: "Main", port: 51830 }, { id: "guest", name: "Guest", port: 51840 }];
      config.servers = []; config.sections.forEach((s) => { s.connections = []; });
      config.sections.push(newSection({ name: "Гости", action: "block", all_traffic: true, entries: ["guest"] }));
      return { kind: "unikop-setup", format: 1, servers: false, config };
    });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unikop-")), f = path.join(dir, "share.json");
    fs.writeFileSync(f, JSON.stringify(file));
    const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.evaluate(() => importConfig())]);
    await chooser.setFiles(f); await page.waitForTimeout(700);
    const got = await page.evaluate(() => ({ e: S.cfg.entries.map((x) => [x.id, x.port]), g: S.cfg.sections.find((s) => s.name === "Гости"), c: changes().map((x) => x.go) }));
    check(same(got.e, [["main", 51821], ["tv", 51822]]) && !got.c.includes("entries"), "shared file: entry points replaced: " + JSON.stringify(got.e));
    check(got.g.enabled === false, "shared file: a section of an unknown entry point is on: " + JSON.stringify(got.g));
    check(/Выключено, иначе .*«Гости»/.test(await toasts(page)), "shared file: not said: " + await toasts(page));
    fs.rmSync(dir, { recursive: true, force: true });
    await page.context().close();
  })());

  // A renamed server: the filters that exclude it follow, «Вернуть» gives everything back
  jobs.push((async () => {
    const page = await open(browser, "#servers", { "**/api/state": async (r) => {
      const res = await r.fetch(), j = await res.json(), s = j.config.sections.find((x) => x.name === "Заблокированное");
      s.urltest = { enabled: true, interval: "3m", filter: { mode: "except", exclude: ["NL"] } };
      s.fallback = { enabled: true, groups: [{ name: "1", mode: "only", include: ["DE"] }, { name: "2", mode: "rest", exclude: ["NL"] }] };
      r.fulfill({ response: res, json: j });
    } });
    const refs = () => page.evaluate((n) => { const s = S.cfg.sections.find((x) => x.name === n); return [s.connections.map((c) => c.name), s.urltest.filter.exclude, s.fallback.groups.map((g) => g.include || g.exclude)]; }, SEC);
    const was = await refs();
    await rename(page, "NL", "Амстердам"); await rename(page, "DE", "Франкфурт"); await rename(page, "Амстердам", "Голландия");
    const next = await refs();
    check(next[0].includes("Голландия") && next[0].includes("Франкфурт") && same(next[1], ["Голландия"]) && same(next[2], [["Франкфурт"], ["Голландия"]]), "rename: the section holds " + JSON.stringify(next));
    // in an open editor of the section too
    await page.evaluate((n) => { go("sections"); editSection(S.cfg.sections.find((x) => x.name === n), null, undefined, "route"); }, SEC); await page.waitForTimeout(400);
    await page.locator('.drawer [data-focus-key="conn:0"]').click(); await page.waitForTimeout(300);
    await page.locator('.drawer [data-field="name"]').last().fill("Утрехт");
    await page.locator(".drawer .btn.primary").last().click(); await page.waitForTimeout(800);
    await page.locator(".drawer .btn.primary").last().click(); await page.waitForTimeout(500);
    check(same((await refs())[1], ["Утрехт"]) && (await refs())[0][0] === "Утрехт", "rename from the section's editor: " + JSON.stringify(await refs()));
    const left = await page.evaluate(() => { changes().find((c) => c.go === "servers").undo(); render(); return changes().map((c) => [c.text, c.detail]); });
    check(same(await refs(), was) && !left.length, "rename taken back: " + JSON.stringify([await refs(), left]));
    // another server took the old name since: what the old one was called is not guessed
    await rename(page, "NL", "Амстердам");
    const taken = await page.evaluate((n) => {
      S.cfg.servers.push({ name: "NL", type: "link", link: "ss://x" });
      changes().find((c) => c.go === "servers").undo();
      return S.cfg.sections.find((x) => x.name === n).connections.map((c) => c.name);
    }, SEC);
    check(!taken.includes("Амстердам") && !taken.includes("NL"), "rename, the name taken: " + JSON.stringify(taken));
    await page.context().close();
  })());

  // «Подключение» sees the check fail before the check's own poll: the banner is there all the same
  jobs.push((async () => {
    let ac = { state: "checking", id: "x1", at: now(), failed: [], deadline: now() + 80 }, loads = 0;
    const page = await open(browser, "#setup", {
      "**/api/state": async (r) => { loads++; const res = await r.fetch(), j = await res.json(); j.status.apply_check = ac; r.fulfill({ response: res, json: j }); },
      "**/api/status": async (r) => { const res = await r.fetch(), j = await res.json(); j.apply_check = ac; r.fulfill({ response: res, json: j }); },
      "**/api/applycheck": (r) => r.abort(),
    });
    ac = { state: "failed", id: "x1", at: now(), failed: ["core"], deadline: now() + 80 };
    await page.waitForTimeout(4500);
    check(await page.locator('[data-focus-key="ac-keep"]').count() === 1, "setup: no «Оставить новую» after the check failed");
    const n = loads;
    ac = { state: "rolled_back", id: "x1", at: now(), failed: ["core"], bad: "123", back_at: now(), by: "auto" };
    await page.waitForTimeout(4500);
    check(loads > n && await page.locator('[data-focus-key="ac-reopen"]').count() === 1, "setup: the rollback is not said, state read " + (loads - n) + " times");
    await page.context().close();
  })());

  // «Проверить все»: the silent server says so, on «Серверы» and in the server's card
  jobs.push((async () => {
    const page = await open(browser, "#servers");
    const row = page.locator("table.servers tr", { hasText: "NL" }).first();
    await page.locator('[data-focus-key="srv-test-all"]').click(); await page.waitForTimeout(900);
    check(/нет ответа/.test(await row.innerText()), "servers: the silent one reads " + await row.innerText());
    await page.evaluate((n) => { S.tested = {}; render(); serverDrawer(n, n + "/DE"); }, SEC); await page.waitForTimeout(400);
    await page.locator('.drawer [data-focus-key^="srv-group:"]').click(); await page.waitForTimeout(900);
    check(/нет ответа/.test(await page.locator(".drawer tr", { hasText: "NL" }).innerText()), "server card: the silent one reads " + await page.locator(".drawer tr", { hasText: "NL" }).innerText());
    // the service stopped: three servers are not «один сервер»
    const alone = await page.evaluate((n) => { closeDrawer(true); S.runtime = null; serverDrawer(n, n + "/NL"); return document.querySelector(".drawer").innerText; }, SEC);
    check(!/один сервер|запасной/.test(alone), "server card, stopped: " + alone.slice(-300));
    const one = await page.evaluate((n) => { closeDrawer(true); S.cfg.sections.find((x) => x.name === n).connections.length = 1; serverDrawer(n, n + "/NL"); return document.querySelector(".drawer").innerText; }, SEC);
    check(/один сервер/.test(one), "server card, stopped: one server is not said");
    await page.context().close();
  })());

  // Rules to sections: the same table as tests/test_071_panelb.py, as the core prints them
  jobs.push((async () => {
    const page = await open(browser, "#monitor/conns");
    const bad = await page.evaluate(() => {
      const keep = S.cfg.sections, out = [];
      S.cfg.sections = [
        { name: "Реклама ноутбуку", action: "bypass", lists: ["ads"], devices: ["192.168.0.20 # ноутбук"] }, { name: "Реклама детям", action: "block", lists: ["ads"], devices: ["192.168.0.45"] },
        { name: "Реклама", action: "block", lists: ["ads"] }, { name: "Российское", action: "bypass", destinations: ".ru\n.рф" },
        { name: "Сайты", action: "bypass", destinations: "one.example\ntwo.example\nthree.example\nfour.example\nregex:^cdn[0-9]+ x$" },
        { name: "Почти те же", action: "bypass", destinations: "two.example\nfull:Пример.рф\nkeyword:bank\n10.1.2.3/16\n2001:DB8:0::1" },
        { name: "Приставка", action: "bypass", all_traffic_devices: ["192.168.0.60"] }, { name: "Порты", action: "block", ports: "25, 6881-6889" },
        { name: "Набор", action: "bypass", rule_sets: [{ url: "https://x.example/list.srs" }] },
        { name: "ТВ", action: "block", all_traffic: true, entries: ["tv"] }, { name: "Всё", action: "block", all_traffic: true },
        { name: "Выключена", action: "bypass", enabled: false, destinations: "off.example" }];
      const table = [
        ["domain_suffix=[ru xn--p1ai] => route(direct)", "Российское"],
        ["domain_suffix=[one.example two.example three.example...] domain_regex=^cdn[0-9]+ x$ => route(direct)", "Сайты"],
        ["domain=xn--e1afmkfd.xn--p1ai domain_suffix=two.example domain_keyword=bank ip_cidr=[10.1.0.0/16 2001:db8::1/128] => route(direct)", "Почти те же"],
        ["domain_suffix=two.example domain_keyword=bank => route(direct,tls-fragment)", "Почти те же"],
        ["domain_suffix=off.example => route(direct)", null], ["domain_suffix=one.example.org => route(direct)", null],
        ["rule_set=[list-ads list-ads-ip] => reject", "Реклама"], ["rule_set=list-ads && source_ip_cidr=192.168.0.45/32 => reject", "Реклама детям"],
        ["rule_set=list-ads && source_ip_cidr=192.168.0.20/32 => route(direct)", "Реклама ноутбуку"],
        ["source_ip_cidr=192.168.0.60/32 => route(direct)", "Приставка"], ["port=25 port_range=6881:6889 => reject", "Порты"],
        ["rule_set=rs-0123456789 => route(direct)", "Набор"], ["inbound=in-tv => reject", "ТВ"], ["inbound=[in-main in-tv] => reject", "Всё"],
        ["!(inbound=[in-main in-tv speed-in bot-in]) => reject", null], ["inbound=lists-in => route(direct)", null],
        ["ip_is_private=true => route(direct)", null], ["clash_mode=Direct => route(direct)", null], ["protocol=quic => reject", null]];
      try {
        for (const [rule, name] of table) {
          const r = connRoute({ rule, chain: [] }), got = r.sec && r.sec.name;
          if (got !== name) out.push(rule + " → " + r.label);
          if (r.lost) out.push(rule + ": a section not found");
        }
        S.cfg.sections = S.cfg.sections.slice(0, CAT_SLOTS);  // the chart has colours for these
        for (const [rule, name] of table) {
          const block = /reject/.test(rule), cat = targetCat((block ? "block|" : "direct|") + rule);
          if (cat !== (S.cfg.sections.some((s) => s.name === name) ? name : block ? CAT.block : CAT.direct)) out.push("chart: " + rule + " → " + cat);
        }
        if (targetCat("direct|domain_suffix=[ru xn--p1") !== "Российское") out.push("chart: a rule cut at 160 characters");
        if (targetCat("direct|final") !== CAT.direct) out.push("chart: final");
      } finally { S.cfg.sections = keep; }
      return out;
    });
    check(!bad.length, "rules: " + bad.join("; "));
    await page.context().close();
  })());

  // A schedule: outside its hours the section above catches nothing; the overview says it
  jobs.push((async () => {
    for (const width of [390, 1280]) {
      const page = await open(browser, "#overview", {}, width);
      const cov = await page.evaluate(() => {
        const sch = { days: [5, 6], from: "00:00", to: "00:00" }, up = newSection({ name: "Выходные", action: "block", lists: ["youtube"], schedule: sch });
        return [coverage(newSection({ lists: ["youtube"] }), [up]).all, coverage(newSection({ lists: ["youtube"], schedule: clone(sch) }), [up]).all, coverage(newSection({ lists: ["youtube"] }), [newSection({ name: "Всегда", lists: ["youtube"] })]).all];
      });
      check(same(cov, [null, "Выходные", "Всегда"]), "schedule: covered by " + JSON.stringify(cov));
      await page.evaluate((n) => { S.cfg.sections.find((x) => x.name === n).schedule = { days: [0], from: "10:00", to: "11:00" }; render(); }, SEC);
      const chip = page.locator(".flow .sched-chip");
      check(await chip.count() === 1 && /Пн 10:00–11:00/.test(await chip.innerText()), "overview " + width + ": no schedule on the section");
      check(await chip.evaluate((el) => parseFloat(getComputedStyle(el).marginLeft) >= 4), "overview " + width + ": the schedule is glued to the name");
      check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "overview " + width + ": wider than the screen");
      if (process.env.SHOTS) await chip.scrollIntoViewIfNeeded();
      await shot(page, "flow-" + width);
      await page.context().close();
    }
  })());

  // A section renamed in the draft: its running traffic keeps its name, server and colour
  jobs.push((async () => {
    const page = await open(browser, "#overview");
    const look = () => page.evaluate((n) => {
      const c = { rule: "rule_set=list-ru_blocked_all => route(fo:ut:" + n + ")", chain: ["fo:ut:" + n, "ut:" + n, n + "/NL"] }, r = connRoute(c), cat = targetCat("fo:ut:" + n);
      serverDrawer(r.sec ? r.sec.name : n, n + "/NL");
      const drawer = document.querySelector(".drawer").innerText; closeDrawer(true);
      return { label: routeText(r), lost: !!r.lost, cat: catInfo(cat).label, color: catInfo(cat).color, flow: [...document.querySelectorAll(".flow li")].map((x) => x.innerText).find((x) => /NL/.test(x)) || "", modes: /Режим секции/.test(drawer), help: /Временно напрямую/.test(drawer) };
    }, SEC);
    const was = await look();
    await page.evaluate((n) => { S.cfg.sections.find((x) => x.name === n).name = "Обход"; render(); }, SEC);
    const got = await look();
    check(!got.lost && got.label === was.label.replace(SEC, "Обход"), "renamed: the journal says " + got.label);
    check(got.cat === "Обход" && got.color === was.color, "renamed: the chart says " + JSON.stringify([got.cat, got.color, was.color]));
    check(/→ NL/.test(got.flow.replace(/\s+/g, " ")) && !/новая/.test(got.flow), "renamed: the overview says " + got.flow);
    check(got.modes && got.help, "renamed: the server's card lost its section");
    check(!/Удалены/.test(await page.locator("#content").innerText()), "renamed: the overview calls it deleted");
    await shot(page, "renamed");
    const gone = await page.evaluate((n) => { S.cfg.sections = S.cfg.sections.filter((x) => x.name !== "Обход"); render(); return connRoute({ rule: "x => route(fo:ut:" + n + ")", chain: [n + "/NL"] }).label; }, SEC);
    check(gone === SEC, "deleted in the draft: the journal says " + gone);
    await page.context().close();
  })());

  // A refused «Применить» leaves nothing of its own in the draft
  jobs.push((async () => {
    let sent = null;
    const page = await open(browser, "#sections", {
      "**/api/state": async (r) => { const res = await r.fetch(), j = await res.json(); j.config.sections.forEach((s) => { delete s.color; }); r.fulfill({ response: res, json: j }); },
      "**/api/apply": (r) => { sent = r.request().postDataJSON().config; r.fulfill({ status: 400, json: { error: "нет" } }); },
    });
    const got = await page.evaluate(async () => {
      S.cfg.sections[0].name = "Новое имя"; render();
      await saveAndApply(true);
      changes().forEach((c) => c.undo()); render();
      return { dirty: dirty(), n: changes().length };
    });
    check(sent && sent.sections.every((s) => Number.isInteger(s.color)), "apply: sent without colours");
    check(!got.dirty && !got.n, "apply refused: the draft holds " + JSON.stringify(got));
    await page.context().close();
  })());

  await Promise.all(jobs.map((j) => j.catch((e) => fails.push(String(e.stack || e).slice(0, 600)))));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
