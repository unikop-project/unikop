// 0.8.5: «По приоритету»: the servers of a subscription one by one, each with its arrows; «Внутри группы — самый
// быстрый» says whom it chooses among; what was off the form or not offered at all. Nothing is applied here.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v085_order.js http://127.0.0.1:8800/ [scenario]
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const only = process.argv[3];
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const same = (got, want, what) => check(JSON.stringify(got) === JSON.stringify(want), what + ": " + JSON.stringify(got) + ", expected " + JSON.stringify(want));
const names = (n) => Array.from({ length: n }, (_, i) => "S" + (i + 1));

// «Заблокированное» with one subscription (the provider names `list`) and the servers of `own` before it
async function open(b, { list = ["NL", "DE", "SE", "FI"], own = [], groups, urltest, lang, width = 1280, answer } = {}) {
  const ctx = await b.newContext({ viewport: { width, height: 1000 }, isMobile: width < 600, hasTouch: width < 600 }), p = await ctx.newPage();
  p.on("pageerror", (e) => fails.push("script error: " + e.message));
  p.setDefaultTimeout(8000);
  if (lang) await p.route("**/api/state*", async (r) => {
    const x = await r.fetch(), j = await x.json();
    j.config.settings.language = lang; if (j.applied) j.applied.settings.language = lang;
    r.fulfill({ response: x, json: j });
  });
  await p.route("**/api/subscriptions/preview", (r) => (answer ? answer(r) : r.fulfill({ json: { nodes: list.length, links: list.length, names: list, formats: {}, warnings: [] } })));
  await p.goto(URL + "#sections");
  await p.waitForFunction(() => typeof S !== "undefined" && S.cfg && document.querySelector("#content .card"));
  await p.evaluate(({ own, groups, urltest }) => {
    const s = S.cfg.sections.find((x) => x.name === "Заблокированное");
    s.connections = [...own, "Провайдер"].map((name) => ({ type: "server", name }));
    s.urltest = urltest || { enabled: false }; s.fallback = { enabled: !!groups, groups: groups || [] };
    editSection(s);
  }, { own, groups, urltest });
  await p.locator("#step-h-route").click();
  p.list = (i = 0) => p.evaluate((i) => [...document.querySelectorAll(".drawer .srv-order-box")][i].querySelectorAll(".srv-order .nm").length
    ? [...[...document.querySelectorAll(".drawer .srv-order-box")][i].querySelectorAll(".srv-order .nm")].map((x) => x.textContent) : [], i);
  p.press = async (name, dir, i = 0) => { await p.locator(`.drawer [data-focus-key="ord:${i}:${dir}:${name}"]`).click(); await p.waitForTimeout(40); };
  p.focused = () => p.evaluate(() => document.activeElement.dataset.focusKey || document.activeElement.tagName);
  p.done = async () => { await p.locator(".drawer").getByRole("button", { name: lang === "en" ? "Done" : "Готово", exact: true }).click(); await p.waitForFunction(() => !document.querySelector(".drawer")); return p.evaluate(() => S.cfg.sections.find((x) => x.name === "Заблокированное").fallback); };
  p.shown = () => p.waitForSelector(".drawer .srv-order");
  return p;
}

const SCENARIOS = {
  // a subscription alone: there was no way to choose among its servers at all
  async alone(b) {
    const p = await open(b);
    await p.locator('.drawer [data-focus-key="mode:fallback"]').click();
    await p.shown();
    same(await p.list(), ["NL", "DE", "SE", "FI"], "the provider's order");
    await p.press("SE", "top");
    same(await p.list(), ["SE", "NL", "DE", "FI"], "«Сделать первым»");
    same(await p.focused(), "ord:0:down:SE", "the focus stays with the server at the top");
    await p.press("NL", "down");
    same(await p.list(), ["SE", "DE", "NL", "FI"], "«Ниже»");
    same(await p.focused(), "ord:0:down:NL", "the focus follows the server");
    await p.press("NL", "down");
    same(await p.focused(), "ord:0:up:NL", "at the bottom «Ниже» is off");
    await p.press("FI", "up");
    same(await p.list(), ["SE", "FI", "DE", "NL"], "«Выше»");
    check(await p.locator('.drawer [data-focus-key="ord:0:up:SE"]').isDisabled(), "«Выше» of the first is on");
    const fb = await p.done();
    same(fb.groups, [{ name: "Все серверы", mode: "rest", order: ["SE", "FI", "DE", "NL"] }], "the draft");
  },
  // back where they stood: nothing is written down, and the provider's own order is followed again
  async back(b) {
    const p = await open(b, { own: ["NL (ТВ)"], groups: [{ name: "Все", mode: "rest", order: ["SE", "GONE"] }] });
    await p.shown();
    same(await p.list(), ["SE", "NL (ТВ)", "NL", "DE", "FI"], "new ones after the ordered");
    await p.locator('.drawer [data-focus-key="ord-reset:0"]').click();
    same(await p.list(), ["NL (ТВ)", "NL", "DE", "SE", "FI"], "«Вернуть порядок секции»");
    same(await p.focused(), "ord:0:down:NL (ТВ)", "the focus stays by the list, the form does not jump to its top");
    check(!(await p.locator('.drawer [data-focus-key="ord-reset:0"]').count()), "nothing to go back from");
    await p.press("NL", "up"); await p.press("NL", "down");
    same((await p.done()).groups, [{ name: "Все", mode: "rest" }], "moved there and back");
  },
  // names picked one by one are the order: the arrows and the field say the same
  async listed(b) {
    const p = await open(b, { groups: [{ name: "Основные", mode: "only", include: ["SE", "GONE", "NL"] }, { name: "Прочие", mode: "rest" }] });
    await p.shown();
    same([await p.list(0), await p.list(1)], [["SE", "NL"], ["DE", "FI"]], "each group has its own");
    same(await p.locator(".drawer .srv-order .n").allTextContents(), ["1", "2", "3", "4"], "the steps are counted through the groups");
    await p.press("NL", "top");
    const ta = p.locator('.drawer [data-field="fb-0"]');
    same(await ta.inputValue(), "NL\nSE\nGONE", "the field follows the arrows");
    await ta.fill("FI\nNL");
    same([await p.list(0), await p.list(1)], [["FI", "NL"], ["DE", "SE"]], "the lists follow the field");
    check(await ta.evaluate((e) => e === document.activeElement), "typing keeps the focus");
    // «Выбрать из серверов»: it was cut off the form, whole; and it put the names back in the provider's order
    const pick = p.locator(".drawer .item.align-top").first().getByRole("button", { name: "Выбрать из серверов" });
    check(await pick.evaluate((e) => { const r = e.getBoundingClientRect(); for (let x = e.parentElement; x && !x.classList.contains("item"); x = x.parentElement) if (getComputedStyle(x).overflow !== "visible" && x.getBoundingClientRect().bottom < r.bottom - 1) return false; return r.height > 10; }), "«Выбрать из серверов» is cut off");
    await pick.click();
    await p.locator(".drawer").last().getByLabel("DE", { exact: true }).check();
    await p.locator(".drawer").last().getByRole("button", { name: "Выбрать", exact: true }).click();
    same(await ta.inputValue(), "FI\nNL\nDE", "the picker keeps the places");
    same(await p.list(0), ["FI", "NL", "DE"], "and the list follows it");
    same((await p.done()).groups[0].include, ["FI", "NL", "DE"], "the draft");
  },
  async fastest(b) {
    const p = await open(b, { urltest: { enabled: false, filter: { mode: "except", exclude: ["FI"] } }, groups: [
      { name: "Европа", mode: "only", include: ["SE", "FI", "DE"], urltest: true }, { name: "Снова", mode: "only", include: ["SE"] },
      { name: "Нет", mode: "only", include: ["XX"] }, { name: "Прочие", mode: "rest" }, { name: "Мимо", mode: "direct" }] });
    await p.shown();
    const box = (i) => p.locator(".drawer .srv-order-box").nth(i).innerText().then((t) => t.replace(/\s+/g, " ").trim());
    same(await box(0), "1. Самый быстрый из 2: SE, DE. Остальные — после него: 2 FI", "whom the group chooses among");
    same(await box(1), "Серверов не осталось: их уже забрали группы выше.", "a group left with nobody");
    same(await box(2), "Ни один сервер не подошёл: проверьте имена.", "a name nobody has");
    same(await box(3), "3 NL", "one server has nothing to be moved among");
    same(await box(4), "", "«Напрямую»");
    check(await p.locator(".drawer").getByText("Проверка самого быстрого").count() === 1, "how it is checked can be set, with the section's own mode off too");
    check((await p.locator(".drawer .sentence").innerText()).includes("через первый отвечающий из: «Европа» (самый быстрый), NL, напрямую"), "the rule in words: " + await p.locator(".drawer .sentence").innerText());
  },
  // servers that stand after the fastest of the group are moved among themselves; the others keep their places
  async beside(b) {
    const p = await open(b, { urltest: { enabled: false, filter: { mode: "except", exclude: ["NL", "FI"] } }, groups: [{ name: "Все", mode: "rest", urltest: true }] });
    await p.shown();
    same(await p.list(), ["NL", "FI"], "after the fastest");
    await p.press("FI", "up");
    same(await p.list(), ["FI", "NL"], "moved");
    check(!(await p.locator(".drawer .srv-order-box").innerText()).includes("Новые серверы"), "a new server is chosen among at once");
    await p.press("NL", "up");
    same((await p.done()).groups, [{ name: "Все", mode: "rest", urltest: true }], "and back");
  },
  async long(b) {
    const p = await open(b, { list: names(203), groups: [{ name: "Все", mode: "rest" }] });
    await p.shown();
    check((await p.list()).length === 8, "a long list is folded");
    await p.press("S8", "down");
    same([(await p.list()).length, (await p.list())[8], await p.focused()], [203, "S8", "ord:0:down:S8"], "moved past the fold: unfolded, with the focus");
    await p.press("S150", "top");
    same((await p.list()).slice(0, 2), ["S150", "S1"], "from the depth to the top");
    await p.locator('.drawer [data-focus-key="ord-all:0"]').click();
    check((await p.list()).length === 8, "folds back");
  },
  async failed(b) {
    let n = 0;
    const p = await open(b, { answer: (r) => (n++ > 1 ? r.fulfill({ json: { nodes: 2, links: 2, names: ["DE", "DE"], formats: {}, warnings: [] } }) : r.fulfill({ status: 400, json: { error: "подписка не скачалась: HTTP 403" } })),
      groups: [{ name: "Все", mode: "rest" }, { name: "Мимо", mode: "direct" }] });
    const retry = p.locator('.drawer [data-focus-key="ord-retry"]');
    await retry.waitFor();
    check((await p.locator(".drawer .srv-order-box").first().innerText()).includes("HTTP 403"), "why it did not load");
    await retry.focus(); await p.keyboard.press("Enter"); await p.waitForTimeout(150);
    same([await p.focused(), await retry.getAttribute("aria-busy")], ["ord-retry", null], "refused again: the focus is on the button");
    await p.keyboard.press("Enter"); await p.shown(); await p.waitForTimeout(100);
    same(await p.list(), ["DE", "DE #2"], "two servers of one name, as the router numbers them");
    same(await p.focused(), "ord:0:down:DE", "loaded: the focus goes into the list");
    check(n === 3, "asked " + n + " times");
  },
  async renamed(b) {
    const p = await open(b, { own: ["NL", "DE"], list: ["X"], groups: [{ name: "Все", mode: "rest", order: ["DE", "NL"] }] });
    same(await p.evaluate(() => { const s = S.cfg.sections.find((x) => x.name === "Заблокированное"); renameServerRefs(s, new Map([["DE", "Berlin"]])); return s.fallback.groups[0].order; }), ["Berlin", "NL"], "a renamed server keeps its place");
  },
  // «DE #2» of the subscription is «DE» once the section's own one is gone: its place is the same
  async renumbered(b) {
    const p = await open(b, { own: ["DE"], groups: [{ name: "Все", mode: "rest", order: ["SE", "DE #2", "DE"] }] });
    await p.shown();
    same(await p.list(), ["SE", "DE #2", "DE", "NL", "FI"], "both");
    await p.locator('.drawer [data-focus-key="unref:0"]').click(); await p.waitForTimeout(100);
    same(await p.list(), ["SE", "DE", "NL", "FI"], "the subscription's own keeps the second place");
  },
  // a subscription not downloaded yet: the provider is asked once, whatever is moved meanwhile
  async once(b) {
    let n = 0;
    const p = await open(b, { own: ["NL (ТВ)"], groups: [{ name: "Все", mode: "rest" }], answer: async (r) => { n++; await new Promise((ok) => setTimeout(ok, 400)); r.fulfill({ json: { nodes: 1, links: 1, names: ["X"], formats: {}, warnings: [] } }); } });
    const down = p.locator(".drawer .list").first().getByRole("button", { name: /^(Ниже|Опустить|Вниз).*NL \(ТВ\)/ });
    await down.click();
    await p.shown(); await p.waitForTimeout(500);
    same([await p.list(), n], [["X", "NL (ТВ)"], 1], "asked while a server was moved");
    await p.locator(".drawer .list").first().getByRole("button", { name: /^(Выше|Поднять|Вверх).*NL \(ТВ\)/ }).click(); await p.waitForTimeout(100);
    same([await p.list(), n], [["NL (ТВ)", "X"], 1], "and moved back");
  },
  // a mistake in a field that has left the form with its group
  async hidden(b) {
    const p = await open(b, { urltest: { enabled: true, tolerance: 50 }, groups: [{ name: "Все", mode: "rest", urltest: true }] });
    await p.locator('.drawer [data-field="ut-tol"]').fill("99999");
    await p.locator(".drawer .item.align-top").getByText("Внутри группы — самый быстрый").click();
    await p.done();
    same(await p.evaluate(() => S.cfg.sections.find((x) => x.name === "Заблокированное").urltest.tolerance), 50, "what the router would refuse is not kept");
  },
  // «Обзор»: which group's choice it is
  async overview(b) {
    const p = await open(b), B = "Заблокированное";
    const m = (tag, delay) => ({ tag, delay, type: "Trojan", format: "" });
    const rt = { failover: {}, delays: { [B + "/NL"]: 40 }, probed: {}, formats: {}, connections: [], total: { up: 0, down: 0, count: 0 }, groups: [
      { tag: "fb:" + B, type: "fallback", section: B, now: "ut:" + B + "/Европа", members: [m("ut:" + B + "/Европа", 40), m(B + "/NL", 40), m(B + "/DE", 50),
        m("ut:" + B + "/Азия/2", 90), m(B + "/JP", 90), m(B + "/KR", 95)] },
      { tag: "ut:" + B + "/Азия/2", type: "urltest", section: B, now: B + "/JP", members: [m(B + "/JP", 90), m(B + "/KR", 95)] },
      { tag: "ut:" + B + "/Европа", type: "urltest", section: B, now: B + "/NL", members: [m(B + "/NL", 40), m(B + "/DE", 50)] }] };
    await p.route("**/api/runtime", (r) => r.fulfill({ json: rt }));
    await p.evaluate(() => { closeDrawer(true); go("overview"); return loadRuntime().then(render); });
    await p.waitForSelector(".groups-rt .grp");
    const rows = (await p.locator(".groups-rt .grp").allInnerTexts()).map((t) => t.replace(/\s+/g, " "));
    check(rows.length === 3 && rows[0].includes("По приоритету") && rows[0].includes("Самый быстрый (Европа)"), "the section's row: " + rows[0]);
    check(rows[0].includes("Серверы · 4"), "an auto-select is counted for a server: " + rows[0]);
    check(rows[1].includes("Самый быстрый (Азия/2)") && rows[2].includes("Самый быстрый (Европа)"), "the groups' rows: " + rows.slice(1).join(" | "));
    same(await p.evaluate((B) => [leafNow(B), tagLabel("ut:" + B), tagSection("ut:" + B + "/Азия/2")], B), [B + "/NL", "Самый быстрый", B], "labels");
    // the name of a group is the owner's: it stays in its column, and in the phone's page
    for (const width of [1280, 1024, 390]) {
      await p.setViewportSize({ width, height: 1000 });
      const over = await p.evaluate((B) => {
        const long = "Основные европейские серверы провайдера", put = (o) => JSON.parse(JSON.stringify(o).split("Европа").join(long));
        const was = S.runtime; S.runtime = put(was); render();
        const cells = [...document.querySelectorAll(".groups-rt .grp-row:not(.grp-head)")].map((r) => [r.querySelector(".grp-name"), r.querySelector(".chip")].map((e) => e.getBoundingClientRect().right));
        const out = [cells.filter(([a, b]) => b > a + 1).length, document.documentElement.scrollWidth - innerWidth];
        S.runtime = was; render(); return out;
      }, B);
      check(over[0] === 0 && over[1] <= 0, "the group's name at " + width + " px: " + over);
    }
    await p.setViewportSize({ width: 1280, height: 1000 });
    // after «Применить»: where the section goes from a silent server
    const says = (delays) => p.evaluate(([B, delays]) => {
      const r = { section: B, tags: ["NL", "DE", "JP", "KR"].map((x) => B + "/" + x), groups: S.runtime.groups, delays: {} };
      Object.entries(delays).forEach(([k, d]) => { r.delays[B + "/" + k] = d; });
      const a = probeAlert(r); return a && [a.best.t.slice(B.length + 1), a.moves, probeLead({ probe: [r] })[0].querySelectorAll(".btn.primary").length];
    }, [B, delays]);
    same(await says({ DE: 300, JP: 20 }), ["DE", false, 1], "a neighbour in the group answers");
    same(await says({ JP: 90, KR: 40 }), ["KR", true, 0], "nobody in the group: the next one, by itself");
    same(await says({ NL: 40 }), null, "all is well");
    // whose switch it was
    const ev = await p.evaluate((B) => { S.history = Object.assign({}, S.history, { events: [{ ts: 1, group: "ut:" + B + "/Азия/2", from: B + "/JP", to: B + "/KR", reason: "" }] }); return eventsCard().querySelector("tbody tr:last-child").innerText || eventsCard().querySelector("tbody tr:last-child").textContent; }, B);
    check(ev.includes("Азия/2"), "a switch inside a group names it: " + ev);
    // the server's own card: of the groups' choices, the one it is in
    await p.evaluate((B) => serverDrawer(B, B + "/NL"), B);
    same(await p.locator(".drawer .srv-group .sub-h > span").allTextContents(), ["Режим секции: по приоритету", "Группа «Европа»: самый быстрый"], "the server's card");
  },
  async english(b) {
    const p = await open(b, { lang: "en", width: 390, list: names(12), groups: [{ name: "A", mode: "only", include: ["S1", "S2"], urltest: true }, { name: "B", mode: "only", include: ["nobody"] }, { name: "C", mode: "rest", order: ["S9"] }] });
    await p.shown();
    const text = await p.locator(".drawer .srv-order-box").allInnerTexts();
    check(!/[а-яё]/i.test(text.join(" ")), "Russian in the English panel: " + text.join(" | "));
    const over = await p.evaluate(() => { const d = document.querySelector(".drawer").getBoundingClientRect(); return [...document.querySelectorAll(".drawer .srv-order-box *, .drawer .item.align-top input")].filter((e) => e.getBoundingClientRect().right > d.right + 1).length; });
    check(over === 0, over + " elements past the edge of a phone");
    const nm = await p.locator(".drawer .srv-order .nm").first().evaluate((e) => e.getBoundingClientRect().width);
    check(nm > 90, "a name has " + Math.round(nm) + " px on a phone");
  },
};

(async () => {
  const b = await chromium.launch();
  await Promise.all(Object.entries(SCENARIOS).filter(([k]) => !only || k === only).map(async ([k, fn]) => {
    const at = fails.length;
    try { await fn(b); } catch (e) { fails.push(k + ": " + e.message.split("\n").slice(0, 3).join(" ")); }
    if (fails.length > at) fails.push("  ^ " + k);
  }));
  await b.close();
  if (fails.length) { console.error("FAIL\n" + fails.join("\n")); process.exit(1); }
  console.log("v085_order ok");
})();
