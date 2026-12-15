// Tables and rows at the widths the audit of 0.5.0 found broken, against tests/dev_server.py; nothing is
// applied or sent.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/layout.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const PHONE = { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true };

async function open(browser, opts) {
  const ctx = await browser.newContext(opts);
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  return { ctx, page };
}

(async () => {
  const browser = await chromium.launch();
  let ctx, page;

  // «Соединения»: at every width the table stays inside its card and the address keeps room to be read
  for (const w of [640, 700, 768, 834, 900, 1024, 1280]) {
    ({ ctx, page } = await open(browser, { viewport: { width: w, height: 900 } }));
    await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
    const m = await page.evaluate(() => { const t = document.querySelector("table.connlog"), wr = t.parentElement;
      return { over: Math.max(t.scrollWidth - t.clientWidth, wr.scrollWidth - wr.clientWidth), dest: t.tHead.rows[0].cells[2].offsetWidth,
        cells: [...t.tBodies[0].rows].filter((r) => r.classList.contains("clickable") && !r.classList.contains("err-row")).map((r) => r.cells.length), cols: t.tHead.rows[0].cells.length }; });
    check(m.over <= 1, "journal at " + w + ": wider than its card by " + m.over);
    check(m.dest >= 150, "journal at " + w + ": the address column is " + m.dest + " px");
    check(m.cells.every((n) => n === m.cols), "journal at " + w + ": rows of " + [...new Set(m.cells)] + " cells under " + m.cols + " headings");
    await ctx.close();
  }

  // in English the longer words («server failure», «×4 from 06:55:10») do not push the table out of the card
  for (const w of [700, 1024]) {
    ({ ctx, page } = await open(browser, { viewport: { width: w, height: 900 } }));
    await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
    await page.evaluate(() => useLang("en").then(() => render())); await page.waitForTimeout(600);
    const over = await page.evaluate(() => { const t = document.querySelector("table.connlog"), wr = t.parentElement; return Math.max(t.scrollWidth - t.clientWidth, wr.scrollWidth - wr.clientWidth); });
    check(over <= 1, "journal in English at " + w + ": wider than its card by " + over);
    await ctx.close();
  }

  // sorted by a column the width has no room for: the rows go by time and the heading says so
  ({ ctx, page } = await open(browser, { viewport: { width: 1280, height: 900 } }));
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
  await page.evaluate(() => { S.monPaused = true; S.connSort = { k: "bytes", dir: -1 }; paintMonitor(true); });
  await page.setViewportSize({ width: 640, height: 900 }); await page.waitForTimeout(500);
  check(await page.locator("table.connlog th[aria-sort]").count() === 1, "journal at 640 sorted by the hidden «Объём»: no heading shows the order");
  check(await page.evaluate(() => { const t = [...document.querySelectorAll("table.connlog tbody tr.clickable:not(.err-row):not(.err-diag) td.when .mono")].map((x) => x.textContent); return t.every((x, i) => i === 0 || t[i - 1] >= x); }), "journal at 640 sorted by the hidden «Объём»: the rows are not by time");
  await ctx.close();

  // the volume is one column, sorted by received plus sent
  ({ ctx, page } = await open(browser, { viewport: { width: 1280, height: 900 } }));
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
  await page.evaluate(() => { S.monPaused = true; });
  if (await page.locator('[data-focus-key="sort:bytes"]').count()) {
    await page.locator('[data-focus-key="sort:bytes"]').click(); await page.waitForTimeout(400);
    const order = await page.evaluate(() => { const by = new Map(connEntries().map((c) => [c.key, (c.down || 0) + (c.up || 0)]));
      return connFiltered(connEntries()).length && [...document.querySelectorAll("table.connlog tbody tr.clickable:not(.err-row):not(.err-diag) td.bytes")].map((td) => td.innerText.replace(/\s+/g, " ")); });
    const size = (t) => { const m = /↓\s*([\d.,]+)\s*(\S+)/.exec(t) || []; return parseFloat(String(m[1]).replace(",", ".")) * ({ "Б": 1, "КБ": 1e3, "МБ": 1e6, "ГБ": 1e9 }[m[2]] || 1); };
    check(order.length > 3 && order.every((t, i) => i === 0 || size(order[i - 1]) >= size(t) * 0.9), "journal: «Объём» does not sort from the largest: " + order.slice(0, 5).join(" | "));
    check(await page.locator("table.connlog th[aria-sort=descending]").count() === 1, "journal: the sorted heading is not marked");
  } else check(false, "journal: no «Объём» heading to sort by");
  // grouped by address: an error whose device is a guess is not «0 устройств»
  await page.evaluate(() => { S.connGroup = "host"; render(); }); await page.waitForTimeout(500);
  const sub = await page.evaluate(() => [...document.querySelectorAll("table.connlog.grouped tbody td:first-child")].map((td) => td.innerText));
  check(sub.length > 0 && !sub.some((t) => /(^|\s)0 устройств/.test(t)), "grouped: «0 устройств» under an address");
  await ctx.close();

  // a phone: the grouped table fits, the address is not one letter wide
  ({ ctx, page } = await open(browser, PHONE));
  await page.goto(URL + "#monitor/conns"); await page.waitForTimeout(1500);
  await page.evaluate(() => { S.monPaused = true; S.connGroup = "host"; render(); }); await page.waitForTimeout(500);
  const g = await page.evaluate(() => { const t = document.querySelector("table.connlog.grouped"), wr = t.parentElement;
    return { over: Math.max(wr.scrollWidth - wr.clientWidth, t.scrollWidth - t.clientWidth), addr: t.tBodies[0].rows[0].cells[0].offsetWidth }; });
  check(g.over <= 1, "phone, grouped: the table is wider than the screen by " + g.over);
  check(g.addr >= 180, "phone, grouped: the address column is " + g.addr + " px");
  // a link at the end of a sentence stays in its line
  await page.goto(URL + "#overview"); await page.waitForTimeout(1500);
  const go = await page.evaluate(() => { const a = document.querySelector("#content .link-btn.go"); if (!a) return -1;
    // the step from one line of the sentence to the next, by its own text
    const tops = new Set();
    for (const n of a.parentElement.childNodes) if (n.nodeType === 3) { const r = document.createRange(); r.selectNodeContents(n); for (const x of r.getClientRects()) tops.add(Math.round(x.top)); }
    const t = [...tops].sort((x, y) => x - y);
    return t.length > 1 ? Math.max(...t.slice(1).map((y, i) => y - t[i])) : 0; });
  check(go >= 0 && go < 27, "phone, overview: «Трафик →» pushes the lines of its sentence " + go + " px apart");
  check(await page.evaluate(() => /\s→/.test((document.querySelector("#content .link-btn.go") || {}).innerText || "")), "phone, overview: «Трафик→» lost its space");
  // a section's server: its arrows stand beside its name, not on a line of their own
  await page.goto(URL + "#sections"); await page.waitForTimeout(1200);
  await page.evaluate(() => editSection(S.cfg.sections.find((x) => x.name === "Заблокированное"), undefined, undefined, "route")); await page.waitForTimeout(600);
  const it = await page.evaluate(() => { const i = document.querySelector(".drawer .list .item"); const o = i.querySelector(".order"), gr = i.querySelector(".grow");
    return { o: o.getBoundingClientRect().top, g: gr.getBoundingClientRect().top, gb: gr.getBoundingClientRect().bottom }; });
  check(it.o >= it.g - 4 && it.o < it.gb, "phone, section: the order arrows are on their own line");

  await ctx.close();

  // 0.5.1: «Устройства»: the lines under a name are not broken by its narrow column and stay inside the card
  ({ ctx, page } = await open(browser, PHONE));
  await page.goto(URL + "#monitor/devices"); await page.waitForTimeout(1500);
  await page.evaluate(() => { S.monPaused = true; S.devShow = "all"; render(); }); await page.waitForTimeout(500);
  // by the height of the box: one line is its line height, or the least height a finger's target is given
  const lines = (sel) => page.evaluate((sel) => [...document.querySelectorAll(sel)].map((e) => { const cs = getComputedStyle(e), lh = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.5;
    const one = Math.max(lh, parseFloat(cs.minHeight) || 0) + parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom) + 1;
    return { text: e.innerText.trim(), lines: e.getBoundingClientRect().height <= one ? 1 : Math.round(e.getBoundingClientRect().height / lh), right: Math.round(e.getBoundingClientRect().right), edge: Math.round(e.closest(".card, .drawer").getBoundingClientRect().right) }; }), sel);
  const under = await lines("table.devices .err-badge, table.devices .idle-since");
  check(under.length >= 3, "phone, devices: no lines under the names to measure");
  for (const u of under) {
    check(u.lines === 1, "phone, devices: «" + u.text + "» takes " + u.lines + " lines");
    check(u.right <= u.edge, "phone, devices: «" + u.text + "» runs out of the card");
  }
  // the status line of a card does not start a line with its dot
  const total = await page.evaluate(() => document.getElementById("devices-total").textContent);
  check(/\u00a0· пауза$/.test(total) && !/ · /.test(total), "phone, devices: a line of the status can begin with «·»: " + JSON.stringify(total));
  // the device's card: the speed on one line, a site's name whole, no stray dot or tall lines in an error's row
  await page.evaluate(() => deviceDrawer("192.168.0.31")); await page.waitForTimeout(700);
  for (const v of await lines(".drawer .dev-stats .value")) check(v.lines === 1, "phone, device: «" + v.text + "» takes " + v.lines + " lines");
  const cut = await page.evaluate(() => [...document.querySelectorAll(".drawer .hb-label")].map((l) => {
    // the name alone, in the label's own font: an ellipsis hides how much of it is drawn
    const m = document.createElement("span"); m.style.cssText = "position:absolute;visibility:hidden;white-space:nowrap;font:" + getComputedStyle(l).font; m.textContent = l.firstChild.textContent;
    document.body.appendChild(m); const w = m.getBoundingClientRect().width; m.remove();
    // with a route after it («→ секция») the name also leaves that some room
    return { name: l.firstChild.textContent, over: Math.round(w + (l.querySelector(".hb-sub") ? 40 : 0) - l.clientWidth) }; }).filter((x) => x.over > 0));
  check(!cut.length, "phone, device: no room for a name and its route: " + cut.map((x) => x.name + " +" + x.over).join(", "));
  const more = await page.evaluate(() => [...document.querySelectorAll(".drawer table.dev-conns tr.err-mini")].map((tr) => { const cell = tr.cells[1];
    const starts = [...cell.children].map((d) => d.innerText.trim()).filter((t) => /^·/.test(t));
    const m = cell.querySelector(".err-more"), r = document.createRange(); if (m) r.selectNodeContents(m);
    const tops = m ? [...new Set([...r.getClientRects()].map((x) => Math.round(x.top)))].sort((a, b) => a - b) : [];
    return { starts, step: tops.length > 1 ? Math.max(...tops.slice(1).map((y, i) => y - tops[i])) : 0, more: m ? m.innerText : "" }; }));
  check(more.some((x) => x.more), "phone, device: no error row with a server to measure");
  for (const x of more) {
    check(!x.starts.length, "phone, device: a line of an error's row begins with «·»: " + x.starts.join(" | "));
    check(x.step < 24, "phone, device: the lines of an error's row are " + x.step + " px apart");
  }
  // «Логи»: a record's text stands right under its time
  await page.goto(URL + "#logs"); await page.waitForTimeout(1500);
  const gap = await page.evaluate(() => { const li = document.querySelector("ol.logs li.log-info, ol.logs li:not(.log-error):not(.log-warning)") || document.querySelector("ol.logs li");
    return Math.round(li.querySelector(".log-text").getBoundingClientRect().top - li.querySelector("time").getBoundingClientRect().bottom); });
  check(gap >= 0 && gap <= 4, "phone, logs: " + gap + " px between a record's time and its text");
  await ctx.close();

  // «Исключённые устройства»: as wide as the fields beside it, not the whole card
  ({ ctx, page } = await open(browser, { viewport: { width: 1280, height: 900 } }));
  await page.goto(URL + "#settings"); await page.waitForTimeout(1500);
  const fld = await page.evaluate(() => { const d = document.querySelector(".dev-list"), body = d.closest(".card-body");
    return { ta: Math.round(d.querySelector("textarea").getBoundingClientRect().width), other: [...body.querySelectorAll(".field>select,.field>input")].map((x) => Math.round(x.getBoundingClientRect().width)) }; });
  check(fld.other.length > 0 && fld.other.every((w) => w === fld.ta), "settings: the devices field is " + fld.ta + " px beside fields of " + fld.other.join(", "));
  await ctx.close();

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: layout checks");
})().catch((e) => { console.error(fails.join("\n")); console.error(e); process.exit(1); });
