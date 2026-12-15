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

  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok: layout checks");
})().catch((e) => { console.error(fails.join("\n")); console.error(e); process.exit(1); });
