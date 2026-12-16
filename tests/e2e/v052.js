// What 0.5.2 added to the panel, against tests/dev_server.py; nothing is applied.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v052.js http://127.0.0.1:8800/
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LABEL = "REALITY для новых серверов";
const REALITY = "vless://11111111-2222-4333-8444-555555555555@re.example.com:443?type=tcp&security=reality&sni=example.com&sid=0123abcd&pbk=VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs&flow=xtls-rprx-vision#RE";

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => fails.push("script error: " + e.message));
  // The provider's list, as the router would have downloaded it
  let previews = 0;
  await page.route("**/api/subscriptions/preview", (r) => { previews++; r.fulfill({ json: { nodes: 2, links: 2, names: ["DE", "NL"], formats: { "VLESS · REALITY · TCP": 2 }, warnings: [], userinfo: null } }); });
  await page.goto(URL + "#servers"); await sleep(1300);
  const drawer = page.locator(".drawer").last();
  const row = drawer.locator("label.checks", { hasText: LABEL });
  const save = async () => { await drawer.locator("footer .btn.primary").click(); await sleep(1500); };
  const server = (name) => page.evaluate((n) => S.cfg.servers.find((c) => c.name === n) || null, name);

  // A link: the switch waits under «Дополнительно», off; turned on, it is saved with the server
  await page.evaluate(() => editSharedServer(null, render, "link")); await sleep(500);
  check(await row.count() === 1, "link: no «REALITY для новых серверов» in the editor");
  check(!(await row.isVisible()), "link: the switch is in sight before «Дополнительно» is opened");
  await drawer.locator('[data-field="link"]').fill(REALITY);
  await drawer.locator('[data-field="name"]').fill("RE new");
  await drawer.locator("details.more > summary").click(); await sleep(200);
  check(!(await row.locator("input").isChecked()), "link: the switch is on for a new server");
  const hint = await drawer.locator("details.more .hint").first().textContent();
  check(/26\.9|25\.6/.test(await row.textContent() + hint), "link: the hint does not say which servers need it: " + hint);
  check(!/sing-box-extended/.test(hint), "link: the hint sends an owner on sing-box-extended to choose it");
  await row.click(); await sleep(100);
  await save();
  let s = await server("RE new");
  check(s && s.reality_pq === true, "link: saved without reality_pq: " + JSON.stringify(s));

  // Reopened: «Дополнительно» is open on what is set; turned off, the key goes away (not «false»)
  await page.evaluate(() => editSharedServer(S.cfg.servers.find((c) => c.name === "RE new"), render)); await sleep(500);
  check(await row.isVisible() && await row.locator("input").isChecked(), "link: reopened, the set switch is hidden or off");
  await row.click(); await sleep(100);
  await save();
  s = await server("RE new");
  check(s && !("reality_pq" in s), "link: turned off, the server keeps the key: " + JSON.stringify(s));

  // A subscription: among its advanced settings; saved with it
  const sub = await page.evaluate(() => (S.cfg.servers.find((c) => c.type === "subscription") || {}).name);
  check(!!sub, "the demo has no subscription to open");
  if (sub) {
    await page.evaluate((n) => editSharedServer(S.cfg.servers.find((c) => c.name === n), render), sub); await sleep(600);
    check(await row.count() === 1, "subscription: no «REALITY для новых серверов» in the editor");
    if (!(await row.isVisible())) { await drawer.locator("details", { has: page.locator("label.checks", { hasText: LABEL }) }).last().locator("summary").first().click(); await sleep(200); }
    await row.click(); await sleep(100);
    await save();
    s = await server(sub);
    check(s && s.reality_pq === true, "subscription: saved without reality_pq: " + JSON.stringify(s && Object.keys(s)));
    // The switch changes no name: turning it does not download the list again (a prefix does)
    const reopen = async () => { await page.evaluate((n) => editSharedServer(S.cfg.servers.find((c) => c.name === n), render), sub); await sleep(600); };
    let before = previews;
    await reopen();
    check(await row.isVisible() && await row.locator("input").isChecked(), "subscription: reopened, the set switch is hidden or off");
    await row.click(); await sleep(100);
    await save();
    s = await server(sub);
    check(s && !("reality_pq" in s), "subscription: turned off, the key stays: " + JSON.stringify(s && Object.keys(s)));
    check(previews === before, "subscription: the switch alone downloaded the list again (" + (previews - before) + ")");
    // 0.5.3: for some servers of the subscription — «Все, кроме» the ones on old Xray; only its own fields saved
    const pqFor = drawer.locator(".pq-for");
    await reopen();
    check(await pqFor.count() === 0, "subscription: «Для каких серверов» shows while the switch is off");
    if (!(await row.isVisible())) { await drawer.locator("details.more > summary").click(); await sleep(200); }
    await row.click(); await sleep(150);
    check(await pqFor.count() === 1 && /Для каких серверов подписки/.test(await pqFor.textContent()), "subscription: no «Для каких серверов подписки» once the switch is on");
    await pqFor.locator("select").selectOption("only"); await sleep(150);
    await pqFor.locator("textarea").fill("DE"); await sleep(100);
    await pqFor.locator("select").selectOption("except"); await sleep(150);
    await pqFor.locator("textarea").fill("NL"); await sleep(100);
    before = previews;
    await save();
    s = await server(sub);
    check(s && JSON.stringify(s.reality_pq_filter) === JSON.stringify({ mode: "except", exclude: ["NL"] }), "subscription: saved filter is not «Все, кроме NL» alone: " + JSON.stringify(s && s.reality_pq_filter));
    check(previews === before, "subscription: the filter of the switch downloaded the list again (" + (previews - before) + ")");
    // review of 0.5.3: a changed pattern of it goes through the router's check (which names a bad one)
    await reopen();
    await pqFor.locator("input[type=text]").fill("(?i)nl"); await sleep(100);
    before = previews;
    await save();
    check(previews === before + 1, "subscription: a new pattern of the switch is saved without the router's check (" + (previews - before) + ")");
    check(JSON.stringify((await server(sub)).reality_pq_filter) === JSON.stringify({ mode: "except", exclude: ["NL"], exclude_regex: "(?i)nl" }), "subscription: the pattern is not saved");
    const nums = await page.evaluate(() => numberedNames(["DE", "NL", "DE"]));
    check(JSON.stringify(nums) === JSON.stringify(["DE", "NL", "DE #2"]), "the switch's picker does not name servers as the tiles do: " + JSON.stringify(nums));
    await reopen();
    check(await pqFor.locator("select").inputValue() === "except" && await pqFor.locator("textarea").inputValue() === "NL", "subscription: reopened, the filter is not shown as saved");
    await row.click(); await sleep(150);
    check(await pqFor.count() === 0, "subscription: the filter stays in sight with the switch off");
    await save();
    s = await server(sub);
    check(s && !("reality_pq" in s) && !("reality_pq_filter" in s), "subscription: turned off, the filter stays: " + JSON.stringify(s && Object.keys(s)));
    before = previews;
    await reopen();
    await drawer.locator("details.more > summary").click(); await sleep(200);
    await drawer.locator("details.more input[type=text]").nth(2).fill("X-");  // User-Agent, HWID, prefix
    await save();
    check(previews === before + 1, "subscription: a new prefix is saved without a look at the list (" + (previews - before) + ")");
  }

  // The official sing-box has no such option: the hint says which core does
  await page.evaluate(() => { S.core.current = "sing-box"; editSharedServer(null, render, "link"); }); await sleep(500);
  await drawer.locator("details.more > summary").click(); await sleep(200);
  check(/sing-box-extended/.test(await drawer.locator("details.more .hint").first().textContent()), "sing-box: the hint does not say the switch needs sing-box-extended");
  await page.evaluate(() => closeDrawer(true)); await sleep(300);

  // The core's own words for a refused handshake get the switch as the way out, not «Ошибка шифрования»
  const d = await page.evaluate(() => { S.core.current = "extended"; return errDiagnosis({ text: "connection: open connection to 1.2.3.4:443 using outbound/vless[Заблокированное/DE]: reality verification failed", outbound: "Заблокированное/DE" }); });
  check(/REALITY/.test(d.title) && /REALITY для новых серверов/.test(d.cause), "logs: «reality verification failed» is not explained with the switch: " + JSON.stringify(d));
  const official = await page.evaluate(() => { S.core.current = "sing-box"; const r = errDiagnosis({ text: "reality verification failed", outbound: "Заблокированное/DE" }); S.core.current = "extended"; return r; });
  check(/sing-box-extended/.test(official.cause) && !/включите/.test(official.cause), "logs: on the official sing-box the advice is a switch that does nothing there: " + official.cause);
  const other = await page.evaluate(() => errDiagnosis({ text: "x509: certificate signed by unknown authority", outbound: "Заблокированное/DE" }));
  check(!/REALITY для новых/.test(other.cause), "logs: every TLS error now points at the switch");

  // 0.5.3: through a REALITY server an x509 or handshake error means the same as «reality verification
  // failed» (the server answered as the site behind it); the advice follows the switch of that server
  await page.goto(URL + "#overview"); await sleep(2500);
  const diag = (text, tag, setup) => page.evaluate(([t, o, js]) => { S.core.current = "extended"; if (js) (0, eval)(js); return errDiagnosis({ text: t, outbound: o }); }, [text, tag, setup || ""]);
  const x509 = "connection: open connection to 1.2.3.4:443 using outbound/vless[Заблокированное/NL]: x509: certificate is valid for a.example, not www.example.com";
  const pqOff = 'S.cfg.servers.find((c) => c.name === "NL").reality_pq = false';
  const pqOn = 'S.cfg.servers.find((c) => c.name === "NL").reality_pq = true';
  let r = await diag(x509, "Заблокированное/NL", pqOff);
  check(/REALITY/.test(r.title) && /«Дополнительно»/.test(r.cause), "logs: an x509 error through a REALITY server is the generic «Ошибка шифрования»: " + JSON.stringify(r));
  r = await diag("remote error: tls: handshake failure", "Заблокированное/NL", pqOn);
  check(/REALITY/.test(r.title) && /уже включена/.test(r.cause), "logs: with the switch on, the advice is still to turn it on: " + JSON.stringify(r));
  r = await diag("reality verification failed", "Заблокированное/NL", pqOn);
  check(/уже включена/.test(r.cause), "logs: «reality verification failed» with the switch on sends the owner to it: " + r.cause);
  r = await diag(x509.replace("Заблокированное/NL", "ТВ/NL (ТВ)"), "ТВ/NL (ТВ)");
  check(!/REALITY/.test(r.title), "logs: a TLS server's certificate error is called a REALITY one: " + r.title);
  r = await diag("x509: certificate signed by unknown authority", "Заблокированное/DE");
  check(!/REALITY/.test(r.title), "logs: a Hysteria2 server's certificate error is called a REALITY one: " + r.title);
  // a subscription's server is named by the provider: the subscription's switch speaks for it
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE",
    'S.runtime.formats["Заблокированное/Провайдер-DE"] = "VLESS · REALITY · TCP"; S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq = true');
  check(/уже включена/.test(r.cause), "logs: a subscription's server does not take its subscription's switch: " + r.cause);
  // 0.5.3: unless the subscription's switch is not for this server
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE",
    'S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter = { mode: "except", exclude_regex: "(?i)провайдер-de$" }');
  check(/«Дополнительно»/.test(r.cause) && !/уже включена/.test(r.cause), "logs: a server left out of the switch is said to have it on: " + r.cause);
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE",
    'S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter = { mode: "only", include: ["Провайдер-DE"] }');
  check(/уже включена/.test(r.cause), "logs: a server the switch is only for is said to lack it: " + r.cause);
  // review of 0.5.3: the tile's «#2» of servers sharing a name; Python's \w; two subscriptions that disagree
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE #2",
    'S.runtime.formats["Заблокированное/Провайдер-DE #2"] = "VLESS · REALITY · TCP"; S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter = { mode: "except", exclude: ["Провайдер-DE #2"] }');
  check(!/уже включена/.test(r.cause), "logs: «DE #2» left out by name is said to have the switch on: " + r.cause);
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE #2",
    'S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter = { mode: "except", exclude: ["Провайдер-DE"] }');
  check(!/уже включена/.test(r.cause), "logs: «DE» left out does not leave out «DE #2»: " + r.cause);
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE",
    'S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter = { mode: "except", exclude_regex: "^\\\\w+-DE$" }');
  check(!/уже включена/.test(r.cause), "logs: \\w does not take Cyrillic as on the router: " + r.cause);
  r = await diag("reality verification failed", "Заблокированное/Провайдер-DE",
    'delete S.cfg.servers.find((c) => c.name === "Провайдер").reality_pq_filter; const s = S.cfg.sections.find((x) => x.name === "Заблокированное"); S.cfg.servers.push({ type: "subscription", name: "Второй", url: "https://b.example/x" }); s.connections.push({ type: "server", name: "Второй" })');
  check(/действует ли/.test(r.cause), "logs: two subscriptions that disagree get a guess, not «check it»: " + r.cause);

  await browser.close();
  if (fails.length) { console.log("FAIL\n- " + fails.join("\n- ")); process.exit(1); }
  console.log("v052: ok");
})().catch((e) => { console.error(e); process.exit(1); });
