// 0.8.5: the panel says of a section what the router does with it: ports do not narrow «Весь трафик», «Только для
// устройств» alone catches nothing; «Куда пойдёт сайт?» says when a device gets a FakeIP address.
//   python3 tests/dev_server.py 8800 &  node tests/e2e/v081_gen.js http://127.0.0.1:8800/
const path = require("path");
const { chromium } = require("playwright");

const URL = process.argv[2] || "http://127.0.0.1:8800/";
const fails = [];
const check = (ok, what) => { if (!ok) fails.push(what); };
const RU = {
  portsOnly: /^Если порты 25 → блокировать\./, allTraffic: /^Если порты 25 или весь трафик точек входа → блокировать\./,
  devices: /^Если порты 25 или весь трафик 2 устройств → блокировать\./, narrowed: /^Если адрес есть в 1 своей записи \(порты 25, только с 1 устройства\) или весь трафик 2 устройств → блокировать\./,
  notNarrow: /«Порты» не сужают «Весь трафик этих точек входа»: секция заберёт всё, а не только порты 25\./, notNarrowDev: /от этих устройств секция заберёт всё, от остальных — порты 25\./,
  notNarrowSome: /от этих устройств секция заберёт всё, от устройств из «Только для устройств» — порты 25\./,
  nothing: /«Только для устройств» лишь сужает другие условия, а их нет: секция ничего не поймает\./,
  onlyPorts: "Только порты 25", onlyPortsDev: "Только порты 25 этих устройств", all: "Весь трафик", keep: "Оставить как есть", allDev: "Весь трафик этих устройств", without: "Сохранить без условий",
  none: "нет условий", fake: /Устройство получает адрес FakeIP/, assumed: /Показано для устройства из «Только для устройств» в настройках DNS: 192\.168\.7\.0\/24\./, notFound: /Роутер не нашёл адрес/,
  hint: /На «Весь трафик» не действуют/, plus: /порты 25 · плюс весь трафик 2 устройств/,
};
const EN = {
  portsOnly: /^If ports 25 → block\./, allTraffic: /^If ports 25 or all entry point traffic → block\./,
  devices: /^If ports 25 or all traffic of 2 devices → block\./, narrowed: /^If the address is in 1 custom entry \(ports 25, only from 1 device\) or all traffic of 2 devices → block\./,
  notNarrow: /"Ports" do not narrow "All traffic of these entry points": the section will take everything, not only ports 25\./, notNarrowDev: /will take everything from these devices, and from the others ports 25\./,
  notNarrowSome: /will take everything from these devices, and from the devices in "Only for devices" ports 25\./,
  nothing: /"Only for devices" only narrows other conditions, and there are none: the section will catch nothing\./,
  onlyPorts: "Only ports 25", onlyPortsDev: "Only ports 25 of these devices", all: "All traffic", keep: "Keep it as it is", allDev: "All traffic of these devices", without: "Save without conditions",
  none: "no conditions", fake: /The device gets a FakeIP address/, assumed: /Shown for a device from "Only for devices" in the DNS settings: 192\.168\.7\.0\/24\./, notFound: /did not find the site.s address/,
  hint: /No effect on "All traffic"/, plus: /ports 25 · plus all traffic of 2 devices/,
};

(async () => {
  const browser = await chromium.launch();
  await Promise.all([["ru", 390], ["ru", 1280], ["en", 390], ["en", 1280]].map(async ([lang, width]) => {
    const t = lang === "ru" ? RU : EN, where = lang + " " + width + ": ";
    const page = await (await browser.newContext({ viewport: { width, height: 1100 }, deviceScaleFactor: process.env.SHOTS ? 2 : 1 })).newPage();
    page.setDefaultTimeout(8000);
    page.on("pageerror", (e) => fails.push(where + "script error: " + e.message));
    let answer = {};
    await page.route("**/api/state", async (r) => { const j = await (await r.fetch()).json(); j.config.settings.language = lang; return r.fulfill({ json: j }); });
    await page.route("**/api/debug/route**", (r) => r.fulfill({ json: answer }));
    await page.goto(URL + "#sections");
    await page.waitForFunction(() => typeof S !== "undefined" && S.cfg && S.status && render.page);
    const shot = async (name) => { if (process.env.SHOTS) await page.screenshot({ path: path.join(process.env.SHOTS, "gen-" + name + "-" + lang + "-" + width + ".png") }); };
    const drawer = page.locator(".drawer"), ask = drawer.locator(".form-warn"), save = drawer.locator("footer .btn.primary");
    // one section «X» on its own in the draft, opened on its conditions
    const edit = async (s) => {
      await page.evaluate((x) => {
        S.cfg.sections = [Object.assign(newSection({}), { name: "X", action: "block", connections: [] }, x)];
        render(); editSection(S.cfg.sections[0], null, undefined, "cond");
      }, s);
      await drawer.waitFor();
      return (await drawer.locator(".sentence").innerText()).replace(/\s+/g, " ").trim();
    };
    const saved = async (keys) => {
      await page.waitForFunction(() => !document.querySelector(".drawer"), null, { timeout: 4000 }).catch(() => fails.push(where + "the answer does not save the section"));
      await page.evaluate(() => { while (topDrawer()) closeDrawer(); });
      return page.evaluate((k) => JSON.stringify(k.map((x) => S.cfg.sections[0][x])), keys);
    };
    const press = async (label) => {
      const btn = ask.getByRole("button", { name: label, exact: true });
      if (!await btn.count()) { fails.push(where + "no button «" + label + "»: " + (await ask.count() ? await ask.innerText() : "nothing asked")); return; }
      await btn.click();
    };
    const KEYS = ["ports", "all_traffic", "devices", "all_traffic_devices"], D = ["192.168.0.31", "192.168.0.45"];

    // ports alone are a condition; with «Весь трафик» they are one more, not what narrows it
    let said = await edit({ ports: "25" });
    check(t.portsOnly.test(said), where + "ports alone: " + said);
    check(t.hint.test(await drawer.innerText()), where + "the field «Порты» does not say what it leaves alone");
    await save.click();
    check(await saved(KEYS) === '["25",false,[],[]]', where + "ports alone are not saved as they are");
    said = await edit({ ports: "25", all_traffic: true });
    check(t.allTraffic.test(said), where + "ports with all traffic: " + said);
    await save.click();
    check(t.notNarrow.test(await ask.count() ? await ask.innerText() : ""), where + "saved without a word: ports with all traffic");
    await shot("ports");
    await press(t.onlyPorts);
    check(await saved(KEYS) === '["25",false,[],[]]', where + "«Только порты» left all traffic on");
    await edit({ ports: "25", all_traffic: true }); await save.click(); await press(t.all);
    check(await saved(KEYS) === '["",true,[],[]]', where + "«Весь трафик» left the ports that do nothing");

    // the devices whose traffic is all taken
    said = await edit({ ports: "25", all_traffic_devices: D });
    check(t.devices.test(said), where + "ports with devices: " + said);
    await save.click();
    check(t.notNarrowDev.test(await ask.count() ? await ask.innerText() : ""), where + "saved without a word: ports with devices");
    await press(t.onlyPortsDev);
    check(await saved(KEYS) === JSON.stringify(["25", false, D, []]), where + "the devices did not move to «Только для устройств»");
    await edit({ ports: "25", all_traffic_devices: D }); await save.click(); await press(t.keep);
    check(await saved(KEYS) === JSON.stringify(["25", false, [], D]), where + "«Оставить как есть» changed the section");
    check(t.plus.test((await page.locator("#content").innerText()).replace(/\s+/g, " ")), where + "the table reads as if the ports narrowed the devices");
    // «Только для устройств» filled in: the ports are taken of those alone, and of nobody else
    await edit({ ports: "25", devices: D.slice(1), all_traffic_devices: D.slice(0, 1) }); await save.click();
    said = await ask.count() ? await ask.innerText() : "";
    check(t.notNarrowSome.test(said), where + "ports of some devices, all of another: " + said);
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "the question is wider than the screen");
    await shot("some");
    await press(t.onlyPortsDev);
    check(await saved(KEYS) === JSON.stringify(["25", false, [D[1], D[0]], []]), where + "«Только порты» of these devices and of the others: " + await saved(KEYS));
    // everything was taken of everyone: the ports stay everyone's, not of the one device listed beside it
    await edit({ ports: "25", all_traffic: true, all_traffic_devices: D.slice(0, 1) }); await save.click(); await press(t.onlyPorts);
    check(await saved(KEYS) === '["25",false,[],[]]', where + "«Только порты» left only the devices listed: " + await saved(KEYS));
    // of some devices: theirs, and those of the device listed beside them
    await edit({ ports: "25", all_traffic: true, devices: D.slice(1), all_traffic_devices: D.slice(0, 1) }); await save.click(); await press(t.onlyPorts);
    check(await saved(KEYS) === JSON.stringify(["25", false, [D[1], D[0]], []]), where + "«Только порты» lost a device: " + await saved(KEYS));

    said = await edit({ ports: "25", destinations: "site.example", devices: D.slice(1), all_traffic_devices: D });
    check(t.narrowed.test(said), where + "each condition with its own limits: " + said);
    await save.click();
    await saved(KEYS);

    // «Только для устройств» alone: nothing is caught, and what was meant is one press away
    await edit({ devices: D }); await save.click();
    check(t.nothing.test(await ask.count() ? await ask.innerText() : ""), where + "saved without a word: devices alone");
    check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + "wider than the screen");
    await shot("devices");
    await press(t.allDev);
    check(await saved(KEYS) === JSON.stringify(["", false, [], D]), where + "«Весь трафик этих устройств» did not move them");
    await edit({ devices: D }); await save.click(); await press(t.without);
    check(await saved(KEYS) === JSON.stringify(["", false, D, []]), where + "«Сохранить без условий» changed the section");
    check((await page.locator("#content").innerText()).includes(t.none), where + "no chip «нет условий» in the table");

    // a section under one that takes everything gets nothing, whatever ports that one has
    const cover = await page.evaluate(() => {
      const up = (x) => coverage({ name: "B", destinations: "a.example" }, [Object.assign({ name: "A" }, x)]).all;
      return [up({ all_traffic: true, ports: "25" }), up({ destinations: "a.example", ports: "25" }), up({ all_traffic: true, devices: ["192.168.0.31"] })];
    });
    check(JSON.stringify(cover) === '["A",null,null]', where + "what a section above takes: " + JSON.stringify(cover));

    // «Куда пойдёт сайт?» with FakeIP: not «адрес не найден»
    await page.evaluate(() => { S.cfg = JSON.parse(S.saved); go("debug"); });
    answer = { host: "site.example", shown: "site.example", domain: "site.example", ips: [], ips_via: null, port: 443, fakeip: true, fakeip_device: "192.168.7.0/24",
      device: null, device_ignored: false, entry: "main", applied: true, verdict: { index: 9, kind: "dest", section: "VPN", action: "route", outbound: "fo:VPN/NL", server: "VPN/NL",
        item: { field: "domain_suffix", value: "site.example" } }, device_sections: [], trail: [], unchecked: [] };
    const route = async () => {
      await page.locator('[data-focus-key="dbg-host"]').fill("site.example"); await page.locator('[data-focus-key="dbg-route-go"]').click();
      await page.waitForFunction(() => !S.dbg.routeBusy && document.querySelector(".dbg-facts li + li"));
      return page.locator(".dbg-facts").innerText();
    };
    let facts = await route();
    check(t.fake.test(facts) && t.assumed.test(facts) && !t.notFound.test(facts), where + "FakeIP: " + facts);
    await shot("fakeip");
    answer = Object.assign({}, answer, { fakeip: false, fakeip_device: null });
    facts = await route();
    check(!t.fake.test(facts) && t.notFound.test(facts), where + "no address: " + facts);
    await page.unrouteAll({ behavior: "ignoreErrors" });  // the page's own requests are still on their way
  }));
  await browser.close();
  if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  console.log("ok");
})().catch((e) => { console.error(e); process.exit(1); });
