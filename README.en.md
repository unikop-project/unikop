<p align="center"><img src="brand/logo.svg" width="96" height="96" alt="unikop: the letter U tunnels under a brick wall"></p>

# unikop

[Русский](README.md) · English

[![CI](https://github.com/unikop-project/unikop/actions/workflows/ci.yml/badge.svg)](https://github.com/unikop-project/unikop/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/unikop-project/unikop?include_prereleases&label=version)](https://github.com/unikop-project/unikop/releases) [![License](https://img.shields.io/badge/license-GPL--2.0-blue)](LICENSE)

> The current version is `0.8.5`. The installed one is shown at the bottom of every panel page and in Settings → System → "About".
>
> **Tested on:** UDM SE (UniFi OS 6.1.7) · UniFi Network 11.1.61.
>
> Report bugs in [Issues](https://github.com/unikop-project/unikop/issues) and vulnerabilities privately (see [SECURITY.md](SECURITY.md)). What changed: [CHANGELOG.md](CHANGELOG.md) (in Russian).

> [!IMPORTANT]
> **Open source, not a way around blocking.** unikop is an open-source project (GPL-2.0-or-later): all of the code, including the installer and the panel, is in this repository. unikop does not provide any means of bypassing blocking: it ships no servers, subscriptions, keys or access to any service — it is only a traffic router on your own gateway. Which servers to connect and where to send traffic is the user's decision, and so is complying with the laws of their country and their providers' terms. The project is unofficial and not affiliated with Ubiquiti.

> [!WARNING]
> **Use at your own risk.** The project is at an early stage: not every protocol and scenario has been tested on a device. unikop changes the gateway's network settings (iptables, routing, DNS). The author is not responsible for network outages, losing access to the gateway, data or settings, or any other problems. The software is provided "as is", without any warranty (see [LICENSE](LICENSE), GPL-2.0-or-later). Before installing, make sure you have SSH access to the gateway and a backup of your UniFi settings.

Routing sections in the spirit of [Forkop](https://github.com/ushan0v/forkop) for UniFi gateways (UDM-SE, UDM-Pro, UCG, UDR), on sing-box. What the project builds on and was inspired by is in [Credits](#credits).

Settings work as in Forkop: a section is a rule with an action. Servers and subscriptions live in "Servers", and a section picks the ones it needs.

## How it works

```
device ─▶ Policy Engine (UniFi) ─▶ WireGuard VPN Client "main"
                                         │ udp 127.0.0.1:51821
                                         ▼
                   sing-box: WireGuard inbound "in-main"
                     ├─ "Ads"          [Ads]                  → block
                     ├─ "Russian"      [RU Only, .ru]         → direct
                     ├─ "Blocked"      [RU Blocked (All)]     → its servers, URLTest / Fallback
                     └─ everything else                       → direct (gateway WAN)
```

A **section** is a rule with an action:

- **Via server**: traffic goes through the section's servers: links (VLESS + REALITY, VMess, Trojan, Shadowsocks/SS2022, Hysteria2, TUIC; VLESS over xhttp/splithttp too; the list of formats is in [Connection formats](#connection-formats)), WireGuard and AmneziaWG configs, subscriptions, or a raw sing-box outbound. With several servers, **URLTest** picks the fastest, **Fallback** keeps traffic on the first server that answers, in the order you set, otherwise the server is chosen manually on "Overview".
- **Direct**: bypasses the proxy. A DPI bypass can be turned on: the start of a TLS connection is split (into TLS records or TCP segments), and some sites the provider's filter cuts open without a VPN.
- **Block**: connections are dropped.

**Section conditions**:

- **Domains and IP addresses** in Forkop syntax: `example.com` (with subdomains), `.ru`, `full:`, `keyword:`, `regex:`, IPs, subnets, `#` for comments.
- **Built-in lists** from three projects, as tabs in one picker:
  - [forkop-lists](https://github.com/ushan0v/forkop-lists): RU Blocked (All / RKN / Geo), RU Only, AI, YouTube, Telegram, Ads and others;
  - [itdoginfo/allow-domains](https://github.com/itdoginfo/allow-domains) — the ones podkop uses: Russia inside, Russia outside, Ukraine, Geo Block, Block, News, services; Discord, Meta, Twitter, Telegram, Cloudflare, Hetzner, OVH, DigitalOcean, CloudFront, Roblox and Google Meet come with IPv4 subnets, as in podkop;
  - [runetfreedom](https://github.com/runetfreedom/russia-v2ray-rules-dat): RU Blocked (the RKN registry and re:filter, domains and subnets), RU Inside Only, Russian sites and subnets, AI services, ads, Windows telemetry.

  The router downloads the lists itself and updates them on a schedule (Settings → "Lists and rule sets": from hourly to weekly, optionally through a section). The same card shows when each file was updated and what failed, with "Update now". A file that fails to download keeps the previous one. As in Forkop and podkop, a list already inside a chosen one (YouTube in RU Blocked or in Russia inside) can't be chosen in the same section.
- **Rule sets**: `.srs`, `.json` or a text list, with a "use IPs" flag.
- **Ports** narrow the section's domains, addresses and lists; with nothing but ports, the section catches every connection to them. They do not narrow "All traffic".
- **Only for devices** and **All traffic of devices**, by IP. The first only narrows the other conditions; the second by itself gives the section everything from these devices. This needs the "Keep device IPs" setting (see below).
- **UniFi entry points**: limits the section to particular VPN Clients.

**Subscriptions**: a list of links, base64, or Xray JSON configs (what Remnawave and similar panels send to Happ; servers with the TCP mask `header-custom` are dialled through unikop's mask relay); User-Agent (`Happ/3.6.0` by default), X-HWID with a "Generate" button (X-Device-OS, X-Ver-OS and X-Device-Model go with it, as Happ sends them), name prefix and suffix, "pattern => replacement" renaming, server filter, a JSON patch for each server except xhttp ones, their own update interval (1 h by default).

**Settings**:

- **DNS**: devices' DNS (UniFi or through sing-box), what to do when DNS fails, servers, bootstrap, strategy, "DNS through section", static records.
- **Traffic**: excluded devices, turning off QUIC, BitTorrent direct, behaviour when a server is down.
- **Lists and rule sets**: update interval, "download through section", latency test URL.

Domains are recognized from the connections themselves (TLS SNI, HTTP Host, QUIC), not from DNS. Forkop's "DNS" action is not here. FakeIP is turned on separately, for chosen devices. Who answers devices' DNS queries is chosen in the settings, see [DNS and IPv6](#dns-and-ipv6).

### URLTest and Fallback

When a section has several servers, the server for a connection is chosen in one of three ways.

- **Manual** (the default). The first server in the list works. Another one is chosen on "Overview" in the "Server choice" card or right in the section editor, while the service runs.
- **Fastest (URLTest)**. Every "Check every" (3 min by default) sing-box opens the "Test URL" through each server and takes the fastest one that answered. "Speed margin" (50 ms by default) keeps it from hopping between nearly equal servers. "Pause checks with no traffic after" (30 min by default): if nobody uses the section, checks stop until the next connection. "Servers to use" narrows the choice by names or a regular expression.
- **By priority (Fallback)**. The servers stand in order, top to bottom: the first one that answers is used. When one above answers again, the section goes back to it. Checked every 30 s. The order is set in the section editor: a list of all servers, those of a subscription too, with the arrows "Up", "Down" and "Make first". New servers of a subscription come after those you have placed. Servers can be split into groups: "Only selected" (by names, in the order they are written, or by a regular expression), "All except", "Remaining" (everything the groups above did not take) or "Direct" (the last step: bypass the proxy). The "Fastest within the group" switch picks the fastest server of that group; the next group is used only when nobody in this one answers. How often to check and by what margin to switch is set once per section.

Server names are the ones seen after the subscription's prefix, suffix, renaming and filter. The "Choose from servers" button shows exactly those.

### Device IPs

UniFi does NAT on the way into a VPN Client, and sing-box sees every device as the tunnel address `10.77.N.2`. The "Keep device IPs" setting removes that NAT narrowly: only for the `wgcltN` interface whose peer is our `127.0.0.1:<port>` (rule `UNIKOP_SRC` in nat POSTROUTING). Other VPN Clients and the WAN are not touched. A timer puts the rule back if UniFi rewrites iptables.

The setting is off by default for now. Check it on your gateway before turning it on:

```sh
unikop srcip check      # removes NAT for 30 s and looks at which addresses new connections come from
unikop srcip enable     # if the result is "sing-box sees device addresses"
```

The same from the panel: "Check and turn on" (on the device-conditions warning, on the Overview and in the section editor) removes NAT for 20 seconds, looks at the addresses of new connections and turns the setting on only if they are device addresses; otherwise it puts things back and says why (`POST /api/srcip/check`).

So that a torrent does not slow down the rest of the traffic, the core gets, with its config, the addresses of the devices that use the tunnel. There are at most 64 of them: first the ones with open connections now, then by the time they were last active. The list is short because the devices outside it pay for it: next to 64 addresses their uploads are about a fifth slower. A new device joins the list at the next "Apply". After the setting is turned on, unikop rebuilds the config once by itself, about 10 minutes after it first sees device addresses; the core restarts then.

**A device on the list cannot be reached through the tunnel itself**, for example from a phone over Teleport: the core takes the address for its own and refuses. It answers ping by itself, even when the device is switched off. "Debug → Where will a site go?" with the device's address shows that it is the core that answers.

Devices that were already reached through the tunnel are left out of the list. Every 10 seconds unikop looks at the open connections and remembers for good the address of a device that answered (`run/lan-reached.json`), even if it was opened by name. If that address now belongs to another device, delete the file: the record starts anew. There are two cases it may not know of:

- connections made before the update to 0.8.5: only the ones made by IP address in the last 6 hours are known;
- connections shorter than 10 seconds.

If a device has become unreachable through the tunnel: turn the setting off and apply, open the device through the tunnel and, without closing it, turn the setting on and apply again. unikop will remember it from then on.

## Check before installing

The check runs on the gateway, installs nothing and changes no system files:

```sh
cd /tmp && curl -fsSLO https://github.com/unikop-project/unikop/releases/download/v0.8.5/unikop-0.8.5.tar.gz
tar -xzf unikop-0.8.5.tar.gz && python3 unikop/tools/preflight.py
```

What it does:
1. runs the tests on the gateway's Python;
2. downloads the sing-box-extended core to a temporary folder, verifies its SHA-256 and runs it (`--all-cores` also checks sing-box 1.13 and sing-box-forkop);
3. checks the generated configs with a real `sing-box check`;
4. brings up a WireGuard inbound on port 51999 for a few seconds and checks that it opened;
5. checks UniFi's nginx and free space, read-only.

It ends with a summary. On errors the script exits with code 1. The temporary folder is removed.

## Installing

On the gateway over SSH, as root, run the installer from a [release](https://github.com/unikop-project/unikop/releases):

```sh
curl -fsSL https://github.com/unikop-project/unikop/releases/download/v0.8.5/install.sh | UNIKOP_LANG=en sh
```

A release's `install.sh` knows its version and the archive's SHA-256: it downloads that release's `unikop-<version>.tar.gz` and checks the hash. Everything goes into `/data/unikop`. The core (sing-box-extended 1.14.10-extended-2.7.6) is downloaded from its author's GitHub and verified by SHA-256 as well (`unikop core ensure`). If the gateway already uses another core, an update keeps it.

**If GitHub is unreachable or very slow from the router**, use a mirror and/or an HTTP proxy:

```sh
curl -fsSL https://gh-proxy.com/https://github.com/unikop-project/unikop/releases/download/v0.8.5/install.sh | UNIKOP_LANG=en sh -s -- --mirror https://gh-proxy.com/
```

The mirror is used only when GitHub does not give a file, and only for files whose SHA-256 is known beforehand: the release archive (its hash is written into `install.sh`) and the core (its hash is in unikop's code). `--proxy http://host:port` is for every request to GitHub. Both are kept for updates from the panel (Settings → System → "If GitHub is unreachable", or `unikop source`). An `install.sh` downloaded through a mirror cannot be checked itself — use a mirror you trust.

**Updating** is the same command with the new release's address. WireGuard keys, sections and settings stay, the VPN Client in UniFi needs no changes. The installed version: `unikop --version` or the bottom of any panel page.

**Updating from the panel**: Settings → "unikop updates":

- **Update channel**: "Releases (main)" — published releases, checked with SHA-256 (the default); "Beta (dev)" — the newest commit of the `dev` branch, i.e. everything done but not yet released. A dev build shows as `0.8.5 · dev 1a2b3c4` and is offered while the router has a different commit. To go back to releases, switch the channel back: the panel offers "Switch to release …".
- **Check for updates**: the router asks GitHub for releases itself (and once a day from the maintenance timer); a new version shows in the card and at the bottom of every page ("available: 0.8.5") with "What's new" from the CHANGELOG. Betas are offered only while a beta is installed.
- **Update to …**: the router downloads the release archive, checks its SHA-256 against the release's `SHA256SUMS` and runs the same `install.sh` as a unit of its own (`unikop-update`), since the installer restarts the panel API. The panel shows the progress and reloads itself on the new version.
- **Install from a file…**: a release archive (`.tar.gz`) or a test build (`.zip`) straight from the browser, no scp. The panel shows the version in the file before installing.
- **Going back**: the previous version stays in `/data/unikop/app.prev`. If an install fails after the new code was put in place, the previous one comes back by itself. "Go back" in the card switches to the previous version and back.
- **GitHub token** is not needed: the repository is public, and the router asks GitHub anonymously. A token helps with a private fork (or when GitHub limits anonymous requests) — read-only. On GitHub: Settings → Developer settings → [Fine-grained tokens](https://github.com/settings/personal-access-tokens/new) → Repository access: Only select repositories → `unikop-project/unikop` → Permissions: Contents — Read-only. The token is entered in the "Updates" card, kept in `/data/unikop/github.token` (root only) and never sent back to the panel. "Install from a file" needs neither a token nor access to GitHub.

Install log: `/data/unikop/update/log`. To turn off the daily check: `UNIKOP_UPDATE_CHECK=0` in the timer's environment.

### After a UniFi OS firmware update

A firmware update replaces the system partition: the units in `/etc/systemd/system` are gone, `/data/unikop` stays. After the update UniFi reinstalls its own packages listed in `/etc/default/ubnt-dpkg-cache` from the copies in `/persistent/dpkg/`. unikop uses the same mechanism:

1. The installer (and `unikop boot`) builds a tiny `unikop-boot` package, installs it and adds it to that cache. It puts the package into `/persistent/dpkg/<distribution>/packages/` itself and keeps a copy in `/data/unikop/boot/`. The package holds one unit, `unikop-boot.service`.
2. After an update UniFi installs the package again; its unit runs `unikop restore`.
3. `unikop restore` finds the units missing and does what `unikop boot` does: writes the units, builds the config, starts the core, the panel and the timer. When the units are in place (an ordinary reboot) it touches nothing.

If the gateway has [unifi-on-boot](https://github.com/unredacted/unifi-on-boot) or udm-boot (there is `/data/on_boot.d`), unikop also puts its `20-unikop.sh` there, which calls the same `unikop restore`. That is a second, independent way back; two runs at once do not get in each other's way.

The state is shown in Settings → System → About (the "After a firmware update" row) and by `unikop persist status`. Install the package again: `unikop persist install`; remove it: `unikop persist remove`. If unikop still does not come up after an update, run `/data/unikop/app/bin/unikop boot` and attach `unikop diag` to an issue.

Other ways:

- from a copied folder: `scp -r unikop root@192.168.1.1:/tmp/`, then `sh /tmp/unikop/install.sh`;
- any released version: `UNIKOP_REPO=unikop-project/unikop UNIKOP_VERSION=<version> sh install.sh` (the hash comes from the release's `SHA256SUMS`);
- a specific commit: `UNIKOP_REPO=unikop-project/unikop UNIKOP_REF=<commit> UNIKOP_SHA256=<archive sha256>`. Without the hash the installer warns that the code is not pinned.

Versions follow [SemVer](https://semver.org/): `0.x` is beta, and the settings format may change between them (migrated automatically, listed in [CHANGELOG.md](CHANGELOG.md)).

The installer turns on the panel: `https://<gateway IP>/proxy/network/unikop/`. The route lives in its own file `/data/unifi-core/config/http/shared-runnable-unikop.conf`: UniFi's nginx includes such files by mask. UniFi's files are not changed. Open it at the gateway's local address; it is not reachable through unifi.ui.com. Without the panel: `UNIKOP_WEB=0 sh install.sh`. Updates do not turn on a panel that is off (`unikop web disable`).

## Panel

- **Overview**: the service state and the next step when it isn't running; under it, the failures of the last 15 minutes ("2 problems: server "NL" did not answer in time → Details") or "No failures in 15 minutes", checked every 30 seconds. "How traffic flows": devices → entry points → sections in order → "Everything else", with the server each section uses now and its latency. "Server choice" for sections with several servers (manual choice, latency, a 6-hour chart; "Servers · N" opens all the section's servers as tiles with each one's latency, tested one by one or all at once), the switch log, entry points with "Download .conf".
- **Sections**: a numbered list with the pinned last row "Everything else → Direct", order (arrows, Alt+↑/↓ or "Position in the list" in the editor), on/off, duplicate, the N key for a new section. Above the table there is a search once there are five sections or more; the found ones can be enabled or disabled at once. Checkboxes on the left select several sections: "Enable", "Disable", "Move to top", "Move to bottom". The editor: the name, then the whole section as one sentence ("If the address is in RU Blocked (All) → via server NL, fastest. Position in the list: 3 of 4") and three steps that open in place: "What it catches" (the chosen built-in lists, the catalogue behind "+ List" with search, own domains and IPs, rule sets; ports, devices and entry points folded under "Narrow down"), "Where to send" (action, servers, "How to choose the server": manual, fastest — URLTest, by priority — Fallback) and "Position in the list". Errors show in all steps at once, and the first step with an error opens. A new section opens on "What it catches" and places itself above a section that would take all its traffic. Links, configs and subscriptions are checked before saving: the panel downloads a subscription and shows how many servers remain after the filters; if the provider can't be reached from the router, it can be saved without the check. Devices are picked from UniFi clients, servers for URLTest and Fallback from the section's servers. The table warns about a section without conditions, a section fully shadowed by one above, and device conditions without "Keep device IPs"; a warning opens on click and offers the fix. An empty list offers a template of three sections.
- **Connect to UniFi** — a five-step first run: download the entry point's `.conf`, create a VPN Client in UniFi Network, send devices to it with a Policy Engine route, add "Your VPN" (a provider's subscription or a link, into "Servers"), create the first section. The UniFi steps have a drawing of the screen with numbered buttons. The panel checks the router every 3 seconds and marks what is done by itself: the VPN Client is found by the `wgcltN` interface whose peer is our `127.0.0.1:<port>` (`wg show`) and by its last handshake; traffic through the entry point by sing-box's connections (on a router without `wg`, traffic through the entry point is proof by itself). A step after an unfinished one says "we'll check after step N" instead of a tick. The section template shows the real sections once there are some. It opens by itself while no VPN Client is connected; "Hide «Connect to UniFi»" and "Done" are remembered in this browser. To open it again: "Connect to UniFi" in the menu or the button on the entry points page.
- **Servers** — every server lives here: a provider's subscription is added once, picked in any section (the "Where to send" step) and downloaded once for all sections. The editor starts with the link and takes the name from it. Section servers from earlier versions move here by themselves on the first load: identical ones merge, and clashing names get "(Section)". In `config.json` this is `servers`, and a section refers to a server as `{"type": "server", "name": "…"}`.
- **Entry points**: each shows the state of its UniFi VPN Client ("Connected · wgclt1 · handshake 1 min ago", "No handshake", "No VPN Client") and "Download .conf".
- **Settings** has two tabs: "Routing" (DNS, traffic, lists and rule sets, logs, previous configurations) is applied together with sections; "System" (service, language, embedding, core, about, updates) takes effect at once, without "Apply". The **Service** card: state and uptime, "Restart", "Stop" (with a confirmation and a Kill Switch warning) and "Start". Only sing-box stops: the panel, the port guard and the maintenance timer keep running, and the timer does not start a service stopped from the panel. After a router reboot the service starts as usual. The same from SSH: `systemctl stop|start|restart unikop`; API: `POST /api/service {"action": "stop"}`.
- **Traffic** — a "What's not working" summary on top, two views below it. Rates are in bits everywhere (Mbit/s, like your ISP), volumes in bytes. The number of errors in the last 15 minutes shows next to "Traffic" in the menu and on the "Connections" tab.
  - **What's not working** — errors from the last 15 minutes grouped by cause: one server's errors are one problem ("Server "NL" (section "Blocked"): did not answer in time"), DNS failures are one, the rest are grouped by address. Each shows how many times and when, how many sites, which devices were hit, the likely cause, and "Server" and "Show" buttons (the journal with that filter). If addresses don't open directly (blocked, say), "Through a server…" adds them to the chosen section: the address or its whole /24, applied right away; an error in the journal has the same button. A red bar means it repeats or hits several sites and devices, yellow is a one-off. A torrent tries hundreds of addresses, and most of them do not answer: that is no failure, so such attempts are one "Torrents" line under the summary (the device, how many addresses and attempts) and are not counted as errors. Addresses of sites and services and ports below 1024 never go there. If the log did not load, the panel says so plainly, with a retry button and the service log command.
  - **Devices** (like UniFi's clients): a 6-hour chart (5-minute steps) with a "Direction | Sections" switch — received and sent, or the rate per section as stacked layers (blocked traffic is hatched, in the legend too). A dot and a "now ↓ …" label at the end of the chart are the latest sample; a crosshair with a tooltip, ←/→ from the keyboard, Esc hides the tooltip, "As a table" lists the same numbers with the same columns as the chart. The devices table — name from UniFi clients, current rate (with the sample time), connection count, received in 6 h, sparklines on one shared scale with their peak, and a "where it went" bar by section; an "N errors in 15 min" badge (or "possibly" when the device is inferred from the address) opens its errors in the journal. Sort by name, rate, connections and volume. Click a device for its card: errors in 15 minutes, the chart, the section breakdown, top sites with the section they went to, recent connections; if the device's own section sits below a section that takes its traffic, the card says so and suggests moving it up. A device with no traffic and no open connections for more than 10 minutes counts as inactive: an "All / Active / Inactive" filter, inactive devices at the bottom of the table with the time of their last traffic. "Forget inactive" under the table and "Forget device" in the card remove a device together with its history (it reappears if it goes online again), and "Remove inactive after" (30 min, 1, 3 or 6 h) does it by itself. The router reads live connections every 10 seconds and keeps 6 hours per minute (`run/history.json`); a connection that opens and closes between two reads is not counted. If the service is stopped, starting or its state is unknown, the page says so at the top.
  - **Connections** — the connection history: open now, recently closed (the last 1000) and errors from the sing-box log (the last 300, without the torrents' attempts; repeats collapse into "×4 from …"). Each has its time, device, domain and IP:port, "Section → server" on one line, duration, received and sent. An error takes two rows: the entry and, below it, the cause in plain words ("Server "NL" did not answer in time", "DNS did not answer" — with a hint when the address opened before), colored by severity. sing-box does not log the device for a server-side error, so the panel finds it from connections to the same address and writes "possibly:" (with several, "or N more"); if none is found, "unknown" and the entry point. A row expands (▸): "What happened", the possible devices, "Device", "Section" (opens the "Where to send" step), "Server", "Copy address/domain" buttons, and the chain and rule under "For debugging". Filters: All / Errors / Open / Closed with counts, a "15 min / 1 h / All" window, grouping by address or device; search by domain, IP, device, section, server and service; device and server filters show as chips with ×, and "Clear filters" also appears in an empty result. Sort by any column. On a phone the filters fold into "Filters (N)" and rows turn into cards.
  - **Server card**: its state (the last latency or "no answer") and "Check now" (`POST /api/proxies/test`), "Measure speed" — the router downloads a Cloudflare test file through this server for about 8 seconds, then "Compare with direct" (`POST /api/proxies/speed`), the section, last traffic, errors in the last hour, affected devices and sites, "Show errors", the group's servers with "Check all". An "If the server is down" block: "Add a backup server" or "Change servers" open the section editor, "Go direct for now" puts a "Direct" action for the section into the draft (undo it from the draft list).
  - The view, filters and window live in the address (`#monitor/conns?state=error&dev=…`): the link can be reopened, and Back returns to the previous view. Keys: D and C switch views, ↑/↓ and Home/End move between journal rows, E and Shift+E jump to the next and previous error. Refreshed every 3 seconds (devices and the journal about every 10 s), with a pause; focus and scroll survive a refresh, and a change in the row count is announced to screen readers. Without a draft, the apply button on this page is quiet: "Apply saved".
- **Logs**: the unikop services' log right in the panel: sing-box, the AmneziaWG/xhttp process, maintenance and the panel itself (journald). Filter by service and level (sing-box's level is read from the line), search, pause, and "Download" as `.txt` for an issue. A torrent's attempts that nobody answered are left out of the list: real failures could not be seen behind them. A line above the list says how many there are and since when; to see them, search for the address or choose the level "Everything and debug". "Clear" hides the entries up to that moment for every browser; the router's system journal is not touched: it is shared with UniFi, and over SSH everything is there as before. API: `GET /api/logs?source=core&level=warning&lines=300` (`&find=203.0.113.7`: together with the lines about this address), `POST /api/logs/clear`.
- **Debug** — "Where will a site go?": enter a domain or an IP (a link works too), and the panel walks the applied configuration rule by rule, as the core does: which section takes the address and why (a list, an own address, a port, a device, "everything else"), which server it uses now, and it can open the site through the section or directly. The "Check the block lists" button asks [cheburcheck.ru](https://cheburcheck.ru/) whether the address is in the Roskomnadzor registry, in blocked subnets or on a restricted CDN, and reads the answer against the route: a blocked site that the sections send directly gets a "Through a server…" button. The address goes to the service only on the press (the service keeps requests together with the router's IP); the router makes the request itself, the answer is kept for an hour, at most one request per 15 seconds. It is a list check: a block without a registry entry (TSPU) is not seen. On "Traffic" a "does not open directly" problem has a "Blocked?" button. A device, a port and an entry can be given; sections only for certain devices are listed when no device is set. `.srs` lists are read by the core (`sing-box rule-set match`). Below are "Network commands" from the router itself, outside the sections: ping, traceroute (or tracepath), DNS (the router's resolver, sing-box DNS and 1.1.1.1 side by side) and a TCP port check; one command at a time, with timeouts, and the name is checked before running. Connection details on "Traffic" have a "Check the route" button. API: `GET /api/debug`, `POST /api/debug/route|ping|traceroute|dns|port|http|cheburcheck`.
- **Clear the connection history** (Traffic → Connections): removes closed connections and errors, and "What's not working" starts over; optionally cuts the open connections too, so devices reconnect through the current sections. API: `POST /api/connlog/clear {"close_open": true}`.
- **Version**: at the bottom of every page and in Settings → System → "About" (with what it was tested on, a link to releases and the diagnostic archive for a bug report).
- **Telegram alerts** (Settings → System): a bot writes when a section's server stops or starts answering again, a section goes past the VPN (and why), a subscription fails to download or runs out, the core's DNS stops answering, the service stops, the config is rolled back or a new version is out. If trouble began and ended while Telegram was out of reach, the bot tells about it later in one message: from when to when it was. Server alerts and the summary come with charts. To `/status` the bot answers with a card and buttons: speed and state, traffic for a day, a week and a month, server delay and outages, devices, what is left of the subscriptions. It answers its own chat only and is turned on in the same place. A separate switch (off by default, private chat with the bot only) allows control with `/control`: change a section's server, measure the speed, send everything direct for 15 minutes or an hour, restart the service, bring back the previous configuration. Quiet hours are silent. The chat is bound by a code from the panel sent to the bot, so no stranger can take the alerts. It also writes when the service keeps restarting. On Mondays at 10:00 — a weekly summary: traffic by device (with names from UniFi) and by section, how much went past the VPN, server outages, what is left of the subscriptions; "Send the summary now" on demand. The token stays on the router and is never sent back to the panel. If your provider blocks Telegram, the router writes through your sections' servers by itself (for the bot to answer there, press "Apply" once after the update); you can also give your own Bot API address.
- **Section schedule** (editor → "What gets in" → "Narrow down"): days of the week and hours, a window may run past midnight. At other times the section is as if it were not there; the maintenance timer switches it, and the core restarts for a few seconds at each switch. The router's clock is used.
- **The setup in a file** (Settings → "Previous configurations"): "Download the setup" — sections, servers, settings, alerts (without the bot token) and the update source; "Without servers — to share" — the same without server links, subscriptions and keys. Loading such a file, sections with the same names take this router's servers.
- **Screenshot mode** (the "For a screenshot" button at the top, or Alt+Shift+S): addresses, sites, MACs and device names on screen are swapped for stand-ins ("host3.com", "IP-2", "Device 1"), and fields are blurred. Handy for a picture in Issues; nothing changes on the router.
- **History**: a 6-hour latency chart. The panel service takes a point once a minute and keeps a day in `run/history.json`.

**Language**: Russian or English (Settings → "Language"). It switches at once, without applying: only `settings.language` in `config.json` changes, sing-box is not restarted. The panel, error messages, the `unikop` command and the card in Settings → VPN use this language (after switching, open "Clear cache" once). Over SSH: `unikop language en`. For one command set `UNIKOP_LANG=en`, for the installer `UNIKOP_LANG=en sh install.sh`.

Edits collect in a draft: "Done" in the editor changes nothing on the router yet. The "Draft: N changes" button next to "Apply" (Ctrl+S) opens the list of edits; each one can be undone on its own, and changed sections are marked in the table. "Discard all" in that list asks first and also offers a way back. The draft survives a page reload: it is kept in this browser, and the panel offers to restore it if the configuration on the router is still the same. If the configuration was changed elsewhere (a phone, another tab, SSH), an open page without a draft updates by itself. With a draft, the first "Apply" changes nothing and says so: the draft keeps only your edits on top of the new configuration; check the list and apply again. If both sides changed the same thing, the draft keeps your version, and the panel names what it is (also the order of sections, and an entry point's port that is already taken on the router). Before applying, the panel shows the warnings this draft brings (shadowed sections, sections without conditions, device conditions without "Keep device IPs"); older ones that were there before stay as chips in the table and don't stop the apply. "Apply" sends the edits at once and restarts sing-box: open connections drop for a couple of seconds. The server checks the whole config before the restart. After applying, the panel shows a summary from the running service (how many sections are enabled, how many servers came from subscriptions, what each URLTest picked). If a section's current server did not answer, "Switch to…" and "Check again" are right there; a section by priority moves to the next answering server by itself. **Undo after Apply**: before every "Apply" that changes something, the router keeps the configuration that ran before it (the last 10, `snapshots/`); the button in the apply result or "Settings → Routing → Previous configurations" opens it as a draft with the list of differences, and it is applied with the usual "Apply". If the configuration was changed elsewhere after the apply, the button goes away so that it does not undo those changes; the "Previous configurations" list stays. API: `GET /api/snapshots`, `GET /api/snapshots/<id>`. If sing-box doesn't start, the previous configuration keeps running: the panel puts it back into `config.json` too and keeps your edits as the draft with their change list, so you can fix them and apply again; next to it there is the log command and a button to open the section the error was found in. If the router holds a saved configuration that isn't running (an edit over SSH), the panel offers to apply it or to restore the running one and keep the edits as a draft. The "?" icon next to a heading opens a short help in place with a link to this README. Esc and a click beside the editor ask before throwing edits away; a deletion can be undone. In the embedded mode and on a phone, the save buttons are pinned to the bottom; on a phone the menu is a bottom tab bar "Overview · Traffic · Sections · More".

Security: the page and the API are behind UniFi's authorization (`auth.conf` from UniFi's nginx). Without that file the panel is not turned on. Changing requests also need the `X-UNIKOP-Request` header and JSON. Requests the browser marks as cross-site (`Sec-Fetch-Site`) are refused, as are requests whose UniFi CSRF token doesn't match the session's. The API listens only on a unix socket available to the nginx group.

## Setup

```sh
vi /data/unikop/config.json      # example: /data/unikop/app/examples/config.example.json
unikop check                              # check the config
unikop apply                              # build, check with sing-box, restart
unikop wg-conf main -o /tmp/main.conf     # .conf for UniFi
```

Then in UniFi (the same step by step, with drawings of the screens, is in the panel under "Connect to UniFi"):

1. **Settings → VPN → VPN Client → Create New → WireGuard**, Setup — File: upload `main.conf`. Device Wizard (Device or Network) creates the routing policy itself, then step 2 is not needed; leave Content Wizard Off.
2. **Settings → Policy Engine → Policy Table → Create New Policy**: Type — Route, Source — devices or VLANs, Destination — Internet, Interface — this VPN Client. For Kill Switch see [below](#when-the-internet-or-a-proxy-goes-down).

Keys are created once and don't change on `apply`, so the VPN Client in UniFi is set up once.

## Connection formats

A connection card and the tiles in "Server choice" show the format: protocol · security · transport · flow, for example "VLESS · REALITY · TCP · Vision".

| Protocol | Security | Transport |
|---|---|---|
| VLESS | REALITY, TLS | TCP (and Vision), WS, gRPC, H2, HTTPUpgrade, xhttp |
| VMess | TLS or none | TCP, WS, gRPC, H2, HTTPUpgrade |
| Trojan | TLS | TCP, WS, gRPC, H2, HTTPUpgrade |
| Shadowsocks | AEAD, SS2022 | — |
| Hysteria2, TUIC | TLS (QUIC) | — |
| WireGuard, AmneziaWG 1.0 and 2.0 | — | — |

How it was checked. sing-box-extended 1.14.6-extended-2.7.4 ran on one machine as both the server and the client. unikop built the client config itself, from a link or a .conf. An HTTP request went through each of these:

- VLESS: REALITY + TCP + Vision, REALITY + gRPC, REALITY + H2, REALITY + xhttp, TLS + TCP + Vision, TLS + WS, TLS + gRPC, TLS + H2, TLS + HTTPUpgrade, TLS + xhttp;
- VMess: TLS + TCP, WS, gRPC, H2 and HTTPUpgrade; TCP without TLS;
- Trojan: TLS + TCP, WS, gRPC, H2 and HTTPUpgrade;
- Shadowsocks (chacha20-ietf-poly1305) and SS2022;
- Hysteria2 and TUIC;
- WireGuard, AmneziaWG 1.0 and AmneziaWG 2.0.

To repeat the check on a Linux computer (not the gateway): `python3 tools/formats-bench.py <path to sing-box-extended>`.

This checks the core itself and how unikop translates links. Compatibility with Xray-core servers (3x-ui, Marzban) was not checked here. On the gateway only VLESS REALITY has been checked. gRPC in this core build is sing-box's lightweight implementation (no `with_grpc` tag), which is meant to be compatible with Xray servers.

**REALITY and servers on a new Xray.** Since September 2026, REALITY servers on Xray 26.9 and newer accept only connections with the post-quantum key exchange (X25519MLKEM768). sing-box-extended sends it only when asked to, so such servers "do not answer" although they work in other apps. A link and a subscription have a switch under "Advanced", "REALITY for new servers" (`"reality_pq": true`): it turns the exchange on for all their REALITY servers, REALITY + xhttp and a separate download address (`downloadSettings`) with REALITY included. Only the chrome, firefox and safari fingerprints carry the exchange, so another `fp` of a link (ios, edge, android, qq, 360, random) becomes chrome while the switch is on. It is off by default: servers on Xray older than 25.6 may stop answering with it on. When one subscription holds both new and old servers, the subscription can say below the switch which servers it is for: "All", "All except" or "Only", by name or by a regular expression, as in "Server filter" (`"reality_pq_filter"`); servers that share a name are named as on the tiles: "DE" is all of them, "DE #2" only the second. It works with the sing-box-extended core; the official sing-box 1.13 has no such option (the panel warns), and sing-box-forkop always sends the exchange. Checked on one machine with Xray-core as the server: extended 2.7.4, 2.7.5 and 2.7.6 against Xray 26.2.6, 26.9.9 and 26.11.9 — REALITY + TCP (with and without Vision) and REALITY + xhttp, links with `fp=ios`, `edge` and `android` included.

**TCP mask from Xray JSON subscriptions.** Some providers send servers with Xray's `finalmask` of type `header-custom`: before REALITY or TLS, the server and the client trade agreed bytes (say, the server first sends `00`). sing-box has no such option, so unikop dials these servers through its own mask relay: it does the exchange with the server and then hands the connection to the core as it is. The relay runs in the panel service on `127.0.0.1:5397`, takes connections only from the gateway itself and the core, and never dials the gateway's own addresses (loopback, link-local, its interfaces' addresses), even when a subscription names them. What a client side of `header-custom` holds is supported: `packet`, `rand` with `randRange`, `delay`; for VLESS, Trojan and VMess, except xhttp. The whole mask, packed, fits in 255 bytes (about 80 bytes of data), and the client's delays together in 10 s. What the core cannot do — another mask, `sockopt.dialerProxy`, `mldsa65Verify`, `pinnedPeerCertSha256`, `verifyPeerCertByName`, `echConfigList` — unikop does not drop quietly: such a server is skipped and "Apply" names the reason. In a link the mask is the `fm=` parameter with the `finalmask` JSON.

Not supported; such servers are skipped with a warning:

- VMess and Trojan over xhttp. The core's link parser reads xhttp for VLESS only and dials such a link as plain VMess/Trojan over TLS, which the server rejects (checked on the test bench);
- the mKCP and QUIC transports;
- gRPC with a custom path in Xray's format (`serviceName=/a/b`). A name with "/" in the middle (`a/b`) works only with the official sing-box core;
- TCP with `headerType=http` disguise over TLS;
- links of other protocols (SOCKS, HTTP, AnyTLS, NaiveProxy and so on). These can be added as a raw sing-box outbound.

## Checking links and subscriptions

Links are checked on save, by the same rules for sing-box and for xhttp in sing-box-forkop:

- REALITY: SNI is required, and the `pbk` key must be exactly 43 base64url characters;
- `flow=xtls-rprx-vision` only with raw TCP and TLS or REALITY;
- without `fp`, TLS looks like Chrome; `fp=none` turns that off;
- xhttp with the sing-box-extended core: `mode` is one of auto, packet-up, stream-up, stream-one; `extra` is a JSON object without `Host` in `headers` (the core refuses the whole config for such a link);
- TUIC and Hysteria2 fields are checked for allowed values.

Unsafe connections are refused until the connection or subscription has "Allow unsafe" on (`"allow_insecure": true`):

- TLS without a certificate check (`allowInsecure=1`);
- connections without encryption (`security=none`, VMess `scy=none`);
- Shadowsocks without encryption or with old ciphers without authentication (`rc4-md5`, `aes-*-cfb`/`ctr`, `chacha20-ietf`).

```sh
python3 unikop/tools/diag-sub.py
```

The script asks for a link (one or several) or a subscription URL without echoing it. It checks each node the way it will work after installing: regular ones on sing-box 1.13, xhttp on sing-box-forkop in a network namespace. It prints the latency, the reason for errors and the external IP through the fastest node. It installs nothing and cleans up after itself. When the VPN on the gateway already runs on `sing-box-extended`, the script skips xhttp nodes: it needs the same network namespace as the core. The panel tests them.

## Cores

| Core | Version | Used for |
|---|---|---|
| `extended` | [sing-box-extended](https://github.com/shtorm-7/sing-box-extended) 1.14.10-extended-2.7.6 | the default; one core with AmneziaWG (2.0 too) and xhttp built in; runs in its own network namespace |
| `sing-box` | [sing-box](https://github.com/SagerNet/sing-box) 1.13.21, official build | an alternative, downloaded when chosen |
| `forkop` | [sing-box-forkop](https://github.com/ushan0v/sing-box-forkop) 1.14.4-r1, base | downloaded with `sing-box` when there are AmneziaWG or xhttp servers |

Only `extended` is installed. The alternatives are downloaded when chosen (Settings → "Core" or `unikop core use sing-box`), with a SHA-256 check and a return to the previous core if the new one does not start. Going back to `extended` deletes the alternatives' binaries so they don't take space (~80 MB). A gateway already on `sing-box` stays on it after a unikop update.

The author ships sing-box-forkop only as OpenWrt packages. `unikop` extracts the static binary from the arm64 package, and the package's SHA-256 is pinned in the code.

Tested on UDM-SE (UniFi OS 6.0.19). sing-box-forkop 1.14 can't be the main core. On Linux sing-box 1.14 looks for the default route only in the `main` table (sing-tun, `monitor_linux_default.go`), while UniFi keeps it in the WAN tables. The core logs `missing default interface` and puts WireGuard to sleep, both inbound and outbound. That is why switching to forkop is blocked. sing-box-extended's `disable_pauses` option does not cure it: it only stops wireguard-go's timers from pausing, while the endpoint itself still calls `device.Down()` when the network pauses.

### sing-box-extended: one core in its own network namespace

sing-box-extended 1.14 replaces the "sing-box 1.13 + sing-box-forkop" pair. It runs AmneziaWG itself (2.0 too: S3/S4, H1–H4 ranges, I1–I5, HeaderProtectionKey) as a WireGuard endpoint with an `amnezia` object, and xhttp links with its own `parser`. There is no separate `unikop-awg` process.

So that 1.14 does not put the network to sleep, the whole core runs in the `unikop-awg` namespace, where it has a default route of its own. From the outside the gateway sees it like this:

```
UniFi VPN Client -> udp 127.0.0.1:<entry port> --DNAT--> 169.254.77.2:<port>   (SNAT 169.254.77.1, route_localnet on the veth)
devices: DNS :53 --DNAT--> 169.254.77.2:5399                                   ("DNS through sing-box" mode)
core: "local" DNS -> 169.254.77.1:53 --DNAT--> 127.0.0.1:5398 (UDP/TCP relay in unikop-api) -> the gateway's resolver 127.0.0.1:53
      (DHCP names, local zones; UniFi's dnsmasq is bound to its own interfaces and refuses a query from the veth)
Clash API and the lists proxy: 169.254.77.2:9090 / :9091, from the gateway only (FORWARD keeps the LAN out)
```

The client config in UniFi stays the same: the VPN Client still dials `127.0.0.1:<port>`. The `UNIKOP_NS_OUT` (nat OUTPUT) and `UNIKOP_NS_DNS` (nat PREROUTING) chains are set up and kept by `unikop guard` — when the service starts and every 30 seconds; they are removed when you switch back to `sing-box`. The service starts through `ip netns exec`, so its systemd sandbox is narrower than `sing-box`'s (setns needs CAP_SYS_ADMIN). The binary is static, ~96 MB on disk (1.13 is about 40). The namespace has no IPv6: servers reachable only over IPv6 do not work through it.

The setup is checked in a Linux container with real netns and iptables (the WireGuard entry through DNAT, a section through AmneziaWG 2.0, devices' DNS and local names, the Clash API) and on a UDM-SE. If the core does not open the entry port, `use` switches back to the previous core by itself.

### The sing-box core: AmneziaWG and xhttp in a separate process

A default route can't go into `main`: UniFi checks `main` first (pref 32000), and all of the gateway's traffic would follow that route. So sing-box-forkop runs in a separate network namespace `unikop-awg`, which has its own `main` table with a default route:

```
sing-box 1.13 (UniFi, sections) --SOCKS--> 169.254.77.2:52080+i  [netns unikop-awg]
   sing-box-forkop: an AmneziaWG endpoint or parser outbound (xhttp) for each server
   default via 169.254.77.1 (veth unikop-awg0) -> UniFi routing -> WAN (MASQUERADE)
```

All of this comes up automatically on `unikop apply` when the config has AmneziaWG or xhttp servers. The system gets the `unikop-awg` service, the `unikop-awg` namespace, a veth pair and two iptables chains (`UNIKOP_AWG_FWD` in FORWARD, `UNIKOP_AWG_NAT` in nat POSTROUTING). A timer restores the chains if UniFi rewrites them.

A check on the gateway (brings the setup up for a while, then removes everything). While unikop's core runs in that namespace it does not start, so as not to cut the VPN off:

```sh
python3 unikop/tools/diag-awg-netns.py                  # a test peer: do packets leave
python3 unikop/tools/diag-awg-netns.py /tmp/my-awg.conf # a real server: external IP through the tunnel
```

## Commands

| Command | What it does |
|---|---|
| `unikop init` | folders, a starting config, keys |
| `unikop check [--print]` | checks `config.json`, prints the resulting sing-box config |
| `unikop apply [--refresh] [--dry-run]` | build, `sing-box check`, restart |
| `unikop wg-conf <entry> [-o file]` | WireGuard .conf for UniFi |
| `unikop status` | service, ports, servers chosen by groups |
| `unikop guard [--remove]` | iptables: WireGuard ports reachable only from loopback |
| `unikop dns-redirect [--off]` | redirect devices' DNS to sing-box ("through sing-box" mode); the service calls it itself |
| `unikop srcip status\|check\|enable\|disable` | keeping device IPs for device conditions |
| `unikop core [list\|install NAME\|use NAME\|ensure]` | cores: list, download, switch; `ensure` installs the pinned version of the chosen core |
| `unikop ui enable\|disable\|status` | the "Unikop" card in Settings → VPN |
| `unikop web enable\|disable` | turn the panel on or off in UniFi's nginx |
| `unikop boot` | write the units again and start the services (by hand after a firmware update) |
| `unikop restore` | the same, only when the units are missing; this is how unikop comes back after a firmware update by itself |
| `unikop persist [status\|install\|remove]` | the `unikop-boot` package in UniFi's package cache, see [After a firmware update](#after-a-unifi-os-firmware-update) |
| `unikop language [ru\|en]` | language of the panel and messages |
| `unikop diag [-o file] [--no-logs]` | diagnostic archive for an issue, see [Reporting a problem](#reporting-a-problem) |

The `unikop-maint` timer checks the outbounds every 30 seconds and switches them to the fallback when needed. It also repeats `guard`, restores the AmneziaWG rules and the panel route, and updates subscriptions and rule sets. Subscriptions update on their own interval, lists on the common one. A source that doesn't respond is skipped for 5–60 minutes and doesn't hold up the rest. If the set of servers or downloaded lists changed, the config is rebuilt.

## When the internet or a proxy goes down

| What happened | What follows |
|---|---|
| A section's server doesn't respond | Before leaving a server, unikop asks it three more times within a few seconds: on a poor connection single checks get lost while the server works. Then Fallback moves to the next server that answers at once, and to the "Direct" step after two failed checks in a row. If nothing responds, after two failed checks in a row (every 30 s) the section's traffic goes direct, and back after three good ones. Checks use the "Latency test URL" from the settings, or, for a "Fastest" section with its own test URL, that one; in "By priority" the servers of such a section are checked by it when none of them responds by the common one. If the URL from the settings does not open directly either (blocked, mistyped, or the DNS server of the settings is down), the servers that did not respond are checked by the addresses `1.1.1.1`, `8.8.8.8` and `9.9.9.9`. This does not cover the own test URL of a "Fastest" section: if it is mistyped, the section goes direct. Servers given by name also stop responding when the DNS server of the settings is down: such a section goes direct too. The panel shows a warning. "Block" in the settings drops such traffic instead. |
| The whole internet is gone | If neither the servers nor the direct path respond and the router itself cannot reach the internet, nothing switches and nothing counts as a failure: sections stay on their servers, devices on their DNS, and everything works as soon as the internet is back. To tell this from a DNS failure, at such a moment the router itself contacts the "Latency test URL" and `1.1.1.1`, `8.8.8.8`, `77.88.8.8`. |
| Reboot without internet | The core starts: rule sets are kept as local files (the official sing-box 1.13 doesn't start if a remote rule set was never downloaded). A rule set that wasn't downloaded is skipped; the section works on its other conditions. A list downloaded once stays as it was when an update fails. The exception is sections that must not let traffic past: "Block" and "Via server" with "On failure: block". If you gave them a list and it didn't download, the apply is cancelled and the previous configuration stays. On the first start such a section does not work yet, and the panel says so plainly; it doesn't hold up other changes and starts working once the list downloads. |
| A rule set or subscription didn't download | The previous copy stays, also after a download that broke off half-way. "Apply" and "Update now" wait for downloads for a minute at most. If a big list doesn't make it: one that is already added is updated by `unikop apply --refresh` over SSH; a new one for a "Block" section goes into a "Direct" section first, the router downloads it by itself within a couple of minutes, then change the section's action. |
| A new config didn't start | The previous one comes back; the failed one is kept in `run/config.json.failed`. With no previous one (first start), the core is stopped rather than restarted forever. |
| Applying after a switch to direct | Sections get their servers back at once: the "direct" choice in sing-box's cache is reset. |
| sing-box crashes | systemd restarts it with no limit on attempts. |
| The AmneziaWG/xhttp process doesn't start | The main core is applied anyway; those nodes go to the fallback. If sing-box-forkop refuses the new config, the old process is stopped: its ports no longer match the sections. |
| UniFi rewrote iptables | The timer puts our rules back within 30 s. |
| DNS | In "UniFi DNS" mode nothing changes. In "through sing-box" mode, when the core stops or crashes the port 53 redirect is removed and devices get answers from UniFi again. |

What exactly broke shows on the "Traffic" page: the "What's not working" summary groups the last 15 minutes of errors by server, DNS or address, and the server card checks the server right now and offers a backup server or sending the section direct for now.

If you stop the service completely (Settings → Service → Stop, or `systemctl stop unikop`), the UniFi VPN Client loses its tunnel. For devices to go out directly rather than lose the network in that case, **turn off Kill Switch** in the Policy Engine rules for this VPN Client.

## DNS and IPv6

### DNS mode

The **"Devices' DNS"** setting (`settings.dns_mode`) decides who answers devices' DNS queries.

- **UniFi DNS** (`unifi`; the default before config version 3). Everything as without unikop: devices ask UniFi, and UniFi asks the ISP's DNS (or DNS Shield, if it is on in UniFi). The ISP sees the names of all sites, including those that go through a proxy. The proxy server gets the IP the ISP gave, not the name: sing-box 1.13 and 1.14 cannot replace the address with the name from SNI (FakeIP does, see below). If the ISP answers a blocked site with a stub address, it will not open through the proxy either.
- **Through sing-box** (`singbox`; the default for new installs, with `https://1.1.1.1/dns-query` and FakeIP. Configs made earlier stay on UniFi DNS after an update). Devices' queries to port 53 of the gateway from the `br*` networks are redirected to sing-box (port 5399) and go to the first of the "DNS servers". With "DNS through section", through the proxy. The ISP no longer sees the names, and the proxy gets the real address. Local names (`.lan`, `.local`, `home.arpa`, names without a dot, reverse zones) are still resolved by UniFi.

In "through sing-box" mode set an encrypted DNS: `https://1.1.1.1/dns-query` or `tls://dns.google`. Without a server of its own, queries go to the router's resolver and on to the ISP; `apply` warns about it too.

If DNS through sing-box stops answering (the DNS server of the settings is unreachable or throttled by the ISP), after three failed checks in a row (every 30 s) devices go back to UniFi DNS for the time being. If the router itself has no internet, that does not count as a DNS failure. "Overview" shows a warning. Once DNS answers two checks again, the redirect comes back by itself. If no one but the chosen DNS server may see the names, set "If DNS through sing-box stops answering" → "Do not switch" (`dns_fallback: none`): during an outage sites simply do not open for the devices. Stopping the unikop service sends devices back to UniFi DNS either way.

"DNS through section" and "Download lists through section" accept only an enabled "Via server" section. If it is off or has no servers, with "On failure: block" DNS queries are refused (SERVFAIL) and lists are not downloaded until the section works again; with "On failure: direct" both go direct. The panel shows a warning either way. While the core is stopped, lists "through a section" are not downloaded at all: the previous files stay in use. "DNS through section" with no DNS server in the settings is refused too with "block"; with "direct" queries go to the router's DNS, with a warning.

Names the core dials itself (FakeIP and domains that went direct) are also resolved by the DNS server of the settings in "through sing-box" mode, not by the router's resolver. Only local names and reverse lookups of private networks go to UniFi. With the sing-box core this also holds for sites behind AmneziaWG servers, which run in a separate process; each such server asks that DNS through itself and, if there is no answer and "DNS through section" is not set, through the router. A DNS server given by name is asked through the router first, one at home only through the router. The names of the AmneziaWG and xhttp servers themselves are looked up by that process at `1.1.1.1` without encryption: the provider sees the name of the server, but not the sites.

The redirect is on only while the core runs and listens on the DNS port. If the core stops or crashes, the rule is removed (`ExecStopPost`, the timer every 30 s), and devices get answers from UniFi again. Port 5399 is closed to direct access from the network: it is reachable only through the redirect.

**"Only for devices"** (`settings.dns_devices`) narrows the redirect to the listed IPs and subnets, say `192.168.77.0/24`. The rest of the network keeps asking UniFi. Empty means the whole network, but no FakeIP. List here the same devices or networks Policy Engine sends to unikop. "Connect to UniFi" asks for them at the Policy Engine step.

Only IPv4 is redirected, and only queries to the gateway itself. Devices with a DNS set by hand (say, 8.8.8.8) go around it. If such devices are routed to unikop as a whole, sing-box intercepts their DNS queries (`hijack-dns`).

### FakeIP

**"FakeIP for the sections' domains"** (`settings.fakeip`, on by default; works only in "through sing-box" mode and only for the devices in "Only for devices"). For the domains in the conditions and lists of "through a server" sections, sing-box answers with an address from `198.18.0.0/15`. When a device connects to such an address, sing-box puts the site's name back, and the server connects to the site by name. So the site opens even when the address an ordinary DNS would give is no good: an ISP stub, an address in another region, or someone else's FakeIP (say, podkop on the router upstream).

- Other domains get real addresses from the "DNS servers". AAAA queries for the sections' domains get an empty answer, because the tunnel carries IPv4 only. So do HTTPS/SVCB queries: those records hold the real addresses and ECH, and Chrome and Apple devices would connect to those rather than to the FakeIP address.
- FakeIP answers only the devices in "Only for devices": a device whose traffic bypasses unikop gets nowhere with a `198.18.x.x` address. While the list is empty, FakeIP stays off and `apply` reminds you.
- Conditions by IP address do not see such sites: the core knows only the name. If a section "Russian subnets → Direct" stands above a "through a server" section, a site from the second one's lists goes through the server even when its real address is in the first. For a site to go by the upper section, add its name there. "Apply" warns about such an order, and "Where will a site go?" takes it into account.
- Lists reach the DNS rule as domain-only copies (`rulesets/<list>.dns.json`). sing-box 1.14 refuses DNS rules with rule-sets that hold address-only rules. Copies of `.srs` files are made with `sing-box rule-set decompile` and updated together with the list.
- Given addresses are kept in `cache.db` (`store_fakeip`), so devices can keep using the addresses they got after the core restarts. "missing fakeip record" in the log means a device came with a `198.18.x.x` address the core never gave out. Flush the DNS cache on the device.

### IPv6

The tunnel between UniFi and unikop carries IPv4 only. If a network has IPv6 on, devices open YouTube, Google and Cloudflare-fronted sites over it directly: sections, blocks and DNS through sing-box never see that traffic. The panel ("Overview") and `preflight.py` warn when the `br*` networks have a global IPv6 address.

Turn IPv6 off for the networks routed to unikop: **Settings → Networks → network → IPv6 → Off**. Devices then use IPv4 only, and all their traffic goes through the sections.

## Teleport and the UniFi VPN server

- We don't change the gateway's own routing. Teleport, the VPN server, UniFi cloud access and updates work as before. Only the traffic of devices that Policy Engine sent to our VPN Client reaches the sections.
- The iptables rules are narrow: only our entry points' UDP ports are closed to the network, only the address 169.254.77.2 is let through and NATed. The NAT exception for device IPs applies only to VPN Clients connected to our entry points.
- If an entry point's port is already taken (VPN server, Teleport), `apply` stops with an error and changes nothing. `preflight.py` shows the ports of UniFi's WireGuard interfaces.
- If the 169.254.77.0/30 subnet is already used by some interface, the AmneziaWG namespace doesn't come up.
- The interface patch only adds a card to Settings → VPN. The VPN Server page with Teleport is unchanged.
- To send Teleport clients through the sections, pick the Teleport network as the source in a Policy Engine rule, if UniFi allows it. Local addresses (`private_direct`) always go direct, so Teleport clients keep access to the home network; the exception with "Keep device IPs" on is described in [Device IPs](#device-ips).

## Limitations

- IPv4 only inside the tunnel, see [IPv6](#ipv6).
- For grpc, `authority` is dropped: sing-box 1.13 cannot set it.
- Rule sets downloaded through a section with WireGuard look up their server's address through the gateway's DNS.
- "Local addresses direct" (`private_direct`) lets a device in the tunnel open an address in another VLAN on behalf of the gateway, past UniFi's inter-network rules. If that matters, turn `private_direct` off.
- Coming back after a firmware update relies on UniFi's package cache (`ubnt-dpkg-cache`), which Ubiquiti does not document. If a new firmware changes it, run `unikop boot` by hand, see [After a firmware update](#after-a-unifi-os-firmware-update).
- The Clash API listens on `127.0.0.1:9090`; its secret is in `/data/unikop/clash.secret`.

## Embedding into the UniFi interface

`unikop ui enable` (the installer does it) adds a fourth card, "Unikop", to Settings → VPN, captioned "VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard and AmneziaWG for UniFi". Inside it is the panel in a frame. UniFi's files are not changed. Patched copies of two interface chunks (`settings.*.js` with the route and `settings-vpn-layout.*.js` with the card) live in `/data/unikop-ui/`: nginx runs as the `nginx` user, and `/data/unikop` with the keys is closed with 0700 permissions. Before turning it on, the panel checks that nginx can read the copies. nginx serves them at the original addresses through `shared-runnable-unikop-ui.conf`.

- Insertion points are found by the code's structure, not by variable names. If any of them isn't found exactly once, embedding is not turned on.
- After a Network update the chunks get new names. The timer notices and patches the new files. If the structure changed, it removes the embedding, and the panel stays available at the direct link.
- UniFi serves the chunks with `expires max`, so after turning it on, open `https://<gateway IP>/proxy/network/unikop/refresh` once. That page clears the browser cache (`Clear-Site-Data`), fetches both chunks anew and opens "Unikop". If the card is not there, the page says why.
- Tested on UniFi Network 11.1.61: the patch applies to the real chunks, and the result passes `node --check`.
- `unikop ui disable` removes the embedding. unikop updates do not bring it back; `unikop ui enable` does.

## Reporting a problem

[New issue](https://github.com/unikop-project/unikop/issues/new/choose), from a template: "Bug", "Subscription or server", "Gateway report" (whether unikop works on your model — even when all is well) or "Feature request".

Attach the **diagnostic archive** to a bug: Settings → System → "Report a bug" → "Download the diagnostic archive" (the "Add the service logs" switch decides whether the log goes in; off by default), or `unikop diag` over SSH (the archive lands in `/tmp`). Inside:

- `summary.txt` — unikop, core, UniFi OS and Network versions, the service state, entry points, subscriptions (how many servers and of which formats);
- `config.json` and `sing-box.json` — the settings and the running core config;
- `status.json`, `runtime.json` — what the Overview sees: services, groups, delays;
- `network.txt` — unikop's units, iptables rules, `ip rule`, WireGuard handshakes, disk and memory;
- `logs.txt` — the last 1500 lines of the unikop units' log, without a torrent's attempts that nobody answered: the first line says how many were left out (`--no-logs` leaves it out).

Hidden: server links (protocol and format stay), paths and tokens in subscription addresses, WireGuard configs, UUIDs, logins, passwords, keys, request headers, HWID, the Clash API secret, server addresses (the top-level domain stays), public IP and MAC addresses. The same server is marked the same in every file: `<host-1>.net`, `<IPv4-2>`. Kept: section and list names, the sections' own addresses, settings and LAN addresses. An archive with the logs also keeps the sites your devices open — look through `logs.txt` and `runtime.json` (the open connections) before attaching it to a public issue.

## Interface diagnostics

`tools/collect-ui.sh` only reads files and changes nothing on the gateway. It collects versions, UniFi's nginx include files and the Network UI bundles with the Settings → VPN pages into `/tmp/unikop-ui-probe.tar.gz`. Those files are what the panel embedding is built from. The script doesn't collect keys or passwords.

## Development

```sh
python3 -m unittest discover -s tests -t .
python3 tests/dev_server.py 8800   # the panel with demo data: http://127.0.0.1:8800/
python3 panel/build.py             # build unikop/panel/index.html from panel/
```

Branches: `dev` is development and test builds (`python3 tools/release.py --dev` makes a zip for the gateway), `main` is stable, and releases come only from it. GitHub Actions checks every push: tests on Python 3.9, 3.11 and 3.13, pyflakes, installer and panel syntax, and every panel page in a browser. A release is published from a tag `v<version>`. More in [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits

unikop would not exist without these projects:

- [Forkop](https://github.com/ushan0v/forkop) — the main model: sections with actions, servers inside sections, the domain syntax, the [forkop-lists](https://github.com/ushan0v/forkop-lists) lists and the [sing-box-forkop](https://github.com/ushan0v/sing-box-forkop) core;
- [podkop](https://github.com/itdoginfo/podkop) — ideas for lists, server checks and scheduled updates, the [allow-domains](https://github.com/itdoginfo/allow-domains) lists;
- [sing-box](https://github.com/SagerNet/sing-box) — the core everything runs on, and [sing-box-extended](https://github.com/shtorm-7/sing-box-extended) — a build with AmneziaWG and xhttp built in;
- [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) and [Xray-core](https://github.com/XTLS/Xray-core) — the AmneziaWG, REALITY, Vision and xhttp protocols;
- [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) — domain and subnet lists.

The cores and lists are not part of the repository: the cores are downloaded from their authors' GitHub with a SHA-256 check, and the lists from their own links.

## License

GPL-2.0-or-later; the full text is in [LICENSE](LICENSE). The bot's pictures use the [Inter](https://github.com/rsms/inter) font under the OFL 1.1: `unikop/fonts/OFL.txt`.
