"""Delay history, group switch events and traffic per client, sampled from the Clash API.

Runs inside the panel API service. Keeps 24 h at one point per minute per group, plus the
last 200 switch events, in memory and persisted to run/history.json every few minutes.

Traffic: live connections are read every 10 s; the bytes each connection moved since the last
read are added to its device (source IP), to where it went (the route target) and to its host,
and summed into one point per minute. 6 h are kept per device. A connection that opens and
closes between two reads is not seen: the numbers are a lower bound, as in any sampling.

Days (0.5.0): the same bytes summed per local day, per device and per target: the weekly summary in
Telegram reads them from run/history.json. 0.6.0: 35 of them, and the last 48 hours the same way: the
bot's month and day. 0.8.0: "bypass" of each: of those bytes, what was for a section with servers and went
past the VPN. The delay of a section's only server (no group, so no series) is kept in "singles".

Connection log: a connection that was open at one read and gone at the next is kept, with its
start, end, addresses and bytes (the last 1000). Errors come from the core's log stream (warnings
and errors, the last 300), with the device and the destination read out of the message. 0.8.5: the peers of a
torrent, most of which never answer, are counted together (History.peers) and kept out of both lists. When it is the
server that failed, the errors hold KEEP_UNSERVED of them, and the last one counts the rest ("repeat").
"""
import ipaddress
import json
import os
import re
import sys
import threading
import time
from collections import Counter

from . import core, srcip
from .i18n import tr

INTERVAL = 60
TRAFFIC_EVERY = 10
KEEP_POINTS = 24 * 60
KEEP_CLIENT_SECONDS = 6 * 3600
# A device with no traffic and no open connection for this long leaves the list (the panel chooses).
IDLE_CHOICES = (30, 60, 180, 360)  # minutes
IDLE_DEFAULT = 360
ACTIVE_SECONDS = 600  # traffic in the last 10 minutes, or an open connection: the device is active
KEEP_HOSTS = 100
KEEP_DAYS = 35
KEEP_HOURS = 48
KEEP_EVENTS = 200
KEEP_CLOSED = 1000
KEEP_ERRORS = 300
KEEP_UNSERVED = 60  # 0.8.5: of them of bare addresses behind a server that failed: a torrent asks it for thousands
# 0.8.5: a torrent asks for up to a thousand addresses a minute, and most of them are switched off: 300 errors were
# its last 18 seconds, and everything else had left the journal. Many silent addresses in many networks are peers: a
# blocked service has its addresses in two or three.
PEER_WINDOW = 900  # «за 15 минут» of the panel (RECENT in 6-pages.js)
PEER_ADDRS, PEER_NETS = 20, 15  # silent within the window: this many addresses, in this many networks (/16)
PEER_OWN = 5  # networks of the device itself, when it is known: another one's torrent does not explain its failure
# An address asked for this many times in this long is one somebody needs: it is journalled. A torrent comes back to
# a silent peer after a minute, then later and later. Attempts closer than PEER_TRY are one: Windows makes three of each.
PEER_TRIES, PEER_TRIES_IN, PEER_TRY = 5, 300, 20
PEER_KEEP = 5000  # addresses remembered at most
# Above 1024 and still never a peer: what sites, messengers, mail, calls and remote access use
SERVICE_PORTS = frozenset((
    1194, 1701, 1723, 1935, 2083, 2087, 2096, 3128, 3306, 3389, 3478, 3479, 3480, 4244, 4433, 4443, 5060, 5061, 5222, 5223,
    5228, 5229, 5230, 5242, 5243, 5432, 5900, 7985, 8000, 8008, 8080, 8443, 8880, 8888))
SAVE_EVERY = 5
# Switch reasons are stored as the Russian message id and translated when shown: the language can change.
REASON_DOWN, REASON_FASTER, REASON_MANUAL = "предыдущий не отвечает", "быстрее", "выбран вручную"
REASON_BACK = "снова отвечает сервер выше по порядку"
REASON_GONE, REASON_START = "прежнего сервера больше нет в списке", "служба перезапущена, серверы проверяются заново"  # 0.8.5
REASONS = (REASON_DOWN, REASON_FASTER, REASON_MANUAL, REASON_BACK, REASON_GONE, REASON_START)


class History:
    def __init__(self, path=None):
        self.path = path
        self.lock = threading.Lock()
        self.save_lock = threading.Lock()  # taken before self.lock, never inside it
        self.series = {}   # group -> [[ts, now, delay_ms_or_null], ...]
        self.events = []   # [{"ts", "group", "from", "to", "reason"}]
        self.last_now = {}
        self.unchecked = set()  # 0.8.5: groups on a server the core has not checked yet since its start
        self.ticks = 0
        # ip -> {"series": [[minute, up, down, {target: bytes}]], "hosts": {host: [bytes, last_ts]}}
        self.clients = {}
        self.days = {}     # 0.5.0: "YYYY-MM-DD" -> {"devices": {ip: [up, down]}, "targets": {target: bytes}}
        self.hours = {}    # 0.6.0: str(start of the hour, epoch) -> the same shape as a day
        self.singles = {}  # 0.6.0: a section's only server -> [[ts, tag, delay_ms_or_null], ...]
        self.conn_seen = None  # connection id -> [up, down] at the last read; None before the first
        self.bucket, self.bucket_minute = {}, None
        self.live, self.last_read = {}, None  # ip -> {"up", "down" (bytes/s), "count"}, time of that read
        self.open = {}     # connection id -> its last panel item, to log it once it is gone
        self.closed = []   # panel items plus "end", oldest first
        self.errors = []   # {"ts", "level", "text", "source", "host", "port", "outbound"}, oldest first
        self.peers = {}    # 0.8.5: outbound -> the silent addresses behind it and the attempts counted together, see _silent
        self.unserved = {}  # 0.8.5: (outbound, "address:port") -> when the server failed for it: not the address's silence
        self.by_addr = None  # 0.8.5: host or IP -> its connections, open and just closed; made when an error asks
        self.cleared_at = None  # when the journal was last cleared from the panel
        self.idle_minutes = IDLE_DEFAULT
        self.bare, self.bare_rules, self.chosen = [], {}, set()  # 0.8.0: see note_bare
        self.load()

    def load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self.series = {k: v[-KEEP_POINTS:] for k, v in data.get("series", {}).items()}
            self.events = data.get("events", [])[-KEEP_EVENTS:]
            self.last_now = {g: pts[-1][1] for g, pts in self.series.items() if pts}
            clients = data.get("clients", {})
            self.clients = clients if isinstance(clients, dict) else {}
            days = data.get("days", {})
            # review: a day of another shape (a hand-edited or cut file) would stop _flush for good
            self.days = {k: v for k, v in days.items() if isinstance(v, dict) and isinstance(v.get("devices"), dict)
                         and isinstance(v.get("targets"), dict)} if isinstance(days, dict) else {}
            hours = data.get("hours")
            self.hours = {k: v for k, v in hours.items() if k.isdigit() and isinstance(v, dict) and isinstance(v.get("devices"), dict)
                          and isinstance(v.get("targets"), dict)} if isinstance(hours, dict) else {}
            singles = data.get("singles")
            self.singles = {k: v[-KEEP_POINTS:] for k, v in singles.items() if isinstance(v, list)} if isinstance(singles, dict) else {}
            idle = data.get("idle_minutes", IDLE_DEFAULT)
            self.idle_minutes = idle if idle in IDLE_CHOICES else IDLE_DEFAULT
        except (OSError, ValueError, IndexError, TypeError, AttributeError):
            self.series, self.events, self.last_now, self.clients, self.days = {}, [], {}, {}, {}
            self.hours, self.singles = {}, {}

    def save(self):
        """Snapshot and write in one step for every caller: a background save that took its snapshot
        before «Забыть» must not land on disk after it and bring the device back."""
        if not self.path:
            return
        with self.save_lock:
            core.write_atomic(self.path, self._dump(), 0o600)

    def _dump(self):
        with self.lock:
            return json.dumps({"series": self.series, "events": self.events, "clients": self.clients,
                               "days": self.days, "hours": self.hours, "singles": self.singles,
                               "idle_minutes": self.idle_minutes}, ensure_ascii=False)

    def data(self):
        """0.6.0: a copy of what the file holds, as of now: the bot draws from it without the lock."""
        return json.loads(self._dump())

    def record(self, proxies, now=None, singles=()):
        """proxies: the Clash API /proxies mapping; singles: the sections' servers that are in no group."""
        ts = int(now if now is not None else time.time())
        with self.lock:
            for tag in singles:
                if tag in proxies and proxies[tag].get("type") not in ("URLTest", "Selector"):
                    pts = self.singles.setdefault(tag, [])
                    pts.append([ts, tag, self._delay(proxies, tag)])
                    del pts[:-KEEP_POINTS]
            for tag in [t for t in self.singles if t not in proxies]:
                del self.singles[tag]
            for tag, p in proxies.items():
                if p.get("type") not in ("URLTest", "Selector") or tag.startswith("fo:") or tag in core.OWN_SELECTORS:
                    continue
                current = p.get("now")
                delay = self._delay(proxies, current)
                pts = self.series.setdefault(tag, [])
                pts.append([ts, current, delay])
                del pts[:-KEEP_POINTS]
                before = self.last_now.get(tag)
                # 0.8.5: nor a group of one (a shared WireGuard server): it has nothing to switch to
                alone = tag.startswith("s:") and len(p.get("all") or []) < 2
                # 0.8.5: the auto-select of a group bears the group's name: renamed, it is no switch
                renamed = tag.startswith("fb:") and before not in proxies and str(before).startswith("ut:") and str(current).startswith("ut:")
                # nor is a move of one the section does not go through; and back from a server of it, while it was choosing
                # anew, is not «снова отвечает сервер выше»: that one may be dead
                idle = p.get("type") == "URLTest" and any(x.get("now") != tag for t, x in proxies.items()
                                                          if t.startswith("fb:") and tag in (x.get("all") or []))
                chosen = proxies.get(current) or {} if tag.startswith("fb:") else {}
                back = chosen.get("type") == "URLTest" and before in (chosen.get("all") or [])
                same = back and chosen.get("now") == before
                if before is not None and before != current and not (alone or renamed or idle or same):
                    prev_delay = self._delay(proxies, before)
                    # 0.8.5: started again, an auto-select stands on the first server of its list until its first check
                    # of all of them ends (a minute, when many are silent). «Не отвечает» was said of the one before.
                    fresh = p.get("type") == "URLTest" and not delay
                    started = fresh or (tag in self.unchecked and not prev_delay)
                    self.unchecked = (self.unchecked | {tag}) if fresh else (self.unchecked - {tag})
                    reason = REASON_START if started else REASON_DOWN if prev_delay in (None, 0) else (
                        REASON_FASTER if p.get("type") == "URLTest" else REASON_MANUAL)
                    if tag.startswith("fb:"):
                        # 0.7.1: only the health check moves a Fallback group: down from a silent server, up to
                        # one that answers again. «direct» is not measured: no delay there says nothing.
                        order = p.get("all") or []
                        up = current in order and before in order and order.index(current) < order.index(before)
                        reason = REASON_BACK if up and (prev_delay or before == "direct") else REASON_DOWN
                        if back:
                            reason = REASON_FASTER
                    if before not in proxies and before != "direct":
                        reason = REASON_GONE  # 0.8.5: renamed or removed by the provider: nothing is known of its answers
                    self.events.append({"ts": ts, "group": tag, "from": before, "to": current, "reason": reason})
                    del self.events[:-KEEP_EVENTS]
                self.last_now[tag] = current
            for tag in list(self.series):
                if tag not in proxies:  # group removed from the config
                    self.series.pop(tag, None)
                    self.last_now.pop(tag, None)

    @staticmethod
    def target_of(conn):
        """Where a connection went: the route target tag; direct and block keep their rule, so the
        panel can tell which section sent them there."""
        chains = conn.get("chains") or []
        target = chains[-1] if chains else "direct"
        if target in ("direct", "block", "REJECT", "DIRECT"):
            return target.lower().replace("reject", "block") + "|" + str(conn.get("rule") or "")[:160]
        return target

    def note_bare(self):
        """0.8.0: the sections with no server at all: the core sends their traffic straight out by a rule that
        names no section. And those whose first step is «Напрямую»: that is the owner's choice, not a way past
        the VPN. Looked up once a minute."""
        from . import bypass
        if not bypass.known():
            return  # an apply is under way: what was known holds
        names, secs = bypass.bare(), (core.applied_config() or {}).get("sections") or []
        chosen = {"fb:" + s["name"] for s in secs if (s.get("fallback") or {}).get("enabled")
                  and (s["fallback"].get("groups") or [{}])[0].get("mode") == "direct"}
        secs = [dict(s, action="bypass", _bare=s["name"] in names) for s in secs
                if s["name"] in names or s.get("action") == "bypass"] if names else []
        with self.lock:
            self.chosen = chosen
            if secs != self.bare:
                self.bare, self.bare_rules = secs, {}

    def bypassed(self, conn, key):
        """0.8.0: the target a connection went past the VPN under: it was for a section with servers, and left
        straight to the provider (a silent server, the step «Напрямую», no servers). None for the others."""
        if not key.startswith(("direct|", "block|")):
            past = str(conn["chains"][0]).lower() == "direct" and (key[3:] if key.startswith("fo:") else key) not in self.chosen
            return key if past else None
        if not self.bare or key.startswith("block|"):
            return None
        rule = str(conn.get("rule") or "")
        if rule not in self.bare_rules:
            from .notify import _rule_section
            if len(self.bare_rules) > 500:
                self.bare_rules = {}
            sec = _rule_section(rule, False, self.bare)
            self.bare_rules[rule] = "s:" + sec["name"] if sec and sec["_bare"] else None
        return self.bare_rules[rule]

    def bypass_today(self, now=None):
        """{target: bytes} that went past the VPN since midnight, up to the last finished minute."""
        day = time.strftime("%Y-%m-%d", time.localtime(now if now is not None else time.time()))
        with self.lock:
            got = (self.days.get(day) or {}).get("bypass")
            return dict(got) if isinstance(got, dict) else {}

    def record_traffic(self, conns, now=None):
        """conns: the Clash API /connections "connections" list."""
        ts = int(now if now is not None else time.time())
        minute = ts - ts % 60
        with self.lock:
            if self.bucket_minute is not None and minute != self.bucket_minute:
                self._flush(self.bucket_minute)
            self.bucket_minute = minute
            first = self.conn_seen is None  # bytes moved before we started watching are not ours
            seen, moved = {}, {}
            for c in conns or []:
                cid = c.get("id")
                if not cid:
                    continue
                up, down = int(c.get("upload") or 0), int(c.get("download") or 0)
                before = (self.conn_seen or {}).get(cid, [0, 0])
                seen[cid] = [up, down]
                du, dd = max(0, up - before[0]), max(0, down - before[1])
                meta = c.get("metadata") or {}
                # review of 0.5.0: the router's own — a speed test, the lists through a section — is no device
                if set(core.OWN_SELECTORS) & set(c.get("chains") or []) or str(meta.get("type") or "").endswith(("/speed-in", "/lists-in", "/bot-in")):
                    continue
                ip = meta.get("sourceIP") or ""
                if ip:
                    m = moved.setdefault(ip, [0, 0, 0])
                    m[0] += du
                    m[1] += dd
                    m[2] += 1
                if first or not ip or not (du or dd):
                    continue
                b = self.bucket.setdefault(ip, [0, 0, {}, {}, {}])
                b[0] += du
                b[1] += dd
                key = self.target_of(c)
                b[2][key] = b[2].get(key, 0) + du + dd
                past = self.bypassed(c, key)
                if past:
                    b[4][past] = b[4].get(past, 0) + du + dd
                host = meta.get("host") or meta.get("destinationIP") or ""
                # 0.8.5: not a device of the home network that never answered: a scan of a VLAN made each address of it one
                # that is opened through the tunnel (srcip.listed_devices), and slow beside a torrent for good
                if host and (down or not srcip._device(host)):
                    b[3][host] = b[3].get(host, 0) + du + dd
            self.conn_seen = seen
            for cid in [k for k in self.open if k not in seen]:
                self._close(self.open.pop(cid), ts)
            del self.closed[:-KEEP_CLOSED]
            self._forget_peers(ts)
            for c in conns or []:
                if c.get("id"):
                    self.open[c["id"]] = core.conn_item(c)
            dt = ts - self.last_read if self.last_read is not None else 0
            self.by_addr = None
            self.live = {ip: {"up": 0 if first or dt <= 0 else round(m[0] / dt), "down": 0 if first or dt <= 0 else round(m[1] / dt), "count": m[2]}
                         for ip, m in moved.items()}
            self.last_read = ts
        if self.path:  # the devices opened through the tunnel, as it happens: the hosts here go after 6 h
            srcip.note_reached(conns)

    def _flush(self, minute):
        """The finished minute's bucket becomes one point per device; old points and hosts go."""
        keep_from = minute - KEEP_CLIENT_SECONDS
        lt = time.localtime(minute)
        day = self.days.setdefault(time.strftime("%Y-%m-%d", lt), {"devices": {}, "targets": {}})
        # 0.6.0: by the local clock: some zones are half an hour off
        hour = self.hours.setdefault(str(int(minute) - lt.tm_min * 60), {"devices": {}, "targets": {}})
        for ip, (up, down, targets, hosts, past) in self.bucket.items():
            for total in (day, hour):
                d = total["devices"].setdefault(ip, [0, 0])
                d[0] += up
                d[1] += down
                for k, n in targets.items():
                    total["targets"][k] = total["targets"].get(k, 0) + n
                for k, n in past.items():
                    was = total["bypass"] = total["bypass"] if isinstance(total.get("bypass"), dict) else {}
                    was[k] = was.get(k, 0) + n
            cl = self.clients.setdefault(ip, {"series": [], "hosts": {}})
            cl["series"].append([minute, up, down, targets])
            for host, n in hosts.items():
                h = cl["hosts"].setdefault(host, [0, minute])
                h[0] += n
                h[1] = minute
        self.bucket = {}
        for k in sorted(self.days)[:-KEEP_DAYS]:
            del self.days[k]
        for k in sorted(self.hours, key=int)[:-KEEP_HOURS]:
            del self.hours[k]
        idle_from = minute - min(self.idle_minutes * 60, KEEP_CLIENT_SECONDS)
        for ip in list(self.clients):
            cl = self.clients[ip]
            cl["series"] = [p for p in cl["series"] if p[0] >= keep_from]
            hosts = {k: v for k, v in cl["hosts"].items() if v[1] >= keep_from}
            cl["hosts"] = dict(sorted(hosts.items(), key=lambda kv: -kv[1][0])[:KEEP_HOSTS])
            if not cl["series"] or (cl["series"][-1][0] < idle_from and ip not in self.live):
                del self.clients[ip]

    def _idle(self, ip, now):
        cl = self.clients.get(ip)
        last = cl["series"][-1][0] + INTERVAL if cl and cl["series"] else 0
        return ip not in self.live and last < now - ACTIVE_SECONDS

    def forget_clients(self, ip=None, ips=None, now=None):
        """Drop devices from the list: one by IP (whatever its state: the admin asked for that one), or
        those of ips that are still inactive now — the list the panel showed and the admin confirmed,
        never more. A device that comes back gets a new list entry without its old points.
        Returns the IPs dropped, once the file without them is written."""
        now = int(now if now is not None else time.time())
        with self.lock:
            if ip:
                gone = [ip] if ip in self.clients else []
            else:
                gone = [k for k in dict.fromkeys(ips or []) if k in self.clients and self._idle(k, now)]
            for k in gone:
                del self.clients[k]
                self.bucket.pop(k, None)
                if ip:  # 0.5.0: «Забыть» this one: out of the weekly totals too
                    for day in list(self.days.values()) + list(self.hours.values()):
                        (day.get("devices") or {}).pop(k, None)
        self.save()
        return gone

    def set_idle_minutes(self, minutes):
        if minutes not in IDLE_CHOICES:
            raise ValueError(minutes)
        with self.lock:
            self.idle_minutes = minutes
        self.save()

    def live_total(self):
        """0.4.7: the speed now, all devices together (bytes/s, at the last read): the overview says it
        beside the open connections instead of the bytes they carried since they opened."""
        with self.lock:
            return {"up": sum(v.get("up", 0) for v in self.live.values()),
                    "down": sum(v.get("down", 0) for v in self.live.values()), "at": self.last_read}

    def clients_snapshot(self, since=None, now=None):
        now = int(now if now is not None else time.time())
        with self.lock:
            out = {}
            for ip, cl in self.clients.items():
                pts = [p for p in cl["series"] if since is None or p[0] >= since]
                if not pts:
                    continue
                targets = {}
                for p in pts:
                    for k, n in p[3].items():
                        targets[k] = targets.get(k, 0) + n
                hosts = sorted(([k, v[0]] for k, v in cl["hosts"].items() if since is None or v[1] >= since), key=lambda x: -x[1])[:20]
                out[ip] = {"series": pts, "targets": targets, "hosts": hosts, "active": not self._idle(ip, now)}
            # "active" is the router's own verdict, by its clock: the panel shows it and «Забыть
            # неактивные» sends back exactly the devices it showed as inactive.
            return {"interval": INTERVAL, "clients": out, "live": dict(self.live), "live_at": self.last_read, "now": now,
                    "idle_minutes": self.idle_minutes, "idle_choices": list(IDLE_CHOICES), "active_seconds": ACTIVE_SECONDS}

    def tick_traffic(self):
        try:
            self.record_traffic(core.clash("/connections").get("connections") or [])
        except core.UnikopError:
            if core.service_state() == "active":
                # 0.8.5: one late answer closed every open connection, to list each again when it did end. The next answer
                # tells which are gone: a restarted core has other ids. The speeds of the last one are not of now
                with self.lock:
                    self.live = {}
                return
            with self.lock:  # service down: start over without counting old bytes
                self.conn_seen, self.live = None, {}
                now = int(time.time())
                for cid in list(self.open):
                    self._close(self.open.pop(cid), now)
                del self.closed[:-KEEP_CLOSED]
                self._forget_peers(now)
                self.by_addr = None

    def connlog(self):
        with self.lock:
            return {"closed": list(self.closed), "errors": list(self.errors), "cleared_at": self.cleared_at,
                    "peers": [x for x in map(self._peers_item, self.peers) if x]}

    def like_peers(self):
        """0.8.5: the addresses of its errors, a named site's too, that by the core's line alone may pass for a torrent's.
        Not those with "why": the server failed there, and asked directly later they are a torrent's again."""
        with self.lock:
            return {"%s:%s" % (e["host"], e["port"]) for e in self.errors if "why" not in e and self._lone(e["host"], e["port"])}

    def clear_connlog(self, now=None):
        """Forget closed connections and errors. Open ones stay: they are still there, and each is
        logged as closed when it goes. Kept in memory only, like the journal itself."""
        with self.lock:
            self.closed, self.errors, self.peers, self.unserved, self.by_addr = [], [], {}, {}, None
            self.cleared_at = round(now if now is not None else time.time(), 3)
            return self.cleared_at

    # sing-box writes "[1234567 3.2s] inbound/tun[in-main]: process connection from 192.168.0.5:51234:
    # open outbound connection: dial tcp 142.250.1.1:443: i/o timeout"; the panel wants who and where.
    RE_CTX = re.compile(r"^\[\d+ [^\]]*\]\s*")
    RE_FROM = re.compile(r"\bfrom \[?([0-9a-fA-F.:]+?)\]?:\d+")
    RE_DEST = re.compile(r"\b(?:dial (?:tcp|udp)\d? |connection to |connect to |lookup )\[?([\w.\-:]+?)\]?(?::(\d+))?(?=[:\s]|$)")
    # 0.8.5: a server's name may have brackets itself («[VIP] NL»): the tag ends where the message begins
    RE_OUT = re.compile(r"\boutbound/[\w-]+\[(.+?)\](?=: |$)")
    RE_OUT_ANY = re.compile(r"\boutbound/[\w-]+\[([^\]]+)\]")
    RE_DNS = re.compile(r"\bprocess DNS packet: ([\w.\-]+?)\.?:")
    # Lines that name no destination and need nothing from anyone: a device closing its own connection
    # first, or sending something that is not a DNS question to port 53. Kept out of the journal.
    RE_NOISE = re.compile(r"endpoint not connected|bad question (name|size)|bad rdata|buffer size too small")

    def record_log(self, entry, now=None):
        level = str(entry.get("type") or entry.get("level") or "").lower()
        if level not in ("error", "warning", "warn", "fatal", "panic"):
            return
        text = self.RE_CTX.sub("", str(entry.get("payload") or "")).strip()
        if not text:
            return
        if self.RE_NOISE.search(text):
            return
        src, dst, out = self.RE_FROM.search(text), self.RE_DEST.search(text), self.RE_OUT.search(text) or self.RE_OUT_ANY.search(text)
        dns = None if dst else self.RE_DNS.search(text)
        item = {"ts": round(now if now is not None else time.time(), 3), "level": "warning" if level.startswith("warn") else "error",
                "text": text[:600], "source": src.group(1) if src else "",
                "host": dst.group(1) if dst else dns.group(1) if dns else "",
                "port": (dst.group(2) or "") if dst else "53" if dns else "", "outbound": out.group(1) if out else ""}
        item["first"] = item["ts"]
        with self.lock:
            # 0.8.5: an address that did not answer itself, with no site's name and on a port no service has. The panel
            # does not call it blocked, and a torrent's are not journalled one by one.
            named, many = self._attribute(item), False
            if not named and self._lone(item["host"], item["port"]):
                why = self.RE_WHY.search(item["text"])
                if self._itself(item["text"]):
                    item["lone"] = True
                    if self._silent(item["outbound"], item["host"], item["port"], item["source"], item["ts"]):
                        return
                elif why:
                    # the server failed, and a torrent has a line of it for each peer: the first ones, then a count
                    # but for what is new every time: the router's own port, the address of an xhttp request
                    item["why"] = re.sub(r'\S+->|"https?://[^"]*"', "", why.group(1))
                    self.unserved[item["outbound"], "%s:%s" % (item["host"], item["port"])] = item["ts"]
                    many = sum("why" in e for e in self.errors) >= KEEP_UNSERVED
            # a retry storm is one line, not three hundred. 0.8.5: also when several addresses take turns
            for i in range(len(self.errors) - 1, -1, -1):
                last = self.errors[i]
                if item["ts"] - last["ts"] >= 60:
                    break
                if last["text"] == item["text"] or (many and all(last.get(k) == item[k] for k in ("why", "outbound", "source"))):
                    if last["text"] != item["text"]:
                        last["others"] = True  # the count is not of this address alone: the panel says so
                    last["repeat"] = last.get("repeat", 1) + 1
                    last["ts"] = item["ts"]
                    self.errors.append(self.errors.pop(i))
                    return
            self.errors.append(item)
            del self.errors[:-KEEP_ERRORS]

    # «open connection to A using outbound/direct[direct]: dial tcp A: …» (a WireGuard server's says «connect tcp»):
    # the address itself did not answer. Another one after «dial» is the server's: that failure is never a peer's.
    RE_ITSELF = re.compile(r"\bconnection to (\S+) using outbound/[\w-]+\[.+?\]: (?:dial|connect) (?:tcp|udp)\d? \1: ")
    RE_WHY = re.compile(r"\busing outbound/[\w-]+\[.+?\]: (.+)")

    # 0.8.5: of these the ones _lone() is true of, straight out: for «Логи», where journalctl looks for them itself (PCRE)
    PEER_LINE = (r"\bconnection to ((?!0\.|10\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|"
                 r"192\.(?:0|168)\.|198\.(?:1[89]|51\.100)\.|203\.0\.113\.|2[45]\d\.)[\d.]+:(?!(?:\d{1,3}|10[01]\d|102[0-3]|%s) )\d+) "
                 r"using outbound/direct\[.+?\]: (?:dial|connect) (?:tcp|udp)\d? \1: " % "|".join(map(str, sorted(SERVICE_PORTS))))
    RE_PEER_LINE = re.compile(PEER_LINE)

    @classmethod
    def peer_lines(cls, lines, needed=()):
        """0.8.5: which of the core's lines [(time, text)], oldest first, are a torrent's attempts at silent addresses: their
        numbers, by the rule of _silent. Only those that went straight out: through a server it may be the server that
        failed. The lines do not say whose they are; needed: the addresses that the journal, which knows, has kept."""
        h, got, read = cls(), [], 0
        for n, (ts, text) in enumerate(lines):
            m = cls.RE_PEER_LINE.search(text)
            if not m or m.group(1) in needed:
                continue
            if not 0 <= ts - read < 10:
                h._forget_peers(ts)
                read = ts
            host, _, port = m.group(1).partition(":")
            if not h._silent("direct", host, port, "", ts):
                h.errors = h.errors[1 - KEEP_ERRORS:] + [{"host": host, "port": port, "source": "", "ts": ts, "lone": True, "outbound": "direct"}]
            a = h.peers["direct"]["addr"][m.group(1)]
            a["insists"] = a.get("insists") or cls._insists(a, ts)
            got.append((n, a))
        return {n for n, a in got if a["peer"] and not a["insists"]}

    def _itself(self, text):
        return self.RE_ITSELF.search(text) is not None

    @staticmethod
    def _lone(host, port):
        """A bare public address on a port that is no known service's."""
        try:
            return int(port or 0) >= 1024 and int(port) not in SERVICE_PORTS and ipaddress.IPv4Address(host).is_global
        except ValueError:  # a site's name; and there is no IPv6 in the tunnel
            return False

    def _silent(self, outbound, host, port, src, ts, count=True):
        """0.8.5: notes a lone address that did not answer. True: it is a torrent's, counted with the others and not to
        be journalled. False: too few so far to tell, a device with only a few of them, or one somebody insists on.
        count=False: it is not known to be silent, the server failed: only whether it is a torrent's.
        Called for every line of a torrent: only the first ones, before it is recognised, look at the others."""
        f = self.peers.setdefault(outbound, {"addr": {}, "of": {}, "minutes": {}})
        key = "%s:%s" % (host, port)
        a = f["addr"].pop(key, None)  # put back at the end: the longest silent stand first
        if a:
            self._count_peer(f, a, -1)
        else:
            a = {"net": host.rsplit(".", 2)[0], "src": "", "tries": [], "peer": False}
        a["at"], a["src"] = ts, src or a["src"]
        if not a["tries"] or ts - a["tries"][-1] >= PEER_TRY:
            a["tries"] = (a["tries"] + [ts])[-PEER_TRIES:]
        f["addr"][key] = a
        self._count_peer(f, a, 1)
        if len(f["addr"]) > PEER_KEEP:
            self._count_peer(f, f["addr"].pop(next(iter(f["addr"]))), -1)
        src, of = a["src"], f["of"]
        if self._insists(a, ts) or (src and len(of[src]["nets"]) < PEER_OWN):
            return False
        near = [of[x] for x in ({"", src} if src else of) if x in of]
        if sum(x["n"] for x in near) < PEER_ADDRS or (
                max(len(x["nets"]) for x in near) < PEER_NETS and len(set().union(*(x["nets"] for x in near))) < PEER_NETS):
            return False
        if not count:
            return True
        # Those journalled before it was recognised come over: this device's, and those nobody could be named for
        rest = []
        for e in self.errors:
            b = f["addr"].get("%s:%s" % (e["host"], e["port"])) if e.get("lone") and e["outbound"] == outbound else None
            if b and e["source"] in ("", src) and not self._insists(b, ts):
                self._add_peer(f, b, e["ts"], e.get("repeat", 1))
            else:
                rest.append(e)
        if len(rest) < len(self.errors):
            self.errors = rest
        self._add_peer(f, a, ts, 1)
        return True

    @staticmethod
    def _insists(a, ts):
        return len(a["tries"]) == PEER_TRIES and ts - a["tries"][0] <= PEER_TRIES_IN

    @staticmethod
    def _count_peer(f, a, n):
        """The addresses and the networks of each device, kept as they come and go: not counted anew on every line."""
        d = f["of"].setdefault(a["src"], {"n": 0, "nets": {}})
        d["n"] += n
        d["nets"][a["net"]] = d["nets"].get(a["net"], 0) + n
        if not d["nets"][a["net"]]:
            del d["nets"][a["net"]]
        if not d["n"]:
            del f["of"][a["src"]]

    @staticmethod
    def _add_peer(f, a, ts, n):
        a["peer"], minute = True, int(ts) // 60 * 60
        f["minutes"][minute] = f["minutes"].get(minute, 0) + n

    def _forget_peers(self, ts):
        self.unserved = {k: at for k, at in self.unserved.items() if ts - at < 60}  # its connection is gone by the next reading
        for out, f in list(self.peers.items()):
            while f["addr"]:
                key = next(iter(f["addr"]))
                if ts - f["addr"][key]["at"] <= PEER_WINDOW:
                    break
                self._count_peer(f, f["addr"].pop(key), -1)
            f["minutes"] = {m: n for m, n in f["minutes"].items() if ts - m <= PEER_WINDOW}
            if not f["addr"]:
                del self.peers[out]

    def _peers_item(self, outbound):
        """What the panel says of a torrent: attempts and distinct addresses of the last 15 minutes, whose they are."""
        f = self.peers[outbound]
        got = Counter(a["src"] for a in f["addr"].values() if a["peer"])
        if not got or not f["minutes"]:
            return None
        return {"outbound": outbound, "attempts": sum(f["minutes"].values()), "addresses": sum(got.values()), "more": len(f["addr"]) >= PEER_KEEP,
                "devices": {ip: n for ip, n in got.items() if ip}}

    def _close(self, c, ts):
        """Into the list of closed connections; 0.8.5: but not one of a torrent that brought nothing back: they alone
        filled the thousand in two minutes. Through a server they are the only trace of its peers."""
        out = (c.get("chain") or [""])[-1]
        if not c.get("down") and c.get("host") == c.get("ip") and self._lone(c.get("ip"), c.get("port")):
            key, since = "%s:%s" % (c["ip"], c["port"]), (c.get("start") or ts) - 1
            a, unserved = self.peers.get(out, {"addr": {}})["addr"].get(key), self.unserved.get((out, key), 0) >= since
            if a and a["at"] >= since and not unserved:  # its error is counted already
                peer = a["peer"]
            else:
                peer = self._silent(out, c["ip"], c["port"], c.get("source") or "", ts, not unserved)
            if peer:
                return
        self.closed.append(dict(c, end=ts))

    def _attribute(self, item):
        """An outbound error names the destination but not the device: look for connections to the same
        host around that time. One device found → it is named ("guess"); several → listed in "maybe".
        Either way the route of such a connection tells the section and server.
        0.8.5: returns whether the address is a site's: the connection has its name."""
        host, ts = item["host"], item["ts"]
        if not host:
            return False
        if self.by_addr is None:  # 0.8.5: once per reading, not a look through every connection on each line
            self.by_addr = {}
            for c in list(self.open.values()) + self.closed[-300:]:
                for k in {c.get("host"), c.get("ip")}:
                    self.by_addr.setdefault(k, []).append(c)
        hits = [c for c in self.by_addr.get(host, ())
                if (c.get("start") or 0) <= ts + 5 and (c.get("end") or ts) >= ts - 120
                and (not item["source"] or c.get("source") == item["source"])]
        if not hits:
            return False
        best = hits[-1]
        item["rule"], item["chain"] = best.get("rule", ""), best.get("chain", [])
        if not item["source"]:
            ips = sorted({c.get("source") for c in hits if c.get("source")})
            if len(ips) == 1:
                item["source"], item["guess"] = ips[0], True
            elif ips:
                item["maybe"] = ips[:5]
        return best.get("host") not in ("", None, best.get("ip"))

    def read_logs(self):
        """Follows the core's log stream (one JSON object per line) until it ends."""
        import urllib.request
        req = urllib.request.Request(core.clash_url() + "/logs?level=warning", headers={"Authorization": "Bearer " + core.clash_secret()})
        with urllib.request.urlopen(req, timeout=300) as resp:
            for line in resp:
                try:
                    self.record_log(json.loads(line))
                except ValueError:
                    continue

    def start_logs(self):
        def loop():
            while True:
                try:
                    self.read_logs()
                except Exception:  # service restarting or down: try again shortly
                    pass
                time.sleep(5)
        t = threading.Thread(target=loop, name="unikop-logs", daemon=True)
        t.start()
        return t

    @staticmethod
    def _delay(proxies, tag):
        """Last delay of a proxy; for a group, of whatever it currently points at."""
        seen = set()
        while tag in proxies and tag not in seen:
            seen.add(tag)
            p = proxies[tag] or {}
            if p.get("type") in ("URLTest", "Selector") and p.get("now"):
                tag = p["now"]
                continue
            hist = p.get("history") or []
            d = hist[-1].get("delay") if hist else None
            return d or None  # Clash reports a failed test as 0
        return None

    def snapshot(self, since=None):
        with self.lock:
            series = {g: [p for p in pts if since is None or p[0] >= since] for g, pts in self.series.items()}
            events = [dict(e, reason=tr(e.get("reason") or "")) for e in reversed(self.events)]
            return {"interval": INTERVAL, "series": series, "events": events}

    def tick(self):
        try:
            proxies = core.clash("/proxies").get("proxies", {})
            core.note_silent(proxies)
            self.record(proxies, singles=core.failover_targets())
        except core.UnikopError:
            return  # service down: a gap in the chart says so
        self.ticks += 1
        if self.ticks % SAVE_EVERY == 0:
            self.save()

    def start(self):
        def loop():
            n = 0
            while True:
                try:
                    if n % (INTERVAL // TRAFFIC_EVERY) == 0:
                        time.tzset()  # 0.7.1: the console's time zone may have changed: days and hours follow it
                        self.tick()
                        self.note_bare()
                    self.tick_traffic()
                except Exception as exc:  # a full disk or odd Clash reply must not freeze the chart for good
                    print("history: %s" % exc, file=sys.stderr)
                n += 1
                time.sleep(TRAFFIC_EVERY)
        t = threading.Thread(target=loop, name="unikop-history", daemon=True)
        t.start()
        return t
