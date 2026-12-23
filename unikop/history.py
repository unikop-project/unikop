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
and errors, the last 300), with the device and the destination read out of the message.
"""
import json
import os
import re
import sys
import threading
import time

from . import core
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
SAVE_EVERY = 5
# Switch reasons are stored as the Russian message id and translated when shown: the language can change.
REASON_DOWN, REASON_FASTER, REASON_MANUAL = "предыдущий не отвечает", "быстрее", "выбран вручную"
REASON_BACK = "снова отвечает сервер выше по порядку"
REASONS = (REASON_DOWN, REASON_FASTER, REASON_MANUAL, REASON_BACK)


class History:
    def __init__(self, path=None):
        self.path = path
        self.lock = threading.Lock()
        self.save_lock = threading.Lock()  # taken before self.lock, never inside it
        self.series = {}   # group -> [[ts, now, delay_ms_or_null], ...]
        self.events = []   # [{"ts", "group", "from", "to", "reason"}]
        self.last_now = {}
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
                if before is not None and before != current:
                    prev_delay = self._delay(proxies, before)
                    reason = REASON_DOWN if prev_delay in (None, 0) else (
                        REASON_FASTER if p.get("type") == "URLTest" else REASON_MANUAL)
                    if tag.startswith("fb:"):
                        # 0.7.1: only the health check moves a Fallback group: down from a silent server, up to
                        # one that answers again. «direct» is not measured: no delay there says nothing.
                        order = p.get("all") or []
                        up = current in order and before in order and order.index(current) < order.index(before)
                        reason = REASON_BACK if up and (prev_delay or before == "direct") else REASON_DOWN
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
                if host:
                    b[3][host] = b[3].get(host, 0) + du + dd
            self.conn_seen = seen
            for cid in [k for k in self.open if k not in seen]:
                self.closed.append(dict(self.open.pop(cid), end=ts))
            del self.closed[:-KEEP_CLOSED]
            for c in conns or []:
                if c.get("id"):
                    self.open[c["id"]] = core.conn_item(c)
            dt = ts - self.last_read if self.last_read is not None else 0
            self.live = {ip: {"up": 0 if first or dt <= 0 else round(m[0] / dt), "down": 0 if first or dt <= 0 else round(m[1] / dt), "count": m[2]}
                         for ip, m in moved.items()}
            self.last_read = ts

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
            with self.lock:  # service down: start over without counting old bytes
                self.conn_seen, self.live = None, {}
                now = int(time.time())
                for cid in list(self.open):
                    self.closed.append(dict(self.open.pop(cid), end=now))
                del self.closed[:-KEEP_CLOSED]

    def connlog(self):
        with self.lock:
            return {"closed": list(self.closed), "errors": list(self.errors), "cleared_at": self.cleared_at}

    def clear_connlog(self, now=None):
        """Forget closed connections and errors. Open ones stay: they are still there, and each is
        logged as closed when it goes. Kept in memory only, like the journal itself."""
        with self.lock:
            self.closed, self.errors = [], []
            self.cleared_at = round(now if now is not None else time.time(), 3)
            return self.cleared_at

    # sing-box writes "[1234567 3.2s] inbound/tun[in-main]: process connection from 192.168.0.5:51234:
    # open outbound connection: dial tcp 142.250.1.1:443: i/o timeout"; the panel wants who and where.
    RE_CTX = re.compile(r"^\[\d+ [^\]]*\]\s*")
    RE_FROM = re.compile(r"\bfrom \[?([0-9a-fA-F.:]+?)\]?:\d+")
    RE_DEST = re.compile(r"\b(?:dial (?:tcp|udp)\d? |connection to |connect to |lookup )\[?([\w.\-:]+?)\]?(?::(\d+))?(?=[:\s]|$)")
    RE_OUT = re.compile(r"\boutbound/[\w-]+\[([^\]]+)\]")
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
        src, dst, out = self.RE_FROM.search(text), self.RE_DEST.search(text), self.RE_OUT.search(text)
        dns = None if dst else self.RE_DNS.search(text)
        item = {"ts": round(now if now is not None else time.time(), 3), "level": "warning" if level.startswith("warn") else "error",
                "text": text[:600], "source": src.group(1) if src else "",
                "host": dst.group(1) if dst else dns.group(1) if dns else "",
                "port": (dst.group(2) or "") if dst else "53" if dns else "", "outbound": out.group(1) if out else ""}
        item["first"] = item["ts"]
        with self.lock:
            last = self.errors[-1] if self.errors else None
            if last and last["text"] == item["text"] and item["ts"] - last["ts"] < 60:
                last["repeat"] = last.get("repeat", 1) + 1  # a retry storm is one line, not three hundred
                last["ts"] = item["ts"]
                return
            self._attribute(item)
            self.errors.append(item)
            del self.errors[:-KEEP_ERRORS]

    def _attribute(self, item):
        """An outbound error names the destination but not the device: look for connections to the same
        host around that time. One device found → it is named ("guess"); several → listed in "maybe".
        Either way the route of such a connection tells the section and server."""
        host, ts = item["host"], item["ts"]
        if not host:
            return
        recent = list(self.open.values()) + self.closed[-300:]
        hits = [c for c in recent if host in (c.get("host"), c.get("ip"))
                and (c.get("start") or 0) <= ts + 5 and (c.get("end") or ts) >= ts - 120
                and (not item["source"] or c.get("source") == item["source"])]
        if not hits:
            return
        best = hits[-1]
        item["rule"], item["chain"] = best.get("rule", ""), best.get("chain", [])
        if not item["source"]:
            ips = sorted({c.get("source") for c in hits if c.get("source")})
            if len(ips) == 1:
                item["source"], item["guess"] = ips[0], True
            elif ips:
                item["maybe"] = ips[:5]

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
