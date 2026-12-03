"""Delay history and group switch events, sampled from the Clash API.

Runs inside the panel API service. Keeps 24 h at one point per minute per group, plus the
last 200 switch events, in memory and persisted to run/history.json every few minutes.
"""
import json
import os
import sys
import threading
import time

from . import core
from .i18n import tr

INTERVAL = 60
KEEP_POINTS = 24 * 60
KEEP_EVENTS = 200
SAVE_EVERY = 5
# Switch reasons are stored as the Russian message id and translated when shown: the language can change.
REASON_DOWN, REASON_FASTER, REASON_MANUAL = "предыдущий не отвечает", "быстрее", "выбран вручную"
REASONS = (REASON_DOWN, REASON_FASTER, REASON_MANUAL)


class History:
    def __init__(self, path=None):
        self.path = path
        self.lock = threading.Lock()
        self.series = {}   # group -> [[ts, now, delay_ms_or_null], ...]
        self.events = []   # [{"ts", "group", "from", "to", "reason"}]
        self.last_now = {}
        self.ticks = 0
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
        except (OSError, ValueError, IndexError, TypeError):
            self.series, self.events, self.last_now = {}, [], {}

    def save(self):
        if not self.path:
            return
        with self.lock:
            data = json.dumps({"series": self.series, "events": self.events}, ensure_ascii=False)
        core.write_atomic(self.path, data, 0o600)

    def record(self, proxies, now=None):
        """proxies: the Clash API /proxies mapping."""
        ts = int(now if now is not None else time.time())
        with self.lock:
            for tag, p in proxies.items():
                if p.get("type") not in ("URLTest", "Selector") or tag.startswith("fo:"):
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
                    self.events.append({"ts": ts, "group": tag, "from": before, "to": current, "reason": reason})
                    del self.events[:-KEEP_EVENTS]
                self.last_now[tag] = current
            for tag in list(self.series):
                if tag not in proxies:  # group removed from the config
                    self.series.pop(tag, None)
                    self.last_now.pop(tag, None)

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
            self.record(core.clash("/proxies").get("proxies", {}))
        except core.UnikopError:
            return  # service down: a gap in the chart says so
        self.ticks += 1
        if self.ticks % SAVE_EVERY == 0:
            self.save()

    def start(self):
        def loop():
            while True:
                try:
                    self.tick()
                except Exception as exc:  # a full disk or odd Clash reply must not freeze the chart for good
                    print("history: %s" % exc, file=sys.stderr)
                time.sleep(INTERVAL)
        t = threading.Thread(target=loop, name="unikop-history", daemon=True)
        t.start()
        return t
