"""0.6.0: the pictures of the Telegram bot: one function per card, plain data in, PNG out (see draw.py).

A card is 400 points wide: a phone shows it at about that size, so 12 points stay readable. Colours are
the panel's (panel/head.html), a section's too. Every number a reader needs is written on the picture or
in the caption under it: colour alone says nothing.
"""
import math
import time

from .draw import Canvas, fit, known, width
from .i18n import tr

W, PAD = 400, 22
CAT = ("#4d96e6", "#f6a36d", "#0b8f6b", "#ffa303", "#e184b8", "#00992a", "#6711f0", "#ef040d")
THEMES = {
    "dark": {"bg": "#1c1e21", "track": "#2d3035", "grid": "#2d3035", "text": "#f2f3f5", "muted": "#b6bac0", "faint": "#8a9099",
             "blue": "#4797ff", "green": "#3cc47c", "orange": "#f2a43a", "red": "#ff6259", "red_text": "#ff8a80",
             "cat": CAT[:6] + ("#8641f3", "#ef040d"), "direct": "#7a818a", "other": "#4b5058", "block": "#aab0b8"},
    "light": {"bg": "#ffffff", "track": "#e4e6e9", "grid": "#e4e6e9", "text": "#212327", "muted": "#50565e", "faint": "#636a74",
              "blue": "#0062e0", "green": "#1aa35c", "orange": "#e88a00", "red": "#cf3027", "red_text": "#b42318",
              "cat": CAT, "direct": "#9aa0a8", "other": "#c6cad0", "block": "#5d636b"},
}


def size(n):
    n = float(n or 0)
    if n >= 1000 * 1024 ** 3:
        return tr("%.1f ТБ") % (n / 1024 ** 4)
    if n >= 1024 ** 3:
        return tr("%.1f ГБ") % (n / 1024 ** 3)
    if 0 < n < 1023.5 * 1024:  # 0.7.1: not «0 МБ» under a column that is there
        return tr("%d КБ") % max(1, round(n / 1024))
    return tr("%d МБ") % round(n / 1024 ** 2)


def speed(bps):
    """Bytes per second as the panel says it: bits."""
    m = float(bps or 0) * 8 / 1e6
    return tr("%.0f Мбит/с") % m if m >= 10 else tr("%.1f Мбит/с") % m if m >= 0.1 else tr("%d Кбит/с") % round(m * 1000)


def _nice(v):
    """The clean axis step whose double or triple covers v."""
    if v <= 0:
        return 1.0
    raw = v / 3.0
    p = 10 ** math.floor(math.log10(raw))
    return next(k * p for k in (1, 2, 2.5, 5, 10) if k * p >= raw * 0.999)


class Card:
    def __init__(self, title, theme, when, height=1100):
        self.t = THEMES.get(theme) or THEMES["dark"]
        self.c = Canvas(W, height, self.t["bg"])
        self.y = 38
        self.c.text(W - PAD, self.y, when, 12, self.t["faint"], align="right")
        self.c.text(PAD, self.y, fit(title, 15, W - 2 * PAD - width(when, 12) - 12, 600), 15, self.t["muted"], 600)

    def png(self):
        self.y = max(self.y, 118)  # a strip looks like a mistake in the chat
        self.c.rows = self.c.rows[:int(round((self.y + 22) * self.c.scale))]
        self.c.h = len(self.c.rows)
        return self.c.png()

    def hero(self, value, sub="", dot=None):
        self.y += 42
        x = PAD
        if dot:
            self.c.dot(x + 6, self.y - 11, 6, self.t[dot])
            x += 22
        px = 34 if width(value, 34, 600) <= W - PAD - x else 24
        self.c.text(x, self.y, fit(value, px, W - PAD - x, 600), px, self.t["text"], 600)
        if sub:
            self.y += 22
            self.c.text(PAD, self.y, fit(sub, 13, W - 2 * PAD), 13, self.t["muted"])

    def head(self, text):
        self.y += 36
        self.c.text(PAD, self.y, fit(text, 13, W - 2 * PAD, 600), 13, self.t["text"], 600)

    def note(self, text, color="faint", size_=12):
        self.y += 20
        self.c.text(PAD, self.y, fit(text, size_, W - 2 * PAD), size_, self.t[color])

    def words(self, text, color, px=13, most=3):
        """A sentence on as many lines as it takes, three at most."""
        left, room = known(text).split(" "), W - 2 * PAD
        for n in range(most):
            line = left.pop(0) if left else ""
            while left and n < most - 1 and width(line + " " + left[0], px) <= room:
                line += " " + left.pop(0)
            if not line:
                return
            self.y += 20 if n == 0 else 17
            self.c.text(PAD, self.y, fit(" ".join([line] + (left if n == most - 1 else [])), px, room), px, self.t[color])

    def row(self, name, value, sub="", dot=None, color="text"):
        self.y += 25
        x = PAD
        if dot:
            self.c.dot(x + 4, self.y - 4.5, 4, dot)
            x += 16
        room = W - PAD - x - width(value, 13, 600) - 14
        self.c.text(W - PAD, self.y, value, 13, self.t[color], 600, "right")
        name = fit(name, 13, room if not sub else room * 0.62)
        w = self.c.text(x, self.y, name, 13, self.t["text"])
        if sub and room - w > 30:
            self.c.text(x + w + 8, self.y, fit(sub, 12, room - w - 8), 12, self.t["faint"])

    def meter(self, share, color):
        self.y += 10
        room = W - 2 * PAD
        self.c.rrect(PAD, self.y, room, 6, 3, self.t["track"])
        if share > 0:
            self.c.rrect(PAD, self.y, max(6, room * min(1, share)), 6, 3, color)
        self.y += 6

    def split(self, parts):
        """One whole in parts: [(value, colour)], two points of the background between them."""
        total = float(sum(v for v, _ in parts)) or 1.0
        self.y += 14
        room, x = W - 2 * PAD - 2 * (len(parts) - 1), float(PAD)
        least = 3.0
        big = sum(v for v, _ in parts if v / total * room > least) or 1.0
        left = room - least * sum(1 for v, _ in parts if v / total * room <= least)
        for i, (v, color) in enumerate(parts):
            w = least if v / total * room <= least else v / big * left
            self.c.rrect(x, self.y, w, 10, (5 if i == 0 else 1.5, 5 if i == len(parts) - 1 else 1.5) * 1 + (5 if i == len(parts) - 1 else 1.5, 5 if i == 0 else 1.5), color)
            x += w + 2
        self.y += 12

    def _grid(self, top, step, high, right, fmt):
        self.c.text(W - PAD, top[1] + 4, "0", 11, self.t["faint"], align="right")
        n = 0
        while n * step <= high * 1.0001:
            y = top[1] - (top[1] - top[0]) * n * step / high
            self.c.rect(PAD, y - 0.3, right - PAD, 0.6, self.t["grid"])
            if n:
                self.c.text(W - PAD, y + 4, fmt(n * step), 11, self.t["faint"], align="right")
            n += 1

    def columns(self, bars, height=112):
        """bars: [(label under it or "", bytes)]; the highest one is named, the axis tells the rest."""
        most = max(v for _, v in bars)
        gb, unit = (1024.0 ** 3, tr("%s ГБ")) if most >= 1024 ** 3 else (1024.0 ** 2, tr("%s МБ")) if most >= 1024 ** 2 else (1024.0, tr("%s КБ"))
        most = max(1.0, most / gb)
        step = _nice(most)
        high = step * max(1, math.ceil(most / step - 0.001))
        fmt = lambda v: "0" if not v else unit % ("%g" % round(v, 2))
        right = W - PAD - max(width(fmt(step * i), 11) for i in range(1, 4)) - 8
        self.y += 30
        top, base = self.y, self.y + height
        self._grid((top, base), step, high, right, fmt)
        slot = (right - PAD) / len(bars)
        w = min(24, slot - 2) if slot > 8 else slot * 0.75
        peak = max(range(len(bars)), key=lambda i: bars[i][1])
        for i, (label, v) in enumerate(bars):
            x = PAD + slot * i + (slot - w) / 2
            hgt = height * (v / gb) / high
            if hgt > 0:
                r = min(4, w / 2)
                self.c.rrect(x, base - max(1.5, hgt), w, max(1.5, hgt), (r, r, 0, 0), self.t["blue"])
            if i == peak and v:
                s = size(v)
                half = width(s, 11, 600) / 2
                self.c.text(min(max(x + w / 2, PAD + half), right - half), base - hgt - 6, s, 11, self.t["text"], 600, "center")
            if label:
                self.c.text(min(max(x + w / 2, PAD + width(label, 11) / 2), right), base + 17, label, 11, self.t["faint"], align="center")
        self.y = base + 20

    def lines(self, series, since, until, fmt, color=None, height=64, bands=(), marks=(), least=0, ticks=True, axis=0):
        """series: [(ts, value or None)]; None and long gaps break the line. bands: outages [(from, to)]."""
        color = color or self.t["blue"]
        vals = [v for _, v in series if v is not None]
        step = _nice(max(vals + [least]) or 1)
        high = step * max(1, math.ceil(max(vals + [least]) / step - 0.001))
        right = W - PAD - max([axis] + [width(fmt(step * i), 11) for i in range(1, 4)]) - 8
        self.y += 16
        top, base = self.y, self.y + height
        X = lambda ts: PAD + (right - PAD) * min(1, max(0, (ts - since) / float(until - since)))
        Y = lambda v: base - height * v / high
        grid = step if high / step <= 2.01 else high  # a low chart: two lines are enough
        self._grid((top, base), grid, high, right, fmt)
        for a, b in bands:
            if b > since and a < until:
                xa, xb = X(a), X(b)
                self.c.rect(xa, top, max(1.5, xb - xa), height, self.t["red"], 0.22)
                self.c.rect(xa, base - 2, max(1.5, xb - xa), 2, self.t["red"])
        gap = 3.5 * (until - since) / max(60.0, len(series) or 1)
        part, parts, prev = [], [], None
        for ts, v in series:
            if v is None or (prev is not None and ts - prev > gap):
                if part:
                    parts.append(part)
                part = []
            if v is not None:
                part.append((X(ts), Y(v)))
                prev = ts
        if part:
            parts.append(part)
        s = self.c.scale
        for p in parts:
            if len(p) > 1:
                self.c.poly(p + [(p[-1][0], base), (p[0][0], base)], color,
                            lambda y: 0.32 * max(0.0, min(1.0, 1 - (y / s - top) / height)) + 0.02)
                self.c.line(p, color, 1.8)
            else:
                self.c.dot(p[0][0], p[0][1], 1.5, color)
        for ts in marks:  # the section changed its server
            if since < ts < until:
                self.c.line([(X(ts), top), (X(ts), base)], self.t["orange"], 1.2)
        if parts and until - series[-1][0] <= gap and series[-1][1] is not None:
            self.c.dot(parts[-1][-1][0], parts[-1][-1][1], 4, color, self.t["bg"])
        self.y = base + 4
        if ticks:
            self.hours(since, until, right)

    def hours(self, since, until, right):
        span = until - since
        step = 900 if span <= 3600 else 3600 if span <= 6 * 3600 else 6 * 3600
        lt = time.localtime(since)
        ts = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        self.y += 14
        while ts <= until:
            if ts >= since:
                label = time.strftime("%H:%M", time.localtime(ts))
                half = width(label, 11) / 2
                x = PAD + (right - PAD) * (ts - since) / span
                if x - half >= PAD - 1 and x + half <= right + 2:
                    self.c.text(x, self.y, label, 11, self.t["faint"], align="center")
            ts += step

    def color(self, key):
        return self.t["cat"][(key - 1) % 8] if isinstance(key, int) else self.t.get(key) or self.t["other"]

    def parts(self, parts, limit=7):
        """[(name, bytes, colour key)] — where the traffic went."""
        parts = sorted((p for p in parts if p[1] > 0), key=lambda p: -p[1])
        if len(parts) > limit:
            rest = parts[limit - 1:]
            parts = parts[:limit - 1] + [(tr("ещё %d") % len(rest), sum(p[1] for p in rest), "other")]
        self.split([(v, self.color(k)) for _, v, k in parts])
        total = float(sum(p[1] for p in parts)) or 1.0
        for name, v, k in parts:
            pc = v * 100 / total
            self.row(name, size(v), "<1%" if pc < 1 else "%d%%" % round(pc), self.color(k))

    def bars(self, rows):
        """[(name, bytes)], the longest is the whole width."""
        most = float(max([v for _, v in rows], default=0)) or 1.0
        for name, v in rows:
            self.row(name, size(v))
            self.y -= 3
            self.meter(v / most, self.t["blue"])
            self.y -= 1


def _thin(points, since, until, slots):
    """The median of each slot: a day at a point a minute is more than the picture can show. A slot with
    no answer at all stays a gap."""
    width_ = (until - since) / float(slots)
    out = {}
    for ts, v in points:
        if since <= ts <= until:
            out.setdefault(int((ts - since) / width_), []).append((ts, v))
    res = []
    for i in sorted(out):
        vals = sorted(v for _, v in out[i] if v is not None)
        res.append((out[i][-1][0], vals[len(vals) // 2] if vals else None))
    return res


def status(d, theme="dark"):
    """{"when", "ok": "green"|"orange"|"red", "headline", "problems": [text], "tiles": [(label, value)],
    "speed": [(ts, bytes/s)], "since", "until", "servers": [(name, server, value, "green"|"red"|None)]}"""
    k = Card(tr("Статус"), theme, d["when"])
    k.hero(d["headline"], dot=d["ok"])
    for p in d.get("problems") or []:
        k.words(p[:1].upper() + p[1:], "red_text" if d["ok"] == "red" else "muted")
    k.y += 18
    n = len(d["tiles"])
    w = (W - 2 * PAD - 8 * (n - 1)) / n
    for i, (label, value) in enumerate(d["tiles"]):
        x = PAD + i * (w + 8)
        k.c.rrect(x, k.y, w, 58, 8, k.t["track"], 0.55)
        k.c.text(x + 10, k.y + 21, fit(label, 11, w - 20), 11, k.t["muted"])
        px = next((p for p in (17, 15, 13) if width(value, p, 600) <= w - 20), 11)
        k.c.text(x + 10, k.y + 44, fit(value, px, w - 20, 600), px, k.t["text"], 600)
    k.y += 58
    if d.get("speed"):
        k.head(tr("Скорость за 6 часов"))
        k.lines(_thin(d["speed"], d["since"], d["until"], 90), d["since"], d["until"], speed, height=70, least=12500)
    if d.get("servers"):
        k.head(tr("Серверы секций"))
        for name, server, value, state in d["servers"]:
            k.row(name, value, server, k.t[state or "faint"], "red_text" if state == "red" else "text")
    return k.png()


def traffic(d, theme="dark"):
    """{"title", "when", "total", "down", "up", "bars": [(label, bytes)], "parts": [(name, bytes, colour)],
    "devices": [(name, bytes)]?, "notes": [text]?}"""
    k = Card(d["title"], theme, d["when"])
    k.hero(size(d["total"]), tr("Загрузка %s · отдача %s") % (size(d["down"]), size(d["up"])))
    if d.get("bars"):
        k.columns(d["bars"])
    if d.get("parts"):
        k.head(tr("По секциям"))
        k.parts(d["parts"])
    if d.get("devices"):
        k.head(tr("Устройства"))
        k.bars(d["devices"])
    if d.get("notes"):
        k.y += 8
        for text, color in d["notes"]:
            k.note(text, color)
    return k.png()


def devices(d, theme="dark"):
    """{"title", "when", "rows": [(name, bytes)], "more": text or ""}"""
    k = Card(d["title"], theme, d["when"])
    k.y += 4
    k.bars(d["rows"])
    if d.get("more"):
        k.y += 2
        k.note(d["more"])
    return k.png()


def servers(d, theme="dark"):
    """{"title", "when", "since", "until", "rows": [{"name", "server", "value", "state", "points", "bands",
    "marks", "note"}], "more"}"""
    k = Card(d["title"], theme, d["when"], 1900)
    slots = 144 if d["until"] - d["since"] > 7200 else 60
    ms = lambda v: tr("%g мс") % v
    rows = d["rows"]
    for i, r in enumerate(rows):
        k.y += 6 if i == 0 else 14
        k.row(r["name"], r["value"], r["server"], k.t[r["state"] or "faint"], "red_text" if r["state"] == "red" else "text")
        k.lines(_thin(r["points"], d["since"], d["until"], slots), d["since"], d["until"], ms, height=52 if len(rows) > 1 else 120,
                bands=r["bands"], marks=r["marks"], least=50, axis=width(ms(8888), 11), ticks=i == len(rows) - 1)
        if r.get("note"):
            k.note(r["note"])
    legend = []
    if any(r["bands"] for r in rows):
        legend.append((tr("не отвечал"), "red"))
    if any(r["marks"] for r in rows):
        legend.append((tr("сменился сервер"), "orange"))
    if legend:
        k.y += 24
        x = PAD
        for text, color in legend:
            k.c.rrect(x, k.y - 9, 10, 10, 2, k.t[color])
            x += 16 + k.c.text(x + 16, k.y, text, 12, k.t["muted"]) + 18
    if d.get("more"):
        k.note(d["more"])
    return k.png()


def subscriptions(d, theme="dark"):
    """{"when", "rows": [{"name", "value", "share": 0..1 left or None, "sub", "note", "state"}]}"""
    k = Card(tr("Подписки"), theme, d["when"], 1500)
    for i, r in enumerate(d["rows"]):
        k.y += 20 if i else 8
        k.y += 22
        k.c.text(PAD, k.y, fit(r["name"], 14, W - 2 * PAD, 600), 14, k.t["text"], 600)
        if r["share"] is not None:
            k.y += 30
            w = k.c.text(PAD, k.y, r["value"], 24, k.t["text"], 600)
            k.c.text(PAD + w + 8, k.y, fit(r["sub"], 13, W - 2 * PAD - w - 8), 13, k.t["muted"])
            k.meter(r["share"], k.t[r["state"]])
        elif r["sub"]:
            k.note(r["sub"], "muted", 13)
        if r.get("note"):
            k.note(r["note"], "red_text" if r["state"] == "red" else "muted")
    return k.png()


__all__ = ["devices", "known", "servers", "size", "speed", "status", "subscriptions", "traffic"]
