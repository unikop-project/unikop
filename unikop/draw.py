"""0.6.0: pictures without a library: the router's Python has neither Pillow nor a font to use.

A canvas in points (400 wide for a card), scaled to pixels; filled shapes, lines and text with smooth
edges; PNG out. Everything is a polygon: a shape is cut into quarter-pixel rows, each row's exact
horizontal cover is summed, and the runs of equal cover are blended as slices, so a card takes well
under a second in plain Python.
"""
import json
import math
import os
import struct
import threading
import zlib

SUB = 4  # rows per pixel row
_font, _font_lock = {}, threading.Lock()


def _glyphs(weight):
    with _font_lock:
        if not _font:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", "inter.dat"), "rb") as f:
                _font.update(json.loads(zlib.decompress(f.read()).decode("utf-8")))
    return _font["600" if weight >= 600 else "400"]


def rgb(v):
    return tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) if isinstance(v, str) else tuple(v)


def known(text):
    """The text without what the font cannot show (emoji in a device's name), spaces collapsed."""
    g = _glyphs(400)
    return " ".join("".join(c if c in g else " " if c.isspace() else "" for c in str(text)).split())


def width(text, size, weight=400):
    g = _glyphs(weight)
    return sum(g[c][0] for c in text if c in g) * size / 1000.0


def fit(text, size, room, weight=400):
    """The text cut with «…» to the room it has."""
    text = known(text)
    if width(text, size, weight) <= room:
        return text
    while text and width(text + "…", size, weight) > room:
        text = text[:-1]
    return text.rstrip() + "…"


def _flatten(flat, k):
    """One glyph contour ([x, y, on, ...], quadratic) as points, k pixels per thousandth."""
    pts = [(flat[i] * k, flat[i + 1] * k, flat[i + 2]) for i in range(0, len(flat), 3)]
    full = []
    for i, p in enumerate(pts):  # two control points in a row: the point between them is on the curve
        q = pts[i - 1]
        if not p[2] and not q[2]:
            full.append(((p[0] + q[0]) / 2, (p[1] + q[1]) / 2, 1))
        full.append(p)
    start = next((i for i, p in enumerate(full) if p[2]), 0)
    full = full[start:] + full[:start]
    out, n, i = [], len(full), 0
    while i < n:
        p = full[i]
        if p[2]:
            out.append((p[0], p[1]))
        else:
            a, b = out[-1], full[(i + 1) % n]
            steps = 2 + int(math.sqrt(abs(a[0] - 2 * p[0] + b[0]) + abs(a[1] - 2 * p[1] + b[1])))
            for j in range(1, steps):
                t = j / steps
                u = 1 - t
                out.append((u * u * a[0] + 2 * u * t * p[0] + t * t * b[0], u * u * a[1] + 2 * u * t * p[1] + t * t * b[1]))
        i += 1
    return out


def cover(contours):
    """[(row, [(x0, x1, cover 0..1), ...]), ...] of the polygons, nonzero winding: what overlaps is one."""
    rows = {}
    for pts in contours:
        for i in range(len(pts)):
            (x0, y0), (x1, y1) = pts[i - 1], pts[i]
            if y0 == y1:
                continue
            d = 1
            if y0 > y1:
                x0, y0, x1, y1, d = x1, y1, x0, y0, -1
            first, last = math.ceil(y0 * SUB - 0.5), math.ceil(y1 * SUB - 0.5)
            if first >= last:
                continue
            slope = (x1 - x0) / (y1 - y0) / SUB
            x = x0 + ((first + 0.5) / SUB - y0) * slope * SUB
            for s in range(first, last):
                rows.setdefault(s, []).append((x, d))
                x += slope
    acc = {}
    for s, xs in rows.items():
        xs.sort()
        a = acc.setdefault(s // SUB, {})
        wind = 0
        for x, d in xs:
            if wind == 0:
                start = x
            wind += d
            if wind == 0 and x > start:
                i, j = math.floor(start), math.floor(x)
                if i == j:
                    a[i] = a.get(i, 0) + (x - start)
                    a[i + 1] = a.get(i + 1, 0) - (x - start)
                else:
                    head, tail = i + 1 - start, x - j
                    a[i] = a.get(i, 0) + head
                    a[i + 1] = a.get(i + 1, 0) + 1 - head
                    a[j] = a.get(j, 0) + tail - 1
                    a[j + 1] = a.get(j + 1, 0) - tail
    out = []
    for y in sorted(acc):
        runs, c, prev = [], 0.0, None
        for x in sorted(acc[y]):
            if prev is not None and c > 0.01:
                runs.append((prev, x, min(1.0, c)))
            c += acc[y][x] / SUB
            prev = x
        if runs:
            out.append((y, runs))
    return out


def circle(cx, cy, r):
    n = max(12, int(4 * math.sqrt(r) + 8))
    return [(cx + r * math.cos(2 * math.pi * i / n), cy + r * math.sin(2 * math.pi * i / n)) for i in range(n)]


class Canvas:
    def __init__(self, w, h, bg, scale=3.2):
        self.scale, self.w, self.h = scale, int(round(w * scale)), int(round(h * scale))
        line = bytes(rgb(bg)) * self.w
        self.rows = [bytearray(line) for _ in range(self.h)]
        self.letters = {}

    def _paint(self, covered, color, alpha=1.0, dx=0, dy=0):
        """alpha: a number, or f(y of the pixel row) for a fade."""
        r, g, b = color = rgb(color)
        solid = bytes(color)
        fade = alpha if callable(alpha) else None
        tables = {}
        for y, runs in covered:
            y += dy
            if not 0 <= y < self.h:
                continue
            row, k = self.rows[y], fade(y) if fade else alpha
            for x0, x1, c in runs:
                x0, x1 = max(0, x0 + dx), min(self.w, x1 + dx)
                if x0 >= x1:
                    continue
                a = c * k
                if a >= 0.995:
                    row[3 * x0:3 * x1] = solid * (x1 - x0)
                elif x1 - x0 < 24:
                    for p in range(3 * x0, 3 * x1, 3):
                        row[p] += round((r - row[p]) * a)
                        row[p + 1] += round((g - row[p + 1]) * a)
                        row[p + 2] += round((b - row[p + 2]) * a)
                else:  # a long run: one table per channel instead of a sum per pixel
                    q = round(a * 255)
                    t = tables.get(q)
                    if t is None:
                        t = tables[q] = [bytes(v + round((ch - v) * a) for v in range(256)) for ch in color]
                    for ch in range(3):
                        part = slice(3 * x0 + ch, 3 * x1, 3)
                        row[part] = row[part].translate(t[ch])

    def poly(self, points, color, alpha=1.0):
        s = self.scale
        self._paint(cover([[(x * s, y * s) for x, y in points]]), color, alpha)

    def rect(self, x, y, w, h, color, alpha=1.0):
        self.poly([(x, y), (x + w, y), (x + w, y + h), (x, y + h)], color, alpha)

    def rrect(self, x, y, w, h, r, color, alpha=1.0):
        """r: one radius, or (top left, top right, bottom right, bottom left)."""
        if w <= 0 or h <= 0:
            return
        rs = [min(v, w / 2, h / 2) for v in (r if isinstance(r, (tuple, list)) else (r,) * 4)]
        pts = []
        for (cx, cy, a), v in zip(((x, y, 180), (x + w, y, 270), (x + w, y + h, 0), (x, y + h, 90)), rs):
            if v <= 0:
                pts.append((cx, cy))
                continue
            ox = cx + (v if a in (180, 90) else -v)
            oy = cy + (v if a in (180, 270) else -v)
            n = 4 + int(v * self.scale / 4)
            pts += [(ox + v * math.cos(math.radians(a + 90 * i / n)), oy + v * math.sin(math.radians(a + 90 * i / n))) for i in range(n + 1)]
        self.poly(pts, color, alpha)

    def dot(self, x, y, r, color, ring=None):
        s = self.scale
        if ring:
            self._paint(cover([circle(x * s, y * s, (r + 2) * s)]), ring)
        self._paint(cover([circle(x * s, y * s, r * s)]), color)

    def line(self, points, color, w=2.0, alpha=1.0):
        """A line with round joins and ends."""
        s, r = self.scale, w * self.scale / 2
        pts = [(x * s, y * s) for x, y in points]
        shape = [circle(pts[0][0], pts[0][1], r)]
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            d = math.hypot(x1 - x0, y1 - y0)
            if d < 0.01:
                continue
            nx, ny = (y1 - y0) / d * r, -(x1 - x0) / d * r
            shape += [[(x0 + nx, y0 + ny), (x1 + nx, y1 + ny), (x1 - nx, y1 - ny), (x0 - nx, y0 - ny)], circle(x1, y1, r)]
        self._paint(cover(shape), color, alpha)

    def text(self, x, y, text, size, color, weight=400, align="left"):
        """y: the baseline. Returns the width taken."""
        g, w = _glyphs(weight), width(text, size, weight)
        px = (x - (w if align == "right" else w / 2 if align == "center" else 0)) * self.scale
        k, dy = size * self.scale / 1000.0, int(round(y * self.scale))
        for ch in text:
            if ch not in g:
                continue
            adv, contours = g[ch]
            quarter = int(px * 4)
            key = (ch, weight >= 600, k, quarter % 4)
            if key not in self.letters:
                off = (quarter % 4) / 4.0
                self.letters[key] = cover([[(a + off, b) for a, b in _flatten(c, k)] for c in contours])
            self._paint(self.letters[key], color, 1.0, quarter // 4, dy)
            px += adv * k
        return w

    def png(self):
        def chunk(kind, data):
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
        raw = b"".join(b"\0" + bytes(r) for r in self.rows)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0)) + \
            chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
