#!/usr/bin/env python3
"""Rebuild unikop/fonts/inter.dat: the letters of the Telegram pictures (unikop/draw.py), as outlines.

    npm pack @fontsource/inter && tar xzf fontsource-inter-*.tgz
    pip install fonttools brotli
    python3 tools/build-font.py package/files

Only a developer needs it: the router reads the ready file and has neither of these. Inter is under the
SIL Open Font License (unikop/fonts/OFL.txt goes with it).
"""
import json
import os
import sys
import zlib

from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.ttLib import TTFont

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "unikop", "fonts", "inter.dat")
CHARS = [chr(c) for r in ((0x20, 0x7f), (0xa1, 0x180), (0x400, 0x460), (0x490, 0x4f0)) for c in range(*r)] + list("–—‘’‚“”„•…‹›€№™−≈≤≥×→←↑↓")
WEIGHTS = ("400", "600")
UPM = 1000


def outline(gs, name, k):
    """[[x, y, on-curve], ...] per contour, in thousandths of the size, y down."""
    pen = DecomposingRecordingPen(gs)
    gs[name].draw(pen)
    out, cur = [], None
    pt = lambda p, on: [round(p[0] * k), round(-p[1] * k), on]
    for op, args in pen.value:
        if op == "moveTo":
            cur = [pt(args[0], 1)]
        elif op == "lineTo":
            cur.append(pt(args[0], 1))
        elif op == "qCurveTo":
            if args[-1] is None:
                cur = [pt(p, 0) for p in args[:-1]]
            else:
                cur += [pt(p, 0) for p in args[:-1]] + [pt(args[-1], 1)]
        elif op == "curveTo":
            raise SystemExit("cubic outlines: not expected in this font")
        elif op in ("closePath", "endPath") and cur:
            if len(cur) > 1 and cur[0] == cur[-1]:
                cur.pop()
            out.append(sum(cur, []))
            cur = None
    return out


def main(folder):
    data = {}
    for w in WEIGHTS:
        glyphs = data[w] = {}
        for subset in ("latin", "cyrillic", "cyrillic-ext", "latin-ext"):
            f = TTFont(os.path.join(folder, "inter-%s-%s-normal.woff2" % (subset, w)))
            cmap, gs, k = f.getBestCmap(), f.getGlyphSet(), UPM / f["head"].unitsPerEm
            for ch in CHARS:
                name = cmap.get(ord(ch))
                if name and ch not in glyphs:
                    glyphs[ch] = [round(f["hmtx"][name][0] * k), outline(gs, name, k)]
        print(w, len(glyphs), "missing:", "".join(c for c in CHARS if c not in glyphs))
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    with open(OUT, "wb") as f:
        f.write(zlib.compress(raw, 9))
    print(OUT, os.path.getsize(OUT), "bytes")


if __name__ == "__main__":
    main(sys.argv[1])
