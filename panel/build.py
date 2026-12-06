#!/usr/bin/env python3
"""Build unikop/panel/index.html from the panel sources in this folder.

    python3 panel/build.py           write unikop/panel/index.html
    python3 panel/build.py --check   exit 1 if index.html is stale or an English string is missing

The page is one file with no dependencies: head.html (styles, markup, the English dictionary slot,
a JSON block the browser leaves alone until the panel is in English),
then the scripts N-*.js in name order. Russian is the source language. Every Russian string in the
scripts needs an English one in en.json; --check (and tests/test_panel_build.py) fail without it,
and strings no script uses any more are dropped from the page.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "unikop", "panel", "index.html")
SLOT = "/*EN-BEGIN*/{}/*EN-END*/"  # replaced whole: the slot holds plain JSON
CYR = re.compile("[А-Яа-яЁё]")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def scripts():
    return sorted(glob.glob(os.path.join(HERE, "[0-9]-*.js")))


def needed(script):
    """The Russian strings of the scripts: string literals with Cyrillic or «», comments left out."""
    body = re.sub(r"(?m)^\s*//.*$", "", script)
    strings = {json.loads('"%s"' % s) for s in re.findall(r'"((?:[^"\\\n]|\\.)*)"', body)}
    return sorted(s for s in strings if (CYR.search(s) or "«" in s or "»" in s) and s != "Русский")


def build():
    """(html, missing English strings, unused English strings)"""
    head = read(os.path.join(HERE, "head.html"))
    if head.count(SLOT) != 1:
        raise SystemExit("head.html: expected one " + SLOT)
    script = "".join(read(p) for p in scripts())
    en = json.loads(read(os.path.join(HERE, "en.json")))
    need = needed(script)
    missing = [k for k in need if k not in en]
    unused = sorted(set(en) - set(need))
    cat = json.dumps({k: en[k] for k in need if k in en}, ensure_ascii=False, indent=0)
    # one entry per line; "<\/" so no text can close the <script type="application/json"> it sits in
    cat = ("{\n" + cat[2:]).replace("</", "<\\/")
    return head.replace(SLOT, cat) + strip_comments(script), missing, unused


def strip_comments(script):
    """Whole-line // comments stay in panel/ for the reader and are left out of the page: ~45 KB, ~20 KB
    gzipped. The panel has no multi-line template strings, so a line that starts with // is a comment."""
    return "".join(line for line in script.splitlines(True) if not line.lstrip().startswith("//"))


def main(argv):
    html, missing, unused = build()
    for k in missing:
        print("no English for: " + json.dumps(k, ensure_ascii=False), file=sys.stderr)
    if unused:
        print("%d string(s) in en.json no script uses (left out of the page)" % len(unused), file=sys.stderr)
    if "--check" in argv:
        stale = not os.path.exists(OUT) or read(OUT) != html
        if stale:
            print("unikop/panel/index.html is not built from panel/: run python3 panel/build.py", file=sys.stderr)
        return 1 if stale or missing else 0
    if missing:
        return 1
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(html)
    print("unikop/panel/index.html: %d bytes" % len(html.encode()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
