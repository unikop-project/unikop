"""The service logs for the panel's Logs page: journald entries of the unikop units.

The core (sing-box) writes its log to stdout, so every one of its lines reaches journald with the
same priority; its own level ("+0300 2026-12-04 10:00:00 ERROR [...] ...") is read out of the text.

"Clear" does not touch journald: the system journal is UniFi's too, and vacuuming it would take
UniFi's logs along. It stores the moment instead, and entries up to it are left out from then on.
"""
import json
import os
import re
import time

from . import core
from .history import PEER_WINDOW, History
from .i18n import tr, translate_line

# panel id -> systemd unit
SOURCES = {
    "core": core.SERVICE + ".service",
    "awg": core.SERVICE + "-awg.service",
    "maint": core.SERVICE + "-maint.service",
    "api": core.SERVICE + "-api.service",
}
LEVELS = ("error", "warning", "info", "debug")
MAX_LINES = 2000
SCAN_LINES = 5000  # read this many and filter by level: the core's errors arrive as plain stdout lines

RE_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# sing-box: "+0300 2026-12-04 10:00:00 ERROR [3141592 1.2s] inbound/...", with or without the timestamp
RE_SB = re.compile(r"^(?:[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? )?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|PANIC)\b\s*")
SB_LEVEL = {"TRACE": "debug", "DEBUG": "debug", "INFO": "info", "WARN": "warning", "WARNING": "warning",
            "ERROR": "error", "FATAL": "error", "PANIC": "error"}
# systemd's own lines about a unit run: starting, started, finished, stopped, CPU used. The maintenance
# timer runs its unit every 30 seconds, so for it they are routine and go to the debug level;
# a failed run still shows (systemd logs it at warning or worse, and the unit's own output stays).
SYSTEMD_ROUTINE_IDS = {
    "7d4958e842da4a758f6c1cdc7b36dcc5",  # Starting
    "39f53479d3a045ac8e11786248231fbf",  # Started / Finished
    "7ad2d189f7e94e70a38c781354912448",  # Deactivated successfully
    "de5b426a63be47a7b6ac3eaac82e2f6f",  # Stopping
    "9d1aaa27d60140bd96365438aad20286",  # Stopped
    "ae8f7b866b0347b9af31fe1c80b127c0",  # Consumed ... CPU time
}
RE_SYSTEMD_ROUTINE = re.compile(r"^(Starting|Started|Finished|Stopping|Stopped) |: (Deactivated successfully|Succeeded|Consumed .* CPU time)")
RE_PY_ERROR = re.compile(r"^(Traceback \(most recent call last\)|\w+(Error|Exception)\b)|\bошибка\b|\berror:", re.I)


def cleared_path():
    return os.path.join(core.P.run, "logs.cleared")


def cleared_at():
    try:
        with open(cleared_path()) as f:
            return float(f.read().strip())
    except (OSError, ValueError):
        return None


def clear(now=None):
    """Hide everything logged so far from the Logs page. Returns that moment."""
    ts = round(now if now is not None else time.time(), 6)
    os.makedirs(core.P.run, mode=0o700, exist_ok=True)
    core.write_atomic(cleared_path(), "%f\n" % ts, 0o600)
    return ts


def _priority_level(prio):
    if prio <= 3:
        return "error"
    if prio == 4:
        return "warning"
    return "info" if prio <= 6 else "debug"


def parse_entry(raw):
    """One `journalctl -o json` object -> {"ts", "source", "level", "text"}, or None."""
    msg = raw.get("MESSAGE")
    if isinstance(msg, list):  # journald sends non-UTF-8 messages as a byte array
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    if not isinstance(msg, str):
        return None
    text = RE_ANSI.sub("", msg).rstrip()
    if not text.strip():
        return None
    unit = raw.get("_SYSTEMD_UNIT") or ""
    by_systemd = unit not in SOURCES.values()
    if by_systemd:
        unit = raw.get("UNIT") or raw.get("USER_UNIT") or unit  # systemd's own "Started ..." lines
    source = next((k for k, u in SOURCES.items() if u == unit), None)
    if source is None:
        return None
    try:
        prio = int(raw.get("PRIORITY", 6))
    except (TypeError, ValueError):
        prio = 6
    level = _priority_level(prio)
    m = RE_SB.match(text) if source in ("core", "awg") else None
    if m:
        level, text = SB_LEVEL[m.group(1)], text[m.end():]
    elif level == "info" and source in ("maint", "api") and RE_PY_ERROR.search(text):
        level = "error"
    if by_systemd and source == "maint" and level == "info" and (
            raw.get("MESSAGE_ID") in SYSTEMD_ROUTINE_IDS or RE_SYSTEMD_ROUTINE.search(text)):
        level = "debug"
    try:
        ts = int(raw.get("__REALTIME_TIMESTAMP")) / 1e6
    except (TypeError, ValueError):
        return None
    return {"ts": round(ts, 3), "source": source, "level": level, "text": text[:2000]}


def _scan(args, since):
    """(journalctl's answer, lines in it, the entries after since, oldest first)"""
    p = core.run(*args, check=False, timeout=15)
    got, entries = p.stdout.splitlines(), []
    for line in got:
        try:
            e = parse_entry(json.loads(line))
        except ValueError:
            continue
        if e and not (since and e["ts"] <= since):
            entries.append(e)
    if entries and entries[0]["ts"] > entries[-1]["ts"]:
        entries.reverse()
    return p, len(got), entries


def read(sources=None, level="info", lines=300, find="", needed=()):
    """The last `lines` entries at `level` or worse from the given sources, oldest first.

    0.8.1: "peers" {"lines", "since", "more"}: how many lines of a torrent's silent addresses were left out, and since
    when; "more": those were counted only in the last part of that time. At 50 a second they were all there was to read:
    a server that failed two minutes ago was in no list. Never left out: at the level «Всё и отладка», with the address
    `find`, of the addresses `needed` (those the journal of «Трафик» has kept)."""
    sources = [s for s in (sources or SOURCES) if s in SOURCES] or list(SOURCES)
    if level not in LEVELS:
        raise core.UnikopError(tr("уровень: один из %s") % ", ".join(LEVELS))
    lines = max(1, min(MAX_LINES, int(lines)))
    since = cleared_at()
    out = {"entries": [], "cleared_at": since, "sources": sources, "level": level, "peers": None}
    args = ["journalctl", "--no-pager", "-o", "json", "-n", str(SCAN_LINES)]
    for s in sources:
        args += ["-u", SOURCES[s]]
    try:
        # 0.8.1: --reverse: of the lines since a moment journalctl of Debian 11 gives the first ones, not the last
        p, got, entries = _scan(args + (["--reverse", "--since", "@%d" % int(since)] if since else []), since)
    except Exception as exc:  # no journalctl here, or it hung
        out["error"] = tr("journalctl недоступен: %s") % exc
        return out
    if p.returncode != 0 and not p.stdout.strip():
        out["error"] = tr("journalctl завершился с ошибкой %s") % p.returncode
        return out
    worst = LEVELS.index(level)

    def shown(some):
        return [e for e in some if LEVELS.index(e["level"]) <= worst]
    said = [e for e in entries if e["source"] == "core"] if level != "debug" else []
    peers = {id(said[n]) for n in History.peer_lines([(e["ts"], e["text"]) for e in said], needed) if not (find and find in said[n]["text"])}
    left, back = [e["ts"] for e in said if id(e) in peers], None
    first, last = (entries[0]["ts"], entries[-1]["ts"]) if entries else (0, 0)
    below = sum(e["source"] in ("core", "awg") and LEVELS.index(e["level"]) > worst for e in entries)
    entries = shown(e for e in entries if id(e) not in peers)
    start = max(since or 0, last - PEER_WINDOW)
    if got >= SCAN_LINES and left and len(left) + below > got // 2 and len(entries) < lines and start < first:
        # 0.8.1: they filled the scan, with what the core says of them below that level: once more past them, to where the
        # journal of «Трафик» looks back. No alternatives beside the «^»: tried at every letter of a line, 280 addresses
        # took journalctl more than its 15 seconds
        pattern = r"^(?![+-]\d{4} [\d-]+ [\d:.]+ (?:\x1b\[[\d;]*m)*(?:%s)\b)(?!%s.*%s%s)" % (
            "|".join(k for k, v in SB_LEVEL.items() if LEVELS.index(v) > worst), "(?!.*%s)" % re.escape(find) if find else "",
            "(?!connection to (?:%s) )" % "|".join(map(re.escape, needed)) if needed else "", History.PEER_LINE)
        try:
            p, got, older = _scan(args + ["--reverse", "--since", "@%d" % start, "--until", "@%d" % (first + 1), "--case-sensitive=yes", "--grep", pattern], start)
            # 0.8.1: 1 without a word (core.run has both outputs in one): nothing found. A damaged file is named and passed by
            if p.returncode == 0 or not re.sub(r".*\bfile\b.*", "", p.stdout).strip():
                back = older[0]["ts"] if older and got >= SCAN_LINES else start
                entries = shown(e for e in older if e["ts"] < first) + entries
        except Exception:  # slow. As with a journalctl that has no --grep: what the first scan holds
            pass
    if left:
        out["peers"] = {"lines": len(left), "since": back or left[0], "more": back is not None}
    out["entries"] = entries[-lines:]
    # unikop's own lines are written in the language of the moment they were written: shown in the panel's.
    for e in out["entries"]:
        if e["source"] in ("maint", "api"):
            e["text"] = translate_line(e["text"])
    out["truncated"] = len(entries) > lines
    return out
