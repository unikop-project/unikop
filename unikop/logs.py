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
from .i18n import tr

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
    if unit not in SOURCES.values():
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
    try:
        ts = int(raw.get("__REALTIME_TIMESTAMP")) / 1e6
    except (TypeError, ValueError):
        return None
    return {"ts": round(ts, 3), "source": source, "level": level, "text": text[:2000]}


def read(sources=None, level="info", lines=300):
    """The last `lines` entries at `level` or worse from the given sources, oldest first."""
    sources = [s for s in (sources or SOURCES) if s in SOURCES] or list(SOURCES)
    if level not in LEVELS:
        raise core.UnikopError(tr("уровень: один из %s") % ", ".join(LEVELS))
    lines = max(1, min(MAX_LINES, int(lines)))
    since = cleared_at()
    out = {"entries": [], "cleared_at": since, "sources": sources, "level": level}
    args = ["journalctl", "--no-pager", "-o", "json", "-n", str(SCAN_LINES)]
    for s in sources:
        args += ["-u", SOURCES[s]]
    if since:
        args += ["--since", "@%d" % int(since)]
    try:
        p = core.run(*args, check=False, timeout=15)
    except Exception as exc:  # no journalctl here, or it hung
        out["error"] = tr("journalctl недоступен: %s") % exc
        return out
    if p.returncode != 0 and not p.stdout.strip():
        out["error"] = tr("journalctl завершился с ошибкой %s") % p.returncode
        return out
    worst = LEVELS.index(level)
    entries = []
    for line in p.stdout.splitlines():
        try:
            e = parse_entry(json.loads(line))
        except ValueError:
            continue
        if e is None or LEVELS.index(e["level"]) > worst or (since and e["ts"] <= since):
            continue
        entries.append(e)
    out["entries"] = entries[-lines:]
    out["truncated"] = len(entries) > lines
    return out
