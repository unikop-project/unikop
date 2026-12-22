"""0.4.7: an «Применить» that took the internet away goes back by itself.

Before an apply from the panel the router notes what works: its own way out (the WAN, not through the
core), the core's way out («direct» inside the core: its routing and DNS for names) and, while devices'
DNS goes to the core, an answer from it. After the apply the same is checked again. Something that
worked before and fails now, while the WAN itself is fine, is the new config's doing: the panel says so,
and unless the owner keeps it, the config that ran before comes back after GRACE seconds — also when
the panel is not open any more (the owner reached it through the tunnel the apply broke).

A dead server is not a reason: the sections fall back by «Если сервер секции не отвечает», and the
panel's server check after «Применить» shows it with a way to switch.

The state is one file, run/applycheck.json:
  {"state": "checking" | "ok" | "failed" | "kept" | "rolled_back" | "rollback_failed",
   "at", "snapshot" (the config to go back to), "revision" (of the apply being checked),
   "broke" (0.7.0: the snapshot of the config taken back, whatever "bad" is), "before", "after" (probe results), "failed" (["core", "dns"]), "deadline", "error", "bad" (snapshot
   of the config taken back, so it can be opened again)}
"""
import json
import os
import threading
import time
import urllib.request

from . import core
from .core import UnikopError, write_atomic
from .i18n import tr

GRACE = 90          # seconds from a failed check to the rollback
SETTLE = 4          # the core's first seconds: its DNS and health checks start
TRIES = 3           # a failed check is tried again before it counts
TRY_GAP = 5
SHOWN_FOR = 15 * 60  # the panel shows a result this long after the apply
CHECKS = ("core", "dns")


def state_path():
    return os.path.join(core.P.run, "applycheck.json")


def read_state():
    try:
        with open(state_path(), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else None
    except (OSError, ValueError):
        return None


def _write(st):
    os.makedirs(core.P.run, mode=0o700, exist_ok=True)
    write_atomic(state_path(), json.dumps(st, ensure_ascii=False))
    return st


# ---------------------------------------------------------------- probes

def _gateway_ok(url, timeout=4):
    """The router's own way out, not through the core: a dead WAN is nobody's apply."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(url, method="GET"), timeout=timeout) as resp:
            return resp.status < 500
    except Exception:  # any failure is «no way out» here
        return False


def _core_ok(url):
    return core._probe("direct", timeout_ms=4000, url=url)


def _dns_ok(name="www.gstatic.com"):
    from .debug import dns_query
    port = core.run_dns_port()
    try:
        return bool(dns_query(core.core_host(), name, port=port, timeout=3))
    except Exception:  # a short or odd answer is a failed check, never a failed apply
        return False


def probe():
    """{"gateway", "core", "dns"}: True/False, None where it does not apply (core stopped, DNS via UniFi)."""
    url = core.health_url()
    active = core.service_state() == "active"
    jobs = {"gateway": lambda: _gateway_ok(url)}
    if active:
        jobs["core"] = lambda: _core_ok(url)
        if core.run_dns_port() and not core.dns_suspended():
            jobs["dns"] = _dns_ok
    got = core._parallel(lambda k: jobs[k](), list(jobs))
    return {k: got.get(k) for k in ("gateway",) + CHECKS}


def verdict(before, after):
    """What the apply broke: the checks that fail now and did not before. A check that was not made
    before counts as working then if the router reached the internet itself (a newly enabled DNS).
    None: cannot tell — the router's own way out failed (the WAN, or one slow answer)."""
    if not after.get("gateway"):
        return None
    failed = []
    for k in CHECKS:
        if after.get(k) is False and (before.get(k) is True or (before.get(k) is None and before.get("gateway"))):
            failed.append(k)
    return failed


# ---------------------------------------------------------------- the watch after an apply

def start(before, snapshot, revision, background=True):
    """Called after a panel apply that has a config to go back to; revision: applied_revision() of it."""
    st = _write({"state": "checking", "id": os.urandom(6).hex(), "at": int(time.time()), "snapshot": snapshot,
                 "revision": revision, "before": before})
    if background:
        threading.Thread(target=watch, args=(st["id"],), daemon=True, name="applycheck").start()
    return st


def _current(cid):
    """The state of check `cid`, None once another apply (or nothing) replaced it."""
    st = read_state()
    return st if st and st.get("id") == cid else None


def check(st, probe_fn=probe, sleep=time.sleep):
    """checking → ok / failed (a few tries: a core that just started may still be opening its ports)."""
    after, failed = None, []
    for i in range(TRIES):
        after = probe_fn()
        failed = verdict(st.get("before") or {}, after)
        if failed == []:
            break
        if i < TRIES - 1:
            sleep(TRY_GAP)
    with core.locked():
        if not _current(st["id"]):
            return None
        if failed:
            return _write(dict(st, state="failed", after=after, failed=failed, deadline=int(time.time()) + GRACE))
        # Never reached the internet itself: a WAN down is no config's doing, nothing to act on.
        return _write(dict(st, state="ok", after=after, unchecked=failed is None or None))


def rollback(st, reason="auto"):
    """Back to the config that ran before; the one taken back is kept as a snapshot to open again.
    Everything is decided under the lock applies take: the panel's thread, the timer and «Оставить
    новую» wait for each other, and an apply made meanwhile is seen (applied.json is written at its end)."""
    with core.locked():
        cur = _current(st.get("id"))
        if not cur or cur.get("state") not in ("failed", "checking"):
            return cur or st  # replaced, kept, or the other watcher went back already
        if core.applied_revision() not in (None, cur.get("revision")):
            return _write(dict(cur, state="kept"))  # applied again since: that one is what the owner wants now
        if reason == "auto" and core.service_state() != "active":
            return _write(dict(cur, state="kept", stopped=True))  # stopped by the owner: not restarted for them
        try:
            # Edits saved meanwhile and not applied (config.json ≠ what runs) are kept as a snapshot too:
            # «Открыть правки снова» opens them, not only the config taken back.
            saved, edits = core.load_config(), None
            if core._comparable(saved) != core._comparable(core.applied_config() or {}):
                edits = core.save_snapshot(saved, draft=True)
            res = core.save_and_apply(core.with_immediate(core.snapshot(str(cur["snapshot"])), saved), log=lambda *_: None)
        except (UnikopError, OSError) as exc:
            return _write(dict(cur, state="rollback_failed", error=str(exc)[:300]))
        return _write(dict(cur, state="rolled_back", by=reason, bad=edits or res.get("snapshot"), broke=res.get("snapshot"),
                           back_at=int(time.time())))


def tick(st, now=None, probe_fn=probe):
    """A failed check, while its time runs: working again (a slow start, the WAN came back) ends it; at
    the deadline the config goes back. Returns the new state or None when nothing changed."""
    st = st and _current(st.get("id"))
    if not st or st.get("state") != "failed":
        return None
    now = now or time.time()
    if now < st.get("deadline", 0):
        failed = verdict(st.get("before") or {}, probe_fn())
        if failed != []:
            return None  # still broken, or cannot tell (one slow answer from the WAN): the wait goes on
        with core.locked():
            if not (_current(st["id"]) or {}).get("state") == "failed":
                return None
            return _write(dict(st, state="ok", recovered=True))
    return rollback(st)


def watch(cid, sleep=time.sleep):
    sleep(SETTLE)
    st = _current(cid)
    if not st:
        return
    st = check(st, sleep=sleep)
    while st and st.get("state") == "failed":
        sleep(TRY_GAP)
        st = _current(cid)
        if not st:
            return
        st = tick(st) or st


def maint(now=None):
    """The timer's part: the panel's process may have restarted during the wait (an update, a crash)."""
    st = read_state()
    if not st:
        return None
    now = now or time.time()
    if st.get("state") == "failed" and now >= st.get("deadline", 0) + 2 * TRY_GAP:
        st = rollback(st)
        return tr("после «Применить» пропал интернет — вернул прежнюю конфигурацию") if st["state"] == "rolled_back" else None
    if st.get("state") == "checking" and now - st.get("at", 0) > 5 * 60:
        _write(dict(st, state="ok", unchecked=True))  # the check never finished: nothing to act on
    return None


def keep():
    """«Оставить новую»: the owner has looked and keeps it."""
    with core.locked():  # a rollback under way finishes first, and then it is what is shown
        st = read_state()
        if st and st.get("state") == "failed":
            return _write(dict(st, state="kept"))
        return st


def rollback_now():
    st = read_state()
    if not st or st.get("state") not in ("failed", "checking"):
        raise UnikopError(tr("возвращать нечего: проверки после «Применить» нет"))
    return rollback(st, reason="owner")


class Changed(UnikopError):
    """Something else was applied since the owner was asked."""


def back(sid, revision):
    """0.7.0: the config of a snapshot runs again, asked from the Telegram chat: as «Применить» in the panel
    does it, with the same look at the internet afterwards. revision: what ran when the owner was asked."""
    before = probe()
    with core.locked():
        if core.applied_revision() != revision:
            raise Changed(tr("конфигурацию за это время изменили — посмотрите ещё раз"))
        cfg = core.snapshot(str(sid))
        saved = core.load_config()
        if core._comparable(saved) != core._comparable(core.applied_config() or {}):
            core.save_snapshot(saved, draft=True)  # edits saved and not applied stay to be opened again
        res = core.save_and_apply(core.with_immediate(cfg, saved), log=lambda *_: None)
        if res.get("snapshot") and core.service_state() == "active":
            start(before, res["snapshot"], core.applied_revision())
        return res


def shown(now=None):
    """The state for the panel, while it is recent."""
    st = read_state()
    now = now or time.time()
    if not st or now - st.get("at", 0) > SHOWN_FOR:
        return None
    out = {k: st.get(k) for k in ("state", "id", "at", "failed", "deadline", "bad", "back_at", "error", "by", "recovered")
            if st.get(k) is not None}
    if st.get("deadline"):
        out["left"] = max(0, int(st["deadline"] - now))  # the browser's clock may be off: it counts from this
    return out
