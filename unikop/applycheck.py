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
   of the config taken back, so it can be opened again), "restarts" (0.7.1: how many times systemd had restarted
   the core), "crashed_at" (the last time that number grew), "late" (failed after it had passed: see maint)}
"""
import json
import os
import socket
import ssl
import threading
import time
import urllib.request

from . import core, i18n
from .core import UnikopError, write_atomic
from .i18n import tr

GRACE = 90          # seconds from a failed check to the rollback
SETTLE = 4          # the core's first seconds: its DNS and health checks start
TRIES = 3           # a failed check is tried again before it counts
TRY_GAP = 5
STEADY = 30         # 0.7.1: a core that crashed counts as working again after this long without another crash
LATE = 5 * 60       # 0.7.1: the timer looks for a crash loop this long after an apply that passed the check
SHOWN_FOR = 15 * 60  # the panel shows a result this long after the apply
CHECKS = ("core", "dns")
CRASHED = ("activating", "failed")  # the core's unit states between and after crashes
# 0.8.5: by address, the router's resolver may be what is wrong; of three owners, a provider blocks one or two
WELL_KNOWN = (("1.1.1.1", "one.one.one.one"), ("8.8.8.8", "dns.google"), ("77.88.8.8", "common.dot.dns.yandex.net"))
# for core.health_tick: the servers asked by addresses without a name. Three, a hoster may block one
KNOWN_URLS = ("https://1.1.1.1/", "https://8.8.8.8/", "https://9.9.9.9/")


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


def _known_answers(address, name, timeout=4):
    """By its certificate: a provider's stub («пополните счёт») that takes any connection is no internet."""
    try:
        with socket.create_connection((address, 443), timeout) as s, \
                ssl.create_default_context().wrap_socket(s, server_hostname=name):
            return True
    except (OSError, ValueError):
        return False


def online():
    """0.8.5: whether the router itself has internet, not through the core: "test": the test URL opens, "known": only the
    others do, "": nothing. Not by the test URL alone: where a provider blocks that one, no server and no DNS would ever
    count as failed."""
    url = core.health_url()
    if url.startswith("http://"):
        url = core.HEALTH_URL  # the core's API asks this one instead; and a provider's stub answers any http://
    asks = [lambda: _gateway_ok(url)] + [lambda known=known: _known_answers(*known) for known in WELL_KNOWN]
    got = list(core._parallel(lambda ask: ask(), asks).values())
    return "test" if got[0] else "known" if any(got) else ""


def _core_ok(url):
    return core._probe("direct", timeout_ms=4000, url=url)


def _dns_ok(name="www.gstatic.com"):
    from .debug import dns_query
    port = core.run_dns_port()
    try:
        return bool(dns_query(core.core_host(), name, port=port, timeout=3))
    except Exception:  # a short or odd answer is a failed check, never a failed apply
        return False


def _core_state():
    """0.7.1: the core's unit state, once it says something: «deactivating» (ExecStopPost hands the DNS back,
    a second or so) looks the same in the middle of a crash loop and of a stop by the owner."""
    for _ in range(10):
        state = core.service_state()
        if state != "deactivating":
            break
        time.sleep(0.5)
    return state


def probe():
    """{"gateway", "core", "dns"}: True/False, None where it does not apply (core stopped, DNS via UniFi)."""
    url = core.health_url()
    state = _core_state()
    jobs = {"gateway": lambda: _gateway_ok(url)}
    if state in CRASHED and not os.path.exists(core.stopped_path()):
        jobs["core"] = lambda: False  # 0.7.1: between two starts of a crash loop: down, not «does not apply»
    if state == "active":
        jobs["core"] = lambda: _core_ok(url)
        if core.run_dns_port() and not core.dns_suspended():
            jobs["dns"] = _dns_ok
    got = core._parallel(lambda k: jobs[k](), list(jobs))
    return {k: got.get(k) for k in ("gateway",) + CHECKS}


def baseline():
    """What works before an apply: probe(), but (0.7.1)
    - DNS the timer has already taken the devices off did not work before: the new config is not blamed for it;
    - while the last apply is still being checked, or has failed, and has not started working since, what
      worked before that one counts, and its "snapshot" is what to go back to: a second «Применить» on top
      of a broken config must neither call it off nor go back to the broken config."""
    now = probe()
    if core.run_dns_port() and core.dns_suspended():
        now["dns"] = False
    st = read_state() or {}
    if (st.get("state") in ("checking", "failed") or _looping(st)) and st.get("snapshot") and st.get("before") \
            and st.get("revision") == core.applied_revision() \
            and (verdict(st["before"], now) != [] or _restarts_since(st) or time.time() - st.get("crashed_at", 0) < STEADY):
        return dict(st["before"], snapshot=st["snapshot"])
    return now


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

def _restarts_since(st):
    """The number of systemd's own restarts of the core, if it has grown since the state was written; else None."""
    n = core.service_restarts()
    return n if n is not None and st.get("restarts") is not None and n > st["restarts"] else None


def _meant_to_run():
    """The core runs, or crashes and is brought back: not stopped by the owner."""
    return _core_state() in ("active",) + CRASHED and not os.path.exists(core.stopped_path())


def _looping(st, now=None):
    """0.7.1: a core that lives a little longer than the check looks and then dies, again and again: the count
    of systemd's own restarts when it has grown by two within LATE of an apply that passed; else None. A stop or
    a restart by the owner is not counted there."""
    now = now or time.time()
    if st.get("state") != "ok" or st.get("unchecked") or not 0 <= now - st.get("at", 0) < LATE \
            or (st.get("before") or {}).get("core") is False or st.get("revision") != core.applied_revision():
        return None
    n = _restarts_since(st)
    return n if n and n - st["restarts"] >= 2 and _meant_to_run() else None


def begin(before, res):
    """After «Применить» (the panel's or the chat's) with the answer of save_and_apply: starts the check when
    there is something to go back to; None otherwise. 0.7.1: also when the core has crashed since the apply
    looked at it, or such a config was never checked and never went back."""
    before, restarts, lifted = dict(before), res.pop("restarts", None), res.pop("dns_lifted", False)
    if not res.get("snapshot") or not _meant_to_run():
        return None
    if restarts is not None:
        before["restarts"] = restarts
    if lifted and before.get("dns") is False:
        # 0.7.1: the devices were off a silent DNS and had names; this apply has put them back on the core's
        before["dns"] = None
    return start(before, res["snapshot"], core.applied_revision())


def start(before, snapshot, revision, background=True):
    """Called after a panel apply that has a config to go back to; revision: applied_revision() of it.
    before: of baseline(), whose own "snapshot" (the last config known to work) wins over `snapshot`; "restarts":
    systemd's count at the start of the applied config, when begin() knows it."""
    before = dict(before)
    restarts = before.pop("restarts") if "restarts" in before else core.service_restarts()
    known = before.pop("snapshot", None)
    st = {"state": "checking", "id": os.urandom(6).hex(), "at": int(time.time()), "snapshot": known or snapshot,
          "revision": revision, "before": before, "restarts": restarts}
    if known and _runs(known):
        return _write(dict(st, state="kept"))  # the owner went back to it by hand: nothing else to go back to
    st = _write(st)
    if background:
        threading.Thread(target=watch, args=(st["id"],), daemon=True, name="applycheck").start()
    return st


def _runs(sid):
    try:
        return core._comparable(core.snapshot(str(sid))) == core._comparable(core.applied_config() or {})
    except (UnikopError, OSError):
        return False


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
    crashed = _restarts_since(st)
    if failed == [] and crashed:  # 0.7.1: a crash loop caught while it was up
        failed = ["core"]
    if crashed:
        st = dict(st, restarts=crashed, crashed_at=int(time.time()))
    with core.locked():
        if not _current(st["id"]):
            return None
        if failed:
            return _write(dict(st, state="failed", after=after, failed=failed, deadline=int(time.time()) + GRACE))
        # Never reached the internet itself: a WAN down is no config's doing, nothing to act on.
        return _write(dict(st, state="ok", after=after, unchecked=failed is None or None))


def _saved_config():
    """config.json; what runs while it cannot be read (0.7.1): a typo made meanwhile must not stop the way
    back. save_and_apply keeps a copy of the unreadable file."""
    try:
        return core.load_config()
    except UnikopError:
        return core.applied_config() or {}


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
        # 0.7.1: a crash loop is «activating» between two starts and «failed» once systemd gives up: the very
        # thing to go back from, not a stop by the owner
        if reason == "auto" and not _meant_to_run():
            return _write(dict(cur, state="kept", stopped=True))  # stopped by the owner: not restarted for them
        try:
            # Edits saved meanwhile and not applied (config.json ≠ what runs) are kept as a snapshot too:
            # «Открыть правки снова» opens them, not only the config taken back.
            saved, edits = _saved_config(), None
            if core._comparable(saved) != core._comparable(core.applied_config() or {}):
                edits = core.save_snapshot(saved, draft=True)
            res = core.save_and_apply(core.with_immediate(core.snapshot(str(cur["snapshot"])), saved), log=lambda *_: None)
        except (UnikopError, OSError) as exc:
            # 0.8.5: kept in Russian, shown in the language of whoever looks (shown); 300 letters cut the reason off
            return _write(dict(cur, state="rollback_failed", error=i18n.to_russian(str(exc))[:600]))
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
        after = probe_fn()
        if "dns" in (st.get("failed") or []) and core.run_dns_port() and core.dns_suspended():
            # 0.8.5: the timer has taken the devices off this very DNS by now: that is no recovery, and the
            # config with the dead DNS server stayed. Nor is it a failure: the timer waits for two good answers,
            # and a config whose DNS answered again was taken back meanwhile
            after = dict(after, dns=_dns_ok())
        failed = verdict(st.get("before") or {}, after)
        if failed != []:
            return None  # still broken, or cannot tell (one slow answer from the WAN): the wait goes on
        crashed = _restarts_since(st)
        with core.locked():
            if not (_current(st["id"]) or {}).get("state") == "failed":
                return None
            if crashed:
                _write(dict(st, restarts=crashed, crashed_at=int(now)))
                return None
            if now - st.get("crashed_at", 0) < STEADY:
                return None  # up for a moment between two crashes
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
    """The timer's part: the panel's process may have restarted during the wait (an update, a crash).
    0.7.1: and a later look at the core, for LATE after the apply: a crash loop slower than the check fails
    it after all. Nobody but the timer follows such a one: it goes back only if the core still crashes at the end
    of the wait, not when the last crash seen is STEADY ago."""
    st = read_state()
    if not st:
        return None
    now = now or time.time()
    crashed = _looping(st, now)
    late = st.get("late") and st.get("state") == "failed"
    again = late and _restarts_since(st)
    if again and now < st.get("deadline", 0):
        with core.locked():
            if (_current(st.get("id")) or {}).get("state") == "failed":
                _write(dict(st, restarts=again, crashed_at=int(now)))
        return None
    steady = late and now >= st.get("deadline", 0) and not again and now - st.get("crashed_at", 0) >= STEADY \
        and _core_state() not in CRASHED
    if crashed or steady:
        with core.locked():
            if (_current(st.get("id")) or {}).get("state") == st["state"]:
                _write(dict(st, state="ok", recovered=True) if steady else
                       dict(st, state="failed", late=True, recovered=None, failed=["core"], restarts=crashed,
                            crashed_at=int(now), deadline=int(now) + GRACE))
        return None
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
    before = baseline()
    with core.locked():
        if core.applied_revision() != revision:
            raise Changed(tr("конфигурацию за это время изменили — посмотрите ещё раз"))
        cfg = core.snapshot(str(sid))
        saved = _saved_config()
        if core._comparable(saved) != core._comparable(core.applied_config() or {}):
            core.save_snapshot(saved, draft=True)  # edits saved and not applied stay to be opened again
        res = core.save_and_apply(core.with_immediate(cfg, saved), log=lambda *_: None)
        begin(before, res)
        return res


def shown(now=None):
    """The state for the panel, while it is recent."""
    st = read_state()
    now = now or time.time()
    if not st or now - st.get("at", 0) > SHOWN_FOR:
        return None
    out = {k: st.get(k) for k in ("state", "id", "at", "failed", "deadline", "bad", "back_at", "error", "by", "recovered")
            if st.get(k) is not None}
    if out.get("error"):
        out["error"] = i18n.translate_line(str(out["error"]))
    if st.get("deadline"):
        out["left"] = max(0, int(st["deadline"] - now))  # the browser's clock may be off: it counts from this
    return out
