"""0.8.0: sections that do not go the way they are set up: past the VPN, or through servers left out on purpose.

The reasons known when the config is built are kept beside it (run/bypass.json): the timer rebuilds the
config by itself when a provider changes its list, and then nobody reads the warnings of an apply. One more
comes from the health check: a «По приоритету» section on its step «Напрямую». «Обзор», the bot and the
alerts read them here. A server that stopped answering is not here: core.failover_state().

Kinds, the worst first; an alert says the first one of a section, apart for those that take the whole section
away and for those that only change its servers or sites (PARTLY):
    empty    no server at all: straight to the provider
    unloaded its subscription is not downloaded: the same
    order    «По приоритету»: the groups above the step «Напрямую» are empty: straight to the provider
    step     the servers do not answer, the step «Напрямую» is on
    blocked  no server at all and «Блокировать»: nothing goes
    waiting  its subscription is not downloaded and «Блокировать»: the same
    all      nothing matches the choice of servers: all of them take part
    missing  either of the two, but a subscription of the section is not downloaded: they may be there
    group    nothing matches a group of «По приоритету»: the other groups work
    lists    a list is not downloaded: its sites go on to the sections below
"""
import json
import os
import time

from . import core
from .i18n import tr

KINDS = ("empty", "unloaded", "order", "step", "blocked", "waiting", "all", "missing", "group", "lists")
PARTLY = ("all", "missing", "group", "lists")
SETTLED = 120  # an alert waits this long: right after an apply a subscription may still be downloading
LISTS_SETTLED = 600


def path():
    return os.path.join(core.P.run, "bypass.json")


def _read():
    try:
        d = core.read_json(path())
    except (core.UnikopError, OSError):
        return {}
    return d if isinstance(d, dict) else {}


def _items(d):
    return [i for i in d.get("items") or [] if isinstance(i, dict) and i.get("kind") in KINDS
            and isinstance(i.get("section"), str) and isinstance(i.get("since"), (int, float))]


def note(found, now=None, through=None):
    """found: [(section, kind, what)] of the config that runs from now on. What was so before keeps its time.
    through: {section: the tag its traffic goes to}, a shared server's tag may bear another section's name."""
    now = int(now or time.time())
    old = {(i["section"], i["kind"]): i["since"] for i in _items(_read())}
    items = [{"section": s, "kind": k, "what": w, "since": old.get((s, k), now)} for s, k, w in found]
    try:
        core.write_atomic(path(), json.dumps({"run": core._run_mark(), "items": items, "through": through or {}}, ensure_ascii=False))
    except OSError:
        pass  # a full disk: the mark does not fit, and the timer notes it again


def known():
    """Whether the notes are of the config that runs: not while an apply is under way, nor when a version
    without them applied it."""
    d = _read()
    return isinstance(d.get("items"), list) and d.get("run") == core._run_mark()


def ensure():
    """The timer's part: the config was applied by a version before 0.8.0: the same config is built again from
    the lists on the disk, only to read the reasons."""
    cfg = core.applied_config()
    if cfg is None or known():
        return None
    from .debug import present_rule_sets
    from .generator import generate_all
    mark, meta = core._run_mark(), {}
    try:
        generate_all(cfg, core.read_json(core.P.keys, {}), {k: core._cached_links(k) for k, _ in core.section_subscriptions(cfg)},
                     "x", meta=meta, rule_set_files=present_rule_sets(cfg))
    except Exception:  # cannot be built: the next apply says why
        meta["bypass"] = []
    with core.locked():
        if core._run_mark() == mark and not known():
            note(meta["bypass"], through=meta.get("through"))
    return None


def through():
    """{section: target tag} of the sections that go through servers; without one whose first step is «Напрямую»."""
    d = _read().get("through")
    return d if isinstance(d, dict) else {}


def running():
    """{name: section} of the sections through servers that the core has now. By the schedule too, as it was built:
    the clock alone would name a section whose rebuild at the start of its hours has failed."""
    from .model import schedule_on
    try:
        built = core.read_json(core.schedule_path(), None)
    except core.UnikopError:
        built = None
    return {name: s for name, s in _enabled().items()
            if not s.get("schedule") or (schedule_on(s) and (not isinstance(built, list) or name in built))}


def _enabled():
    return {s["name"]: s for s in (core.applied_config() or {}).get("sections") or []
            if s.get("enabled", True) and s.get("action") == "connection"}


def resting():
    """The names of those off by their schedule now: they come back with the same news."""
    return set(_enabled()) - set(running())


def current():
    """[{"section", "kind", "what", "since"}] as of now, the worst first."""
    secs = running()
    out = [i for i in _items(_read()) if i["section"] in secs] if known() else []
    for i in out:
        if i["kind"] == "lists":  # 0.8.5: the lists have names, an own rule set only this word: in the language of now
            i["what"] = ", ".join(tr("набор правил") if x == "набор правил" else x for x in str(i.get("what") or "").split(", "))
    try:
        health = core.read_json(core.health_path(), {}) if os.path.exists(core.health_path()) else {}
    except core.UnikopError:
        health = {}
    for tag, st in (health.items() if isinstance(health, dict) else ()):
        name = tag[3:]
        if tag.startswith("fb:") and isinstance(st, dict) and st.get("direct_since") and name in secs \
                and (secs[name].get("fallback") or {}).get("enabled"):
            out.append({"section": name, "kind": "step", "what": "", "since": st["direct_since"]})
    return sorted(out, key=lambda i: KINDS.index(i["kind"]))


def text(i):
    return {
        "empty": tr("секция «%s» идёт мимо VPN: в ней нет ни одного сервера"),
        "unloaded": tr("секция «%s» идёт мимо VPN: её подписка не загружена"),
        "order": tr("секция «%s» идёт мимо VPN: в группах «По приоритету» выше шага «Напрямую» не осталось серверов — возможно, провайдер их переименовал"),
        "step": tr("секция «%s» идёт мимо VPN: её серверы не отвечают, работает шаг «Напрямую»"),
        "blocked": tr("секция «%s» заблокирована: в ней нет ни одного сервера"),
        "waiting": tr("секция «%s» заблокирована: её подписка не загружена"),
        "all": tr("секция «%s»: под ваш выбор серверов никто не подошёл — работают все, и исключённые тоже"),
        "missing": tr("секция «%s»: её подписка не загружена — вместо выбранных серверов работают другие"),
        "group": tr("секция «%s»: группа «По приоритету» осталась без серверов — возможно, провайдер их переименовал"),
        "lists": tr("секция «%s»: список не скачан — его сайты пока идут мимо этой секции"),
    }[i["kind"]] % i["section"] + (": %s" % i["what"] if i.get("what") else "")


def facts(now):
    """For notify.facts: {"bypass:" or "partly:" + section: (kind, text)}; "starting" until it has settled."""
    out = {}
    for i in current():
        key = ("partly:" if i["kind"] in PARTLY else "bypass:") + i["section"]
        # 0.8.5: noted by a clock that ran ahead: it would be "starting" until the clock gets there again
        settled = not 0 <= now - i["since"] < {"step": 0, "lists": LISTS_SETTLED}.get(i["kind"], SETTLED)
        if out.get(key, ("starting",))[0] == "starting":
            out[key] = (i["kind"] if settled else "starting", text(i))
    return out


def bare():
    """The sections with no server whose traffic goes to the provider by a rule that names no section:
    the history tells it by that rule."""
    return {i["section"] for i in current() if i["kind"] in ("empty", "unloaded")}
