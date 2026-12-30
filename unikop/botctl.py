"""0.7.0: the VPN from the Telegram chat: another server for a section, its speed, everything direct for a
while, a restart, the config that ran before the last «Применить».

Off until turned on in the panel, and only in the owner's private chat (allowed()): in a group any member
could press a button. What interrupts the traffic is asked about first. The «Да» button carries a one-time
code kept in memory for ASK seconds: a tap Telegram delivers hours later (the router was off), a second tap
or one from before a restart of the panel does nothing.

A screen is (text, keyboard, tab): the tab whose picture is drawn with it, None to leave the picture that is
there. The buttons carry hashes of the tags: Telegram takes 64 bytes, and a list that has changed meanwhile
must not turn a tap into another server.
"""
import hashlib
import re
import secrets
import sys
import time

from . import applycheck, charts, core, fixes, notify
from .core import UnikopError
from .i18n import tr

ASK = 120   # seconds a «Да» button works
PAGE = 8    # servers on a page of buttons
TRY = 24    # servers checked for «Переключить на другой»
DATA_RE = re.compile(r"^x:([a-z]+)(?::(\w{0,16}))?(?::(\w{0,16}))?$")
ACTS = ("p", "a", "v", "rules")  # they change something (or cost traffic) at the first tap
ALERT = ("a", "new")  # the buttons under an alert
PENDING = {}  # code → (action, argument, until)
DONE = []     # the last codes used: a double tap must not cover «Готово» with «Кнопка устарела»


def allowed(s, chat, sender):
    """The owner's own private chat; there the chat's id is the person's."""
    me = str(s.get("chat_id"))
    return notify.control_on(s) and chat.get("type") == "private" and \
        str(chat.get("id")) == me and isinstance(sender, dict) and str(sender.get("id")) == me


def _h(tag):
    return hashlib.sha256(str(tag).encode("utf-8")).hexdigest()[:10]


def _b(text, *data):
    return {"text": text, "callback_data": ":".join(("x",) + tuple(str(d) for d in data))}


def _log(what):
    print("telegram: %s" % what, file=sys.stderr)


# ---------------------------------------------------------------- the sections' servers

def groups():
    """[{"tag", "name", "pick", "now", "members": [(tag, delay)]}] of the running config, in the sections'
    order. pick: the server is chosen by hand; elsewhere the checks choose, and would undo a choice."""
    from . import bot
    proxies = core.clash("/proxies").get("proxies") or {}
    sections = bot._config().get("sections") or []
    order = {x["name"]: i for i, x in enumerate(sections)}
    out = []
    for tag in core.failover_targets():
        p = proxies.get(tag)
        if not p:
            continue
        now = tag
        for _ in range(5):  # a group's choice may be a group
            deeper = (proxies.get(now) or {}).get("now")
            if not deeper:
                break
            now = deeper

        def delay(t):
            hist = (proxies.get(t) or {}).get("history") or []
            return hist[-1].get("delay") or None if hist else None
        steps = p.get("all") or []
        # 0.8.5: «самый быстрый» of a group is no server: it was counted with those after it, «Отвечают 6 из 7» of six
        members = [t for t in steps if (proxies.get(t) or {}).get("type") != "URLTest" or not set(proxies[t].get("all") or []) <= set(steps)]
        out.append({"tag": tag, "name": notify._section_of(tag, sections), "now": now, "delay": delay(now),
                    "pick": p.get("type") == "Selector" and tag.startswith("s:") and len(members) > 1,
                    "members": [(t, delay(t)) for t in members]})
    return sorted(out, key=lambda g: (order.get(g["name"], 99), g["tag"]))


def _group(key):
    g = next((g for g in groups() if _h(g["tag"]) == key), None)
    if not g:
        raise UnikopError(tr("секции изменились — откройте список заново"))
    return g


def _name(g, tag):
    from . import bot
    return bot._server(tag, g["name"]) or str(tag)


def _ms(delay):
    return tr("%d мс") % delay if delay else tr("нет ответа")


def _down(g):
    return core.failover_health().get(g["tag"]) == "down"


# ---------------------------------------------------------------- screens

def menu(note="", tab=None):
    active = core.service_state() == "active"
    until = fixes.direct_until() if active else None
    lines = [note] if note else []
    if not active:
        lines.append(tr("VPN не работает: трафик идёт мимо секций."))
        rows = [[_b("▶️ " + tr("Запустить службу"), "ask", "start")]]
    else:
        if until and until > time.time():
            lines.append(tr("Всё идёт напрямую до %s, потом VPN включится сам.") % time.strftime("%H:%M", time.localtime(until)))
            direct = [_b("🛡 " + tr("Включить VPN сейчас"), "rules")]
        else:
            lines.append(tr("Что сделать?"))
            direct = [_b("⏸ " + tr("Напрямую 15 мин"), "ask", "direct", 15), _b("⏸ " + tr("Напрямую 1 час"), "ask", "direct", 60)]
        rows = [[_b("🌍 " + tr("Серверы и скорость"), "srv")], direct, [_b("🔁 " + tr("Перезапустить службу"), "ask", "restart")]]
    if previous():
        rows.append([_b("↩️ " + tr("Вернуть прежнюю конфигурацию"), "ask", "back")])
    rows.append([{"text": "‹ " + tr("Статус"), "callback_data": "c:status:day"}])
    return "\n\n".join(lines), rows, tab


def servers_menu(note=""):
    gs = groups()
    if len(gs) == 1:
        return group(gs[0], note=note)
    text = tr("Выберите секцию.") if gs else tr("Секций «Через сервер» нет.")
    rows = [[_b("%s%s · %s" % ("⚠️ " if _down(g) else "", g["name"], _name(g, g["now"])), "g", _h(g["tag"]))] for g in gs[:40]]
    return "\n\n".join(x for x in (note, text) if x), rows + [[_b("‹ " + tr("Управление"), "menu")]], None


def group(g, page=None, note=""):
    key, members = _h(g["tag"]), g["members"]
    lines = [note] if note else []
    now = tr("«%s»: %s") % (g["name"], _name(g, g["now"]))
    lines.append(now + (" · " + tr("%d мс") % g["delay"] if g["delay"] else ""))
    if _down(g) and not note:
        lines.append(tr("Сервер не отвечает на проверки."))
    rows = []
    if g["pick"]:
        at = next((i for i, (t, _) in enumerate(members) if t == g["now"]), 0)
        pages = (len(members) + PAGE - 1) // PAGE
        page = min(max(0, at // PAGE if page is None else page), pages - 1)
        for t, d in members[page * PAGE:(page + 1) * PAGE]:
            rows.append([_b(("✓ " if t == g["now"] else "") + _name(g, t)[:48] + (" · " + tr("%d мс") % d if d else ""), "p", key, _h(t))])
        if pages > 1:
            rows.append([_b("‹", "g", key, max(0, page - 1)), _b("%d / %d" % (page + 1, pages), "g", key, page),
                         _b("›", "g", key, min(pages - 1, page + 1))])
        lines.append(tr("Нажмите сервер, чтобы переключить на него."))
    elif len(members) > 1:
        lines.append(tr("Серверы здесь идут по порядку, заданному в секции: работает первый, который отвечает.") if g["tag"].startswith("fb:")
                     else tr("Сервер здесь выбирает проверка задержки."))
    rows.append([_b("⚡ " + tr("Замерить скорость"), "v", key), _b("🔄 " + tr("Проверить задержку"), "t", key)])
    rows.append([_b("‹ " + tr("Управление"), "menu")])
    return "\n\n".join(lines), rows, None


def off():
    from . import bot
    return tr("Управление из чата выключено. Включить: панель → Настройки → Система → «Уведомления в Telegram»."), bot.keyboard("status"), None


# ---------------------------------------------------------------- the config before the last apply

def previous():
    """(id, its config, the revision it was compared with) to go back to, or None. Not edits that never ran,
    and not a config that broke the internet and was taken back."""
    running, rev = core.applied_config(), core.applied_revision()
    if running is None:
        return None
    st = applycheck.read_state() or {}
    skip = [core._comparable(running)]
    if st.get("state") == "rolled_back" and st.get("broke"):
        try:
            skip.append(core._comparable(core.snapshot(str(st["broke"]))))
        except (UnikopError, OSError):
            pass
    for sid in core.list_snapshot_ids():
        if core.snapshot_is_draft(sid):
            continue
        try:
            cfg = core.snapshot(sid)
        except (UnikopError, OSError):
            continue
        if core._comparable(cfg) not in skip:
            return sid, cfg, rev
    return None


def _changes(cfg):
    d = core.snapshot_diff(cfg, core.applied_config() or {})
    names = lambda key: ", ".join("«%s»" % n for n in d[key][:8]) + ("…" if len(d[key]) > 8 else "")
    out = [t % names(k) for k, t in (("back", tr("Вернутся секции: %s.")), ("gone", tr("Пропадут секции: %s.")),
                                     ("changed", tr("Изменятся секции: %s."))) if d[k]]
    if d["other"] or d["order"]:
        out.append(tr("Изменятся и общие настройки."))
    return " ".join(out)


# ---------------------------------------------------------------- asked first

def ask(what, arg=None):
    now = time.monotonic()
    if what == "direct" and arg in ("15", "60"):
        text = tr("Пустить всё напрямую на %s? Секции действовать не будут, потом VPN включится сам.") % \
            (tr("15 минут") if arg == "15" else tr("1 час"))
        value = int(arg)
    elif what == "restart":
        text, value = tr("Перезапустить службу? Интернет через неё прервётся на несколько секунд."), None
    elif what == "start":
        text, value = tr("Запустить службу? Трафик снова пойдёт по секциям."), None
    elif what == "back":
        was = previous()
        if not was:
            return menu(tr("Прежней конфигурации нет."))
        sid, cfg, rev = was
        text = tr("Вернуть конфигурацию, которая работала до %s?") % time.strftime("%d.%m %H:%M", time.localtime(int(sid)))
        text += "\n" + _changes(cfg) + "\n" + tr("Интернет через VPN прервётся на несколько секунд. Нынешняя сохранится: вернуться к ней можно так же.")
        value = (sid, rev)
    else:
        return menu()
    for k in [k for k, v in PENDING.items() if v[2] < now]:
        PENDING.pop(k, None)
    while len(PENDING) >= 8:
        PENDING.pop(next(iter(PENDING)))
    code = secrets.token_hex(6)
    PENDING[code] = (what, value, now + ASK)
    return text, [[_b("✅ " + tr("Да"), "do", code), _b(tr("Отмена"), "menu")]], None


def take(code):
    """(action, argument) of a «Да» button, once and in time; None otherwise."""
    what = PENDING.pop(code, None)
    if what:
        DONE[:] = DONE[-7:] + [code]
    return what[:2] if what and what[2] >= time.monotonic() else None


# ---------------------------------------------------------------- done

def do(what, value):
    """Does it, returns what to say."""
    if what == "direct":
        fixes.set_direct(value)
        _log(tr("из чата: всё напрямую на %d мин") % value)
        return tr("Готово: всё идёт напрямую.")
    if what in ("restart", "start"):
        _log(tr("из чата: перезапуск службы"))
        core.service_control(what)
        return tr("Готово: служба работает.")
    if what == "back":
        _log(tr("из чата: возврат прежней конфигурации"))
        try:
            applycheck.back(*value)
        except applycheck.Changed:
            raise
        except UnikopError as exc:  # the core's own words may name servers: for the journal, not for the chat
            _log(str(exc))
            raise UnikopError(tr("прежняя конфигурация не запустилась, подробности — в панели, «Логи»"))
        return tr("Готово: работает прежняя конфигурация.")
    raise UnikopError(tr("неизвестное действие %r") % what)


def choose(g, tag):
    core.select(g["tag"], tag)
    _log(tr("из чата: секция «%s» переключена") % g["name"])


def pick(key, member):
    g = _group(key)
    tag = next((t for t, _ in g["members"] if _h(t) == member), None)
    if not g["pick"] or tag is None:
        return group(g, note=tr("Список серверов изменился — выберите ещё раз."))
    down = _down(g)
    choose(g, tag)
    delay = core.test_proxy(tag).get("delay")
    g = _group(key)
    if not delay:
        return group(g, note=tr("Переключил, но «%s» не ответил на проверку. Лучше выбрать другой.") % _name(g, tag))
    return group(g, note=tr("Готово: «%s» теперь через «%s».") % (g["name"], _name(g, tag)) + (_soon(g) if down else ""))


def _soon(g):
    """The health check takes a section back from «direct» after OKS_TO_RETURN good checks, 30 s apart.
    0.7.1: with «Блокировать» there is nothing to wait for: its rules lead straight to the servers."""
    return "" if g["tag"] in core.watched_targets() else " " + tr("Трафик вернётся в секцию через минуту-полторы, после нескольких удачных проверок.")


def other(key, failed):
    """«Переключить на другой» under an alert: the fastest of the others that answers now. failed: the server
    the alert was about; a tap on an old alert, or a second one, must not take the section off a good server."""
    g = _group(key)
    if not g["pick"]:
        return group(g)
    if _h(g["now"]) != failed:
        return group(g, note=tr("Секция уже на другом сервере — ничего не менял."))
    if core.test_proxy(g["now"]).get("delay"):
        return group(_group(key), note=tr("Сервер снова отвечает — ничего не менял."))
    rest = sorted((x for x in g["members"] if x[0] != g["now"]), key=lambda x: (x[1] is None, x[1] or 0))[:TRY]
    got = core._parallel(lambda t: core.test_proxy(t).get("delay"), [t for t, _ in rest])
    alive = sorted((d, t) for t, d in got.items() if d)
    if not alive:
        return group(_group(key), note=tr("Проверил другие серверы секции (%d), ни один не отвечает — оставил как есть.") % len(rest))
    delay, tag = alive[0]
    choose(g, tag)
    return group(_group(key), note=tr("Готово: «%s» теперь через «%s».") % (g["name"], _name(g, tag)) + _soon(g))


def speed(key):
    g = _group(key)
    r = core.speed_test(g["now"])
    return group(_group(key), note=tr("Скорость через «%s»: %s, первый ответ за %d мс.") % (
        _name(g, g["now"]), charts.speed(r["mbps"] * 1e6 / 8), r["ttfb_ms"]))


def check(key):
    g = _group(key)
    if len(g["members"]) > 1:
        try:
            core.test_group(g["tag"])  # an urltest picks anew by it
        except UnikopError:
            pass  # many dead servers take longer than the answer may: the ones checked are in the list
        g = _group(key)
        n = sum(1 for _, d in g["members"] if d)
        return group(g, note=tr("Отвечают %d из %d.") % (n, len(g["members"])))
    return group(_group(key), note=tr("Задержка: %s.") % _ms(core.test_proxy(g["now"]).get("delay")))


BUSY = {"v": lambda: tr("Замеряю скорость, это до 10 секунд и до 100 МБ трафика…"), "t": lambda: tr("Проверяю серверы…"),
        "a": lambda: tr("Проверяю другие серверы секции…"), "p": lambda: tr("Переключаю…"), "do": lambda: tr("Выполняю…")}


def run(op, a=None, b=None):
    """The screen a button or a command leads to."""
    if op in ("menu", "new"):
        return menu(tab="status" if op == "new" else None)
    if op == "old":
        return menu(tr("Кнопка устарела — нажмите ещё раз."))
    if op == "off":
        return off()
    if op == "rules":
        if core.service_state() != "active":
            return menu()
        fixes.set_direct(0)
        _log(tr("из чата: снова по секциям"))
        return menu(tr("Готово: VPN включён, трафик идёт по секциям."), "status")
    if op == "srv":
        return servers_menu()
    if op == "ask":
        return ask(a, b)
    if op == "do":
        what = take(a)
        if not what:
            return run("old")
        return menu(do(*what), "status")
    if op == "g":
        return group(_group(a), int(b) if b and b.isdigit() else None)
    f = {"p": lambda: pick(a, b), "a": lambda: other(a, b), "v": lambda: speed(a), "t": lambda: check(a)}.get(op)
    return f() if f else menu()


def screen(op, a=None, b=None):
    """run() that says what went wrong instead of raising."""
    try:
        return run(op, a, b)
    except UnikopError as exc:
        note = str(exc)[:300]
    except Exception as exc:
        _log(type(exc).__name__)
        note = tr("внутренняя ошибка, подробности — в панели, «Логи»")
    note = tr("Не получилось: %s") % note
    try:
        return menu(note)
    except Exception:
        return note, [[_b("‹ " + tr("Управление"), "menu")]], None


def alert_row(key):
    """The button under «сервер не отвечает», where there is another server to choose by hand."""
    kind, _, tag = str(key).partition(":")
    if kind != "server" or core.failover_health().get(tag) != "down":
        return None
    try:
        g = next((g for g in groups() if g["tag"] == tag), None)
    except UnikopError:
        return None
    return [_b("🔀 " + tr("Переключить на другой"), "a", _h(tag), _h(g["now"]))] if g and g["pick"] else None
