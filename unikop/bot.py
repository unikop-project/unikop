"""0.6.0: the Telegram bot answers its chat: charts of what the router knows, with buttons under them.

Runs in the panel API service, beside the history it draws from. One long getUpdates at a time; only the
chat bound in the panel is answered, everybody else gets silence. It only shows, unless «Управление из
чата» is on (0.7.0, botctl.py). One message is one screen: a button redraws it in place (editMessageMedia).

Where Telegram is blocked, the open request goes through the VPN by the bot's own inbound (core.bot_way);
before the first «Применить» after the update there is none, and the panel says so.
"""
import json
import os
import re
import sys
import threading
import time

from . import botctl, charts, core, notify
from .core import UnikopError
from .i18n import set_language, tr

POLL = 25        # seconds Telegram holds a request with nothing to say
CONFLICT = 900   # another program reads the same bot: how long to leave it alone, at most
STALE = 600      # a command older than this waited out an outage: not answered
RETRY = 5        # times the outcome of an action is said, 3 s apart
IDLE = 3         # how soon settings saved in the panel are noticed
MAX_ROWS = 8
MAX_SERVERS = 6
MAX_MARKS = 12   # more switches than this in a day are a pattern, not events
TABS = ("status", "traffic", "servers", "devices", "subs")
PERIODS = ("day", "week", "month")
QUIET = ("starting", "up")
# error: why the bot hears nothing (the panel shows it); codes: messages with this router's code, for «Найти чат»,
# which must not ask Telegram itself while this bot (listening: its token) is heard: one bot, one getUpdates
STATE = {"error": None, "codes": [], "listening": None, "history": None}


# ---------------------------------------------------------------- what the cards show

def _history():
    """The live history in the API service, its file (5 minutes old at most) in the timer's process."""
    if STATE["history"] is not None:
        return STATE["history"].data()
    try:
        with open(os.path.join(core.P.run, "history.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _stamp(now):
    return time.strftime("%d.%m · %H:%M", time.localtime(now))


def _config():
    return notify.saved_config()


def _colors(sections):
    """A section's colour in the panel (sectionColors): its own, else the first free one."""
    used, out = set(), {}
    for s in sections:
        c = s.get("color")
        if isinstance(c, int) and 1 <= c <= 8 and c not in used:
            used.add(c)
            out[s["name"]] = c
    for i, s in enumerate(sections):
        if s["name"] not in out:
            c = i + 1 if i < 8 and i + 1 not in used else next((x for x in range(1, 9) if x not in used), i % 8 + 1)
            used.add(c)
            out[s["name"]] = c
    return out


def _sum(slots):
    """Days or hours of the history together: ({ip: [up, down]}, {target: bytes})."""
    devices, targets = {}, {}
    for slot in slots:
        devs, tgts = slot.get("devices"), slot.get("targets")
        for ip, ud in (devs.items() if isinstance(devs, dict) else ()):
            if isinstance(ud, list) and len(ud) == 2 and all(isinstance(x, (int, float)) for x in ud):
                d = devices.setdefault(ip, [0, 0])
                d[0] += ud[0]
                d[1] += ud[1]
        for k, n in (tgts.items() if isinstance(tgts, dict) else ()):
            if isinstance(n, (int, float)):
                targets[k] = targets.get(k, 0) + n
    return devices, targets


def _midnight(now, back=0):
    lt = time.localtime(now)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, 0, 0, 0, 0, 0, -1))


def _slots(hist, period, now, shift=0):
    """[(label under the column, hour or day of the history or None)], oldest first."""
    if period == "day":
        hours = hist.get("hours") or {}
        start = int(now) - int(now) % 60 - time.localtime(now).tm_min * 60
        out = []
        for i in range(23, -1, -1):
            ts = start - i * 3600
            h = time.localtime(ts).tm_hour
            out.append(("%02d:00" % h if h % 6 == 0 else "", hours.get(str(ts))))
        return out
    days, n = hist.get("days") or {}, 7 if period == "week" else 30
    names = (tr("Пн"), tr("Вт"), tr("Ср"), tr("Чт"), tr("Пт"), tr("Сб"), tr("Вс"))
    out = []
    for i in range(n - 1 + shift, shift - 1, -1):
        lt = time.localtime(_midnight(now, i))
        label = names[lt.tm_wday] if n == 7 else time.strftime("%d.%m", lt) if (i - shift) % 7 == 0 else ""
        out.append((label, days.get(time.strftime("%Y-%m-%d", lt))))
    return out


def _named(devices):
    names = notify.device_names()
    rows = sorted(((ip, u + d) for ip, (u, d) in devices.items() if u + d > 0), key=lambda r: -r[1])
    return [(charts.known(names.get(ip) or "") or ip, n) for ip, n in rows]


def _title(period, what):
    return {"traffic": {"day": tr("Трафик за сутки"), "week": tr("Трафик за неделю"), "month": tr("Трафик за месяц")},
            "devices": {"day": tr("Устройства за сутки"), "week": tr("Устройства за неделю"),
                        "month": tr("Устройства за месяц")}}[what][period]


def _short(hist, period, slots):
    """What to say when the history does not reach back to the first column yet. 0.7.1: only when it begins
    in the columns shown; an empty first one may be an hour or a day the router was off."""
    kept = hist.get("hours" if period == "day" else "days") or {}
    known = next((i for i, (_, s) in enumerate(slots) if s), 0)
    return tr("Роутер ещё копит историю: показано то, что есть.") if known and slots[known][1] is kept[min(kept)] else ""


def _past(slots, sections):
    """0.8.0: what went past the VPN in the columns shown, for a section with servers."""
    got = {}
    for _, s in slots:
        for k, n in ((s or {}).get("bypass") or {}).items():
            got[k] = got.get(k, 0) + n
    by = {k: n for k, n in notify.bypass_by_section(got, sections).items() if n >= notify.BYPASS_SAID}
    if not by:
        return ""
    names = ["«%s»" % charts.known(k) for k in list(by)[:2]] + (["…"] if len(by) > 2 else [])
    return tr("Мимо VPN: %s — %s") % (charts.size(sum(by.values())), ", ".join(names))


def _traffic(hist, period, now, shift=0):
    slots = _slots(hist, period, now, shift)
    devices, targets = _sum(s for _, s in slots if s)
    up, down = (sum(v[i] for v in devices.values()) for i in (0, 1))
    sections = _config().get("sections") or []
    colors, by, running = _colors(sections), {}, notify.running_names()
    for key, n in targets.items():
        name = notify._traffic_of(key, sections, running)
        color = colors.get(name) or ("direct" if key.startswith("direct|") else "block" if key.startswith("block|") else "other")
        by.setdefault(name, [0, color])[0] += n
    bars = []
    for label, s in slots:
        d, _ = _sum([s] if s else [])
        bars.append((label, sum(u + v for u, v in d.values())))
    return {"title": _title(period, "traffic"), "when": _stamp(now), "total": up + down, "down": down, "up": up,
            "bars": bars if any(v for _, v in bars) else [], "parts": [(n, v, c) for n, (v, c) in by.items()],
            "notes": [(t, "faint") for t in (_past(slots, sections), _short(hist, period, slots)) if t], "devices": _named(devices)}


def traffic_card(hist, period, now, theme):
    d = _traffic(hist, period, now)
    d.pop("devices")
    if not d["total"]:
        d["notes"] = [(tr("За это время трафика через unikop не было."), "muted")]
    text = "%s: %s (%s)" % (d["title"], charts.size(d["total"]),
                            tr("загрузка %s, отдача %s") % (charts.size(d["down"]), charts.size(d["up"])))
    return charts.traffic(d, theme), text


def devices_card(hist, period, now, theme):
    slots = _slots(hist, period, now)
    rows = _named(_sum(s for _, s in slots if s)[0])
    rest = rows[MAX_ROWS:]
    d = {"title": _title(period, "devices"), "when": _stamp(now), "rows": rows[:MAX_ROWS],
         "more": tr("Ещё %d — %s") % (len(rest), charts.size(sum(n for _, n in rest))) if rest else
         _short(hist, period, slots) if rows else tr("За это время трафика через unikop не было.")}
    return charts.devices(d, theme), d["title"] + (": " + ", ".join("%s — %s" % (n, charts.size(v)) for n, v in rows[:3]) if rows else "")


def _server(tag, section):
    """A server as people call it: without its section in front."""
    tag = str(tag or "")
    # 0.8.5: nor another's: a WireGuard server of two sections has the first one's name
    return tag[len(section) + 1:] if tag.startswith(section + "/") else "" if tag == section else tag.split("/", 1)[-1]


def _servers(hist, now, since, only=None):
    """One row per section's server: what it is now, its delay since then, its outages and switches."""
    sections = _config().get("sections") or []
    order = {s["name"]: i for i, s in enumerate(sections)}
    health = core.failover_health()
    outages = notify._read_state().get("outages") or []
    series, rows = hist.get("series") or {}, []
    for tag in core.failover_targets() | set(health):
        if only is not None and tag != only:
            continue
        section = notify._section_of(tag, sections)
        points = (hist.get("singles") or {}).get(tag) or series.get(tag) or []
        now_tag = points[-1][1] if points else tag
        for _ in range(5):  # a group's choice may be a group
            if not series.get(now_tag):
                break
            now_tag = series[now_tag][-1][1]
        fresh = points and now - points[-1][0] < (180 if STATE["history"] is not None else 420)  # the file is saved every 5 minutes
        delay = points[-1][2] if fresh else None
        down = health.get(tag) == "down"
        name = notify._target_name(tag)
        marks = [e["ts"] for e in hist.get("events") or [] if isinstance(e, dict) and e.get("ts", 0) >= since
                 and (notify._target_name(e.get("group")) == name or str(e.get("group")).startswith("ut:%s/" % name))]
        rows.append({"name": section if section in order else name, "server": charts.known(_server(now_tag, section)),
                     "value": tr("не отвечает") if down else tr("%d мс") % delay if delay else "—",
                     "state": "red" if down else "green" if delay else None, "tag": tag,
                     "points": [(p[0], p[2]) for p in points if p[0] >= since],
                     "bands": [(a, b or now) for t, a, b in (o for o in outages if len(o) == 3) if t == tag and (b or now) > since],
                     "marks": marks if len(marks) <= MAX_MARKS else [],
                     "note": tr("Сервер менялся %d раз за это время") % len(marks) if len(marks) > MAX_MARKS else "",
                     "order": order.get(section, 99)})
    return sorted(rows, key=lambda r: (r["order"], r["tag"]))


def servers_card(hist, now, theme):
    rows = _servers(hist, now, now - 86400)
    idle = tr("VPN не работает — серверы сейчас не проверяются") if rows and core.service_state() != "active" else ""
    if idle:  # 0.7.1: what the last checks before the stop said is not how the servers are now
        for r in rows:
            r.update(state=None, value="—")
    d = {"title": tr("Серверы за сутки"), "when": _stamp(now), "since": now - 86400, "until": now, "rows": rows[:MAX_SERVERS],
         "more": idle or (tr("Ещё %d — в панели") % (len(rows) - MAX_SERVERS) if len(rows) > MAX_SERVERS else
                          "" if rows else tr("Секций «Через сервер» нет."))}
    down = [r["name"] for r in rows if r["state"] == "red"]
    text = idle or (tr("Серверы: не отвечают %s") % ", ".join("«%s»" % n for n in down) if down else tr("Серверы: отказов сейчас нет") if rows else d["more"])
    return charts.servers(d, theme), text


def subs_card(now, theme):
    try:
        subs = core.subscription_info(_config())
    except (UnikopError, OSError, ValueError):
        subs = {}
    log, rows, text = notify._read_state().get("quota") or {}, [], []
    for key, i in list(subs.items())[:MAX_ROWS]:
        name, ui = charts.known(key.split("/", 1)[-1]) or "—", i.get("userinfo") or {}
        total, used, expire = ui.get("total") or 0, ui.get("used") or 0, ui.get("expire") or 0
        left, state, notes = max(0, total - used), "blue", []
        if expire:
            notes.append(tr("До %s") % time.strftime("%d.%m.%Y", time.localtime(expire)) if expire > now else tr("Срок истёк"))
        lasts = notify.quota_days(log.get(key), left) if total else None
        if lasts is not None and left:
            if expire and expire > now and lasts > (expire - now) / 86400:
                notes.append(tr("трафика хватит до конца срока"))
            else:
                notes.append(tr("при таком расходе хватит на %d дн") % max(1, round(lasts)))
        if (total and left < total / 10) or (expire and expire - now < 3 * 86400):
            state = "red"
        if i.get("error"):
            notes, state = [tr("Не скачалась: %s") % str(i["error"])], "red"
        servers = tr("серверов: %d") % (i.get("nodes") or 0)
        rows.append({"name": name, "value": charts.size(left), "share": left / total if total else None,
                     "sub": tr("осталось из %s") % charts.size(total) if total else servers, "note": " · ".join(notes), "state": state})
        text.append("«%s» — %s" % (name, tr("осталось %s из %s") % (charts.size(left), charts.size(total)) if total else servers))
    if not rows:
        rows, text = [{"name": tr("Подписок нет"), "value": "", "share": None, "sub": "", "note": "", "state": "blue"}], [tr("Подписок нет")]
    return charts.subscriptions({"when": _stamp(now), "rows": rows}, theme), "\n".join(text)


def _speed(hist, now):
    """Bytes a second received by all devices, a point per finished minute of the last 6 hours."""
    end = int(now) - int(now) % 60
    since, per = end - 6 * 3600, {}
    for cl in (hist.get("clients") or {}).values():
        for p in cl.get("series") or []:
            if p[0] >= since:
                per[p[0]] = per.get(p[0], 0) + p[2]
    return [(ts + 30, per.get(ts, 0) / 60.0) for ts in range(min(per), end, 60)] if per else []


def status_card(hist, now, theme):
    from . import fixes
    active = core.service_state() == "active"
    stopped = os.path.exists(core.stopped_path())
    problems = [t for k, (v, t) in notify.facts(now).items()
                if t and v not in QUIET and not k.startswith(("update:", "rollback:")) and k != "service"
                and not (stopped and k == "service:loop")]  # 0.7.1: a loop is said; the headline does not know of it
    until = fixes.direct_until() if active else None
    if not active:
        ok, head = ("orange", tr("VPN выключен")) if stopped else ("red", tr("VPN не работает"))
        problems.insert(0, tr("Службу остановили из панели.") if stopped else tr("Служба unikop не запущена — причина в «Логи»."))
    elif until and until > now:
        ok, head = "orange", tr("Всё напрямую")
        problems.insert(0, tr("До %s, потом VPN включится сам.") % time.strftime("%H:%M", time.localtime(until)))
    elif problems:
        ok, head = "orange", tr("Проблем: %d") % len(problems)
    else:
        ok, head = "green", tr("Всё работает")
    live = STATE["history"].live_total() if STATE["history"] is not None else {}
    today, _ = _sum([(hist.get("days") or {}).get(time.strftime("%Y-%m-%d", time.localtime(now))) or {}])
    recent = sum(1 for cl in (hist.get("clients") or {}).values() if cl.get("series") and now - cl["series"][-1][0] < 660)
    rows = _servers(hist, now, now - 3600) if active else []
    d = {"when": _stamp(now), "ok": ok, "headline": head, "problems": problems[:4],
         "tiles": [(tr("Сейчас ↓"), charts.speed(live.get("down") or 0)), (tr("Сегодня"), charts.size(sum(u + v for u, v in today.values()))),
                   (tr("Устройств"), str(recent))],
         "speed": _speed(hist, now), "since": now - 6 * 3600, "until": now,
         "servers": [(r["name"], r["server"], r["value"], r["state"]) for r in rows[:MAX_SERVERS]]}
    return charts.status(d, theme), "\n".join([head] + problems[:4])


def news_picture(key, now, theme):
    """The picture of an alert (notify.send_news), or None: a server's last hour, the week, the status."""
    kind, _, tag = key.partition(":")
    if kind == "test":
        return status_card(_history(), now, theme)[0]
    if kind == "summary":
        d = _traffic(_history(), "week", now, shift=1)
        if not d["total"]:
            return None
        d["when"] = "%s – %s" % tuple(time.strftime("%d.%m", time.localtime(_midnight(now, n))) for n in (7, 1))
        d["devices"] = d["devices"][:5]
        return charts.traffic(d, theme)
    if kind != "server":
        return None
    out = [o for o in notify._read_state().get("outages") or [] if len(o) == 3 and o[0] == tag]
    since = min(now - 3600, (out[-1][1] if out else now) - 900)
    rows = _servers(_history(), now, max(since, now - 86400), only=tag)
    if not rows or not out:
        return None
    r, (_, start, end) = rows[0], out[-1]
    clock = time.strftime("%H:%M", time.localtime(start))
    if r["state"] == "red":
        r["note"] = tr("Не отвечает с %s.") % clock
    else:
        r["note"] = tr("Не отвечал с %s, всего %s.") % (clock, notify._duration((end or now) - start))
    title = tr("«%s»: сервер не отвечает") if r["state"] == "red" else tr("«%s»: сервер снова отвечает")
    return charts.servers({"title": title % r["name"], "when": _stamp(now), "since": max(since, now - 86400), "until": now, "rows": [r]}, theme)


def card(tab, period, now, theme):
    """(png, caption) of a screen."""
    if tab == "subs":
        return subs_card(now, theme)
    hist = _history()
    if tab == "traffic":
        return traffic_card(hist, period, now, theme)
    if tab == "devices":
        return devices_card(hist, period, now, theme)
    return (servers_card if tab == "servers" else status_card)(hist, now, theme)


# ---------------------------------------------------------------- the chat

def keyboard(tab, period="day", fresh=False, control=False):
    """fresh: under an alert: a button there sends a new message, the alert stays as it was."""
    c = "n" if fresh else "c"
    names = {"status": tr("Статус"), "traffic": tr("Трафик"), "servers": tr("Серверы"), "devices": tr("Устройства"), "subs": tr("Подписки")}
    icons = {"status": "🏠 ", "traffic": "📈 ", "servers": "🌍 ", "devices": "📱 ", "subs": "🎫 "}
    b = lambda t: {"text": "✓ " + names[t] if t == tab else icons[t] + names[t], "callback_data": "%s:%s:%s" % (c, t, period if t in ("traffic", "devices") else "day")}
    rows = [[b("status"), b("traffic"), b("servers")], [b("devices"), b("subs")]]
    if tab in ("traffic", "devices"):
        spans = {"day": tr("Сутки"), "week": tr("Неделя"), "month": tr("Месяц")}
        rows.insert(0, [{"text": ("✓ " if p == period else "") + spans[p], "callback_data": "%s:%s:%s" % (c, tab, p)} for p in PERIODS])
    rows[-1].append({"text": "🔄 " + tr("Обновить"), "callback_data": "%s:%s:%s" % (c, tab, period)})
    if control:
        rows.append([{"text": "🎛 " + tr("Управление"), "callback_data": "x:new" if fresh else "x:menu"}])
    return rows


COMMANDS = {"start": "status", "menu": "status", "status": "status", "traffic": "traffic", "servers": "servers",
            "devices": "devices", "subs": "subs", "control": "control"}


def commands(control=False):
    return [{"command": c, "description": d} for c, d in (
        ("status", tr("Что с VPN сейчас")), ("traffic", tr("Трафик по часам, дням и секциям")),
        ("servers", tr("Задержка и отказы серверов")), ("devices", tr("Кто сколько скачал")), ("subs", tr("Остаток и срок подписок"))) + ((("control", tr("Сервер, скорость, пауза, перезапуск")),) if control else ())]


def parse(update, s):
    """What the chat wants: ("show", tab, period, None) for a command, ("redraw", tab, period, message id) for
    a button, None for everything else. Only the bound chat is heard, and no channel: any subscriber can press a
    button there, and the answer would be for all of them. 0.7.0: ("control", operation, arguments, message
    id) for what changes something, from the owner's private chat only."""
    cq = update.get("callback_query")
    msg = (cq.get("message") if isinstance(cq, dict) else update.get("message") or update.get("channel_post")) or {}
    chat = msg.get("chat") if isinstance(msg, dict) and isinstance(msg.get("chat"), dict) else {}
    ours = str(chat.get("id")) == str(s.get("chat_id")) or \
        ("@" + str(chat.get("username") or "")).lower() == str(s.get("chat_id")).lower()
    if not ours or chat.get("type") == "channel":
        return None
    if isinstance(cq, dict):
        m = botctl.DATA_RE.match(str(cq.get("data") or ""))
        if m:
            if not msg.get("message_id") or chat.get("type") != "private":
                return None
            at = None if m.group(1) in botctl.ALERT else msg["message_id"]  # under an alert: the alert stays as it was
            return ("control",) + ((m.group(1), m.groups()[1:]) if botctl.allowed(s, chat, cq.get("from")) else ("off", ())) + (at,)
        m = re.match(r"^([cn]):(\w+):(\w+)$", str(cq.get("data") or ""))
        if not (m and m.group(2) in TABS and m.group(3) in PERIODS and msg.get("message_id")):
            return None
        return ("redraw", m.group(2), m.group(3), msg["message_id"]) if m.group(1) == "c" else ("show", m.group(2), m.group(3), None)
    text = str(msg.get("text") or "").strip()
    m = re.match(r"^/([A-Za-z]+)(?:@([A-Za-z0-9_]+))?(?:\s|$)", text)
    if m:
        if m.group(2) and s.get("bot_name") and m.group(2).lower() != s["bot_name"].lower():
            return None  # another bot of the group
        tab = COMMANDS.get(m.group(1).lower())
    else:
        tab = None
    if tab is None:
        if chat.get("type") != "private" or not text:
            return None
        tab = "status"  # in a private chat any word opens the menu
    if tab == "control":
        if chat.get("type") != "private":
            return None
        return "control", "new" if botctl.allowed(s, chat, msg.get("from")) else "off", (), None
    return "show", tab, "day", None


class Bot:
    def __init__(self):
        self.token, self.offset, self.ok, self.fails = None, None, False, 0
        self.named, self.conflicts = None, 0
        self.unsaid = []  # 0.7.0: the outcomes of actions Telegram has not taken yet

    def step(self):
        """One look at Telegram. Returns the seconds to wait before the next."""
        s = notify.settings()
        if not s.get("token") or not s.get("chat_id") or not notify.menu_on(s):
            self.token = None
            STATE.update(error=None, codes=[], listening=None)
            return IDLE
        set_language(core.configured_language())
        if s["token"] != self.token:
            self.token, self.offset, self.ok, self.fails = s["token"], None, False, 0
            self.named, self.conflicts = None, 0
            STATE.update(codes=[], listening=None)
        # After a failure a short question first: a dead way would eat the whole long one again. Not after a
        # conflict: a short one goes through between the other program's, and takes its messages.
        hold = POLL if self.ok or self.conflicts else 0
        body = {"timeout": hold, "limit": 50, "allowed_updates": ["message", "channel_post", "callback_query"]}
        if self.offset is not None:
            body["offset"] = self.offset
        t0 = time.monotonic()
        try:
            got = notify._call("getUpdates", body, s, hold + 10, own=True)
        except UnikopError as exc:
            self.ok = False
            return self._failed(str(exc))
        self.ok, self.fails = True, 0
        if hold or not self.conflicts:
            self.conflicts = 0
            STATE.update(error=None, listening=s["token"])
        fresh = notify.settings()  # up to half a minute has passed: another bot or chat may be set by now
        updates = [u for u in (got if isinstance(got, list) else []) if isinstance(u, dict) and isinstance(u.get("update_id"), int)]
        if updates:
            self.offset = max(u["update_id"] for u in updates) + 1
        if fresh.get("token") == s["token"] and notify.menu_on(fresh):
            self.say_late(fresh)
            self.answer(updates, fresh)
            names = commands(notify.control_on(fresh))
            if self.named != names:  # only once its messages are ours: another program's bot keeps its own menu
                try:
                    notify._call("setMyCommands", {"commands": names}, s, own=True)
                    self.named = names
                except UnikopError:
                    pass
        # a proxy that does not hold the question would be asked without a pause
        return 3 if hold and not updates and time.monotonic() - t0 < 1 else 0

    def _failed(self, why):
        self.fails += 1
        STATE["listening"] = None
        if "webhook" in why.lower() or "getupdates" in why.lower():
            self.conflicts += 1
            STATE["error"] = tr("сообщения этого бота читает другая программа — создайте для unikop отдельного бота")
            return min(CONFLICT, 60 * 4 ** min(self.conflicts - 1, 3))
        STATE["error"] = why
        return min(60, 5 * 2 ** min(self.fails - 1, 4))

    def answer(self, updates, s):
        code, wants, sure = str(s.get("bind_code") or ""), {}, []
        for u in updates:
            msg = u.get("message") or u.get("channel_post")
            if isinstance(msg, dict) and notify.CODE_RE.match(code) and notify._code_in(msg.get("text"), code):
                STATE["codes"] = (STATE["codes"] + [msg])[-20:]  # «Найти чат заново» in the panel takes it from here
            if isinstance(msg, dict) and isinstance(msg.get("chat"), dict) and str(msg["chat"].get("id")) == str(s.get("chat_id")):
                notify._moved(s, msg.get("migrate_to_chat_id"))  # 0.7.1: the group's commands come from its new id
            cq = u.get("callback_query")
            want = parse(u, s)
            if isinstance(cq, dict) and want:
                try:  # the button stops spinning at once; drawing takes a moment more
                    notify._call("answerCallbackQuery", {"callback_query_id": str(cq.get("id"))}, s, own=True)
                except notify.TelegramRefused as exc:
                    # 0.7.0: a tap has no date of its own; one that waited out an outage changes nothing
                    if want[0] == "control" and ("too old" in str(exc) or "invalid" in str(exc)):
                        want = ("control", "old", (), want[3])
                except UnikopError:
                    if want[0] == "control" and want[1] in botctl.ACTS:
                        want = ("control", "old", (), want[3])  # cannot tell how old it is
            if not want or (isinstance(msg, dict) and time.time() - (msg.get("date") or time.time()) > STALE):
                continue
            if want[:2] == ("control", "do"):
                sure.append(want)  # confirmed: a later tap on something else does not take it back
                continue
            # 0.7.1: a tap under an alert has no message to redraw: each alert's own button is another wish
            place = (want[0] == "control", want[3], want[2] if want[:2] == ("control", "a") else None)
            wants.pop(place, None)
            wants[place] = want  # tapped several times while one was drawn: only the last counts
        for kind, what, more, message in sure + list(wants.values()):
            try:
                if kind == "control":
                    now = notify.settings()  # an action takes a while: turned off in the panel, or another chat, meanwhile
                    if (now.get("token"), now.get("chat_id")) != (s["token"], s["chat_id"]):
                        return
                    if not notify.control_on(now):
                        what, more = "off", ()
                    self.control(now, what, more, message)
                else:
                    self.show(s, what, more, message)
            except UnikopError as exc:
                print("telegram: %s" % exc, file=sys.stderr)

    def show(self, s, tab, period, message=None):
        png, text = card(tab, period, time.time(), notify.theme(s))
        self.put(s, message, text, keyboard(tab, period, control=notify.control_on(s)), png)

    @staticmethod
    def put(s, message, text, keys, png=None):
        """A screen: in place of the message, or as a new one. Without a picture the one there stays."""
        chat, keys = {"chat_id": s["chat_id"]}, {"inline_keyboard": keys}
        try:
            if message:
                at = dict(chat, message_id=message, reply_markup=keys)
                media = {"type": "photo", "media": "attach://photo", "caption": notify.clip(text)}
                tries = [("editMessageMedia", {"media": media})] if png else \
                    [("editMessageCaption", {"caption": notify.clip(text)}), ("editMessageText", {"text": text})]
                for method, what in tries:
                    try:
                        return notify._call(method, dict(at, **what), s, 20, photo=png, own=True)
                    except notify.TelegramRefused as exc:
                        if "not modified" in str(exc):
                            return None
                        # deleted meanwhile, too old to change, or words alone with no caption: a new one
            if png:
                return notify._call("sendPhoto", dict(chat, caption=notify.clip(text), reply_markup=keys), s, 20, photo=png, own=True)
        except UnikopError:  # a line too weak for the picture, or no pictures allowed in the chat: its words
            if not png:
                raise
        return notify._call("sendMessage", dict(chat, text=text, reply_markup=keys), s, own=True)

    def control(self, s, op, args, message):
        """0.7.0: a button or a command that changes something (botctl.py)."""
        if op == "do" and args and args[0] in botctl.DONE:
            return None
        # 0.7.1: two alerts' buttons tapped at once are two actions. Forgotten is only the outcome this screen takes
        # the place of, and one a new action on the same section (or on the whole VPN) may make untrue
        about = args[0] if op in ("p", "a", "v") and args else None
        acts = op in botctl.ACTS or op == "do"
        self.unsaid = [x for x in self.unsaid if (not message or x[2] != message) and not (acts and about in (None, x[-1]))]
        if op in botctl.BUSY:
            try:
                sent = self.put(s, message, botctl.BUSY[op](), [])
                message = message or (sent.get("message_id") if isinstance(sent, dict) else None)
            except UnikopError:
                pass
        text, keys, tab = botctl.screen(op, *args)
        try:
            png = card(tab, "day", time.time(), notify.theme(s))[0] if tab else None
        except Exception:
            png = None
        for i in range(RETRY):  # the way to Telegram may have just been restarted
            try:
                return self.put(s, message, text, keys, png)
            except notify.TelegramRefused:
                raise
            except UnikopError as exc:
                if i == RETRY - 1:
                    if acts:
                        self.unsaid.append(((s["token"], s["chat_id"]), time.monotonic() + STALE, message, text, keys, about))
                    raise
                time.sleep(getattr(exc, "wait", 3))

    def say_late(self, s):
        """What the actions came to, once Telegram answers again."""
        while self.unsaid:
            late = self.unsaid.pop(0)
            if late[0] == (s["token"], s.get("chat_id")) and time.monotonic() < late[1]:
                try:
                    self.put(s, *late[2:5])
                except notify.TelegramRefused:
                    pass
                except UnikopError:
                    self.unsaid.insert(0, late)
                    return  # it and the rest: at the next look


def _seen():
    out = []
    for p in (notify.path(), core.P.run_config):
        try:
            out.append(os.stat(p).st_mtime_ns)
        except OSError:
            out.append(0)
    return out


def _pause(seconds, was):
    """Waits, but not past a change of the settings or of the running config: either may be the cure.
    was: how they were before the look at Telegram, which may have taken half a minute itself."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        time.sleep(min(2, max(0, until - time.monotonic())))
        if _seen() != was:
            return


def start(history):
    STATE["history"] = history

    def loop():
        bot = Bot()
        while True:
            was = _seen()
            try:
                wait = bot.step()
            except Exception as exc:  # an odd answer must not silence the bot for good
                print("telegram: %s" % type(exc).__name__, file=sys.stderr)
                wait = 30
            _pause(wait, was)
    t = threading.Thread(target=loop, name="unikop-telegram", daemon=True)
    t.start()
    return t
