"""0.4.8: alerts in Telegram. 0.6.0: the bot also answers with charts and buttons (bot.py).

The maintenance timer (every 30 s) looks at what the router already knows and writes when it changes:

    server      a section's server stopped answering (its traffic went direct or is blocked), and back;
                0.8.0: a section goes past the VPN for another reason (bypass.py)
    subscription a subscription failed to download; traffic or time running out (subscription-userinfo)
    dns         the core's DNS for the devices stopped answering (devices are on UniFi's meanwhile)
    service     the core is not running and nobody stopped it; it runs again
    rollback    «Применить» took the internet away and the previous config came back
    update      a new unikop version
    summary     0.5.0: once a week (Monday, 10:00 by the router's clock): traffic per device and per
                section, server outages, what is left of the subscriptions

The first look after alerts are turned on only notes the state: no flood of «новое» for what already was.
Quiet hours: messages still come, without a sound.

Settings in /data/unikop/telegram.json (0600): {"token", "chat_id", "events": [...], "quiet": "23-8",
"api": "https://api.telegram.org", "menu": the bot answers, "theme": of its pictures}. The token never goes back to the panel or into a log: errors are
told without the request's URL. Where api.telegram.org is blocked, the message goes through the
section of «Скачивать через секцию» when the direct way fails, then (0.5.11) through the servers of the
sections, or through an «api» of one's own (a Bot API proxy). The way that worked is tried first next time.
"""
import contextlib
import functools
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from . import bypass, catalog, core
from .core import UnikopError
from .generator import rule_set_key
from .i18n import tr
from .model import parse_destinations, parse_devices, parse_ports

# Sent once: another way after an answer that was cut off would send it twice
ONCE = ("sendMessage", "sendPhoto")
THEMES = ("dark", "light")
CAPTION = 1000  # Telegram takes 1024 under a picture
EVENTS = ("server", "subscription", "dns", "service", "rollback", "update", "summary")
API = "https://api.telegram.org"
TOKEN_RE = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{30,50}$")
QUIET_RE = re.compile(r"^(\d{1,2})-(\d{1,2})$")
CODE_RE = re.compile(r"^\d{6}$")
CALL_BUDGET = 25  # 0.5.11: one request starts no new way after this many seconds
WAY_SERVERS = 3  # servers tried for one request
SEND_BUDGET = 25  # after this many seconds of a timer run no new message is started (one may take ~20 s)
MAX_PER_TICK = 6
SERVICE_GRACE = 120  # a restart or an apply takes the core down for seconds: not an alert
LOOP_WINDOW, LOOP_RESTARTS = 600, 3  # 0.5.0: restarted by systemd this many times in 10 minutes: a loop
SUMMARY_WEEKDAY, SUMMARY_HOUR = 0, 10  # Monday, 10:00: after the night's quiet hours, at the week's start
WEEK = 7 * 86400
UNSEEN = 600  # 0.7.1: no look for this long: the router was off, what happened meanwhile is not known
TOP = 5


class TelegramBusy(UnikopError):
    """0.7.0: Telegram (or a proxy before it) answered that it cannot now: the same request later may do."""
    wait = 3


class TelegramRefused(UnikopError):
    """Telegram answered, with a refusal: no other way or later try of the same request changes it."""


def path():
    return os.path.join(core.P.root, "telegram.json")


def state_path():
    return os.path.join(core.P.run, "notify.json")


def settings():
    try:
        with open(path(), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _new_code():
    import secrets
    return "%06d" % secrets.randbelow(10 ** 6)


def info():
    """For the panel: never the token, only that there is one and its bot's id."""
    s = settings()
    tok = str(s.get("token") or "")
    if tok and not CODE_RE.match(str(s.get("bind_code") or "")):
        # 0.5.0: a bot saved before codes existed gets one the first time the panel asks
        s["bind_code"] = _new_code()
        try:
            core.write_atomic(path(), json.dumps(s, ensure_ascii=False) + "\n", 0o600)
        except OSError:
            pass
    st = _read_state()
    return {"set": bool(tok), "bot": tok.split(":", 1)[0] if tok else None, "chat_id": s.get("chat_id") or "",
            "code": s.get("bind_code") or "",
            "events": s.get("events") if isinstance(s.get("events"), list) else list(EVENTS),
            "quiet": s.get("quiet") or "", "api": s.get("api") or "", "all_events": list(EVENTS),
            "last_error": st.get("error"), "last_sent": st.get("sent_at"),
            "way": _last_way()[0], "menu": menu_on(s), "control": control_on(s), "can_control": _private(s), "theme": theme(s), "bot_error": _bot_error(),
            # 0.6.0: its own way through the VPN is in the config from the next «Применить» on
            "need_apply": bool(tok and s.get("chat_id") and menu_on(s) and _last_way()[0] == "server" and not core.has_bot_way()), "bot_name": s.get("bot_name") or "", "chat_name": s.get("chat_name") or ""}


def menu_on(s):
    """The bot answers. Off until said for a bot saved before 0.6.0: that one may be read by another program
    too, and two readers take each other's messages; a bot added since then starts with it on."""
    return s.get("menu") is True


def _private(s):
    """A chat with one person: its id is theirs. A group's or a channel's is negative or a @name."""
    return bool(re.match(r"^[1-9]\d*$", str(s.get("chat_id") or "")))


def control_on(s):
    """0.7.0: the chat may change things on the router (botctl.py). Only when said so, and in a private chat."""
    return s.get("control") is True and menu_on(s) and _private(s)


def _buttons(s, key=""):
    """The keyboard under an alert. None in a channel, where any subscriber could press it; a chat with a
    negative id is one until «Найти чат» has said what it is."""
    from . import bot
    if not menu_on(s) or (not str(s.get("chat_id")).isdigit() and s.get("chat_type") not in ("group", "supergroup")):
        return None
    rows = bot.keyboard("status", fresh=True, control=control_on(s))
    if control_on(s):
        from . import botctl
        first = botctl.alert_row(key)
        rows = [first] + rows if first else rows
    return rows


def theme(s):
    return s.get("theme") if s.get("theme") in THEMES else THEMES[0]


def _bot_error():
    from . import bot
    return bot.STATE.get("error")


def _clean_api(v):
    v = str(v or "").strip().rstrip("/")
    if not v:
        return ""
    u = urllib.parse.urlsplit(v)
    if u.scheme != "https" or not u.hostname or u.username or u.query or u.fragment:
        raise UnikopError(tr("адрес Bot API: нужен https://…, без логина и параметров"))
    return v


def save(token=None, chat_id=None, events=None, quiet=None, api=None, menu=None, theme=None, control=None):
    """None: keep. token "": remove everything (alerts off)."""
    s = settings()
    if token is not None:
        token = str(token).strip()
        if token and not TOKEN_RE.match(token):
            raise UnikopError(tr("это не токен бота Telegram: он выглядит как 123456789:AA… — возьмите его у @BotFather"))
        if not token:
            if os.path.exists(path()):
                os.unlink(path())
            _write_state({})
            return info()
        if token != s.get("token"):
            # 0.4.8: another bot has never talked to the old chat: «Найти чат» comes back. A new token of
            # the same bot (revoked in @BotFather) keeps it: the id before «:» is the bot's.
            if s.get("token") and chat_id is None and token.split(":", 1)[0] != s["token"].split(":", 1)[0]:
                s.pop("chat_id", None)
                s.pop("chat_name", None)
                s.pop("control", None)
            if not s.get("token"):
                s.setdefault("menu", True)
            s["token"] = token
            s["bind_code"] = _new_code()
            s.pop("bot_name", None)
            _ask_name(s)
            _write_state({})  # a new bot: the state is noted again, not sent
    if chat_id is not None:
        chat_id = str(chat_id).strip()
        if chat_id and not re.match(r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$", chat_id):
            raise UnikopError(tr("чат: число (id) или @имя канала"))
        if chat_id != s.get("chat_id"):
            s.pop("chat_name", None)
            s.pop("chat_type", None)
            s.pop("control", None)  # 0.7.0: another chat, another person: said again
        s["chat_id"] = chat_id
    if events is not None:
        if not isinstance(events, list) or any(e not in EVENTS for e in events):
            raise UnikopError(tr("события: допустимо %s") % ", ".join(EVENTS))
        s["events"] = [e for e in EVENTS if e in events]
    if quiet is not None:
        quiet = str(quiet).strip()
        m = QUIET_RE.match(quiet)
        if quiet and not (m and int(m.group(1)) < 24 and int(m.group(2)) < 24 and int(m.group(1)) != int(m.group(2))):
            raise UnikopError(tr("тихие часы: «23-8» — с 23:00 до 8:00"))
        s["quiet"] = quiet
    if api is not None:
        s["api"] = _clean_api(api)
    if menu is not None:
        s["menu"] = bool(menu)
        if not menu:
            s.pop("control", None)  # 0.7.0: not back by itself with the menu
    if control is not None:
        if control is True and not menu_on(s):
            raise UnikopError(tr("сначала включите «Отвечать на команды и кнопки»"))
        if control is True and not _private(s):
            raise UnikopError(tr("управлять можно только из личного чата с ботом: в группе кнопку нажмёт любой участник"))
        s["control"] = control is True
    if theme is not None:
        if theme not in THEMES:
            raise UnikopError(tr("тема картинок: dark или light"))
        s["theme"] = theme
    if not s.get("token"):
        raise UnikopError(tr("сначала токен бота"))
    os.makedirs(core.P.root, exist_ok=True)
    core.write_atomic(path(), json.dumps(s, ensure_ascii=False) + "\n", 0o600)
    _retry_now()
    return info()


def _ask_name(s):
    """0.4.8: the bot's @name, so the panel can say which bot to open; not a reason to refuse."""
    try:
        me = _call("getMe", s=s)
        if isinstance(me, dict) and re.match(r"^[A-Za-z0-9_]{5,32}$", str(me.get("username") or "")):
            s["bot_name"] = me["username"]
    except UnikopError:
        pass


def _retry_now(sent=False, clear=False):
    """Settings changed or a test went through: the next run tries at once, not after the pause.
    A test that went through also clears the last error: the panel stops saying «не доходят»."""
    st = _read_state()
    changed = st.pop("retry_at", None) is not None
    changed = st.pop("fails", None) is not None or changed
    if sent or clear:
        changed = st.pop("error", None) is not None or changed
    if sent:
        st["sent_at"] = int(time.time())
        changed = True
    if changed:
        _write_state(st)


def _read_state():
    try:
        with open(state_path(), encoding="utf-8") as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(st, need=0):
    """0.8.5: with room to grow. On a full /data the file is written over itself, within its size: what tick() saved before
    the messages fitted and what it saved after them did not, so they went out again every 30 seconds. With `need` bytes
    or not at all, before the messages; with as many as there are after them."""
    os.makedirs(core.P.run, mode=0o700, exist_ok=True)
    text = json.dumps(st, ensure_ascii=False)
    try:
        core.write_state(state_path(), text + " " * (need or 2048))
    except OSError:
        if need:
            raise
        core.write_state(state_path(), text)


# ---------------------------------------------------------------- Telegram

def _quiet_now(quiet, now):
    m = QUIET_RE.match(quiet or "")
    if not m:
        return False
    a, b, hour = int(m.group(1)), int(m.group(2)), time.localtime(now).tm_hour
    if a == b:
        return False  # «8-8» is no window (save refuses it; a file written by hand may hold it)
    return a <= hour < b if a < b else hour >= a or hour < b


def _way_path():
    return os.path.join(core.P.run, "notify-way")


def _last_way():
    """("direct" | "lists" | "server", the server's tag or None): what the last answered request went
    through; (None, None) before one did."""
    try:
        with open(_way_path(), encoding="utf-8") as f:
            way, _, tag = f.read().strip().partition(" ")
        return (way, tag or None) if way in ("direct", "lists", "server") else (None, None)
    except (OSError, ValueError):
        return None, None


def _ways(own=False):
    """((name, server), context manager of an opener) of each way to Telegram; the one that worked last goes first,
    or a blocked direct way would cost every message its timeout. own: a request of the bot's
    loop (0.6.0). Its open question must not hold the selector the speed test needs, so through a server it
    goes by its own one only; an alert, often from the timer's process, never touches that one."""
    def direct():
        yield ("direct", None), contextlib.nullcontext(urllib.request.build_opener(core._HttpsOnlyRedirects))

    def lists():
        try:
            via = core._proxy_opener()
        except Exception:  # no running core: only the direct way
            via = None
        if via is not None:
            yield ("lists", None), contextlib.nullcontext(via)

    def server():
        try:
            tags = list(core.working_servers()) if core.service_state() == "active" else []
        except Exception:
            tags = []
        if own and not core.has_bot_way():
            return
        tags.sort(key=lambda tag: tag != last[1])
        for tag in tags[:WAY_SERVERS]:
            yield ("server", tag), core.bot_way(tag) if own else core.through_server(tag, wait=5)
    order = [direct, lists, server]
    last = _last_way()
    order.sort(key=lambda way: way.__name__ != last[0])
    for way in order:
        yield from way()


def _multipart(body, photo):
    """The request with a picture: (bytes, content type)."""
    mark = "unikop" + os.urandom(16).hex()
    out = []
    for k, v in body.items():
        v = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        out.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (mark, k, v)).encode("utf-8"))
    out += [('--%s\r\nContent-Disposition: form-data; name="photo"; filename="unikop.png"\r\nContent-Type: image/png\r\n\r\n'
             % mark).encode(), photo, ("\r\n--%s--\r\n" % mark).encode()]
    return b"".join(out), "multipart/form-data; boundary=" + mark


def _moved(s, new):
    """0.7.1: Telegram gave the group a new id (it became a supergroup): kept, here and in s. True when the
    chat of s is the new one now. Once: a supergroup does not move again."""
    old = str(s.get("chat_id") or "")
    if isinstance(new, bool) or not isinstance(new, int) or new >= 0 or not old.startswith("-") or \
            str(new) == old or s.get("chat_type") == "supergroup":
        return False
    now = settings()  # not s: the panel may have saved something meanwhile
    if str(now.get("chat_id") or "") == old:
        now.update(chat_id=str(new), chat_type="supergroup")
        try:
            core.write_atomic(path(), json.dumps(now, ensure_ascii=False) + "\n", 0o600)
        except OSError:
            pass
    elif str(now.get("chat_id") or "") != str(new):
        return False  # another chat is set by now
    s.update(chat_id=str(new), chat_type="supergroup")
    return True


def _call(method, body=None, s=None, timeout=10, photo=None, own=False):
    """One Bot API request: directly, through «Скачивать через секцию», through a section's server."""
    s = s or settings()
    if not s.get("token"):
        raise UnikopError(tr("уведомления не настроены: нет токена бота"))
    url = "%s/bot%s/%s" % (s.get("api") or API, s["token"], method)
    data, kind = _multipart(body or {}, photo) if photo else (json.dumps(body or {}).encode(), "application/json")
    last, t0 = None, time.monotonic()
    for name, way in _ways(own):
        if time.monotonic() - t0 > CALL_BUDGET:
            break
        req = urllib.request.Request(url, data=data, headers={"Content-Type": kind})
        try:
            with way as op, op.open(req, timeout=timeout) as resp:
                answer = json.loads(resp.read(1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Telegram's own answer (a wrong token, chat, a bot not started): no other way changes it
            try:
                said = json.loads(exc.read(4096).decode("utf-8"))
                desc = said.get("description")
            except Exception:
                said, desc = {}, None
            text = tr("Telegram ответил %s: %s") % (exc.code, str(desc or "—")[:200].replace(s["token"], "…"))
            if exc.code == 429 or exc.code >= 500:
                busy = TelegramBusy(text)
                try:
                    busy.wait = min(30, max(1, int(said["parameters"]["retry_after"])))
                except (KeyError, TypeError, ValueError):
                    pass
                raise busy
            to = said.get("parameters") if isinstance(said, dict) else None
            if body and body.get("chat_id") and str(body["chat_id"]) == str(s.get("chat_id")) and \
                    isinstance(to, dict) and _moved(s, to.get("migrate_to_chat_id")):
                return _call(method, dict(body, chat_id=s["chat_id"]), s, timeout, photo=photo, own=own)  # refused, so not sent yet
            raise TelegramRefused(text)
        except urllib.error.URLError as exc:  # no connection: the request did not reach Telegram
            last = last or getattr(exc, "reason", exc)
            continue
        except UnikopError as exc:  # the way itself is not there: a speed test runs, the core restarts
            last = last or exc
            continue
        except Exception as exc:
            # 0.4.8: cut mid-answer, a broken middlebox, not JSON. The message may have gone out already:
            # another way would send it twice, so only a read-only call tries one.
            last = exc
            if method in ONCE:
                break
            continue
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            raise UnikopError(tr("Telegram ответил не так, как ожидалось — проверьте адрес Bot API"))
        if name != _last_way():
            try:
                os.makedirs(core.P.run, mode=0o700, exist_ok=True)
                core.write_atomic(_way_path(), " ".join(filter(None, name)) + "\n")
            except OSError:
                pass
        return answer.get("result")
    # never the URL: it holds the token
    raise UnikopError(tr("нет связи с Telegram: %s") % str(last or "—").replace(s["token"], "…"))


def send(text, now=None, s=None):
    s = s or settings()
    if not s.get("chat_id"):
        raise UnikopError(tr("не выбран чат: напишите боту и нажмите «Найти чат»"))
    _call("sendMessage", {"chat_id": s["chat_id"], "text": "unikop: " + text, "disable_web_page_preview": True,
                          "disable_notification": _quiet_now(s.get("quiet"), now or time.time())}, s)


def send_photo(png, caption, now=None, s=None, keyboard=None):
    s = s or settings()
    if not s.get("chat_id"):
        raise UnikopError(tr("не выбран чат: напишите боту и нажмите «Найти чат»"))
    body = {"chat_id": s["chat_id"], "caption": clip("unikop: " + caption),
            "disable_notification": _quiet_now(s.get("quiet"), now or time.time())}
    if keyboard:
        body["reply_markup"] = {"inline_keyboard": keyboard}
    _call("sendPhoto", body, s, 20, photo=png)


def clip(text):
    """The text as a caption: whole lines while they fit."""
    if len(text.encode("utf-16-le")) // 2 <= CAPTION:
        return text
    out = ""
    for line in text.split("\n"):
        if len((out + line).encode("utf-16-le")) // 2 > CAPTION - 2:
            break
        out += line + "\n"
    return (out or text[:CAPTION // 2]).rstrip() + "\n…"


def send_news(key, text, now=None, s=None, plain=False, asked=False):
    """0.6.0: an alert, with its picture where there is one to draw. The words matter more: whatever goes
    wrong with the picture, they go alone — unless it may have been sent already. plain: the last try
    failed; on a line too weak for a picture the words still get through. asked: from the panel, where
    twice is better than an error."""
    s, png = s or settings(), None
    try:
        from . import bot
        png = None if plain else bot.news_picture(key, now or time.time(), theme(s))
    except Exception:
        png = None
    if png:
        whole = "unikop: " + text
        if clip(whole) != whole:  # more than fits under a picture: all the words first, then the picture
            send(text, now, s)
            try:
                send_photo(png, text.split("\n")[0], now, s, _buttons(s, key))
            except UnikopError:
                pass
            return
        try:
            return send_photo(png, text, now, s, _buttons(s, key))
        except TelegramRefused:
            pass
        except UnikopError:
            if not asked:
                raise
    send(text, now, s)


def _code_in(text, code):
    """«/start 123456» (Telegram's «Запустить» from a t.me/bot?start= link), «/start@bot 123456» in a
    group, or the code alone."""
    t = str(text or "").strip()
    return bool(re.match(r"^(/start(@[A-Za-z0-9_]+)?\s+)?%s$" % re.escape(code), t))


def find_chat():
    """0.5.0: the chat that sent the bot this router's code. «The last chat that wrote» let anyone who
    found the bot and wrote to it a moment earlier get the alerts."""
    s = settings()
    code = str(s.get("bind_code") or "")
    if not CODE_RE.match(code):
        info()  # makes one
        raise UnikopError(tr("сначала отправьте боту код из панели и нажмите ещё раз"))
    # review of 0.5.0: the newest 100, not the oldest unconfirmed ones (kept by Telegram for 24 h): a bot
    # that got more than 100 messages, or was flooded on purpose, still finds the code just sent
    from . import bot
    try:
        # 0.6.0: while the bot answers its chat, its loop reads every message: it has noted who sent the code
        upd = [{"message": m} for m in bot.STATE["codes"]] if bot.STATE["listening"] and bot.STATE["listening"] == s.get("token") else \
            _call("getUpdates", {"offset": -100, "limit": 100, "timeout": 0,
                                   "allowed_updates": ["message", "channel_post"]})
    except UnikopError as exc:
        if "webhook" in str(exc).lower():
            raise UnikopError(tr("у бота включён webhook — им пользуется другая программа; создайте для unikop отдельного бота"))
        raise
    for u in reversed(upd if isinstance(upd, list) else []):
        msg = (u.get("message") or u.get("channel_post")) if isinstance(u, dict) else None
        chat = msg.get("chat") if isinstance(msg, dict) else None
        if not (isinstance(chat, dict) and chat.get("id") is not None and _code_in(msg.get("text"), code)):
            continue
        s = settings()
        who = chat.get("title") or " ".join(str(x) for x in (chat.get("first_name"), chat.get("last_name")) if x) or chat.get("username")
        if s.get("chat_id") != str(chat["id"]):
            s.pop("control", None)  # 0.7.0
        s["chat_id"], s["chat_name"] = str(chat["id"]), str(who or "")[:64]
        s["chat_type"] = str(chat.get("type") or "")[:20]
        s["bind_code"] = _new_code()  # used once: the next «Найти чат заново» asks for a new one
        if not s.get("bot_name"):  # 0.5.11: Telegram did not answer when the token was saved
            _ask_name(s)
        core.write_atomic(path(), json.dumps(s, ensure_ascii=False) + "\n", 0o600)
        # 0.4.8: the panel suggests this button for «chat not found»: the old error and pause go with the old chat
        _retry_now(clear=True)
        return {"chat_id": s["chat_id"], "name": s["chat_name"] or s["chat_id"]}
    raise UnikopError(tr("бот не получил код %s: отправьте его боту (или нажмите «Запустить» по ссылке) и нажмите ещё раз") % code)


def test():
    send_news("test", tr("проверка уведомлений — всё работает"), asked=True)
    _retry_now(sent=True)
    return info()


# ---------------------------------------------------------------- what is worth telling

def _target_name(tag):
    return re.sub(r"^(ut|fb|sel|s):", "", str(tag))


def _key_section(key):
    """The section an alert's key is of: a target may name a server after it («Видео/NL»)."""
    return _target_name(key.partition(":")[2]).split("/")[0]


def saved_config():
    """0.7.1: config.json, or while it cannot be read (a typo of a hand edit) what runs, as the panel shows it."""
    try:
        return core.load_config()
    except (UnikopError, OSError, ValueError):
        return core.applied_config() or {}


def facts(now=None):
    """{key: (value, text when it becomes this value or None)} of everything alerts look at."""
    now = now or time.time()
    out = {}
    state = core.service_state()
    if state == "active":
        # 0.4.8: "up" only from a check that went through; not checked yet = not here (see tick)
        blocked = set(core.watched_targets())  # 0.5.0: «Блокировать»: no fo: selector, its traffic is dropped
        step = {"fb:" + i["section"] for i in bypass.current() if i["kind"] == "step"}
        for tag, health in core.failover_health().items():
            if tag in step:
                continue  # 0.8.0: said below, with where its traffic goes
            out["server:" + tag] = ("down", (tr("сервер секции «%s» не отвечает — её трафик блокируется") if tag in blocked
                                             else tr("сервер секции «%s» не отвечает — её трафик пошёл напрямую")) % _target_name(tag)) \
                if health == "down" else ("up", None)
        dns = core.dns_health() if core.run_dns_port() else None
        if dns:
            # 0.7.1: «Не переключать»: there is nothing they went back to
            out["dns"] = ("down", tr("DNS ядра для устройств перестал отвечать — у них не открываются сайты (при сбое DNS: не переключать)")
                          if core.dns_fallback() == "none" else
                          tr("DNS ядра для устройств перестал отвечать — устройства пока на DNS UniFi")) \
                if dns == "down" else ("up", None)
        out.update(bypass.facts(now))
    # 0.5.0: a core that crashes and comes back every few seconds is «active» at most looks, and its
    # «down since» starts again each time: the restarts systemd counted tell it (tick keeps the log)
    log = _read_state().get("restart_log") or []
    if len(log) >= 2 and log[-1][1] - log[0][1] >= LOOP_RESTARTS:
        out["service:loop"] = ("down", tr("служба unikop перезапускается по кругу: %d раз за 10 минут — причина в «Логи»")
                               % (log[-1][1] - log[0][1]))
    stopped = os.path.exists(core.stopped_path())
    if state != "active" and not stopped and core.applied_revision():
        # down for a while, not a restart in progress
        since = _read_state().get("service_down_since") or now
        out["service"] = ("down" if now - since >= SERVICE_GRACE else "starting", tr("служба unikop не работает — трафик не идёт через секции"))
    try:
        subs = core.subscription_info(saved_config())
    except (UnikopError, OSError, ValueError):
        subs = {}
    unsent = _read_state().get("unsent_at") or 0
    for key, i in subs.items():
        name = key.split("/", 1)[-1]
        if i.get("unreached") and (i.get("error_at") or 0) <= unsent <= now:
            # 0.8.5: Telegram could not be reached after it either: the internet was gone, and the first words after an
            # outage blamed a provider that was fine. Its next try tells: 5 minutes to an hour later
            out["sub:" + key] = ("starting", None)
        elif i.get("error"):
            out["sub:" + key] = ("failed", tr("подписка «%s» не скачалась: %s") % (name, str(i["error"])[:200]))
        ui = i.get("userinfo") or {}
        total, used, expire = ui.get("total") or 0, ui.get("used") or 0, ui.get("expire") or 0
        if total and total - used < total / 10:
            left = max(0, total - used)  # 0.8.5: «0.0 ГБ» was said of the last 50 МБ; not «0 МБ» of the very last
            out["quota:" + key] = ("low" if left else "out", tr("подписка «%s»: осталось %s трафика") % (name, _gb(max(left, 1024 ** 2))) if left else
                                   tr("подписка «%s»: трафик закончился") % name)
        if expire and expire - now < 3 * 86400:
            out["expire:" + key] = ("soon" if expire > now else "expired", tr("подписка «%s» заканчивается %s") % (name, time.strftime("%d.%m %H:%M", time.localtime(expire)))
                                    if expire > now else tr("подписка «%s»: срок истёк") % name)
    try:
        from . import applycheck
        ac = applycheck.read_state() or {}
        if ac.get("state") == "rolled_back" and ac.get("by") == "auto":
            out["rollback:" + str(ac.get("id"))] = ("done", tr("после «Применить» пропал интернет — прежняя конфигурация вернулась сама"))
    except (UnikopError, OSError, ValueError):
        pass
    try:
        from . import update
        c = update.cached() or {}
        if c.get("newer") and c.get("latest"):
            v = c["latest"].get("label") or c["latest"].get("version")
            out["update:" + str(v)] = ("new", tr("доступна unikop %s — обновить: Настройки → Система") % v)
    except (UnikopError, OSError, ValueError):
        pass
    return out


KIND = {"server": "server", "bypass": "server", "partly": "server", "dns": "dns", "service": "service", "sub": "subscription", "quota": "subscription",
        "expire": "subscription", "rollback": "rollback", "update": "update"}
BACK = {"server": lambda tag: tr("сервер секции «%s» снова отвечает") % _target_name(tag),
        "bypass": lambda name: tr("секция «%s» снова идёт через VPN") % name,
        "partly": lambda name: tr("секция «%s» снова работает, как настроена") % name,
        "dns": lambda _: tr("DNS ядра для устройств снова отвечает"),
        "service": lambda tag: tr("служба unikop больше не перезапускается") if tag == "loop" else tr("служба unikop снова работает")}


SECTION = ("bypass", "partly")  # 0.8.0: of bypass.py
OVER = {"out": "low", "expired": "soon"}  # 0.7.1: what is over, and the value 0.7.0 has for it


def tick(now=None, send_fn=None):
    """The timer's part. Returns the number of messages sent (None when alerts are off)."""
    s = settings()
    if not s.get("token") or not s.get("chat_id"):
        return None
    now = now or time.time()
    st = _read_state()
    first = "seen" not in st
    seen = st.get("seen") or {}
    # the service's «down since» lives in the state too
    if core.service_state() != "active" and not os.path.exists(core.stopped_path()):
        st["service_down_since"] = min(st.get("service_down_since") or now, now)  # 0.8.5: the clock may be set back
    else:
        st.pop("service_down_since", None)
    n = core.service_restarts()
    if n is not None:
        log = [x for x in st.get("restart_log") or [] if isinstance(x, list) and len(x) == 2 and now - x[0] <= LOOP_WINDOW]
        if log and n < log[-1][1]:
            log = []  # the counter starts again when the unit is reset
        st["restart_log"] = (log + [[int(now), n]])[-40:]
    looked = st.get("looked_at") or now
    if str(st.get("summary_week") or "") <= _week_key(now):
        st.pop("summary_ahead", None)
    else:
        # 0.8.5: noted by a clock that ran ahead: no summary came until that week. Or this one is behind, as after a start
        # before NTP: that passes within the hour. On a Monday before SUMMARY_HOUR it is the week before: this one's is
        # still to come
        since = st["summary_ahead"] = min(st.get("summary_ahead") or now, now)
        if now - since >= 3600:
            st["summary_week"] = _week_key(since - SUMMARY_HOUR * 3600)
            del st["summary_ahead"]
    ended = _note_outages(st, now)
    _note_quota(st, now)
    _write_state(st, 1024)
    # 0.4.8: Telegram did not answer a moment ago: not 20 s of waiting on every run. 0.8.5: but what begins and ends
    # meanwhile (up to 32 minutes) is noted, as what could not be sent. A pause longer than that is none: the clock was
    # set back, and nothing would be said until the old time comes again.
    paused = now < (st.get("retry_at") or 0) <= now + 32 * 60
    known = bypass.known()
    cur = facts(now)
    # 0.7.1: «over» is said apart from «running out». 0.7.0 has one value for both and would say either again after
    # a return to it, so seen keeps its value and ends has ours. A key without one was written by 0.7.0: what is
    # over was said, or is old news. Asked only about what is over: 0.7.0 leaves ends as it was, so after a renewal
    # there it is out of date.
    ends = st.get("ends") if isinstance(st.get("ends"), dict) else {}
    for key, value in list(seen.items()):
        if value in OVER.values():
            now_is = cur.get(key, (None,))[0]
            seen[key] = ends.get(key, now_is) if OVER.get(now_is) == value else value
    wanted = set(s.get("events") if isinstance(s.get("events"), list) else EVENTS)
    active = core.service_state() == "active"
    # 0.8.0: nothing is known while an apply is under way
    sure, on = active and known and bypass.known(), bypass.running() if active else {}
    watched, targets = (core.failover_targets(), bypass.through()) if active else (set(), {})

    def through(name):
        """Whether the section's servers answer: "up", "down", "" not checked yet, None: it does not go through any."""
        return cur.get("server:" + targets[name], ("",))[0] if targets.get(name) in watched else None
    # 0.8.0: another server or an auto-select in place of the silent one: the same trouble goes on, or ends
    for key in [k for k, v in seen.items() if sure and v == "down" and k.startswith("server:") and k[7:] not in watched]:
        new = targets.get(_section_of(key[7:], list(on.values())))
        if new in watched:
            seen.setdefault("server:" + new, "down")
    msgs = []  # (key, text, recovery)
    quiet_values = ("starting", "up")  # states, not news
    for key, (value, text) in cur.items():
        if seen.get(key) != value and value not in quiet_values and KIND[key.split(":", 1)[0]] in wanted:
            msgs.append((key, text, False))
    for key, value in seen.items():
        kind = key.split(":", 1)[0]
        if kind not in BACK or (value != "down" and kind not in SECTION) or KIND[kind] not in wanted:
            continue
        if kind in ("server", "dns"):
            back = cur.get(key, (None,))[0] == "up"  # 0.4.8: a check that went through, not a wiped state
            if kind == "server" and sure and (key[7:] not in targets.values() or "bypass:" + _target_name(key[7:]) in cur):
                back = False  # 0.8.0: «Напрямую» stands first in it now: that is what answered
        elif kind in SECTION:
            # not of a section deleted, switched off or sent elsewhere on purpose; through the VPN only if it answers
            name = key.split(":", 1)[1]
            back = sure and key not in cur and name in on and (
                through(name) == "up" if kind == "bypass" else
                "bypass:" + name not in cur and through(name) in (("up", None) if "bypass:" + name not in seen else (None,)))
        else:
            back = key not in cur and core.service_state() == "active"  # stopped by the owner: not «работает»
        if back:
            msgs.append((key, BACK[kind](key.split(":", 1)[-1]), True))
    new_seen = {k: v for k, (v, _) in cur.items() if v not in quiet_values}
    # 0.4.8: a server or DNS not checked yet (the core is down or just restarted) keeps what was seen —
    # while something still watches it: a section deleted or set to «Блокировать», DNS set to UniFi's,
    # forget it, or its next «не отвечает» would never be said
    resting = bypass.resting() if active else set()
    for key, value in seen.items():
        kind, _, tag = key.partition(":")
        if kind in ("server", "dns") and key not in cur and \
                (not active or (tag in watched or tag in {targets.get(x) for x in resting} if kind == "server" else
                                bool(core.run_dns_port()))):
            new_seen[key] = value
        elif kind == "sub" and key in cur and cur[key][0] == "starting":  # 0.8.5: told already: not again after its next try
            new_seen[key] = value
        # 0.8.0: said once: a section off by its schedule comes back tomorrow with the same news
        elif kind in SECTION and (cur[key][0] == "starting" if key in cur else not sure or tag in resting or
                                  (tag in on and (through(tag) == "" or
                                                  (kind == "partly" and ("bypass:" + tag in cur or through(tag) == "down"))))):
            new_seen[key] = value
        # 0.8.5: no servers in the section since a moment ago (bypass.facts waits before it says so): what was said of
        # its server is not over, and gets its end when that answers again
        elif kind == "server" and key not in cur and value == "down" and \
                cur.get("bypass:" + str(_section_of(tag, list(on.values()))), ("",))[0] == "starting":
            new_seen[key] = value
    # 0.8.5: trouble that began and ended while Telegram could not be reached (a provider blocks it, and the way to it
    # was the very server that failed) was never said. {key: [since, its words, until or 0, 1 if with breaks]}: said once
    # it is over.
    missed = {k: list(m) for k, m in (st.get("missed") or {}).items()
              if k not in seen and KIND[k.split(":", 1)[0]] in wanted and not (m[2] and now - m[2] > WEEK)}
    for key, m in missed.items():
        kind, _, tag = key.partition(":")
        if key in cur:
            over = cur[key][0] == "up"
        else:  # not checked yet, off by its schedule: not known
            over = sure and tag not in resting and not (tag in watched if kind == "server" else kind == "dns" and core.run_dns_port())
        if looked > now:  # the clock was set back: the times go with it, or it would end before it began
            m[0], m[2] = (t and t - int(looked - now) for t in (m[0], m[2]))
        # as the summary counts it: known up to where the router went off or the service stopped for long
        if ended is not None and not m[2] and (kind != "service" or now - looked > UNSEEN):
            m[2] = max(m[0], int(ended))
        if over:
            m[2] = m[2] or int(now)
        elif m[2] and key in cur and cur[key][0] not in quiet_values:
            m[2:] = [0, 1]  # it is back: still one message, but not of one long failure
        if over and len(msgs) < MAX_PER_TICK - 1:  # one place is the summary's; the rest on the next run
            msgs.append((key, tr("%s (с %s до %s%s; сообщить сразу не вышло: не было связи с Telegram)") % (
                m[1], *(time.strftime("%d.%m %H:%M", time.localtime(t)) for t in (m[0], m[2])), tr(", с перерывами") if m[3:] else ""), False))
    # the same trouble again while the last one was not told of yet: one message, from when it all began
    for i, (key, text, recovery) in enumerate(msgs):
        m = missed.get(key)
        if m and m[3:] and not recovery and cur.get(key, ("up",))[0] not in quiet_values:
            msgs[i] = (key, tr("%s (с %s, с перерывами; сообщить сразу не вышло: не было связи с Telegram)") % (
                text, time.strftime("%d.%m %H:%M", time.localtime(m[0]))), recovery)
    if first:
        msgs = []  # alerts just turned on: what is, is noted
    week = _summary_due(st, now) if "summary" in wanted and not paused else None
    if week and first:
        _mark_summary(week)  # alerts just turned on, on a Monday: the summary starts next week
    elif week:
        try:
            text = summary(now)
        except Exception as exc:  # 0.7.1: the summary must not cost the other alerts
            print(tr("предупреждение: ") + tr("уведомления: %s") % type(exc).__name__, file=sys.stderr)
            text = ""
        if text:
            msgs.insert(0, ("summary:" + week, text, False))  # first: never folded into «и ещё N»
        elif text is None:
            _mark_summary(week)  # nothing to tell this week: not asked again every 30 s
    sent, error, unsent = 0, None, msgs if paused else []
    t0 = time.monotonic()
    for i, (key, text, _) in enumerate(() if paused else msgs[:MAX_PER_TICK]):
        if i and time.monotonic() - t0 > SEND_BUDGET:
            unsent = msgs[i:]  # 0.4.8: a slow Telegram does not hold the timer; the rest go on the next run
            break
        try:
            if send_fn:
                send_fn(text, now, s)
            else:
                send_news(key, text, now, s, bool(st.get("fails")))
            sent += 1
            if key.startswith("summary:"):
                _mark_summary(key.split(":", 1)[1])
        except UnikopError as exc:
            error, unsent = str(exc), msgs[i:]
            break
    if len(msgs) > MAX_PER_TICK and not error and not unsent:
        try:
            (send_fn or send)(tr("и ещё %d — подробности в панели") % (len(msgs) - MAX_PER_TICK), now, s)
        except UnikopError as exc:
            error, unsent = str(exc), msgs[MAX_PER_TICK:]
    # 0.4.8: what did not go out is news on the next try too, whether none or some went before it
    for key, text, recovery in unsent:
        if key.startswith("summary:"):
            continue  # not a state: _summary_due asks again
        if recovery or key in seen:
            new_seen[key] = seen[key]
        else:
            new_seen.pop(key, None)
            if key.split(":", 1)[0] in BACK:
                missed.setdefault(key, [int(now), text, 0])
            if KIND[key.split(":", 1)[0]] == "server":
                # 0.8.5: nor does it replace what was said of the section: its «снова …» would never come
                new_seen.update({k: v for k, v in seen.items() if k not in new_seen and KIND.get(k.split(":", 1)[0]) == "server"
                                 and _key_section(k) == _key_section(key)})
    told = {k for k, _, _ in msgs} - {k for k, _, _ in unsent}
    st = _read_state()
    st.update(seen={k: OVER.get(v, v) for k, v in new_seen.items()}, missed={k: m for k, m in missed.items() if k not in told},
              ends={k: v for k, v in new_seen.items() if v in OVER or v in OVER.values()})
    if not paused:  # or the pause goes on, and what the panel says of it
        st["error"] = error
    if paused or error:
        st["unsent_at"] = int(now)
    if error:
        st["fails"] = n = min(int(st.get("fails") or 0) + 1, 6)
        st["retry_at"] = int(now) + 60 * 2 ** (n - 1)  # 1, 2, 4 … 32 minutes
    elif not paused:
        st.pop("fails", None)
        st.pop("retry_at", None)
    if sent:
        st["sent_at"] = int(now)
    _write_state(st)
    return sent


# ---------------------------------------------------------------- 0.5.0: the weekly summary

def names_path():
    return os.path.join(core.P.run, "device-names.json")


def save_names(names):
    """Device names from UniFi's client list, as the panel got them (the router itself has only IPs)."""
    if not isinstance(names, dict):
        raise UnikopError(tr("names: нужен объект {ip: имя}"))
    clean = {}
    for ip, name in list(names.items())[:1000]:
        ip, name = str(ip)[:45], " ".join(str(name or "").split())[:60]
        if re.match(r"^[0-9A-Fa-f.:]+$", ip) and name:
            clean[ip] = name
    old = device_names()
    if clean != {k: old.get(k) for k in clean}:
        old.update(clean)
        core.write_atomic(names_path(), json.dumps(dict(list(old.items())[-1000:]), ensure_ascii=False), 0o600)
    return {"names": len(clean)}


def device_names():
    try:
        with open(names_path(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _note_outages(st, now):
    """Server outages for the summary, whatever alerts are chosen: [[target, start, end or 0]], 8 days.
    Returns when what is known ended: the router was off, the service is stopped; None: it goes on."""
    out = [o for o in st.get("outages") or [] if isinstance(o, list) and len(o) == 3 and (not o[2] or now - o[2] <= WEEK + 86400)]
    # 0.7.1: an outage goes on only while somebody looks: it ends where the router went off or the service
    # stopped for long. A server still dead afterwards begins a new one.
    end, looked, down = None, st.get("looked_at"), st.get("service_down_since")
    if looked and now - looked > UNSEEN:
        end = looked
    elif core.service_state() != "active" and (os.path.exists(core.stopped_path()) or (down and now - down >= SERVICE_GRACE)):
        end = min(now, down or now)
    if end is not None:
        for o in out:
            if not o[2]:
                o[2] = max(o[1], int(end))
    st["looked_at"] = int(now)
    if core.service_state() == "active":
        health = core.failover_health()
        for tag, h in health.items():
            open_ = [o for o in out if o[0] == tag and not o[2]]
            if h == "down" and not open_:
                out.append([tag, int(now), 0])
            elif h == "up":
                for o in open_:
                    o[2] = int(now)
        # A section gone or no longer watched: its outage ends here. One only not checked yet (an apply,
        # a scheduled one too, forgets the checks) goes on (review: it was counted again on every apply).
        watched = core.failover_targets()
        for o in out:
            if not o[2] and o[0] not in health and o[0] not in watched:
                o[2] = int(now)
    st["outages"] = out[-200:]
    return end


def _note_quota(st, now):
    """0.6.0: what each subscription has used, the last figure of every day for a month: from it the bot
    says how long the rest will last."""
    if now - (st.get("quota_at") or 0) < 600 and now >= (st.get("quota_at") or 0):
        return
    st["quota_at"] = int(now)
    try:
        subs = core.subscription_info(saved_config())
    except (UnikopError, OSError, ValueError):
        return
    log, day = st.get("quota") if isinstance(st.get("quota"), dict) else {}, time.strftime("%Y-%m-%d", time.localtime(now))
    out = {}
    for key, i in subs.items():
        days = [x for x in log.get(key) or [] if isinstance(x, list) and len(x) == 3 and x[0] != day]
        ui = i.get("userinfo") or {}
        if ui.get("total"):
            # when the provider said it, not now: a subscription read twice a day has no newer figure
            days.append([day, int(i.get("userinfo_at") or now), int(ui.get("used") or 0)])
        if days:
            out[key] = days[-31:]
    st["quota"] = out


def quota_days(log, left):
    """Days the rest of the traffic will last at the pace of the last two weeks; None: too early to say.
    Only since the counter was last reset (a new month of the subscription)."""
    pts = [(x[1], x[2]) for x in log or []][-14:]
    for i in range(len(pts) - 1, 0, -1):
        if pts[i][1] < pts[i - 1][1]:
            pts = pts[i:]
            break
    if len(pts) < 2 or pts[-1][0] - pts[0][0] < 1.5 * 86400 or pts[-1][1] <= pts[0][1]:
        return None
    return left / ((pts[-1][1] - pts[0][1]) / ((pts[-1][0] - pts[0][0]) / 86400.0))


def _week_key(now):
    return time.strftime("%G-W%V", time.localtime(now))


def _summary_due(st, now):
    """The week's key once Monday 10:00 has come and this week's summary has not gone yet — on Monday or
    later in the week (review: Telegram away, or the router off, for the rest of Monday lost it)."""
    lt = time.localtime(now)
    if lt.tm_wday < SUMMARY_WEEKDAY or (lt.tm_wday == SUMMARY_WEEKDAY and lt.tm_hour < SUMMARY_HOUR):
        return None
    week = _week_key(now)
    # "2026-W51" keys sort as weeks do: a clock set back is no new week
    return week if week > str(st.get("summary_week") or "") else None


def _mark_summary(week):
    st = _read_state()
    st["summary_week"] = week
    _write_state(st)


def _gb(n):
    n = float(n or 0)
    if n >= 1024 ** 3:
        return tr("%.1f ГБ") % (n / 1024 ** 3)
    return tr("%d МБ") % round(n / 1024 ** 2)


def running_names():
    """The sections the core runs: a rename or a deletion only saved is not there yet (runningSectionNames in the panel)."""
    return {s["name"] for s in (core.applied_config() or {}).get("sections") or []}


def _traffic_of(key, sections, running=()):
    """0.7.1: _section_of for what the history holds: the traffic of a section renamed or deleted since is said by
    its old name (as tagLabel in the panel does), not mixed into «Другое». running: running_names()."""
    m = re.match(r"^(?:fo:|watch:)?(?:(?:ut|fb|sel|s):([^/:|]+)$|([^/:|]+)/.)", key)
    name = m and (m.group(1) or m.group(2))
    if not name or any(x["name"] == name for x in sections):
        return _section_of(key, sections)
    return name if name in running else tr("%s (секции больше нет)") % name


@functools.lru_cache(maxsize=64)
def _destinations(text):
    return parse_destinations(text)


# What a rule catches, the main thing first (generator.py): a rule with a list or a site is that section's
# whatever ports and devices narrow it.
RULE_CATCHES = (("rule_set",), ("domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"),
                ("port", "port_range"), ("source_ip_cidr",), ("inbound",))


def _conditions(sec):
    """A section's conditions under the names a rule has them; None where it means any."""
    out = dict(_destinations(str(sec.get("destinations") or "")))
    out["rule_set"] = [catalog.key(x) + ip for x in sec.get("lists") or [] for ip in ("", "-ip")] + \
        [rule_set_key(x.get("url") or "", bool(x.get("with_ips"))) for x in sec.get("rule_sets") or []]
    ports, ranges = parse_ports(sec.get("ports"))
    out["port"], out["port_range"] = [str(p) for p in ports], ranges
    out["devices"] = parse_devices(sec.get("devices"))
    out["entries"] = ["in-%s" % e for e in sec.get("entries") or []]
    out["source_ip_cidr"] = parse_devices(sec.get("all_traffic_devices")) + (out["devices"] if sec.get("all_traffic") else [])
    out["inbound"] = (out["entries"] or None) if sec.get("all_traffic") else []
    return out


def _rule_section(rule, block, sections):
    """The «Напрямую» or «Блокировать» section a rule was made from (ruleSection in the panel), or None.
    sing-box prints a rule as «domain_suffix=[ru xn--p1ai] port=443 => route(direct)», a long list cut at three."""
    head = rule.split("=>")[0]
    if head.startswith("!"):  # «only our own inbounds»
        return None
    said = {k: re.sub(r"^\[|(\.\.\.)?\]$", "", v).split() for k, v in re.findall(r"([a-z_]+)=(\[[^\]]*\]|\S+)", head)}
    group = next((g for g in RULE_CATCHES if any(k in said for k in g)), ())
    best, top = None, -1
    for sec in sections:
        # 0.7.1: a section that lets through did not block, and the other way round
        if sec.get("enabled", True) is False or sec.get("action") == "connection" or (sec.get("action") == "block") != block:
            continue
        try:
            own = _conditions(sec)
        except ValueError:  # edited over SSH: nothing to compare with
            continue
        if group == ("port", "port_range") and (own["rule_set"] or sec.get("destinations")):
            continue  # there the ports only narrow
        known = [v in own.get(k, []) if own.get(k, []) is not None else v.startswith("in-")
                 for k in group if k != "domain_regex" for v in said.get(k, [])]
        if not any(known) and not any(x in head for x in own.get("domain_regex", [])):
            continue
        # sections that share a site differ in what else the rule says
        score = 8 * all(known) + sum(said.get(k, []) == own[of][:cut] for k, of, cut in (
            ("source_ip_cidr", "devices", 3), ("port", "port", None), ("port_range", "port_range", None))) + \
            (2 if said.get("inbound", []) == own["entries"] else not own["entries"])
        if score > top:
            best, top = sec, score
    return best


def _section_of(key, sections):
    """A traffic target as the panel says it (ruleSection, tagSection in the panel): the section, or
    «Напрямую, без секции» / «Блокировать»."""
    m = re.match(r"^(direct|block)\|(.*)$", key, re.S)
    if m:
        # the rule may be cut before its «=>» (History.target_of); «final» names nothing
        sec = _rule_section(m.group(2), m.group(1) == "block", sections)
        if sec:
            return sec["name"]
        return tr("Блокировать") if m.group(1) == "block" else tr("Напрямую, без секции")
    t = re.sub(r"^(fo:|watch:)", "", key)
    t = re.sub(r"^(ut|fb|sel|s):", "", t)
    for sec in sections:
        if t == sec["name"] or t.startswith(sec["name"] + "/"):
            return sec["name"]
    return tr("Другое")


def bypass_by_section(got, sections=None):
    """0.8.0: {section: bytes} of {target: bytes} that went past the VPN, the largest first."""
    sections = (saved_config().get("sections") or []) if sections is None else sections
    out, names = {}, running_names()
    for k, n in (got.items() if isinstance(got, dict) else ()):
        if isinstance(n, (int, float)) and n > 0:
            name = _traffic_of(k, sections, names)
            out[name] = out.get(name, 0) + int(n)
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


BYPASS_SAID = 1 << 20  # less than a megabyte past the VPN is not worth a line


def _read_days(since_day, until_day):
    """Days since_day ≤ day < until_day of run/history.json; whatever is malformed there is skipped."""
    try:
        with open(os.path.join(core.P.run, "history.json"), encoding="utf-8") as f:
            days = json.load(f).get("days") or {}
    except (OSError, ValueError, AttributeError):
        return {}
    if not isinstance(days, dict):
        return {}
    return {k: v for k, v in days.items() if isinstance(v, dict) and since_day <= str(k) < until_day}


def summary(now=None):
    """The last 7 days in one message; None when there is nothing to tell."""
    now = now or time.time()
    # review of 0.5.0: the 7 whole days before today, midnight to midnight: Monday's summary is last
    # Monday to Sunday, and no morning is counted in two summaries
    lt = time.localtime(now)
    until = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    since = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - 7, 0, 0, 0, 0, 0, -1))
    days = _read_days(time.strftime("%Y-%m-%d", time.localtime(since)), time.strftime("%Y-%m-%d", lt))
    devices, targets, past = {}, {}, {}
    for day in days.values():
        devs, tgts = day.get("devices"), day.get("targets")
        for k, n in (day["bypass"].items() if isinstance(day.get("bypass"), dict) else ()):
            if isinstance(n, (int, float)):
                past[k] = past.get(k, 0) + int(n)
        for ip, ud in (devs.items() if isinstance(devs, dict) else ()):
            if isinstance(ud, list) and len(ud) == 2 and all(isinstance(x, (int, float)) for x in ud):
                d = devices.setdefault(ip, [0, 0])
                d[0] += int(ud[0])
                d[1] += int(ud[1])
        for k, n in (tgts.items() if isinstance(tgts, dict) else ()):
            if isinstance(n, (int, float)):
                targets[k] = targets.get(k, 0) + int(n)
    cfg = saved_config()
    sections = cfg.get("sections") or []
    lines = []
    total = sum(u + d for u, d in devices.values())
    if total:
        lines.append(tr("Трафик за неделю: %s (загрузка %s, отдача %s)") % (
            _gb(total), _gb(sum(d for _, d in devices.values())), _gb(sum(u for u, _ in devices.values()))))
        names = device_names()
        top = sorted(devices.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))
        lines.append("")
        lines.append(tr("Устройства:"))
        for ip, (u, d) in top[:TOP]:
            lines.append("  %s — %s" % ("%s (%s)" % (names[ip], ip) if names.get(ip) else ip, _gb(u + d)))
        if len(top) > TOP:
            lines.append("  " + tr("ещё %d — %s") % (len(top) - TOP, _gb(sum(u + d for _, (u, d) in top[TOP:]))))
        by_section, running = {}, running_names()
        for k, n in targets.items():
            name = _traffic_of(k, sections, running)
            by_section[name] = by_section.get(name, 0) + n
        lines.append("")
        lines.append(tr("Секции:"))
        for name, n in sorted(by_section.items(), key=lambda kv: -kv[1])[:8]:
            lines.append("  %s — %s" % (name, _gb(n)))
        past = {k: n for k, n in bypass_by_section(past, sections).items() if n >= BYPASS_SAID}
        if past:
            lines.append("")
            lines.append(tr("Мимо VPN, пока серверы не отвечали или их не было:"))
            for name, n in list(past.items())[:TOP]:
                lines.append("  %s — %s" % (name, _gb(n)))
    outages = {}
    for tag, start, end in _read_state().get("outages") or []:
        end = min(end or now, until)
        if end <= since or start >= until:
            continue
        o = outages.setdefault(_target_name(tag), [0, 0])
        o[0] += 1
        o[1] += end - max(start, since)
    lines.append("")
    if outages:
        lines.append(tr("Серверы не отвечали:"))
        for name, (n, secs) in sorted(outages.items(), key=lambda kv: -kv[1][1]):
            lines.append("  " + tr("«%s» — %d раз, всего %s") % (name, n, _duration(secs)))
    elif sections and any(s.get("action") == "connection" for s in sections):
        lines.append(tr("Серверы: отказов не было."))
    try:
        subs = core.subscription_info(cfg)
    except (UnikopError, OSError, ValueError):
        subs = {}
    sub_lines = []
    for key, i in subs.items():
        ui = i.get("userinfo") or {}
        total_q, used, expire = ui.get("total") or 0, ui.get("used") or 0, ui.get("expire") or 0
        parts = []
        if total_q:
            parts.append(tr("осталось %s из %s") % (_gb(max(0, total_q - used)), _gb(total_q)))
        if expire:
            parts.append(tr("до %s") % time.strftime("%d.%m.%Y", time.localtime(expire)))
        if parts:
            sub_lines.append("  «%s» — %s" % (key.split("/", 1)[-1], ", ".join(parts)))
    if sub_lines:
        lines.append("")
        lines.append(tr("Подписки:"))
        lines += sub_lines
    body = "\n".join(lines).strip()
    if not total and not outages and not sub_lines:
        return None
    return tr("сводка за неделю") + "\n\n" + body


def _duration(secs):
    secs = int(secs)
    if secs < 3600:
        return tr("%d мин") % max(1, round(secs / 60))
    if secs < 86400:
        return tr("%.1f ч") % (secs / 3600)
    return tr("%.1f дн") % (secs / 86400)


def send_summary():
    """«Прислать сводку сейчас» in the panel."""
    text = summary()
    if not text:
        raise UnikopError(tr("за неделю нечего сообщить: трафика не было, серверы не отказывали, у подписок нет остатка"))
    send_news("summary", text, asked=True)
    _retry_now(sent=True)
    return info()
