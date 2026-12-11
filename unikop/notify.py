"""0.4.8: alerts in Telegram — only alerts, no bot to talk to.

The maintenance timer (every 30 s) looks at what the router already knows and writes when it changes:

    server      a section's server stopped answering (its traffic went direct or is blocked), and back
    subscription a subscription failed to download; traffic or time running out (subscription-userinfo)
    dns         the core's DNS for the devices stopped answering (devices are on UniFi's meanwhile)
    service     the core is not running and nobody stopped it; it runs again
    rollback    «Применить» took the internet away and the previous config came back
    update      a new unikop version

The first look after alerts are turned on only notes the state: no flood of «новое» for what already was.
Quiet hours: messages still come, without a sound.

Settings in /data/unikop/telegram.json (0600): {"token", "chat_id", "events": [...], "quiet": "23-8",
"api": "https://api.telegram.org"}. The token never goes back to the panel or into a log: errors are
told without the request's URL. Where api.telegram.org is blocked, the message goes through the
section of «Скачивать через секцию» when the direct way fails, or through an «api» of one's own (a
Bot API proxy).
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import core
from .core import UnikopError
from .i18n import tr

EVENTS = ("server", "subscription", "dns", "service", "rollback", "update")
API = "https://api.telegram.org"
TOKEN_RE = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{30,50}$")
QUIET_RE = re.compile(r"^(\d{1,2})-(\d{1,2})$")
SEND_BUDGET = 25  # after this many seconds of a timer run no new message is started (one may take ~20 s)
MAX_PER_TICK = 6
SERVICE_GRACE = 120  # a restart or an apply takes the core down for seconds: not an alert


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


def info():
    """For the panel: never the token, only that there is one and its bot's id."""
    s = settings()
    tok = str(s.get("token") or "")
    st = _read_state()
    return {"set": bool(tok), "bot": tok.split(":", 1)[0] if tok else None, "chat_id": s.get("chat_id") or "",
            "events": s.get("events") if isinstance(s.get("events"), list) else list(EVENTS),
            "quiet": s.get("quiet") or "", "api": s.get("api") or "", "all_events": list(EVENTS),
            "last_error": st.get("error"), "last_sent": st.get("sent_at"),
            "bot_name": s.get("bot_name") or "", "chat_name": s.get("chat_name") or ""}


def _clean_api(v):
    v = str(v or "").strip().rstrip("/")
    if not v:
        return ""
    u = urllib.parse.urlsplit(v)
    if u.scheme != "https" or not u.hostname or u.username or u.query or u.fragment:
        raise UnikopError(tr("адрес Bot API: нужен https://…, без логина и параметров"))
    return v


def save(token=None, chat_id=None, events=None, quiet=None, api=None):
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
            s["token"] = token
            s.pop("bot_name", None)
            try:  # 0.4.8: the bot's @name, so the panel can say which bot to open; not a reason to refuse
                me = _call("getMe", s=s)
                if isinstance(me, dict) and re.match(r"^[A-Za-z0-9_]{5,32}$", str(me.get("username") or "")):
                    s["bot_name"] = me["username"]
            except UnikopError:
                pass
            _write_state({})  # a new bot: the state is noted again, not sent
    if chat_id is not None:
        chat_id = str(chat_id).strip()
        if chat_id and not re.match(r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$", chat_id):
            raise UnikopError(tr("чат: число (id) или @имя канала"))
        if chat_id != s.get("chat_id"):
            s.pop("chat_name", None)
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
    if not s.get("token"):
        raise UnikopError(tr("сначала токен бота"))
    os.makedirs(core.P.root, exist_ok=True)
    core.write_atomic(path(), json.dumps(s, ensure_ascii=False) + "\n", 0o600)
    _retry_now()
    return info()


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


def _write_state(st):
    os.makedirs(core.P.run, mode=0o700, exist_ok=True)
    core.write_atomic(state_path(), json.dumps(st, ensure_ascii=False))


# ---------------------------------------------------------------- Telegram

def _quiet_now(quiet, now):
    m = QUIET_RE.match(quiet or "")
    if not m:
        return False
    a, b, hour = int(m.group(1)), int(m.group(2)), time.localtime(now).tm_hour
    if a == b:
        return False  # «8-8» is no window (save refuses it; a file written by hand may hold it)
    return a <= hour < b if a < b else hour >= a or hour < b


def _call(method, body=None, s=None, timeout=10):
    """One Bot API request: directly, then through «Скачивать через секцию» if the core has that way."""
    s = s or settings()
    if not s.get("token"):
        raise UnikopError(tr("уведомления не настроены: нет токена бота"))
    url = "%s/bot%s/%s" % (s.get("api") or API, s["token"], method)
    data = json.dumps(body or {}).encode()
    openers = [urllib.request.build_opener(core._HttpsOnlyRedirects)]
    try:
        via = core._proxy_opener()
    except Exception:  # no running core: only the direct way
        via = None
    if via is not None:
        openers.append(via)
    last = None
    for op in openers:
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            with op.open(req, timeout=timeout) as resp:
                answer = json.loads(resp.read(1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Telegram's own answer (a wrong token, chat, a bot not started): no other way changes it
            try:
                desc = json.loads(exc.read(4096).decode("utf-8")).get("description")
            except Exception:
                desc = None
            raise UnikopError(tr("Telegram ответил %s: %s") % (exc.code, str(desc or "—")[:200].replace(s["token"], "…")))
        except urllib.error.URLError as exc:  # no connection: the request did not reach Telegram
            last = getattr(exc, "reason", exc)
            continue
        except Exception as exc:
            # 0.4.8: cut mid-answer, a broken middlebox, not JSON. The message may have gone out already:
            # another way would send it twice, so only a read-only call tries one.
            last = exc
            if method == "sendMessage":
                break
            continue
        if not isinstance(answer, dict):
            raise UnikopError(tr("Telegram ответил не так, как ожидалось — проверьте адрес Bot API"))
        return answer.get("result")
    # never the URL: it holds the token
    raise UnikopError(tr("нет связи с Telegram: %s") % str(last or "—").replace(s["token"], "…"))


def send(text, now=None, s=None):
    s = s or settings()
    if not s.get("chat_id"):
        raise UnikopError(tr("не выбран чат: напишите боту и нажмите «Найти чат»"))
    _call("sendMessage", {"chat_id": s["chat_id"], "text": "unikop: " + text, "disable_web_page_preview": True,
                          "disable_notification": _quiet_now(s.get("quiet"), now or time.time())}, s)


def find_chat():
    """The chat of the last message someone wrote to the bot: the owner writes «/start», then this."""
    upd = _call("getUpdates", {"limit": 50, "timeout": 0})
    for u in reversed(upd if isinstance(upd, list) else []):
        msg = (u.get("message") or u.get("channel_post") or u.get("my_chat_member")) if isinstance(u, dict) else None
        chat = msg.get("chat") if isinstance(msg, dict) else None
        if isinstance(chat, dict) and chat.get("id") is not None:
            s = settings()
            who = chat.get("title") or " ".join(str(x) for x in (chat.get("first_name"), chat.get("last_name")) if x) or chat.get("username")
            s["chat_id"], s["chat_name"] = str(chat["id"]), str(who or "")[:64]
            core.write_atomic(path(), json.dumps(s, ensure_ascii=False) + "\n", 0o600)
            # 0.4.8: the panel suggests this button for «chat not found»: the old error and pause go with the old chat
            _retry_now(clear=True)
            return {"chat_id": s["chat_id"], "name": s["chat_name"] or s["chat_id"]}
    raise UnikopError(tr("бот не получал сообщений: напишите ему что-нибудь в Telegram и нажмите ещё раз"))


def test():
    send(tr("проверка уведомлений — всё работает"))
    _retry_now(sent=True)
    return info()


# ---------------------------------------------------------------- what is worth telling

def _target_name(tag):
    return re.sub(r"^(ut|fb|sel):", "", str(tag))


def facts(now=None):
    """{key: (value, text when it becomes this value or None)} of everything alerts look at."""
    now = now or time.time()
    out = {}
    state = core.service_state()
    if state == "active":
        # 0.4.8: "up" only from a check that went through; not checked yet = not here (see tick)
        for tag, health in core.failover_health().items():
            out["server:" + tag] = ("down", tr("сервер секции «%s» не отвечает — её трафик пошёл напрямую") % _target_name(tag)) \
                if health == "down" else ("up", None)
        dns = core.dns_health() if core.run_dns_port() else None
        if dns:
            out["dns"] = ("down", tr("DNS ядра для устройств перестал отвечать — устройства пока на DNS UniFi")) \
                if dns == "down" else ("up", None)
    stopped = os.path.exists(core.stopped_path())
    if state != "active" and not stopped and core.applied_revision():
        # down for a while, not a restart in progress
        since = _read_state().get("service_down_since") or now
        out["service"] = ("down" if now - since >= SERVICE_GRACE else "starting", tr("служба unikop не работает — трафик не идёт через секции"))
    try:
        cfg = core.load_config()
        subs = core.subscription_info(cfg)
    except (UnikopError, OSError, ValueError):
        subs = {}
    for key, i in subs.items():
        name = key.split("/", 1)[-1]
        if i.get("error"):
            out["sub:" + key] = ("failed", tr("подписка «%s» не скачалась: %s") % (name, str(i["error"])[:200]))
        ui = i.get("userinfo") or {}
        total, used, expire = ui.get("total") or 0, ui.get("used") or 0, ui.get("expire") or 0
        if total and total - used < total / 10:
            left = max(0, total - used) / 1024 ** 3
            out["quota:" + key] = ("low", tr("подписка «%s»: осталось %.1f ГБ трафика") % (name, left) if left else
                                   tr("подписка «%s»: трафик закончился") % name)
        if expire and expire - now < 3 * 86400:
            out["expire:" + key] = ("soon", tr("подписка «%s» заканчивается %s") % (name, time.strftime("%d.%m %H:%M", time.localtime(expire)))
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


KIND = {"server": "server", "dns": "dns", "service": "service", "sub": "subscription", "quota": "subscription",
        "expire": "subscription", "rollback": "rollback", "update": "update"}
BACK = {"server": lambda tag: tr("сервер секции «%s» снова отвечает") % _target_name(tag),
        "dns": lambda _: tr("DNS ядра для устройств снова отвечает"),
        "service": lambda _: tr("служба unikop снова работает")}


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
        st.setdefault("service_down_since", now)
    else:
        st.pop("service_down_since", None)
    _write_state(st)
    if now < (st.get("retry_at") or 0):
        return 0  # 0.4.8: Telegram did not answer a moment ago: not 20 s of waiting on every run
    cur = facts(now)
    wanted = set(s.get("events") if isinstance(s.get("events"), list) else EVENTS)
    msgs = []  # (key, text, recovery)
    quiet_values = ("starting", "up")  # states, not news
    for key, (value, text) in cur.items():
        if seen.get(key) != value and value not in quiet_values and KIND[key.split(":", 1)[0]] in wanted:
            msgs.append((key, text, False))
    for key, value in seen.items():
        kind = key.split(":", 1)[0]
        if kind not in BACK or value != "down" or KIND[kind] not in wanted:
            continue
        if kind in ("server", "dns"):
            back = cur.get(key, (None,))[0] == "up"  # 0.4.8: a check that went through, not a wiped state
        else:
            back = key not in cur and core.service_state() == "active"  # stopped by the owner: not «работает»
        if back:
            msgs.append((key, BACK[kind](key.split(":", 1)[-1]), True))
    new_seen = {k: v for k, (v, _) in cur.items() if v not in quiet_values}
    # 0.4.8: a server or DNS not checked yet (the core is down or just restarted) keeps what was seen —
    # while something still watches it: a section deleted or set to «Блокировать», DNS set to UniFi's,
    # forget it, or its next «не отвечает» would never be said
    active = core.service_state() == "active"
    watched = core.failover_targets() if active else set()
    for key, value in seen.items():
        kind, _, tag = key.partition(":")
        if kind in ("server", "dns") and key not in cur and \
                (not active or (tag in watched if kind == "server" else bool(core.run_dns_port()))):
            new_seen[key] = value
    if first:
        msgs = []  # alerts just turned on: what is, is noted
    sent, error, unsent = 0, None, []
    t0 = time.monotonic()
    for i, (key, text, _) in enumerate(msgs[:MAX_PER_TICK]):
        if i and time.monotonic() - t0 > SEND_BUDGET:
            unsent = msgs[i:]  # 0.4.8: a slow Telegram does not hold the timer; the rest go on the next run
            break
        try:
            (send_fn or send)(text, now, s)
            sent += 1
        except UnikopError as exc:
            error, unsent = str(exc), msgs[i:]
            break
    if len(msgs) > MAX_PER_TICK and not error and not unsent:
        try:
            (send_fn or send)(tr("и ещё %d — подробности в панели") % (len(msgs) - MAX_PER_TICK), now, s)
        except UnikopError as exc:
            error, unsent = str(exc), msgs[MAX_PER_TICK:]
    # 0.4.8: what did not go out is news on the next try too, whether none or some went before it
    for key, _, recovery in unsent:
        if recovery or key in seen:
            new_seen[key] = seen[key]
        else:
            new_seen.pop(key, None)
    st = _read_state()
    st.update(seen=new_seen, error=error)
    if error:
        st["fails"] = n = min(int(st.get("fails") or 0) + 1, 6)
        st["retry_at"] = int(now) + 60 * 2 ** (n - 1)  # 1, 2, 4 … 32 minutes
    else:
        st.pop("fails", None)
        st.pop("retry_at", None)
    if sent:
        st["sent_at"] = int(now)
    _write_state(st)
    return sent
