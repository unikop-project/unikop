"""0.4.7: quick fixes on «Отладка» — what an owner would otherwise do over SSH when something sticks.

conntrack   the gateway's connection table: after a WAN change a stale entry can keep a tunnel or a
            device on an old path (the 0.4.6 «Нет VPN Client»); a flush lets every flow start afresh.
dns         UniFi's own DNS cache (dnsmasq): a name that resolved wrong a minute ago resolves again.
connections the core's open connections: apps reconnect, by the rules and servers in force now.
direct      every section's traffic goes direct for a while (the core's Clash mode «Direct», a rule the
            generator puts before the sections), then back by itself: a way out that needs no SSH and
            no apply, and does not stay on by mistake.
"""
import os
import shutil
import time

from . import core
from .core import UnikopError, write_atomic
from .i18n import tr

DIRECT_MODE, RULE_MODE = "Direct", "Rule"
DIRECT_MINUTES = (15, 30, 60, 120)


def direct_path():
    return os.path.join(core.P.run, "direct-until")


def direct_until():
    """Epoch seconds «Всё напрямую» ends at, or None when it is off."""
    try:
        with open(direct_path()) as f:
            return int(float(f.read().strip()))
    except (OSError, ValueError):
        return None


def _close_connections():
    try:
        core.clash("/connections", "DELETE")
    except UnikopError:
        pass  # the core is restarting: nothing is open to close


def set_direct(minutes, now=None):
    """minutes > 0: everything direct until then; 0: the sections again. The open connections are
    closed so they reopen on the new path at once."""
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        raise UnikopError(tr("минуты: нужно число"))
    if minutes > 0:
        if core.service_state() != "active":
            raise UnikopError(tr("служба не работает: трафик и так не идёт через секции"))
        minutes = min(minutes, max(DIRECT_MINUTES))
        core.clash("/configs", "PATCH", {"mode": DIRECT_MODE})
        # sing-box ignores a mode its config has no rule for and still answers 204: a core still running
        # a config from before 0.4.7 would leave everything going through the sections, unsaid.
        if (core.clash("/configs") or {}).get("mode") != DIRECT_MODE:
            raise UnikopError(tr("ядро работает с конфигурацией прежней версии — нажмите «Применить» и повторите"))
        os.makedirs(core.P.run, mode=0o700, exist_ok=True)
        write_atomic(direct_path(), str(int((now or time.time()) + minutes * 60)))
    else:
        if os.path.exists(direct_path()):
            os.unlink(direct_path())
        if core.service_state() == "active":
            core.clash("/configs", "PATCH", {"mode": RULE_MODE})
    _close_connections()
    return {"direct_until": direct_until()}


def maint(now=None):
    """Each timer tick: «Всё напрямую» ends on time; a core left in Direct with no end set (the mode is
    kept in its cache file: a crash, a hand edit) goes back to the sections."""
    until = direct_until()
    if until is not None and until <= (now or time.time()):
        set_direct(0)
        return tr("«Всё напрямую» закончилось — трафик снова идёт по секциям")
    if until is None and core.service_state() == "active":
        try:
            mode = str(core.clash("/configs").get("mode") or "")
        except UnikopError:
            return None
        if mode.lower() == DIRECT_MODE.lower():
            core.clash("/configs", "PATCH", {"mode": RULE_MODE})
            _close_connections()
            return tr("ядро оставалось в режиме «Всё напрямую» без срока — секции включены снова")
    return None


def flush_conntrack():
    if not shutil.which("conntrack"):
        raise UnikopError(tr("на роутере нет программы conntrack"))
    core.run("conntrack", "-F", check=False, timeout=15)
    return tr("Таблица соединений сброшена: устройства и туннели переподключатся сами за несколько секунд.")


def flush_dns():
    p = core.run("pkill", "-HUP", "-x", "dnsmasq", check=False, timeout=5)
    if p.returncode != 0:
        raise UnikopError(tr("DNS UniFi (dnsmasq) не найден — очищать нечего"))
    return tr("Кэш DNS роутера очищен. У устройств свой кэш: если сайт не открылся, переподключите устройство к сети.")


def close_connections():
    if core.service_state() != "active":
        raise UnikopError(tr("служба не работает: открытых соединений нет"))
    core.clash("/connections", "DELETE")
    return tr("Соединения ядра закрыты: приложения откроют их заново по текущим правилам и серверам.")


def run_fix(name, body=None):
    """POST /api/fix/<name>: {"note": what was done, "direct_until": …}."""
    body = body or {}
    if name == "direct":
        out = set_direct(body.get("minutes", 0))
        out["note"] = tr("Всё идёт напрямую, секции не действуют.") if out["direct_until"] else \
            tr("Трафик снова идёт по секциям.")
        return out
    fixes = {"conntrack": flush_conntrack, "dns": flush_dns, "connections": close_connections}
    if name not in fixes:
        raise UnikopError(tr("не найдено"))
    with core.locked():
        note = fixes[name]()
    return {"note": note, "direct_until": direct_until()}
