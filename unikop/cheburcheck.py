"""«Отладка»: is a site on the Russian block lists? Asked of cheburcheck.ru, only when the owner presses
the button: the address leaves the router, and the service keeps each request with the router's IP.

GET https://cheburcheck.ru/api/v1/check?target=<domain|IP> (no token) answers with «blocked» and why:
the RKN registry entry («rkn_domain»), blocked subnets of the site's addresses, CDNs under restriction
(«cdn_providers»), the CDN exception list («whitelist»). It is the list check only: a block the lists do
not show (TSPU, SNI) is not seen here. The service limits its rate (a burst of five already gets 429):
one request per MIN_INTERVAL seconds from this router, answers kept for an hour, a minute's pause after 429.
"""
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__, core
from .debug import DebugError, validate_host
from .i18n import tr

API = "https://cheburcheck.ru/api/v1/check?target="
SITE = "https://cheburcheck.ru/"
CACHE_SECONDS = 3600
MIN_INTERVAL = 15
PAUSE_429 = 60
MAX_BYTES = 512 * 1024
LIST_MAX = 16

_lock = threading.Lock()
_cache = {}          # target -> (time, result)
_state = {"last": float("-inf"), "pause": float("-inf")}


def _fetch(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "unikop/" + __version__})
    return core.fetch_bytes(req, MAX_BYTES, 15, 25)


def _strs(value, limit=LIST_MAX):
    return [str(x)[:200] for x in (value if isinstance(value, list) else [])][:limit]


def parse(target, data, now):
    """The service's answer, reduced to what the panel shows; anything not of the expected shape is left out."""
    if not isinstance(data, dict) or not isinstance(data.get("blocked"), bool):
        raise DebugError(tr("cheburcheck.ru ответил не так, как ожидалось — проверьте позже"))
    cdn = data.get("cdn_providers")
    rkn = data.get("rkn_domain")
    geo = data.get("geo") if isinstance(data.get("geo"), dict) else {}
    org = geo.get("organisation") or geo.get("organization") or geo.get("org")
    return {
        "target": target,
        "blocked": data["blocked"],
        "rkn_domain": str(rkn)[:253] if isinstance(rkn, str) and rkn else None,
        "ips": _strs(data.get("ips")),
        "blocked_subnets": _strs(data.get("blocked_subnets")),
        "cdn": sorted(str(k)[:80] for k in cdn)[:10] if isinstance(cdn, dict) else [],
        "whitelist": bool(data.get("whitelist")),
        "org": str(org)[:120] if isinstance(org, str) and org else None,
        "checked_at": int(now),
        "source": SITE,
    }


LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa")


def _internal(host):
    """A home-network name or address: not in any registry, and not for a third party to see."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return "." not in host or host.endswith(LOCAL_SUFFIXES) or host == "localhost"
    return not ip.is_global


def check(target, fetch=None, now=None):
    """{"blocked": bool, "rkn_domain", "ips", "blocked_subnets", "cdn", "whitelist", "org", "checked_at",
    "cached": bool}; DebugError with the reason in words."""
    host = validate_host(target)
    if _internal(host):
        raise DebugError(tr("это внутренний адрес — в списках блокировок его нет, и на cheburcheck.ru он не отправляется"))
    clock = time.monotonic() if now is None else now  # the pace: a clock step after NTP does not stretch it
    now = time.time() if now is None else now
    with _lock:
        hit = _cache.get(host)
        if hit and 0 <= clock - hit[0] < CACHE_SECONDS:
            return dict(hit[1], cached=True)
        wait = max(_state["last"] + MIN_INTERVAL - clock, _state["pause"] - clock)
        if wait > 0:
            raise DebugError(tr("cheburcheck.ru принимает несколько запросов в минуту — повторите через %d с") % max(1, int(wait + 0.999)))
        _state["last"] = clock
    try:
        raw = (fetch or _fetch)(API + urllib.parse.quote(host, safe=""))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            with _lock:
                _state["pause"] = clock + PAUSE_429
            raise DebugError(tr("cheburcheck.ru ограничил частоту запросов — повторите через минуту"))
        if exc.code == 404:
            raise DebugError(tr("cheburcheck.ru не нашёл адрес этого имени — проверьте написание"))
        if exc.code == 407 or "Tunnel connection failed" in str(exc):
            raise DebugError(tr("cheburcheck.ru недоступен: %s") % core.fetch_reason(exc))
        if exc.code >= 500:
            raise DebugError(tr("cheburcheck.ru сейчас не работает (ответ %d) — проверьте позже") % exc.code)
        raise DebugError(tr("cheburcheck.ru отказал в запросе (ответ %d)") % exc.code)
    except (OSError, ValueError) as exc:
        raise DebugError(tr("cheburcheck.ru недоступен: %s") % core.fetch_reason(exc))
    if len(raw) > MAX_BYTES:
        raise DebugError(tr("cheburcheck.ru ответил не так, как ожидалось — проверьте позже"))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise DebugError(tr("cheburcheck.ru ответил не так, как ожидалось — проверьте позже"))
    result = parse(host, data, now)
    with _lock:
        if len(_cache) > 200:
            _cache.clear()
        _cache[host] = (clock, result)
    return dict(result, cached=False)
