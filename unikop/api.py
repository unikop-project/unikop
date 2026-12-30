"""Panel HTTP API on a unix socket. UniFi's nginx sits in front and enforces the UniFi login.

UniFi's auth.conf passes the user on as X-UserId / X-UserRole and the session's CSRF token as
X-Expected-Csrf-Token next to the one the browser sent (X-Provided-Csrf-Token). Every API call needs
an administrator role (the panel controls a root service and hands out WireGuard keys); mutating
calls need both CSRF tokens, equal, plus `X-UNIKOP-Request: 1` with a JSON body, and are refused when
the browser marks them cross-site (Sec-Fetch-Site). The same rules DjGreeZ/UniFi-AmneziaWG uses.
"""
import grp
import hmac
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import traceback
import urllib.parse

from . import __version__, applycheck, core
from .core import UnikopError
from .history import History
from .links import LinkError, parse_link
from .wgconf import WgConfError, needs_forkop_core, parse_conf
from .i18n import LANGUAGES, set_language, tr

MAX_BODY = 512 * 1024
_core_job = threading.Lock()  # 0.7.1: one download or switch of the core at a time (h_post_core)
_core_failed = None  # why the last one failed: its request may have been given up by nginx long before
UPLOAD_PATH = "/api/update/upload"  # the one call with a raw body: an archive for update.upload()
ADMIN_ROLES = ("owner", "super_admin", "admin")
PANEL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "panel", "index.html")
_panel_cache = {}


EN_OPEN = b'<script type="application/json" id="en-strings">'


def _panel_versions():
    """Both pages and the English dictionary, built at once per version of the file and swapped in with
    one assignment: the server is threaded, and a half-filled cache answered a second request with a 500."""
    import gzip
    import hashlib
    global _panel_cache
    st = os.stat(PANEL)
    key = (st.st_mtime_ns, st.st_size)
    cache = _panel_cache
    if cache.get("key") != key:
        with open(PANEL, "rb") as f:
            full = f.read()
        i = full.find(EN_OPEN)
        j = full.find(b"</script>", i) if i >= 0 else -1
        bare = full[:i + len(EN_OPEN)] + b"{}" + full[j:] if j >= 0 else full
        cache = {"key": key, "strings": full[i + len(EN_OPEN):j] if j >= 0 else b"{}"}
        for name, data in (("en", full), ("ru", bare)):
            cache[name] = (data, gzip.compress(data, 9, mtime=0), 'W/"%s"' % hashlib.sha256(data).hexdigest()[:32])
        _panel_cache = cache
    return cache


def panel_page(lang="en"):
    """(bytes, gzip bytes, ETag) of the panel: ~700 KB becomes ~200 KB on the wire, and a reload of the
    same version is a 304. 0.4.6: a Russian panel goes without the English dictionary (~150 KB, ~40 KB
    gzipped, a fifth of the page); switching to English fetches it from /api/strings."""
    return _panel_versions()["en" if lang == "en" else "ru"]


def panel_strings():
    """The English dictionary of the running panel version, as JSON bytes."""
    return _panel_versions()["strings"].replace(b"<\\/", b"</")


GZIP_JSON_FROM = 8 * 1024


def accepts_gzip(header):
    for part in str(header or "").split(","):
        name, _, params = part.strip().partition(";")
        if name.strip().lower() in ("gzip", "*"):
            return params.replace(" ", "").lower() not in ("q=0", "q=0.0", "q=0.00", "q=0.000")
    return False


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "unikop/" + __version__
    protocol_version = "HTTP/1.1"

    # unix sockets have no peer address
    def address_string(self):
        return "unix"

    def log_message(self, fmt, *args):
        if os.environ.get("UNIKOP_API_LOG"):
            sys.stderr.write("api: " + (fmt % args) + "\n")

    # ---------------------------------------------------------- helpers

    def send(self, code, body, ctype="application/json; charset=utf-8", headers=None, cache="no-store"):
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode())
        headers = dict(headers or {})
        # Big JSON (the traffic history, ~30 KB per device, every few seconds) goes compressed: a few
        # milliseconds of the router's CPU for a tenth of the bytes.
        if ctype.startswith("application/json") and len(data) > GZIP_JSON_FROM and "Content-Encoding" not in headers \
                and accepts_gzip(self.headers.get("Accept-Encoding")):
            import gzip
            data = gzip.compress(data, 5, mtime=0)
            headers.update({"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers.items():
            self.send_header(k, v)
        try:
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True  # client went away; nothing to tell it

    def send_panel(self):
        """The page itself holds no data (everything comes from /api), so the browser may keep it and
        ask each time whether it changed ("no-cache" revalidates; a new version has a new ETag)."""
        data, gz, etag = panel_page(core.configured_language())
        headers = {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; "
                   "style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'",
                   "ETag": etag, "Vary": "Accept-Encoding"}
        # Weak ETag (the gzip and plain bodies are one version) compared weakly, as for any GET.
        weak = lambda t: t.strip()[2:] if t.strip().startswith("W/") else t.strip()
        if weak(etag) in [weak(t) for t in str(self.headers.get("If-None-Match", "")).split(",")]:
            self.send_response(304)
            for k in ("ETag", "Vary"):
                self.send_header(k, headers[k])
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return None
        if accepts_gzip(self.headers.get("Accept-Encoding")):
            data = gz
            headers["Content-Encoding"] = "gzip"
        return self.send(200, data, "text/html; charset=utf-8", headers, cache="no-cache")

    def fail(self, code, message):
        self.send(code, {"error": message})

    def read_body(self):
        """Read the whole body up front, whatever the outcome: on a kept-alive connection unread
        bytes would be parsed as the next request."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        from .update import MAX_ARCHIVE
        limit = MAX_ARCHIVE if self.route()[0] == UPLOAD_PATH else MAX_BODY
        if length < 0 or length > limit or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return None
        self._raw = self.rfile.read(length) if length else b""
        return self._raw

    def body(self):
        raw = getattr(self, "_raw", b"") or b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise UnikopError(tr("тело запроса — не JSON"))

    def is_admin(self):
        return bool(self.headers.get("X-UserId")) and \
            (self.headers.get("X-UserRole") or "").lower() in ADMIN_ROLES

    def mutation_allowed(self):
        if self.headers.get("X-UNIKOP-Request") != "1":
            return False
        ctype = "application/octet-stream" if self.route()[0] == UPLOAD_PATH else "application/json"
        if not (self.headers.get("Content-Type") or "").startswith(ctype):
            return False
        # Browsers set Sec-Fetch-Site themselves; unlike Host it survives UniFi's proxy unchanged.
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return False
        # The session's token (from UniFi's auth.conf) and the one the browser sent (X-Csrf-Token)
        # must both be there and match.
        expected = self.headers.get("X-Expected-Csrf-Token", "")
        provided = self.headers.get("X-Provided-Csrf-Token", "")
        return bool(expected) and hmac.compare_digest(expected.encode(), provided.encode())

    def route(self):
        path = urllib.parse.urlsplit(self.path).path
        parts = [urllib.parse.unquote(p) for p in path.strip("/").split("/") if p]
        return path, parts

    # ---------------------------------------------------------- dispatch

    def do_GET(self):
        self.dispatch("GET")

    def do_HEAD(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PUT(self):
        self.dispatch("PUT")

    def dispatch(self, method):
        # The panel says which language it shows; pages opened by address (/refresh) use the config's.
        lang = (self.headers.get("X-Unikop-Lang") or "").lower()
        set_language(lang if lang in LANGUAGES else core.configured_language())
        try:
            if self.read_body() is None:
                return self.fail(413, tr("слишком большой или некорректный запрос"))
            path, parts = self.route()
            # The panel page too: a UniFi viewer has no use for it, and the API would refuse them anyway.
            if not self.is_admin():
                return self.fail(403, tr("нужны права администратора UniFi"))
            if method != "GET" and not self.mutation_allowed():
                return self.fail(403, tr("запрос отклонён (CSRF) — обновите страницу"))
            if method == "GET" and path in ("/", "/index.html"):
                return self.send_panel()
            if method == "GET" and path == "/api/strings":
                return self.send(200, panel_strings(), cache="no-cache")
            if method == "GET" and path == "/refresh":
                # Typed or followed from UniFi itself; a link on another site must not wipe the cache.
                if self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
                    return self.fail(403, tr("запрос отклонён (CSRF) — обновите страницу"))
                from .uipatch import refresh_html
                # One-time cache reset: UniFi serves its chunks with "expires max", so a browser that
                # saw the original files would never ask for the embedded ones.
                return self.send(200, refresh_html(), "text/html; charset=utf-8", {"Clear-Site-Data": '"cache"'})
            if not parts or parts[0] != "api":
                return self.fail(404, tr("не найдено"))
            handler = getattr(self, "h_%s_%s" % (method.lower(), (parts[1].replace("-", "_") if len(parts) > 1 else "root")), None)
            if not handler:
                return self.fail(404, tr("не найдено"))
            return handler(parts[2:])
        except core.Conflict as exc:
            self.fail(409, str(exc))
        except UnikopError as exc:
            stage = getattr(exc, "stage", None)
            self.send(400, {"error": str(exc), "stage": stage} if stage else {"error": str(exc)})
        except Exception:
            traceback.print_exc()
            self.fail(500, tr("внутренняя ошибка, смотрите journalctl -u unikop-api"))

    # ---------------------------------------------------------- endpoints

    def h_get_ping(self, rest):
        """Cheap call the panel makes before a change: UniFi answers it with a fresh X-Csrf-Token."""
        self.send(200, {"ok": True})

    def h_get_state(self, rest):
        # 0.7.1: a config.json with a typo was shown as an empty one, and saving over it lost every section:
        # the panel now gets what runs, and why the file is not what it sees.
        broken, revision = None, core.config_revision()  # 0.8.5: before the file: saved in between, a draft of the old one passed for one of the new
        try:
            cfg = core.load_config()
        except UnikopError as exc:
            from .model import normalize
            broken = str(exc) if os.path.exists(core.P.config) else None
            cfg = broken and core.applied_config() or normalize(dict(core.DEFAULT_CONFIG))
        cores = [{"name": n, "title": c["title"], "installed": os.access(core.core_path(n), os.X_OK)}
                 for n, c in core.CORES.items()]
        from . import catalog
        # the catalogue, translated: title and note in the panel's language, group as a key the panel translates
        lists = [{"id": k, "source": v["source"], "group": v["group"], "title": tr(v["title"]), "note": tr(v["note"]) if v["note"] else "",
                  "parts": sorted(v["parts"]), "ips": any(suffix or "/geoip" in url for suffix, url, _ in v["files"])}
                 for k, v in catalog.LISTS.items()]
        sources = {k: dict(v, note=tr(v["note"])) for k, v in catalog.SOURCES.items()}
        # applied: what runs now, so the panel can tell saved-but-not-running edits from the running config.
        from .update import build_info
        self.send(200, {"version": __version__, "build": build_info(), "config": cfg, "revision": revision,
                        "config_error": broken, "applied": core.applied_config(),
                        "status": self._status(), "lists": lists, "list_sources": sources,
                        "core": {"current": core.current_core(), "available": cores, "busy": _core_job.locked(),
                                 "failed": _core_failed}})

    def h_get_ui(self, rest):
        from . import uipatch
        self.send(200, uipatch.status())

    def h_post_ui(self, rest):
        from . import uipatch
        if self.body().get("enable"):
            uipatch.enable()
        else:
            uipatch.disable()
        self.send(200, uipatch.status())

    def h_get_history(self, rest):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        try:
            hours = float((q.get("hours") or ["6"])[0])
        except ValueError:
            raise UnikopError(tr("hours: нужно число"))
        hours = min(24.0, max(0.25, hours)) if hours == hours else 6.0  # NaN -> default
        hist = getattr(self.server, "history", None)
        if hist is None:
            return self.send(200, {"interval": 60, "series": {}, "events": []})
        self.send(200, hist.snapshot(since=int(time.time() - hours * 3600)))

    def h_get_clients(self, rest):
        """Traffic per device for the last hours: per-minute bytes, where it went, top hosts."""
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        try:
            hours = float((q.get("hours") or ["6"])[0])
        except ValueError:
            raise UnikopError(tr("hours: нужно число"))
        hours = min(6.0, max(0.25, hours)) if hours == hours else 6.0
        hist = getattr(self.server, "history", None)
        if hist is None:
            return self.send(200, {"interval": 60, "clients": {}})
        self.send(200, hist.clients_snapshot(since=int(time.time() - hours * 3600)))

    def h_post_clients(self, rest):
        """POST /api/clients/forget {"ip": "..."} (that device) or {"ips": [...]} (those of them that are
        still inactive: the list the admin confirmed). POST /api/clients/idle {"minutes": 30|60|180|360}:
        how long an idle device stays listed."""
        hist = getattr(self.server, "history", None)
        body = self.body()
        if rest == ["forget"]:
            ip, ips = body.get("ip"), body.get("ips")
            if ip is not None and not isinstance(ip, str):
                raise UnikopError(tr("ip: нужна строка"))
            if ips is not None and not (isinstance(ips, list) and all(isinstance(x, str) for x in ips)):
                raise UnikopError(tr("ips: нужен список строк"))
            if not ip and not ips:
                raise UnikopError(tr("укажите ip или ips"))
            return self.send(200, {"forgotten": hist.forget_clients(ip=ip or None, ips=ips) if hist is not None else []})
        if rest == ["idle"]:
            from .history import IDLE_CHOICES
            minutes = body.get("minutes")
            if isinstance(minutes, bool) or minutes not in IDLE_CHOICES:
                raise UnikopError(tr("minutes: одно из ") + ", ".join(str(m) for m in IDLE_CHOICES))
            if hist is not None:
                hist.set_idle_minutes(minutes)
            return self.send(200, {"idle_minutes": minutes})
        self.fail(404, tr("не найдено"))

    def h_get_connlog(self, rest):
        """Recently closed connections and the core's recent errors, oldest first."""
        hist = getattr(self.server, "history", None)
        self.send(200, hist.connlog() if hist is not None else {"closed": [], "errors": []})

    def h_post_connlog(self, rest):
        """POST /api/connlog/clear {"close_open": bool}: forget closed connections and errors; with
        close_open, also cut the open connections (the core drops them, devices reconnect)."""
        if rest != ["clear"]:
            return self.fail(404, tr("не найдено"))
        hist = getattr(self.server, "history", None)
        closed_open = 0
        if self.body().get("close_open"):
            n = len((core.clash("/connections").get("connections") or []))
            core.clash("/connections", method="DELETE")
            closed_open = n
        ts = hist.clear_connlog() if hist is not None else time.time()
        self.send(200, {"cleared_at": ts, "closed_open": closed_open})

    def h_get_logs(self, rest):
        """GET /api/logs?source=core&source=maint&level=warning&lines=300: the units' journald entries.
        0.8.5: &find=203.0.113.7: with the lines of this address, whatever it is (see logs.read)."""
        from . import logs
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        try:
            lines = int((q.get("lines") or ["300"])[0])
        except ValueError:
            raise UnikopError(tr("lines: нужно число"))
        hist = getattr(self.server, "history", None)
        self.send(200, logs.read(q.get("source"), (q.get("level") or ["info"])[0], lines, (q.get("find") or [""])[0].strip(), hist.like_peers() if hist else ()))

    def h_post_srcip(self, rest):
        """POST /api/srcip/check {"wait": 20}: whether the devices' own addresses reach sing-box (see srcip.check)."""
        from . import srcip
        if rest != ["check"]:
            return self.fail(404, tr("не найдено"))
        self.send(200, srcip.check(self.body().get("wait", 20)))

    def h_get_diag(self, rest):
        """GET /api/diag?logs=0: the diagnostic archive (diag.build) as a download."""
        from . import diag
        if self.command == "HEAD":  # collecting runs commands on the router: only for a real download
            return self.fail(405, tr("архив собирается только по GET"))
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        kw, hist = {"include_logs": (q.get("logs") or ["1"])[0] != "0"}, getattr(self.server, "history", None)
        if kw["include_logs"] and hist:
            kw["needed"] = hist.like_peers()
        name, data = diag.build(**kw)
        self.send(200, data, "application/gzip", {"Content-Disposition": 'attachment; filename="%s"' % name})

    def h_get_debug(self, rest):
        """GET /api/debug: what the gateway can run (ping, traceroute)."""
        from . import debug
        self.send(200, {"tools": debug.tools()})

    def h_post_debug(self, rest):
        """POST /api/debug/<route|ping|traceroute|dns|port|http|cheburcheck>: the «Отладка» page (see debug.py)."""
        from . import cheburcheck, debug
        b = self.body()
        tool = rest[0] if len(rest) == 1 else ""
        calls = {
            "route": lambda: debug.route(b.get("host"), b.get("device"), b.get("port"), b.get("entry")),
            "ping": lambda: debug.ping(b.get("host")),
            "traceroute": lambda: debug.traceroute(b.get("host")),
            "dns": lambda: debug.dns(b.get("host")),
            "port": lambda: debug.port(b.get("host"), b.get("port")),
            "http": lambda: debug.http(b.get("host"), b.get("outbound")),
            "cheburcheck": lambda: cheburcheck.check(b.get("host")),
        }
        if tool not in calls:
            return self.fail(404, tr("не найдено"))
        self.send(200, calls[tool]())

    def h_post_fix(self, rest):
        """POST /api/fix/<conntrack|dns|connections|direct> ({"minutes": n} for direct, 0 ends it): «Отладка»."""
        from . import fixes
        if len(rest) != 1:
            return self.fail(404, tr("не найдено"))
        self.send(200, fixes.run_fix(rest[0], self.body() or {}))

    def h_post_logs(self, rest):
        """POST /api/logs/clear: entries up to now are left out of the Logs page (journald keeps them)."""
        from . import logs
        if rest != ["clear"]:
            return self.fail(404, tr("не найдено"))
        self.send(200, {"cleared_at": logs.clear()})

    def h_get_update(self, rest):
        """Version, token, the last check, a staged archive, the running or last install."""
        from . import update
        self.send(200, update.status())

    def h_post_update(self, rest):
        """check | channel {"channel"} | token {"token"} | download | upload (raw body) | discard | apply | rollback"""
        from . import update
        action = rest[0] if rest else ""
        if action == "check":
            update.check()
        elif action == "channel":
            update.set_channel(str(self.body().get("channel", "")))
            update.check()
        elif action == "token":
            update.set_token(self.body().get("token", ""))
            if update.token():
                update.check()
        elif action == "source":
            # 0.4.8: {"mirror", "proxy"} — where GitHub's files come from when GitHub is slow or blocked
            from . import mirror
            body = self.body()
            mirror.save(body.get("mirror"), body.get("proxy"))
        elif action == "download":
            update.download()
        elif action == "upload":
            update.upload(getattr(self, "_raw", b""), urllib.parse.unquote(self.headers.get("X-Unikop-Filename") or ""))
        elif action == "discard":
            update.discard()
        elif action == "apply":
            update.apply()
        elif action == "rollback":
            update.rollback()
        elif action == "persist":
            # «Настроить» in About: the unikop-boot package for coming back after a firmware update
            from . import persist
            if not persist.supported():
                return self.fail(400, tr("на этом роутере нет кэша пакетов UniFi (%s, %s)") % (persist.CACHE_CONF, persist.PERSIST_DIR))
            persist.ensure(log=lambda *_: None)
        else:
            return self.fail(404, tr("не найдено"))
        self.send(200, update.status())

    def h_get_notify(self, rest):
        """0.4.8: Telegram alerts — the settings without the token."""
        from . import notify
        self.send(200, notify.info())

    def h_post_notify(self, rest):
        """{"token"?, "chat_id"?, "events"?, "quiet"?, "api"?, "menu"?, "theme"?, "control"?} | find-chat | test | summary | names {"names": {ip: name}}"""
        from . import notify
        if rest == ["find-chat"]:
            found = notify.find_chat()
            return self.send(200, dict(notify.info(), found=found))
        if rest == ["test"]:
            return self.send(200, notify.test())
        if rest == ["summary"]:  # 0.5.0: the weekly summary, now
            return self.send(200, notify.send_summary())
        if rest == ["names"]:  # 0.5.0: device names from UniFi, for the summary
            return self.send(200, notify.save_names(self.body().get("names")))
        if rest:
            return self.fail(404, tr("не найдено"))
        b = self.body()
        self.send(200, notify.save(b.get("token"), b.get("chat_id"), b.get("events"), b.get("quiet"), b.get("api"),
                                   b.get("menu"), b.get("theme"), b.get("control")))

    def h_get_lists(self, rest):
        """The downloaded lists and rule sets of the running config: file, last attempt, next update."""
        self.send(200, core.lists_status())

    def h_post_lists(self, rest):
        """update: download them all now; rebuild if one appeared or changed its file."""
        if rest != ["update"]:
            return self.fail(404, tr("не найдено"))
        self.send(200, core.update_lists(log=lambda *_: None))

    def _status(self):
        """core.status() and, 0.8.0, how much went past the VPN today: {section: bytes}."""
        st, hist = core.status(), getattr(self.server, "history", None)
        from .notify import bypass_by_section
        got = hist.bypass_today() if hist is not None and hasattr(hist, "bypass_today") else {}
        st["bypass_today"] = bypass_by_section(got) if got else {}
        return st

    def h_get_status(self, rest):
        """Service state, entries and their VPN Client tunnels: what the setup guide polls."""
        self.send(200, self._status())

    def h_post_service(self, rest):
        """{"action": "start" | "stop" | "restart"}: the core only; answers with the new status."""
        self.send(200, core.service_control(str(self.body().get("action", ""))))

    def h_post_core(self, rest):
        name = str(self.body().get("name", ""))
        if name not in core.CORES:
            raise UnikopError(tr("неизвестное ядро %r") % name)
        # 0.7.1: ~35 MB over a slow line take longer than nginx waits (120 s): the work goes on after its 504,
        # the panel follows it by core.busy and core.failed of /api/state.
        global _core_failed
        if not _core_job.acquire(blocking=False):
            raise UnikopError(tr("ядро уже скачивается — подождите, пока оно установится"))
        try:
            _core_failed = None
            res = core.use_core(name, log=lambda *_: None)
        except Exception as exc:
            _core_failed = str(exc) or exc.__class__.__name__
            raise
        finally:
            _core_job.release()
        self.send(200, res)

    def h_post_parse_wg(self, rest):
        try:
            kind, ep, summary = parse_conf(str(self.body().get("conf", "")))
        except WgConfError as exc:
            raise UnikopError(str(exc))
        # needs_forkop: runs as a separate process (the selected core cannot run it itself)
        self.send(200, {"type": kind, "summary": summary, "needs_forkop": needs_forkop_core(ep) and not core.native_core(),
                        "peers": len(ep["peers"])})

    def h_post_validate(self, rest):
        self.send(200, {"warnings": core.validate(self.body())[1]})

    def h_put_language(self, rest):
        """Only settings.language: the panel switches at once, nothing is rebuilt or restarted. The
        UniFi card is patched again so its title follows."""
        lang = str(self.body().get("language", ""))
        core.save_language(lang)
        set_language(lang)
        from .uipatch import relabel
        error = relabel()
        if error:
            sys.stderr.write("api: %s\n" % error)
        self.send(200, {"language": lang})

    def spare_broken(self, body):
        """0.7.1: a config.json that cannot be read is replaced only when asked for by name
        ({"replace_broken": true}), never by a save that knew nothing of it. A stale base gets its 409 first."""
        if body.get("replace_broken") is True or body.get("base") not in (None, core.config_revision()):
            return
        broken = core.config_error()
        if broken:
            raise UnikopError(tr("Не сохранено: файл настроек на роутере не читается, и запись стёрла бы его. "
                                 "Обновите страницу панели: она предложит, что делать. %s") % broken)

    def h_put_config(self, rest):
        """The config itself, or {"config": …, "base": revision}: refused (409) if config.json changed since,
        and (400) while it cannot be read, without "replace_broken": true (spare_broken)."""
        body = self.body()
        self.spare_broken(body if isinstance(body, dict) else {})
        if isinstance(body, dict) and "config" in body and "base" in body:
            warnings = core.save_config(body["config"], base=body["base"])
        else:
            warnings = core.save_config(body)
        self.send(200, {"warnings": warnings, "revision": core.config_revision()})

    def h_post_apply(self, rest):
        """{"config": draft, "base": revision}: save and apply in one step (409 if config.json changed
        since the panel loaded it). Without "config": apply what is saved, with the same check if "base"."""
        body = self.body()
        if body.get("config") is not None:
            self.spare_broken(body)
        # 0.4.7: what works before the apply, to tell afterwards whether the apply broke it.
        before = applycheck.baseline()
        res = core.save_and_apply(body.get("config"), base=body.get("base"),
                                  force_subs=bool(body.get("refresh")), log=lambda *_: None)
        if applycheck.begin(before, res):
            res["apply_check"] = applycheck.shown()
        self.send(200, res)

    def h_get_applycheck(self, rest):
        self.send(200, {"apply_check": applycheck.shown()})

    def h_post_applycheck(self, rest):
        """keep: «Оставить новую»; rollback: «Вернуть сейчас»."""
        if rest == ["keep"]:
            applycheck.keep()
        elif rest == ["rollback"]:
            applycheck.rollback_now()
        else:
            return self.fail(404, tr("не найдено"))
        self.send(200, {"apply_check": applycheck.shown()})

    def h_get_snapshots(self, rest):
        """The configs that ran before the last applies: a list, or one of them ({"config": …}) by id."""
        if not rest:
            return self.send(200, {"snapshots": core.snapshots()})
        if len(rest) != 1:
            return self.fail(404, tr("не найдено"))
        self.send(200, {"config": core.snapshot(rest[0])})

    def h_get_entries(self, rest):
        if len(rest) != 2 or rest[1] != "conf":
            return self.fail(404, tr("не найдено"))
        entry, text = core.client_conf(rest[0])
        self.send(200, text, "text/plain; charset=utf-8",
                  {"Content-Disposition": 'attachment; filename="unikop-%s.conf"' % entry})

    def h_post_subscriptions(self, rest):
        # POST subscriptions/refresh {"key": "<section>/<name>"}: the key holds a «/», which proxies
        # may decode from %2F, so it travels in the body.
        # POST subscriptions/preview {"connection": {...}, "cached_key"?: "<section>/<name>"}: what the
        # subscription would bring, before it is saved; nothing is written.
        if rest == ["preview"]:
            body = self.body()
            key = body.get("cached_key")
            return self.send(200, core.preview_subscription(body.get("connection"),
                                                            str(key) if key is not None else None))
        if rest != ["refresh"]:
            return self.fail(404, tr("не найдено"))
        key = str(self.body().get("key", ""))
        cfg = core.load_config()
        if key not in [k for k, _ in core.section_subscriptions(cfg, unused=True)]:
            raise UnikopError(tr("нет подписки %r — сохраните конфигурацию") % key)
        with core.locked():
            _, warnings, changed = core.refresh_subscriptions(cfg, True, only=key)
        self.send(200, {"warnings": warnings, "changed": changed, "auto": core.timer_takes(cfg, key),
                        "info": core.subscription_info(cfg).get(key)})

    def h_get_runtime(self, rest):
        r = core.runtime()
        hist = getattr(self.server, "history", None)
        if hist is not None and hist.last_read:
            r["rate"] = hist.live_total()
        self.send(200, r)

    def h_post_groups(self, rest):
        if len(rest) < 2:
            return self.fail(404, tr("не найдено"))
        # 0.8.5: the tag of a group's own auto-select has a "/", which a proxy on the way may unescape
        group, action = "/".join(rest[:-1]), rest[-1]
        if action == "select":
            core.select(group, str(self.body().get("name", "")))
            return self.send(200, {"ok": True})
        if action == "test":
            return self.send(200, core.test_group(group))
        self.fail(404, tr("не найдено"))

    def h_post_proxies(self, rest):
        # The tag goes in the body: server tags carry "/" ("Видео/NL"), which a proxy may unescape.
        tag = str(self.body().get("tag", ""))
        if rest not in (["test"], ["speed"]) or not tag:
            return self.fail(404, tr("не найдено"))
        self.send(200, core.speed_test(tag) if rest == ["speed"] else core.test_proxy(tag))

    def h_post_parse_link(self, rest):
        body = self.body()
        from .links import check_forkop_link, link_summary, needs_forkop
        link = str(body.get("link", ""))
        try:
            forkop = needs_forkop(link)
            if forkop:
                name, scheme, server, port = link_summary(link)
                check_forkop_link(link, bool(body.get("allow_insecure")), core.current_core())
        except LinkError as exc:
            raise UnikopError(str(exc))
        if forkop:
            if not server or not port:
                raise UnikopError(tr("%s: не указан адрес или порт сервера") % scheme)
            return self.send(200, {"name": name, "type": scheme + "/xhttp", "server": server, "server_port": port,
                                   "sidecar": not core.native_core()})
        try:
            name, ob = parse_link(str(body.get("link", "")), bool(body.get("allow_insecure")), core.current_core())
        except LinkError as exc:
            raise UnikopError(str(exc))
        self.send(200, {"name": name, "type": ob["type"], "server": ob.get("server"),
                        "server_port": ob.get("server_port")})


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def make_server(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    server = Server(path, Handler)
    group = None
    for name in ("nginx", "www-data"):
        try:
            group = grp.getgrnam(name).gr_gid
            break
        except KeyError:
            continue
    if group is not None and os.geteuid() == 0:
        os.chown(path, 0, group)
        os.chmod(path, 0o660)
    else:
        # No nginx group: keep the socket private; nginx then gets 502 instead of an open API.
        os.chmod(path, 0o600)
        sys.stderr.write(tr("api: группа nginx не найдена, сокет доступен только владельцу\n"))
    return server


def serve(path):
    import signal

    def stop(signum, frame):
        raise SystemExit(0)  # systemd stops us with SIGTERM: run the finally below, keep the history
    signal.signal(signal.SIGTERM, stop)
    server = make_server(path)
    server.history = History(os.path.join(core.P.run, "history.json"))
    server.history.start()
    server.history.start_logs()
    from . import bot
    bot.start(server.history)  # 0.6.0: the Telegram bot answers its chat
    from . import dnsrelay
    dnsrelay.start()  # the core in the namespace asks the gateway's resolver through it
    from . import maskrelay
    maskrelay.start()  # 0.5.4: servers with Xray's TCP mask header-custom are dialled through it
    try:
        server.serve_forever()
    finally:
        server.history.save()
        server.server_close()
        if os.path.exists(path):
            os.unlink(path)
