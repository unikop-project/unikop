"""State and operations shared by the CLI, the HTTP API and the maintenance timer.

Raises UnikopError for anything the user should see; never exits the process.
"""
import contextlib
import errno
import fcntl
import hashlib
import http.client
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .generator import BOT_PORT, BOT_TAG, DNS_TWIN_TAG, NEW_MTU, NS_CORES, NS_IP, OWN_SELECTORS, SPEED_PORT, SPEED_TAG, ConfigError, ListMissing, client_conf as _client_conf, generate, validate_entries
from .links import parse_subscription
from .formats import counts as format_counts, link_format, outbound_format
from . import __version__, i18n
from .i18n import tr

SERVICE = "unikop"
GUARD_CHAIN = "UNIKOP_GUARD"
DNS_CHAIN = "UNIKOP_DNS"  # nat: devices' port 53 to the gateway -> sing-box (dns_mode "singbox")
SUB_MAX_BYTES = 5 * 1024 * 1024
CLASH = os.environ.get("UNIKOP_CLASH")  # set: this address, whatever the core (tests, the dev server)

DEFAULT_CONFIG = {
    "version": 3,
    "entries": [{"id": "main", "name": "Основной", "port": 51821}],
    "settings": {},
    "sections": [],
}


class UnikopError(Exception):
    pass


class Paths:
    def __init__(self, root):
        self.root = root
        self.config = os.path.join(root, "config.json")
        self.keys = os.path.join(root, "keys.json")
        self.secret = os.path.join(root, "clash.secret")
        self.subs = os.path.join(root, "subs")
        self.run = os.path.join(root, "run")
        self.run_config = os.path.join(self.run, "config.json")
        self.bin = os.path.join(root, "bin")
        self.singbox = os.path.join(root, "bin", "core")  # symlink to the selected core
        self.app_bin = os.path.join(root, "app", "bin", "unikop")
        self.app = os.path.join(root, "app")
        self.lock = os.path.join(root, ".lock")
        self.snapshots = os.path.join(root, "snapshots")


P = Paths(os.environ.get("UNIKOP_ROOT", "/data/unikop"))


def set_root(root):
    global P
    P = Paths(root)


# ---------------------------------------------------------------- files

def write_atomic(path, text, mode=0o600):
    """Text or bytes. On any failure (a full /data) the temporary file goes, the old file stays."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # 0.8.5: ext4 has the contents on the disk before a rename over an existing file, but not before one that
    # makes a new file: after a power cut in the next half a minute it was there and empty.
    new = not os.path.exists(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with (os.fdopen(fd, "wb") if isinstance(text, bytes) else os.fdopen(fd, "w", encoding="utf-8")) as f:
            f.write(text)
            if new:
                f.flush()
                os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_state(path, text):
    """0.8.5: write_atomic() for what the timer counts by. With a full /data every tick began from the old counters: a
    dead server never sent its section direct, and nobody was told. Then the new text goes over the old one, which takes
    no space. One that does not fit the blocks of the file is not begun: half of it would be worse than the old one."""
    try:
        write_atomic(path, text)
    except OSError as exc:
        data = text.encode("utf-8")
        if exc.errno not in (errno.ENOSPC, errno.EDQUOT) or not os.path.exists(path) or len(data) > os.stat(path).st_blocks * 512:
            raise
        with open(path, "r+b") as f:
            f.write(data.ljust(os.path.getsize(path)))  # in one write, so that nobody reads it with the tail of the old one


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        if default is not None:
            return default
        raise UnikopError(tr("нет файла %s") % path)
    except ValueError as exc:
        raise UnikopError(tr("%s: некорректный JSON — %s") % (path, exc))


_lock_depth = threading.local()


@contextlib.contextmanager
def locked():
    """Serialize CLI, API and timer: they all rewrite the same files and restart the same service.
    Re-entrant within a thread (save_and_apply holds it around apply); other threads and processes wait."""
    if getattr(_lock_depth, "n", 0):
        _lock_depth.n += 1
        try:
            yield
        finally:
            _lock_depth.n -= 1
        return
    os.makedirs(P.root, exist_ok=True)
    with open(P.lock, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        _lock_depth.n = 1
        try:
            yield
        finally:
            _lock_depth.n = 0
            fcntl.flock(f, fcntl.LOCK_UN)


@contextlib.contextmanager
def run_lock():
    """0.8.5: one process at a time reads a file of run/ and writes it back; held for that moment only. Not locked():
    apply holds that for minutes, and while systemd runs ExecStartPre=guard. The folder itself is locked: a full disk
    has no room for a lock file."""
    fd = os.open(P.run, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def load_config():
    """The config as model v2: defaults filled in, a v1 file migrated (on disk at the next save)."""
    from .model import ModelError, normalize
    if not os.path.exists(P.config):
        raise UnikopError(tr("нет %s — выполните `unikop init`") % P.config)
    cfg = read_json(P.config)
    try:
        cfg = normalize(cfg)
    except ModelError as exc:
        raise UnikopError("config.json: %s" % exc)
    return _for_running_core(cfg)


def _for_running_core(cfg):
    # 0.5.3: the core that runs is bin/core. config.json can lack "core" (written by a version before it,
    # or kept over a reinstall that chose the core anew) — then the config was built for sing-box and,
    # under sing-box-extended, «REALITY для новых серверов» never reached it.
    # 0.7.1: applied.json too: the timer rebuilds from it.
    running = current_core()
    if running:
        cfg["core"] = running
    return cfg


def config_error():
    """0.7.1: why config.json cannot be read (a typo of a hand edit, with its line), None when it can or
    there is none. Whoever is about to replace the file asks first: the servers in it may be nowhere else."""
    if not os.path.exists(P.config):
        return None
    try:
        load_config()
    except UnikopError as exc:
        return str(exc)
    return None


def _keep_broken():
    """A config.json that cannot be read is copied to config.json.broken before it is replaced; without the
    copy nothing is written. True when it was one: it is no use as config.json.prev."""
    if not config_error():
        return False
    try:
        shutil.copy2(P.config, P.config + ".broken")
    except OSError as exc:
        raise UnikopError(tr("%s не заменён: не удалось сохранить его копию — %s") % (P.config, exc))
    return True


def ensure_keys(cfg, log=None):
    """Create keypairs for new entries. Never rotates existing ones: UniFi holds the other half."""
    from .wgkeys import keypair
    keys = read_json(P.keys, {})
    changed = False
    for e in validate_entries(cfg):
        if e["id"] in keys:
            continue
        sp, spub = keypair()
        cp, cpub = keypair()
        keys[e["id"]] = {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub, "mtu": NEW_MTU}
        changed = True
        if log:
            log(tr("созданы ключи для точки входа %r — загрузите её .conf в UniFi") % e["id"])
    if changed:
        write_atomic(P.keys, json.dumps(keys, indent=2))
    return keys


def clash_secret():
    if not os.path.exists(P.secret) or not os.path.getsize(P.secret):  # 0.8.5: empty after a power cut
        write_atomic(P.secret, secrets.token_urlsafe(24))
    with open(P.secret) as f:
        return f.read().strip()


def init(log=print):
    for d in (P.root, P.subs, P.run):
        os.makedirs(d, mode=0o700, exist_ok=True)
    if not os.path.exists(applied_path()) and not os.path.exists(P.config + ".prev"):
        # 0.8.5: a power cut right after the first install left them empty, and the installer refused to run
        # again. Only while nothing has been set up yet: later there is something to save them from.
        for path in (P.config, P.keys):
            if os.path.exists(path) and not os.path.getsize(path):
                os.unlink(path)
    if not os.path.exists(P.config):
        # The config says which core it is built for: the one bin/core points at (install.sh set it).
        cfg = dict(DEFAULT_CONFIG, core=current_core() or DEFAULT_CORE)
        write_atomic(P.config, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
        log(tr("создан %s") % P.config)
    ensure_keys(load_config(), log)
    clash_secret()


# ---------------------------------------------------------------- subscriptions

def sub_path(key):
    """Cache file of a subscription; key is "<section>/<connection name>"."""
    import hashlib
    safe = re.sub(r"[^\w.-]", "_", key)[:40]
    return os.path.join(P.subs, "%s-%s.txt" % (safe, hashlib.sha256(key.encode()).hexdigest()[:8]))


def sub_label(key):
    """A subscription as the owner knows it: «Провайдер», not the cache key ":servers/Провайдер"."""
    return "«%s»" % key.split("/", 1)[1] if key.startswith(":servers/") else key


def section_subscriptions(cfg, unused=False):
    """[(key, connection)] for every subscription of every section; a shared one once. unused: also
    the subscriptions in «Серверы» no section picked yet — downloaded only when asked (the panel's
    «Скачать»), so a new one shows its servers before a section takes it; the schedule skips them."""
    from .generator import subscription_key
    from .model import section_connections
    out, seen = [], set()
    for s in cfg.get("sections") or []:
        for c in section_connections(cfg, s):
            key = subscription_key(s["name"], c["name"], c.get("shared"))
            if c.get("type") == "subscription" and key not in seen:
                seen.add(key)
                out.append((key, {k: v for k, v in c.items() if k != "shared"}))
    if unused:
        for c in cfg.get("servers") or []:
            key = subscription_key(None, c.get("name", ""), True)
            if c.get("type") == "subscription" and key not in seen:
                seen.add(key)
                out.append((key, dict(c)))
    return out


def read_local(path, limit):
    """A user-supplied local file (subscription or rule set): only inside /data, never our own folder,
    symlinks resolved. Anything else is refused before it is opened."""
    from .model import LOCAL_DIR, local_path_ok
    root = os.path.realpath(P.root)

    def allowed(real):
        return real.startswith(os.path.realpath(LOCAL_DIR) + "/") and real != root \
            and not real.startswith(root + "/")

    real = os.path.realpath(path)
    if not local_path_ok(path) or not allowed(real):
        raise ValueError(tr("локальный файл допускается только в %s, кроме %s") % (LOCAL_DIR, P.root))
    # No following a link swapped in after realpath, and no blocking on a FIFO under the apply lock.
    fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(tr("%s — не обычный файл") % path)
        try:
            opened = os.readlink("/proc/self/fd/%d" % fd)  # where we really are, parents included
        except OSError:
            opened = real
        if not allowed(opened):
            raise ValueError(tr("локальный файл допускается только в %s, кроме %s") % (LOCAL_DIR, P.root))
        return f.read(limit)


def _origin(url):
    p = urllib.parse.urlsplit(url)
    return (p.scheme.lower(), (p.hostname or "").lower(), p.port or (443 if p.scheme.lower() == "https" else 80))


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Subscriptions and lists are https-only; a redirect must not quietly downgrade to http.
    Headers that identify the device to its provider (X-HWID) are "unredirected": urllib drops them on
    any redirect, and they are put back only when the redirect stays on the same origin."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, tr("редирект на не-https адрес отклонён"), headers, fp)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(newurl) == _origin(req.full_url):
            for key, value in req.unredirected_hdrs.items():
                if key.lower() in PROVIDER_HEADERS:
                    new.add_unredirected_header(key, value)
        return new

    def http_error_302(self, req, fp, code, msg, headers):
        """0.8.5: a server that sends the download on to one that does not answer, or stops half-way, did answer
        itself (_download)."""
        req.sent_on = True
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


PROVIDER_HEADERS = ("x-hwid", "x-device-os", "x-ver-os", "x-device-model")
HAPP_UA = "Happ/3.6.0"


def device_headers(hwid):
    import platform
    return {"X-HWID": hwid, "X-Device-OS": "Linux", "X-Ver-OS": platform.release().split("-")[0] or "unknown",
            "X-Device-Model": "UniFi gateway"}


def _proxy_opener():
    """«Скачивать списки через секцию»: through the core's lists proxy, which only a running core has."""
    if service_state() != "active":
        return None
    from .generator import LISTS_PROXY_PORT
    proxy = "http://%s:%d" % (core_host(), LISTS_PROXY_PORT)
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                       _HttpsOnlyRedirects)


class NotYet(ValueError):
    """0.7.1: a download that waits for the router itself, not for a server: nothing was asked, so the next
    try needs no pause."""


def _lists_way_missing():
    """What to say when the core runs a config from before «Скачивать через секцию», with no lists proxy; or None."""
    if service_state() != "active":
        return None
    try:
        if any(i.get("tag") == "lists-in" for i in read_json(P.run_config).get("inbounds") or []):
            return None
    except (UnikopError, AttributeError):
        return None
    return tr("«Скачивать через секцию» заработает только после «Применить»: сначала примените одну эту "
              "настройку, потом добавьте список.")


CONNECT_TIMEOUT = 6  # seconds for one address of a server


def _connect(address, timeout, source_address=None):
    """0.8.5: socket.create_connection gives every address of a server the whole timeout: GitHub's lists have
    four, and with packets to them dropped one list took two minutes. Here all of them together have it."""
    import socket
    end, error = time.monotonic() + timeout, None
    for info in socket.getaddrinfo(address[0], address[1], 0, socket.SOCK_STREAM):
        left = min(CONNECT_TIMEOUT, end - time.monotonic())
        if left <= 0:
            break
        try:
            sock = socket.create_connection(info[4][:2], left, source_address)
        except OSError as exc:
            error = exc
            continue
        sock.settimeout(timeout)
        return sock
    raise error or socket.timeout("timed out")


class _ShortConnect(urllib.request.HTTPSHandler):
    def do_open(self, http_class, req, **kw):
        def connection(*args, **kwargs):
            c = http_class(*args, **kwargs)
            c._create_connection = _connect
            return c
        return super().do_open(connection, req, **kw)


def _open(req, timeout, via_proxy=False, opener=None):
    """via_proxy: the config being built wants its downloads through a section. With the core down there
    is no such path, and going direct would show the lists' sources the gateway's own address: the
    download waits (the previous copy stays in use) instead."""
    if opener is not None:
        pass  # 0.4.8: GitHub's own (mirror.opener: the proxy from «Обновления»)
    elif via_proxy:
        opener = _proxy_opener()
        if opener is None:
            raise NotYet(tr("ядро не запущено, а списки скачиваются только через секцию — загрузка подождёт"))
    else:
        opener = urllib.request.build_opener(_HttpsOnlyRedirects, _ShortConnect)
    return opener.open(req, timeout=timeout)


def fetch_bytes(req, limit, timeout, deadline, via_proxy=False, headers=None, opener=None):
    """Up to limit+1 bytes. urllib's timeout covers one socket read, so a server that trickles a byte
    now and then would keep read() going for ever: the whole download also gets a deadline.
    headers: a dict that gets the answer's headers (names in lower case)."""
    end = time.monotonic() + deadline
    chunks, size = [], 0
    with _open(req, timeout, via_proxy, opener) as resp:
        if headers is not None:
            headers.update((k.lower(), v) for k, v in (getattr(resp, "headers", None) or {}).items())
        while size <= limit:
            if time.monotonic() > end:
                raise ValueError(tr("загрузка не уложилась в %d с") % deadline)
            # read1: whatever has arrived; read(n) would wait for all n bytes, past the deadline
            reader = getattr(resp, "read1", resp.read)
            chunk = reader(min(65536, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        # 0.8.5: a connection closed half-way ends the reading without a word, and half a list was taken for the
        # whole. By the header: resp.length does not count what read1() has read in older Pythons.
        length = str((getattr(resp, "headers", None) or {}).get("Content-Length") or "")
        if length.isdigit() and size < min(int(length), limit + 1) and not getattr(resp, "chunked", False):
            raise ValueError(tr("загрузка оборвалась на середине"))
    return b"".join(chunks)


# 0.8.5: the downloads of one run (a tick of the timer, an «Применить») share its time. They go one after another in
# the process that also checks the servers and the DNS and switches the schedules: with a server that drops packets
# those stood still for minutes.
TIMER_DOWNLOADS = 25  # seconds; the timer comes every 30
APPLY_DOWNLOADS = 60  # nginx gives a request up after 120, and the restart of the core needs its part of them
LEAST_LEFT = 10       # no download is begun with less than this left
_run_time = threading.local()


class Skipped(NotYet):
    """Not asked for in this run: its server has just failed to answer, or the time is up. No failure of the
    list or subscription itself: it is not noted as one."""


class _RunTime:
    def __init__(self, seconds, whole):
        self.left, self.whole, self.silent = seconds, whole, {}  # silent: {server: why}


@contextlib.contextmanager
def download_time(seconds, whole=False):
    """The downloads inside begin within `seconds`; one inside another shares the outer one's time. A download that
    is coming in may go on to its own deadline (a big list over a slow line), with whole it may not."""
    if getattr(_run_time, "now", None):
        yield
        return
    _run_time.now = _RunTime(seconds, whole)
    try:
        yield
    finally:
        _run_time.now = None


def _server_key(url, via_proxy=False):
    """A server in fetch-retry.json; asked through a section it is another one: that way may work."""
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:  # an address like https://[x: its own download says so
        host = ""
    return "host:%s%s" % ("via:" if via_proxy else "", host)


def _download(req, limit, timeout, deadline, via_proxy=False, **kw):
    """fetch_bytes() for lists and subscriptions, within the time of the run. A server that cannot be reached is
    not asked for anything else in this run, and by the timer not before its pause ends (_paused)."""
    import socket
    run_ = getattr(_run_time, "now", None)
    if run_ is None:
        return fetch_bytes(req, limit, timeout, deadline, via_proxy, **kw)
    server = _server_key(req.full_url, via_proxy)
    if server in run_.silent:
        raise Skipped(run_.silent[server])
    if run_.left < LEAST_LEFT:
        raise Skipped(tr("не хватило времени, попробуйте ещё раз"))
    began, cut = time.monotonic(), run_.whole and run_.left < deadline
    try:
        body = fetch_bytes(req, limit, min(timeout, 20, run_.left), run_.left if cut else deadline, via_proxy, **kw)
    except urllib.error.HTTPError:
        raise  # it did answer
    except (urllib.error.URLError, socket.timeout) as exc:
        if getattr(req, "sent_on", False):
            raise  # it answered: github.com/…/raw/… goes to raw.githubusercontent.com, the other lists there do not
        run_.silent[server] = fetch_reason(exc, via_proxy)
        # Remembered when it did not connect at all. An address that connects and hangs has a pause of its own: with
        # one for the server it would be asked first each time, and the good ones after it never.
        if isinstance(exc, urllib.error.URLError):
            _note_failure(server)
        raise
    except ValueError as exc:
        if cut and not isinstance(exc, NotYet) and time.monotonic() - began >= run_.left:
            raise Skipped(tr("не успевает скачаться за минуту, которую ждёт панель"))
        raise
    finally:
        run_.left -= time.monotonic() - began
    _note_failure(server, False)
    return body


# A failed download is tried again after 5, 10, 20, 40 min, then hourly — not on every 30-second tick:
# five unreachable lists would hold the timer for minutes, and providers do not like the hammering.
RETRY_MINUTES = (5, 10, 20, 40, 60)


def _retry_path():
    return os.path.join(P.run, "fetch-retry.json")


def _retry_state():
    try:
        state = read_json(_retry_path(), {})
    except UnikopError:  # 0.8.5: empty after a power cut: it stopped every «Применить» and every tick
        return {}
    return state if isinstance(state, dict) else {}


def _retry_wait(key, now=None, most=60):
    """Seconds before the next attempt for a key that failed, 0 when it may go now. most: minutes of a pause."""
    entry, now = _retry_state().get(key), now or time.time()
    if not isinstance(entry, dict) or float(entry.get("at", 0)) > now:
        return 0  # 0.8.5: noted by a clock that ran ahead: it would hold until the clock gets there again
    n = max(1, int(entry.get("n", 1)))
    return max(0, float(entry.get("at", 0)) + min(most, RETRY_MINUTES[min(n, len(RETRY_MINUTES)) - 1]) * 60 - now)


def _paused(key, url, via_proxy=False, now=None, soon=False):
    """0.8.5: _retry_wait() of a download: its own, or its server's when that did not answer somebody else.
    soon: somebody has just asked for something new: its server's pause is the shortest one."""
    server = _retry_wait(_server_key(url, via_proxy), now, RETRY_MINUTES[0] if soon else RETRY_MINUTES[-1])
    return max(_retry_wait(key, now), server)


def _retry_note(key, failed):
    state = _retry_state()
    if failed:
        state[key] = {"at": time.time(), "n": int((state.get(key) or {}).get("n", 0)) + 1}
    elif key in state:
        del state[key]
    else:
        return
    write_atomic(_retry_path(), json.dumps(state))


def fetch_reason(exc, via_section=False):
    """Why a download failed, in words: not «<urlopen error …>». via_section: the request went through
    a section's server («Скачивать через секцию», lists only); otherwise a refused tunnel is a proxy
    the router itself was given (HTTPS_PROXY), not anything set in unikop."""
    import socket
    import ssl
    if isinstance(exc, urllib.error.HTTPError):
        why = {401: tr("ссылка устарела или провайдер не пускает этот запрос"),
               403: tr("ссылка устарела или провайдер не пускает этот запрос"),
               404: tr("адреса нет: ссылка устарела, или провайдер привязывает подписку к устройству и ждёт его HWID"),
               429: tr("провайдер ограничил частоту запросов, попробуйте позже")}.get(
            exc.code, tr("сбой у провайдера, попробуйте позже") if exc.code >= 500 else "")
        # 0.7.1: one message with the reason in it: read back later, «…403 — ссылка…» became half English
        return tr("сервер ответил %d — %s") % (exc.code, why) if why else tr("сервер ответил %d") % exc.code
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return tr("сервер не ответил вовремя")
    if isinstance(reason, socket.gaierror):
        return tr("имя сервера не найдено (DNS роутера)")
    if isinstance(reason, ConnectionRefusedError):
        return tr("сервер отказал в соединении")
    if isinstance(reason, ssl.SSLError):
        return tr("не удалось проверить сертификат сервера (TLS)")
    text = str(reason)
    m = re.search(r"Tunnel connection failed: (\d+)", text)
    if m and not via_section:
        return tr("прокси, заданный роутеру (HTTPS_PROXY), не пропустил запрос (ответ %s)") % m.group(1)
    if m:
        return tr("секция из «Скачивать через секцию» не пропустила запрос (ответ %s): проверьте её сервер "
                  "или выберите «Напрямую» в Настройки → Маршрутизация") % m.group(1)
    return text or exc.__class__.__name__


FAR_END = 4102444800  # the year 2100


def _plan_end(ts):
    """0.7.1: «never» written as a date in the far future (the largest number there is, milliseconds) is no
    end: neither Python nor the browser can show such a date, and alerts and the panel stopped on it."""
    return ts if ts and ts <= FAR_END else 0


def parse_userinfo(value):
    """0.4.7: «subscription-userinfo: upload=…; download=…; total=…; expire=…» (bytes, epoch seconds), the
    header Happ, v2RayTun and the panels behind them (Marzban, Remnawave, 3x-ui) use for the plan's
    traffic and end date. total 0 or none: no limit; expire 0 or none: no end. None when nothing is known."""
    out = {}
    for part in str(value or "").split(";"):
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if k in ("upload", "download", "total", "expire"):
            try:
                n = int(float(v.strip()))
            except (ValueError, OverflowError):  # «inf», «1e400»: not a number of bytes
                continue
            if n >= 0:
                out[k] = n
    out["expire"] = _plan_end(out.get("expire"))
    if not out.get("total") and not out.get("expire"):
        return None  # used bytes alone say nothing about what is left
    return {"used": out.get("upload", 0) + out.get("download", 0), "total": out.get("total") or 0,
            "expire": out["expire"]}


def fetch_subscription(conn, via_proxy=False, meta=None):
    url = str(conn.get("url", "")).strip()
    from .links import app_link_url, is_app_link
    if is_app_link(url):  # 0.4.7: a check of a draft that still holds happ://add/https://…
        url = app_link_url(url)[0]
    if url.startswith("/"):
        return read_local(url, SUB_MAX_BYTES).decode("utf-8", "replace")
    if not url.startswith("https://"):
        raise ValueError(tr("нужен https-адрес"))
    ua = conn.get("user_agent") or HAPP_UA
    # «Happ» alone was the default before 0.3.1; panels such as Remnawave pick the answer by a
    # versioned User-Agent and give a bare «Happ» nothing (404), so the old default means the new one.
    headers = {"User-Agent": HAPP_UA if ua == "Happ" else ua}
    req = urllib.request.Request(url, headers=headers)
    if conn.get("hwid"):
        # Happ sends the device next to its HWID, and providers with a device limit show it in their
        # list. Never to another origin (_HttpsOnlyRedirects).
        for key, value in device_headers(conn["hwid"]).items():
            req.add_unredirected_header(key, value)
    hdr = {}
    body = _download(req, SUB_MAX_BYTES, 20, 60, via_proxy, headers=hdr)
    if meta is not None:
        meta["userinfo"] = parse_userinfo(hdr.get("subscription-userinfo"))
    if len(body) > SUB_MAX_BYTES:
        raise ValueError(tr("ответ больше 5 МБ"))
    return body.decode("utf-8", "replace")


def _note_failure(key, failed=True):
    try:
        _retry_note(key, failed)
    except (OSError, UnikopError):
        pass  # a full disk: retrying every tick is still better than failing here


def source_fingerprint(conn):
    """What a subscription's list depends on: its address and how it is asked for. A hash: the URL may
    carry the user's token."""
    ua = conn.get("user_agent") or ""
    # «Happ», the default before 0.3.1, and HAPP_UA send the same request: one list, no refetch on upgrade
    ua = "Happ" if ua == HAPP_UA else ua
    raw = json.dumps([conn.get("url") or "", ua, conn.get("hwid") or ""])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _source_path(key):
    return sub_path(key)[:-4] + ".src"


def _reader_path(key):
    return sub_path(key)[:-4] + ".ver"


def _reader_id():
    """This copy of unikop as a subscription's reader: the version, and the commit of a dev build (one
    version number covers many of them)."""
    from .update import build_info, label
    return label(__version__, build_info())


def _reader_mark(text):
    """Who read a list into links, tied to that list: a copy written by a version that does not keep the
    mark (0.5.4 after a rollback) no longer matches it."""
    return "%s %s" % (_reader_id(), hashlib.sha256(text.encode("utf-8")).hexdigest()[:16])


def _read_by_this(key):
    """Whether the cached list was read into links by this copy of unikop (0.5.5)."""
    try:
        with open(_reader_path(key), encoding="utf-8") as f:
            mark = f.read().strip()
        with open(sub_path(key), encoding="utf-8") as f:
            return mark == _reader_mark(f.read())
    except OSError:
        return False


def _note_reader(key, text):
    if not _read_by_this(key):
        write_atomic(_reader_path(key), _reader_mark(text) + "\n")


def _adopt_cache(key, conn):
    """A subscription that moved (a section's own one became a shared server, a server was renamed)
    keeps its downloaded list: the cache of the same source under its old key is copied to the new
    one, so the move neither waits for the provider nor goes without servers. Same source = the same
    fingerprint; a cache without one is not taken."""
    path = sub_path(key)
    if os.path.exists(path) or not os.path.isdir(P.subs):
        return
    fp = source_fingerprint(conn)
    for name in sorted(os.listdir(P.subs)):
        if not name.endswith(".src"):
            continue
        src = os.path.join(P.subs, name)
        try:
            with open(src) as f:
                if f.read().strip() != fp:
                    continue
            with open(src[:-4] + ".txt", encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue
        try:
            write_atomic(path, text)
            write_atomic(_source_path(key), fp + "\n")
            if os.path.exists(src[:-4] + ".ver"):
                shutil.copyfile(src[:-4] + ".ver", _reader_path(key))
            os.utime(path, (os.path.getmtime(src[:-4] + ".txt"),) * 2)
        except OSError:
            pass
        return


def _former_path(key):
    return sub_path(key)[:-4] + ".was.txt"


def _keep_former(key):
    """0.7.1: the list of the address before this one stays under a second name for prune_caches' week: a
    config that goes back to that address (an apply that failed or broke the internet) needs it when the
    provider no longer answers there. One per subscription; .src goes last: without it the copy is not used."""
    try:
        for ext in (".src", ".ver"):  # .src with the time of now: the week starts today, however old the list is
            if os.path.exists(_former_path(key)[:-4] + ext):
                os.unlink(_former_path(key)[:-4] + ext)
        shutil.copy2(sub_path(key), _former_path(key))
        for path, ext in ((_reader_path(key), ".ver"), (_source_path(key), ".src")):
            if os.path.exists(path):
                shutil.copy(path, _former_path(key)[:-4] + ext)
    except OSError:
        pass  # only a spare


def _take_former(key, conn):
    """The kept list of the former address as the current one, if this is that address again."""
    was, fp = _former_path(key), source_fingerprint(conn)
    try:
        with open(was[:-4] + ".src") as f:
            if f.read().strip() != fp:
                return False
        with open(was, encoding="utf-8") as f:
            text = f.read()
        write_atomic(sub_path(key), text)
        write_atomic(_source_path(key), fp + "\n")
        if os.path.exists(was[:-4] + ".ver"):
            shutil.copyfile(was[:-4] + ".ver", _reader_path(key))
        os.utime(sub_path(key), (os.path.getmtime(was),) * 2)
        _note_sub_meta(key, None)  # the plan of the other address
        return True
    except OSError:
        return False


def _error_path(key):
    return sub_path(key)[:-4] + ".err"


def _note_sub_error(key, reason, unreached=False):
    """The last failed download of a subscription, kept on the router: the panel shows it after a
    reload and on another device, and a list that stopped updating days ago does not look fine.
    unreached (0.8.5): the provider said nothing: it may have been the internet that was gone (notify.facts)."""
    if reason is None:
        if os.path.exists(_error_path(key)):
            os.unlink(_error_path(key))
        return
    # kept in Russian, shown in the language of whoever reads it (0.4.6)
    write_atomic(_error_path(key), json.dumps({"error": i18n.to_russian(reason), "at": int(time.time()), "unreached": unreached}, ensure_ascii=False))


def _meta_path(key):
    return sub_path(key)[:-4] + ".meta"


def _note_sub_meta(key, userinfo):
    """What the provider said of the plan at the last good download; gone once it stops saying it."""
    if not userinfo:
        if os.path.exists(_meta_path(key)):
            os.unlink(_meta_path(key))
        return
    write_atomic(_meta_path(key), json.dumps({"userinfo": userinfo, "at": int(time.time())}))


def _sub_meta(key):
    try:
        with open(_meta_path(key), encoding="utf-8") as f:
            m = json.load(f)
        if not isinstance(m, dict) or not isinstance(m.get("userinfo"), dict):
            return None
        m["userinfo"]["expire"] = _plan_end(m["userinfo"].get("expire"))  # 0.7.1: saved before the check
        return m
    except (OSError, ValueError, TypeError):
        return None


def _fetch_with_meta(fetch, conn):
    """(body, userinfo): the provider's own fetch tells the plan; a test's or the CLI's may not."""
    if fetch is fetch_subscription or getattr(fetch, "takes_meta", False):
        meta = {}
        body = fetch(conn, meta=meta)
        return body, meta.get("userinfo")
    return fetch(conn), None


def _sub_error(key):
    try:
        with open(_error_path(key), encoding="utf-8") as f:
            e = json.load(f)
        if not (isinstance(e, dict) and e.get("error")):
            return None
        return dict(e, error=i18n.translate_line(str(e["error"])))
    except (OSError, ValueError):
        return None


def _cached_source(key):
    try:
        with open(_source_path(key)) as f:
            return f.read().strip() or None
    except OSError:
        return None


# 0.4.6: some providers hand out a different Reality short ID (sid=) from the server's list on every
# download; any of them is accepted, so a copy that differs only in it is the same subscription.
_SID_RE = re.compile(r"([?&])sid=[^&#]*")


def _sub_static(text):
    """A subscription's text without what a provider rotates on every download (Reality sid)."""
    return _SID_RE.sub(r"\1sid=", text or "")


def _sub_entry(line):
    """(what the server is, its name) of a subscription line: the name after «#», or a vmess link's
    «ps» (vmess:// is base64 JSON with no fragment). A Reality sid does not tell servers apart."""
    import base64
    if line.startswith("vmess://"):
        try:
            body = line[8:].split("#", 1)[0]
            data = json.loads(base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
            if isinstance(data, dict):
                name = str(data.pop("ps", ""))
                return "vmess:" + json.dumps(data, sort_keys=True), name
        except (ValueError, UnicodeDecodeError):
            pass
    base, _, name = line.partition("#")
    return _sub_static(base), name


def describe_sub_change(old, new):
    """What a fresh copy of a subscription changed, for the maintenance log: a provider that writes the
    traffic left into server names makes every hourly refresh a rebuild and a restart (0.4.6). Counts
    only, never addresses or keys: the log goes into bug reports."""
    def split(text):
        out = {}
        for line in (text or "").splitlines():
            if line.strip():
                base, name = _sub_entry(line.strip())
                out.setdefault(base, []).append(name)
        return out
    a, b = split(old), split(new)
    added = removed = renamed = 0
    for k in set(a) | set(b):
        na, nb = a.get(k, []), b.get(k, [])
        added += max(0, len(nb) - len(na))
        removed += max(0, len(na) - len(nb))
        if na and nb and len(na) == len(nb) and sorted(na) != sorted(nb):
            renamed += sum(1 for x, y in zip(sorted(na), sorted(nb)) if x != y)
    parts = []
    if added or removed:
        parts.append(tr("серверов +%d −%d") % (added, removed))
    if renamed:
        parts.append(tr("новые названия у %d") % renamed)
    if not parts:
        parts.append(tr("другой порядок серверов"))
    return ", ".join(parts)


def refresh_subscriptions(cfg, force=False, only=None, fetch=None, strict=False, notes=None, asked=False):
    """Returns ({key: [links]}, warnings, changed). A failed fetch keeps the cached copy — of the same
    source only: a subscription whose URL (or User-Agent, HWID) changed is fetched at once, and if
    that fails the old provider's servers are not passed off as the new one's. strict (an apply):
    such a failure stops it, before the running config is touched. asked (0.7.1): by a person, not by the
    timer: a list there is none of is asked for at once, whatever the pause after the last failure."""
    fetch = fetch or fetch_subscription
    result, warnings, changed, refused = {}, [], False, []
    for key, conn in section_subscriptions(cfg, unused=only is not None):
        _adopt_cache(key, conn)
        label = sub_label(key)
        path = sub_path(key)
        fp = source_fingerprint(conn)
        # a cache from before fingerprints counts as this source: no refetch storm on an update
        moved = os.path.exists(path) and _cached_source(key) not in (None, fp)
        age_h = (time.time() - os.path.getmtime(path)) / 3600 if os.path.exists(path) else None
        # 0.5.5: the cache holds links, not the provider's file: a list read by another version (one that
        # could not yet read finalmask, say) is fetched again, or an update would wait for the next refresh.
        reread = age_h is not None and not _read_by_this(key)
        due = age_h is None or reread or age_h >= _parse_interval_hours(conn.get("update_interval", "1h"), 1.0) \
            or age_h < 0  # 0.8.5: downloaded when the clock was ahead
        wanted = (force and (only is None or only == key)) or ((due or moved) and only is None)
        if wanted and not force and not (asked and (moved or age_h is None)) and _paused("sub:%s:%s" % (key, fp), str(conn.get("url") or "")):
            wanted = False  # failed a moment ago: wait before asking the provider again
        if wanted:
            try:
                body, userinfo = _fetch_with_meta(fetch, conn)
                links, errs = parse_subscription(body)
                if not links:
                    # A local file's lines are not echoed back: the panel shows these warnings.
                    local = str(conn.get("url", "")).startswith("/")
                    raise ValueError(tr("в файле нет ссылок") if local else ("; ".join(errs) or tr("пустая подписка")))
                text = "\n".join(links) + "\n"
                old = None
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as f:
                        old = f.read()
                if moved:
                    _keep_former(key)
                if text != old:
                    write_atomic(path, text)
                    # Only the rotated sid differs: keep the fresh copy for the next apply, but the
                    # running core stays (its sid is still one the server accepts) — no hourly restart.
                    real = old is None or _sub_static(text) != _sub_static(old)
                    changed = changed or real
                    if real and notes is not None:
                        if reread and old:
                            # Read another way, every link may differ: only the count is worth comparing.
                            was, now = (len([x for x in t.splitlines() if x.strip()]) for t in (old, text))
                            why = tr("перечитана после обновления unikop") + (
                                tr("; серверов было %d, стало %d") % (was, now) if was != now else "")
                        else:
                            why = describe_sub_change(old, text) if old else tr("скачана впервые")
                        notes.append("%s: %s" % (label, why))
                else:
                    os.utime(path)
                _note_reader(key, text)
                if _cached_source(key) != fp:
                    write_atomic(_source_path(key), fp + "\n")
                moved = False
                _retry_note("sub:%s:%s" % (key, fp), False)
                _note_sub_error(key, None)
                if not str(conn.get("url", "")).startswith("/"):
                    _note_sub_meta(key, userinfo)
            except Exception as exc:  # provider/network errors must not take the tunnel down
                skipped = isinstance(exc, Skipped)
                if not skipped:
                    _note_failure("sub:%s:%s" % (key, fp))
                    _note_sub_error(key, fetch_reason(exc), isinstance(exc, OSError) and not isinstance(exc, urllib.error.HTTPError))
                moved = moved and not _take_former(key, conn)
                if moved:
                    refused.append(tr("подписка %s: новый адрес не скачался (%s); серверы прежнего адреса "
                                      "не используются") % (label, fetch_reason(exc)))
                elif skipped and not force and not (asked and age_h is None):
                    pass  # 0.8.5: the timer comes back to it
                elif os.path.exists(path):
                    warnings.append(tr("подписка %s не обновлена%s: %s") % (
                        label, tr(" (используется прежний список)"), fetch_reason(exc)))
                else:  # never downloaded: there is nothing to update
                    warnings.append(tr("подписка %s не скачалась: %s") % (label, fetch_reason(exc)))
        elif moved and _take_former(key, conn):
            moved = False
        elif moved:
            refused.append(tr("подписка %s: адрес изменился, новый список ещё не скачан; серверы прежнего "
                              "адреса не используются") % label)
        result[key] = [] if moved else _cached_links(key)
    if refused and strict:
        raise UnikopError("; ".join(refused) + tr(". Ничего не применено: работает прежняя конфигурация."))
    return result, warnings + refused, changed


def preview_subscription(conn, cached_key=None, fetch=None):
    """What a subscription would bring, before it is saved or applied: servers in the file and the
    names left after rename, prefix/suffix and filter. cached_key: read the cached copy of that saved
    subscription instead of asking the provider (the panel's server picker)."""
    from .generator import subscription_nodes
    from .model import ModelError, check_reality_pq_filter, check_subscription
    conn = dict(conn) if isinstance(conn, dict) else {}
    conn["name"] = str(conn.get("name") or "").strip() or tr("подписка")
    # 0.8.5: a copy of what this address gave: another one typed in the draft showed the servers of the old one
    cached = cached_key is not None and os.path.exists(sub_path(cached_key)) and \
        _cached_source(cached_key) in (None, source_fingerprint(conn))
    try:
        if not cached:
            check_subscription(conn, conn["name"])
        else:  # 0.5.3: a bad pattern of the switch's filter is named, not a bare «missing )»
            check_reality_pq_filter(conn, conn["name"])
    except ModelError as exc:
        raise UnikopError(str(exc))
    userinfo = None
    if cached:
        links, errs = _cached_links(cached_key), []
        userinfo = (_sub_meta(cached_key) or {}).get("userinfo")
    else:
        try:
            body, userinfo = _fetch_with_meta(fetch or fetch_subscription, conn)
        except Exception as exc:  # network, TLS, HTTP status: the provider's answer, said plainly
            raise UnikopError(tr("подписка не скачалась: %s") % fetch_reason(exc))
        links, errs = parse_subscription(body)
        if not links:
            raise UnikopError("; ".join(errs[:3]) or tr("пустая подписка"))
    try:
        warnings = []
        nodes = subscription_nodes(conn, links, warnings, current_core())
    except Exception as exc:  # a bad rename or filter regex the model did not catch
        raise UnikopError(str(exc))
    return {"links": len(links), "nodes": len(nodes), "cached": cached,
            "names": [n for n, _, _ in nodes], "formats": format_counts(formats=[link_format(pl) if kind == "sidecar" else outbound_format(pl) for _, kind, pl in nodes]), "warnings": (errs + warnings)[:20],
            "userinfo": userinfo}


def subscription_info(cfg):
    info = {}
    for key, conn in section_subscriptions(cfg, unused=True):
        _adopt_cache(key, conn)
        path = sub_path(key)
        if os.path.exists(path):
            links = _cached_links(key)
            updated = int(os.path.getmtime(path))
            info[key] = {"nodes": len(links), "updated": updated, "formats": format_counts(links)}
            # stale: two update intervals went by without a successful download
            hours = _parse_interval_hours(conn.get("update_interval", "1h"), 1.0)
            info[key]["stale"] = time.time() - updated > 2 * hours * 3600
        else:
            info[key] = {"nodes": 0, "updated": None, "stale": False}
        err = _sub_error(key)
        if err:
            info[key].update(error=err["error"], error_at=err.get("at"), unreached=bool(err.get("unreached")))
        meta = _sub_meta(key)
        if meta:
            info[key].update(userinfo=meta["userinfo"], userinfo_at=meta.get("at"))
    return info


def subs_state(cfg, links=None):
    """0.7.1: {key: fingerprint of its server list} for the subscriptions of cfg, without what a provider
    rotates (sid). links: {key: [link]} a config was built from; else the cached lists, and None for a
    cached list of another address, or none at all (somebody deleted the files): it says nothing, and the
    core keeps the servers it has."""
    out = {}
    for key, conn in section_subscriptions(cfg):
        if links is None and (_cached_source(key) not in (None, source_fingerprint(conn)) or not _cached_links(key)):
            out[key] = None
            continue
        text = "\n".join(_cached_links(key) if links is None else links.get(key) or [])
        out[key] = hashlib.sha256(_sub_static(text).encode()).hexdigest()[:16]
    return out


def subs_applied_path():
    """subs_state() of the config that runs. The timer compares with it: whether a download changed the
    cache says nothing once the rebuild for it has failed, or when «Обновить серверы» made the download."""
    return os.path.join(P.run, "subs-applied.json")


def _run_mark():
    try:
        with open(P.run_config, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return None


def rewrite_run_config(sb):
    """0.8.5: the config that runs, with nothing new in it but the port of UniFi's client (srcip.before_start). What
    knows it by its hash and by its time («Применено…») must not take it for another one."""
    from . import bypass
    times, was = os.stat(P.run_config), _run_mark()
    write_atomic(P.run_config, json.dumps(sb, ensure_ascii=False, indent=2))
    os.utime(P.run_config, ns=(times.st_atime_ns, times.st_mtime_ns))
    for path in (subs_applied_path(), bypass.path()):
        try:
            noted = read_json(path)
            if noted["run"] == was:
                write_atomic(path, json.dumps(dict(noted, run=_run_mark()), ensure_ascii=False))
        except (UnikopError, OSError, KeyError, TypeError):
            pass  # the timer notes it anew


def subs_applied():
    """None: not noted for the config that runs: a version before 0.7.1 applied it (an update, or a while back
    on the previous version)."""
    try:
        state = read_json(subs_applied_path())
    except (UnikopError, OSError):
        return None
    ok = isinstance(state, dict) and state.get("run") == _run_mark() and isinstance(state.get("subs"), dict)
    return state["subs"] if ok else None


def runs_cached_lists(cfg):
    """Whether the core runs the servers of the cached lists, for a config subs_applied() knows nothing of: the
    same ones as a config built from them now has. A server this version writes in another way costs one rebuild."""
    from .generator import generate

    entries = ["in-" + e["id"] for e in cfg.get("entries") or []]  # 0.8.5: no servers, and how they are built changes

    def servers(sb):
        return _server_ids({"outbounds": [ob for ob in (sb.get("outbounds") or []) + (sb.get("endpoints") or [])
                                          if ob.get("type") not in ("selector", "urltest", "direct", "block") and ob.get("tag") not in entries]})
    try:
        sb, _ = generate(cfg, read_json(P.keys, {}), {key: _cached_links(key) for key, _ in section_subscriptions(cfg)}, "x")
        return servers(sb) == servers(read_json(P.run_config))
    except Exception:  # cannot be built or read: a rebuild would not go through either
        return True


def note_subs_applied(state):
    try:
        write_atomic(subs_applied_path(), json.dumps({"run": _run_mark(), "subs": state}))
    except OSError:  # a full disk: an old state would rebuild at every tick
        try:
            os.unlink(subs_applied_path())
        except OSError:
            pass


def timer_takes(cfg, key):
    """Whether the timer brings a new list of this subscription to the core by itself: it is in the config
    that runs, from the same address as in cfg."""
    ran = applied_config()
    if ran is None or os.path.exists(stopped_path()):
        return False
    have = dict(section_subscriptions(ran)).get(key)
    want = dict(section_subscriptions(cfg)).get(key)
    return bool(have and want) and source_fingerprint(have) == source_fingerprint(want)


def _cached_links(key):
    path = sub_path(key)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


# ---------------------------------------------------------------- rule-sets

RULESET_MAX_BYTES = 20 * 1024 * 1024
DNS_TWIN_EXT = ".dns.json"  # the domain-only copy of a list, for FakeIP (see dns_twin)


def _parse_interval_hours(value, default=24.0):
    m = re.match(r"^(\d+(?:\.\d+)?)([smhd])$", str(value or "").strip())
    if not m:
        return default
    n, unit = float(m.group(1)), m.group(2)
    return n * {"s": 1 / 3600.0, "m": 1 / 60.0, "h": 1.0, "d": 24.0}[unit]


# What still names a destination once the addresses are gone; a rule left with only ports or other
# narrowing fields would match far more than it did, and one left empty is refused by sing-box.
DOMAIN_FIELDS = ("domain", "domain_suffix", "domain_keyword", "domain_regex")


def _without_ips(rules):
    out = []
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("type") == "logical":
            out.append(rule)  # nested logic is kept as written
            continue
        if not any(k in rule for k in ("ip_cidr", "source_ip_cidr")):
            out.append(rule)
            continue
        rest = {k: v for k, v in rule.items() if k not in ("ip_cidr", "source_ip_cidr")}
        if any(rest.get(k) for k in DOMAIN_FIELDS):
            out.append(rest)
    return out


def fakeip_on(settings):
    """The generator's own test: a list copy it would leave out of the config would make
    rule_sets_moved() true at every tick, and the core restart every 30 s."""
    from .generator import fakeip_active
    return fakeip_active(settings)


def _domain_rules(rules):
    """Only what names a domain. sing-box 1.14 refuses a DNS rule whose rule-set has an address-only
    rule (a legacy address filter), and ports or networks never match a DNS query."""
    out = []
    for rule in rules or []:
        if not isinstance(rule, dict) or rule.get("type") == "logical" or rule.get("invert"):
            continue
        kept = {k: rule[k] for k in DOMAIN_FIELDS if rule.get(k)}
        if kept:
            out.append(kept)
    return out


def dns_twin(key, path):
    """A domain-only copy of a downloaded list for the FakeIP DNS rule: (path, None), (None, None)
    when the list names no domain, or (None, error). Remade only when the list is newer."""
    twin = os.path.join(os.path.dirname(path), key + DNS_TWIN_EXT)
    if os.path.exists(twin) and os.path.getmtime(twin) >= os.path.getmtime(path):
        return (twin if os.path.getsize(twin) else None), None
    try:
        if path.endswith(".srs"):
            if not os.access(P.singbox, os.X_OK):
                return None, tr("sing-box не найден")
            tmp = twin + ".tmp"
            p = run(P.singbox, "rule-set", "decompile", path, "-o", tmp, check=False, timeout=120)
            if p.returncode != 0:
                return None, (p.stdout or "").strip()[:200] or "decompile"
            with open(tmp) as f:
                doc = json.load(f)
            os.unlink(tmp)
        else:
            with open(path) as f:
                doc = json.load(f)
        rules = _domain_rules(doc.get("rules"))
        # an empty file marks "no domains here" without decompiling it again
        write_atomic(twin, json.dumps({"version": 3, "rules": rules}) if rules else "", 0o644)
        return (twin if rules else None), None
    except (OSError, ValueError, AttributeError, UnikopError) as exc:
        return None, str(exc)[:200]


def _check_srs(data):
    """0.8.5: the core does not start with a list that breaks off. After four bytes an .srs is one zlib stream,
    whose end is marked."""
    import zlib
    stream = zlib.decompressobj()
    try:
        for i in range(4, len(data), 16384):  # by pieces: what comes out is not needed
            stream.decompress(data[i:i + 16384])
    except zlib.error:
        pass
    if not stream.eof:
        raise ValueError(tr("файл списка неполный или повреждён"))


def _check_source(doc):
    """0.8.5: a server's «{"message": …}» is JSON too, and the core does not start with it. An empty list may be
    null: Go writes it so."""
    if not isinstance(doc, dict) or not isinstance(doc.get("version"), int) or "rules" not in doc \
            or not isinstance(doc["rules"] or [], list):
        raise ValueError(tr("это не набор правил sing-box: нет полей version и rules"))


def _unreadable(path):
    """0.8.5: whether a list stored here is one the core does not start with: cut short by a version before
    this one, or emptied by a power cut."""
    try:
        with open(path, "rb") as f:
            data = f.read()
        _check_srs(data) if path.endswith(".srs") else _check_source(json.loads(data))
    except (OSError, ValueError):
        return True
    return False


def convert_rule_set(data, with_ips, local=False):
    """Downloaded bytes -> (bytes, ext). .srs stays binary; a sing-box source .json and a plain text
    list (Forkop's format) become source .json, without addresses unless with_ips. For a local file
    errors name the line but do not quote it (warnings reach the panel)."""
    if data[:3] == b"SRS":
        _check_srs(data)
        return data, "srs"
    text = data.decode("utf-8", "replace").lstrip("﻿")
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise ValueError(tr("JSON набора правил не читается") + ("" if local else ": %s" % exc))
        _check_source(doc)
        if not with_ips:
            doc["rules"] = _without_ips(doc["rules"] or [])
        return json.dumps(doc).encode(), "json"
    import ipaddress
    from .model import DOMAIN_RE
    suffix, only_sub, cidrs = [], [], []
    for n, raw in enumerate(text.replace("\r", "").split("\n"), 1):
        line = re.sub(r"\s*(#|//).*$", "", raw).strip()
        if not line:
            continue
        try:
            cidrs.append(str(ipaddress.ip_network(line, strict=False)))
            continue
        except ValueError:
            pass
        low = line.lower()
        if low.startswith("*.") or low.startswith("."):
            host, target = low.lstrip("*").lstrip("."), only_sub
        else:
            host, target = (low[2:] if low.startswith("+.") else low), suffix
        if not DOMAIN_RE.match(host):
            raise ValueError(tr("строка %d не похожа на домен или подсеть%s") % (n, "" if local else ": %r" % line[:60]))
        target.append(host)
    rule = {}
    if suffix or only_sub:
        rule["domain_suffix"] = suffix + ["." + d for d in only_sub]
    if with_ips and cidrs:
        rule["ip_cidr"] = cidrs
    return json.dumps({"version": 3, "rules": [rule] if rule else []}).encode(), "json"


LOCAL_SETTLE = 60  # seconds: a list edited while it was being read and converted is read once more


def _local_changed(path, since):
    """0.7.1: a list on the router is read as soon as it changes, and otherwise at the update interval like the
    rest. It was read, converted and its copy for FakeIP written to flash anew at every tick, 30 s apart."""
    try:
        return max(os.lstat(path).st_ctime, os.stat(path).st_ctime) >= since - LOCAL_SETTLE
    except OSError:
        return True  # gone or closed to us: reading it says what is wrong


def _local_source(path):
    """0.7.1: which file a list on the router is and in what state. A folder swapped for another, or moved away and
    back, brings a file whose ctime is old: _local_changed does not see it."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size]


def _rs_log():
    """{key: the last attempt}: at, error and, for a list on the router, src: the file it read."""
    try:
        state = read_json(_rs_log_path(), {})
    except (UnikopError, OSError):
        return {}
    return {k: v for k, v in state.items() if isinstance(v, dict)} if isinstance(state, dict) else {}


def refresh_rule_sets(cfg, force=False, fetch=None, needed=None, check=False):
    """Keep every list and rule set of the sections as a local file. A failed download keeps the
    previous file; one never downloaded is left out of the config. Returns (files, warnings, changed).
    0.8.5: needed: {key} of the lists somebody's «Применить» is refused without: asked for at once, whatever the
    pause after the last failure; None from the timer. check: the files here are read through first, as they
    always are while the core is down: one it does not start with goes, to be downloaded again or left out."""
    from .generator import wanted_rule_sets
    via = bool(cfg.get("settings", {}).get("lists_via_section"))
    if fetch is None:
        def fetch(url):
            if url.startswith("/"):
                return read_local(url, RULESET_MAX_BYTES + 1)
            missing = _lists_way_missing() if via else None
            if missing:
                raise NotYet(missing)
            req = urllib.request.Request(url, headers={"User-Agent": "unikop"})
            return _download(req, RULESET_MAX_BYTES, 30, 120, via)
    interval = _parse_interval_hours(cfg.get("settings", {}).get("update_interval", "1d"))
    folder = os.path.join(P.root, "rulesets")
    files, warnings, changed = {}, [], False
    log = {}  # key -> the outcome of this run's attempt, for the panel's list of downloads
    before = _rs_log()
    check = check or service_state() != "active"

    def stored(key):
        present = [x for x in (os.path.join(folder, key + ext) for ext in (".srs", ".json")) if os.path.exists(x)]
        for path in [x for x in present if check and _unreadable(x)]:
            present.remove(path)
            try:
                os.unlink(path)
            except OSError:
                pass
        return max(present, key=os.path.getmtime) if present else None
    have = {key: stored(key) for key, *_ in wanted_rule_sets(cfg)}
    needed, asked = needed or (), needed is not None
    # 0.8.5: the ones not there and the oldest first: the time may not be enough for all of them
    order = {key: (path is not None, key not in needed, os.path.getmtime(path) if path else 0) for key, path in have.items()}
    for key, url, kind, with_ips in sorted(wanted_rule_sets(cfg), key=lambda w: order[w[0]]):
        current = have[key]
        age_h = (time.time() - os.path.getmtime(current)) / 3600 if current else None
        src = _local_source(url) if url.startswith("/") else None  # before the reading: an edit during it shows
        # 0.8.5: age_h < 0, a file from when the clock was ahead, counts for the downloaded ones too
        wanted = force or age_h is None or age_h >= interval or age_h < 0 or (
            url.startswith("/") and (_local_changed(url, os.path.getmtime(current)) or
                                     src != before.get(key, {}).get("src")))
        if wanted and not force and not url.startswith("/") and not (key in needed and age_h is None) \
                and _paused("rs:" + key, url, via, soon=asked and age_h is None):
            wanted = False
        if wanted:
            try:
                data = fetch(url)
                if len(data) > RULESET_MAX_BYTES:
                    raise ValueError(tr("больше 20 МБ"))
                if not data:
                    raise ValueError(tr("пустой ответ"))
                data, ext = convert_rule_set(data, with_ips or kind == "list", local=url.startswith("/"))
                path = os.path.join(folder, key + "." + ext)
                old = None
                if os.path.exists(path):
                    with open(path, "rb") as f:
                        old = f.read()
                if data != old:
                    write_atomic(path, data, 0o644)
                    changed = True
                else:
                    os.utime(path)
                # The other format's file stays: the running config may point at it until the rebuild
                # with the new one succeeds; prune_caches() removes it after that apply.
                current = path
                log[key] = {"at": time.time(), "error": None}
                if src:
                    log[key]["src"] = src
                if not url.startswith("/"):
                    _retry_note("rs:" + key, False)
            except Exception as exc:
                if not url.startswith("/") and not isinstance(exc, NotYet):
                    _note_failure("rs:" + key)
                # 0.8.5: the timer comes back to it; a list the apply is refused for has its reason said
                skipped = isinstance(exc, Skipped) and not force and key not in needed
                # a refused tunnel names who refused it (the section's server, with «Скачивать через секцию»)
                # 0.8.5: nor «<urlopen error timed out>»: the refusal of an «Применить» shows it to the owner
                if isinstance(exc, urllib.error.HTTPError) and exc.code >= 400:
                    why = tr("сервер ответил %d") % exc.code  # fetch_reason's words for these are a subscription's
                else:
                    why = fetch_reason(exc, via) if isinstance(exc, OSError) and not isinstance(exc, urllib.error.HTTPError) else str(exc)
                if not skipped:
                    log[key] = {"at": time.time(), "error": i18n.to_russian(why)[:300]}
                    if src and isinstance(exc, ValueError):
                        log[key]["src"] = src  # its contents are wrong: read again when it changes, not at every tick
                    label = url.rsplit("/", 1)[-1] if kind == "list" else url
                    warnings.append(tr("список %s не обновлён%s: %s") % (
                        label, tr(" (используется прежний)") if current else "", why))
        if current:
            files[key] = current
            if fakeip_on(cfg.get("settings") or {}):
                twin, err = dns_twin(key, current)
                if twin:
                    files[key + DNS_TWIN_TAG] = twin
                elif err:
                    warnings.append(tr("список %s: FakeIP без него — не удалось выделить домены: %s") % (
                        url.rsplit("/", 1)[-1] if kind == "list" else url, err))
    if log:
        try:
            state = dict(_rs_log(), **log)
            os.makedirs(P.run, mode=0o700, exist_ok=True)
            write_atomic(_rs_log_path(), json.dumps(state))
        except (OSError, ValueError):
            pass  # the panel's view of it; a local list is then read once more
    return files, warnings, changed


def _rs_log_path():
    return os.path.join(P.run, "rulesets.json")


def rule_sets_moved(files):
    """Whether downloaded lists need a rebuild: one became available, went away or changed its file
    (JSON ↔ SRS: another path and format). New contents of the same file do not: sing-box reloads
    local rule-set files itself."""
    applied = set()
    try:
        with open(P.run_config) as f:
            applied = {(r["tag"], r["path"]) for r in json.load(f).get("route", {}).get("rule_set", [])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return set(files.items()) != applied


def lists_status(cfg=None, now=None):
    """Every list and rule set of the running config (or the saved one, before the first apply), with
    its file and the last attempt: what the panel's «Списки и наборы правил» shows."""
    from .catalog import of_key, title
    from .generator import wanted_rule_sets
    now = now if now is not None else time.time()
    if cfg is None:
        cfg = applied_config()
        if cfg is None:
            cfg = load_config()
    interval_h = _parse_interval_hours(cfg.get("settings", {}).get("update_interval", "1d"))
    state = _rs_log()
    folder = os.path.join(P.root, "rulesets")
    items = []
    for key, url, kind, with_ips in wanted_rule_sets(cfg):
        present = [x for x in (os.path.join(folder, key + ext) for ext in (".srs", ".json")) if os.path.exists(x)]
        cur = max(present, key=os.path.getmtime) if present else None
        lid = of_key(key) if kind == "list" else None
        last = state.get(key, {})
        item = {"key": key, "url": url, "list": lid, "title": title(lid) if lid else None, "with_ips": with_ips,
                "file": None, "error": i18n.translate_line(last["error"]) if last.get("error") else None, "tried_at": last.get("at"), "next_at": None}
        if cur:
            st = os.stat(cur)
            item["file"] = {"format": "srs" if cur.endswith(".srs") else "json", "size": st.st_size, "updated_at": st.st_mtime}
        if not url.startswith("/"):
            wait = _paused("rs:" + key, url, bool(cfg.get("settings", {}).get("lists_via_section")), now)
            due = st.st_mtime + interval_h * 3600 if cur else now
            item["next_at"] = max(due, now + wait) if wait else due
        items.append(item)
    st_ = cfg.get("settings", {})
    return {"items": items, "update_interval": st_.get("update_interval", "1d"), "via": st_.get("lists_via_section") or ""}


@download_time(APPLY_DOWNLOADS, whole=True)
def update_lists(log=print):
    """«Обновить сейчас»: download every list of the running config again, and rebuild if a file
    appeared or moved. Like the timer, it does not take what is saved but not applied."""
    revision = applied_revision()
    cfg = applied_config()
    if cfg is None:
        cfg = load_config()
        files, warnings, _ = refresh_rule_sets(cfg, force=True)
        return {"rebuilt": False, "warnings": warnings, "status": lists_status(cfg)}
    files, warnings, _ = refresh_rule_sets(cfg, force=True)
    rebuilt = False
    if rule_sets_moved(files) and service_state() == "active" and not os.path.exists(stopped_path()):
        try:
            warnings += apply(cfg=cfg, if_revision=revision, log=log)["warnings"]
            rebuilt = True
        except Superseded as exc:
            warnings.append(str(exc))
    return {"rebuilt": rebuilt, "warnings": warnings, "status": lists_status()}


# ---------------------------------------------------------------- system

def run(*args, check=True, timeout=None):
    try:
        p = subprocess.run(list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                           timeout=timeout)
    except FileNotFoundError:
        raise UnikopError(tr("не найдена команда %s") % args[0])
    except subprocess.TimeoutExpired:
        raise UnikopError(tr("%s: не ответила за %d с") % (args[0], timeout))
    if check and p.returncode != 0:
        raise UnikopError("%s: %s" % (" ".join(args), (p.stdout or "").strip()))
    return p


def _strict_lists(cfg):
    """{file key} of the lists of the sections that must not leak: a running core does not take a config
    without one of them."""
    from .generator import must_not_leak, wanted_rule_sets
    st = cfg.get("settings") or {}
    return {key for key, *_ in wanted_rule_sets({"sections": [s for s in cfg.get("sections") or [] if must_not_leak(s, st)]})}


def _runs_without():
    """0.8.5: those of them the running config goes without: they had not downloaded when it was applied with the
    core down. Refused for them, every rebuild (new servers of a subscription, «Скачивать через секцию») protected
    a block that has never worked."""
    ran = applied_config()
    if ran is None:
        return set()
    try:
        have = {r.get("tag") for r in (read_json(P.run_config).get("route") or {}).get("rule_set") or []}
    except (UnikopError, OSError, AttributeError):
        return set()
    return _strict_lists(ran) - have


def build(cfg, force_subs=False, with_items=False, meta=None, now=None, asked=False):
    from . import srcip
    from .generator import generate_all, wanted_rule_sets
    keys = ensure_keys(cfg)
    without = _runs_without()
    needed = (_strict_lists(cfg) - without if service_state() == "active" else set()) if asked else None
    with download_time(APPLY_DOWNLOADS, whole=True):
        subs, warnings, changed = refresh_subscriptions(cfg, force_subs, strict=True, asked=asked)
        rs_files, rs_warnings, rs_changed = refresh_rule_sets(cfg, force_subs, needed=needed, check=True)
    if meta is not None:
        meta["subs"] = subs_state(cfg, subs)
    warnings += rs_warnings
    changed = changed or rs_changed
    try:
        # A running core keeps its config rather than lose a block for want of a list; before the
        # first start there is nothing to keep, and the warning says what does not work yet.
        sb, gen_warnings, items = generate_all(cfg, keys, subs, clash_secret(), os.path.join(P.run, "cache.db"),
                                               None, rs_files, strict_lists=service_state() == "active", meta=meta,
                                               now=now, without=without,
                                               listed=srcip.listed_devices() if cfg["settings"].get("preserve_source_ip") else (),
                                               client_ports=srcip.client_ports([e["port"] for e in cfg["entries"]]))
    except ConfigError as exc:
        # 0.7.1: «Проверьте загрузку списков» cannot help when the way they are downloaded is not there yet
        via = isinstance(exc, ListMissing) and cfg["settings"].get("lists_via_section")
        why = _lists_way_missing() if via else None
        # 0.8.5: and which list, and why it did not come: warnings are not shown beside a refusal
        failed = [] if why or not isinstance(exc, ListMissing) else [
            "%s: %s" % (url.rsplit("/", 1)[-1], i18n.translate_line(_rs_log()[key]["error"])) for key, url, *_ in wanted_rule_sets(cfg)
            if key in (needed or ()) and key not in rs_files and _rs_log().get(key, {}).get("error")]
        raise UnikopError(" ".join(filter(None, [why, str(exc), "; ".join(failed)])))
    warnings, gen_warnings = merge_sub_warnings(cfg, subs, warnings, gen_warnings)
    if with_items:
        return sb, warnings + gen_warnings, changed, items
    return sb, warnings + gen_warnings, changed


def merge_sub_warnings(cfg, subs, warnings, gen_warnings):
    """One cause, one line: a subscription that did not download also leaves every section that uses
    it without servers. Those per-section lines go; the download warning names the sections instead."""
    from .generator import subscription_key
    from .model import section_connections
    for key, _ in section_subscriptions(cfg):
        if subs.get(key) or not _sub_error(key):
            continue
        label = sub_label(key)
        idx = next((i for i, w in enumerate(warnings) if label in w), None)
        if idx is None:
            continue
        hit = []
        for sec in cfg.get("sections") or []:
            for c in section_connections(cfg, sec):
                if c.get("type") == "subscription" and subscription_key(sec["name"], c["name"], c.get("shared")) == key:
                    line = tr("%s: подписка ещё не загружена или пуста") % (tr("секция «%s», сервер «%s»") % (sec["name"], c["name"]))
                    if line in gen_warnings:
                        gen_warnings = [w for w in gen_warnings if w != line]
                        hit.append("«%s»" % sec["name"])
        if hit:
            warnings = list(warnings)
            warnings[idx] += tr(" — без серверов остались секции: %s") % ", ".join(hit)
    return warnings, gen_warnings


def singbox_check(path):
    if not os.access(P.singbox, os.X_OK):
        return tr("файл ядра не установлен: проверка конфигурации пропущена. Установите ядро: «Настройки → Система → Ядро»")
    p = run(P.singbox, "check", "-c", path, "-D", P.run, check=False, timeout=60)
    if p.returncode != 0:
        raise UnikopError(tr("sing-box отклонил конфиг:\n") + p.stdout.strip())
    return None


def validate(cfg):
    """Full validation of a candidate config without touching the running one. Returns
    (normalized config, warnings)."""
    from .model import ModelError, normalize
    if not isinstance(cfg, dict):
        raise UnikopError(tr("конфиг должен быть объектом"))
    try:
        cfg = normalize(cfg)
    except ModelError as exc:
        raise UnikopError(str(exc))
    keys = read_json(P.keys, {})
    subs = {}
    for key, conn in section_subscriptions(cfg):
        _adopt_cache(key, conn)
        subs[key] = _cached_links(key)
    # Entries without keys yet get throwaway ones: they are created for real on save.
    from .wgkeys import keypair
    probe = dict(keys)
    try:
        for e in validate_entries(cfg):
            if e["id"] not in probe:
                sp, spub = keypair()
                probe[e["id"]] = {"server_private": sp, "server_public": spub,
                                  "client_private": sp, "client_public": spub}
        _, warnings = generate(cfg, probe, subs, "x")
    except ConfigError as exc:
        raise UnikopError(str(exc))
    return cfg, warnings


class Conflict(UnikopError):
    """config.json changed since the panel loaded it (another tab, SSH): its draft was made from an
    older one. The API answers 409."""


def config_revision():
    """A short hash of config.json as it is on disk; None when there is none. The panel sends back the
    one it loaded, so a save does not silently overwrite someone else's."""
    try:
        with open(P.config, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return None


def _check_base(base):
    if base is not None and config_revision() != base:
        raise Conflict(tr("конфигурацию на роутере изменили после того, как панель её загрузила (другая вкладка "
                          "или SSH) — ничего не сохранено"))


def save_config(cfg, base=None):
    cfg, warnings = validate(cfg)
    with locked():
        _check_base(base)
        if not _keep_broken() and os.path.exists(P.config):
            shutil.copy2(P.config, P.config + ".prev")
        write_atomic(P.config, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
        ensure_keys(cfg)
    return warnings


def os_reason(exc):
    """0.7.1: an OSError in words: a full disk is named, not «internal error»."""
    if exc.errno == errno.ENOSPC:
        return tr("на роутере нет места (%s): освободите его и попробуйте снова") % P.root
    return tr("не удалось записать файлы на роутере: %s") % (exc.strerror or exc)


def _set_aside(path):
    """A second name for the file as it is now: put back by a rename, which needs no free space."""
    back = path + ".back"
    if os.path.lexists(back):
        os.unlink(back)
    try:
        os.link(path, back)
    except OSError:  # a filesystem without hard links
        shutil.copy2(path, back)
    return back


def save_and_apply(cfg=None, base=None, force_subs=False, log=print):
    """The panel's «Применить» as one step under one lock: check that config.json is still the one the
    draft was made from, save the draft, apply it. If the apply fails, config.json goes back to what it
    was: the panel keeps the edits as its draft, and nothing half-done is left on the router. cfg None:
    apply what is saved (after the same check)."""
    if cfg is not None:
        # Its warnings are not passed on: they were made from the cached subscriptions, before this
        # apply fetched them (a new one reads «не загружена» while the router runs its 12 servers).
        # apply() builds the config again from what it fetched and says what still holds.
        cfg, _ = validate(cfg)
    with locked():
        _check_base(base)
        before = None
        ran = applied_config()  # what ran until now: the snapshot «Вернуть как было» opens
        revision = applied_revision()
        try:
            if cfg is not None:
                _keep_broken()
                if os.path.exists(P.config):
                    before = _set_aside(P.config)
                write_atomic(P.config, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
                ensure_keys(cfg)
            res = apply(force_subs=force_subs, log=log)
        except (UnikopError, OSError) as exc:
            # 0.7.1: also on a full disk (an OSError). Not when the new config runs already.
            kept = applied_revision() == revision
            if before is not None and kept:
                os.replace(before, P.config)
            if isinstance(exc, OSError):
                exc = UnikopError(os_reason(exc) + (tr(". Ничего не применено: работает прежняя конфигурация.") if kept else ""))
            exc.stage = "apply"
            raise exc
        finally:
            if before is not None and os.path.exists(before):
                os.unlink(before)
        res["revision"] = config_revision()
        if ran is not None and _comparable(ran) != _comparable(applied_config() or {}):
            try:
                res["snapshot"] = save_snapshot(ran)
            except OSError:  # a full disk: the apply itself went through
                pass
        return res


# Every apply that changed something keeps the config that ran before it, so the panel can open it
# again as a draft («Вернуть как было»): the last SNAPSHOTS_KEEP of them, newest first.
SNAPSHOTS_KEEP = 10


def save_snapshot(cfg, now=None, draft=False):
    """draft: edits that were saved and never ran (0.7.0): kept to be opened, not to be gone back to."""
    now = int(now if now is not None else time.time())
    # 0.8.5: always the newest: with the clock behind the others the one just taken was the first to be deleted
    sid = str(max([now] + [int(x) + 1 for x in list_snapshot_ids()[:1]]))
    write_atomic(os.path.join(P.snapshots, sid + ".json"), json.dumps(dict({"at": now, "config": cfg}, **({"draft": True} if draft else {})), ensure_ascii=False))
    for old in list_snapshot_ids()[SNAPSHOTS_KEEP:]:
        try:
            os.unlink(os.path.join(P.snapshots, old + ".json"))
        except OSError:
            pass
    return sid


def list_snapshot_ids():
    try:
        names = os.listdir(P.snapshots)
    except OSError:
        return []
    ids = [n[:-5] for n in names if n.endswith(".json") and n[:-5].isdigit()]
    return sorted(ids, key=int, reverse=True)


def snapshot_diff(snap, cur):
    """How a snapshot differs from the saved config, from the snapshot's side: sections it has that the
    config lacks ("back"), the config's sections it lacks ("gone"), those that differ ("changed"), and
    which other parts differ ("other": settings, servers, entries). Both sides are compared as the
    model has them: an older snapshot with the sections' own servers is not «changed» for that."""
    from .model import ModelError, normalize

    try:
        snap, cur = normalize(snap), normalize(cur)
    except (ModelError, TypeError, ValueError, AttributeError):
        pass  # one side does not read as a model config: compared as it is
    a = {s.get("name"): s for s in snap.get("sections") or []}
    b = {s.get("name"): s for s in cur.get("sections") or []}
    changed = [n for n in a if n in b and a[n] != b[n]]

    def how(x, y):
        """What opening the snapshot changes in a section: "on" / "off" / the rest as "edit"."""
        ex, ey = x.get("enabled", True) is not False, y.get("enabled", True) is not False
        if ex != ey:
            rest = {k: v for k, v in x.items() if k != "enabled"} != {k: v for k, v in y.items() if k != "enabled"}
            return ("on" if ex else "off") + ("+edit" if rest else "")
        return "edit"
    return {"back": [n for n in a if n not in b], "gone": [n for n in b if n not in a],
            "changed": changed, "how": {n: how(a[n], b[n]) for n in changed},
            "order": [n for n in a if n in b] != [n for n in b if n in a],
            "other": [k for k in ("settings", "servers", "entries") if snap.get(k, []) != cur.get(k, [])]}


def snapshots():
    """[{id, at, sections, enabled, diff}], newest first; an unreadable file is skipped. diff (see
    snapshot_diff) compares with the saved config; it is absent when that cannot be read."""
    out = []
    try:
        cur = read_json(P.config)
    except (OSError, ValueError, UnikopError):
        cur = None
    for sid in list_snapshot_ids():
        try:
            data = read_json(os.path.join(P.snapshots, sid + ".json"))
            cfg = data.get("config") or {}
            secs = cfg.get("sections") or []
            item = {"id": sid, "at": data.get("at"), "sections": len(secs),
                    "enabled": sum(1 for s in secs if s.get("enabled", True) is not False)}
            if isinstance(cur, dict):
                item["diff"] = snapshot_diff(cfg, cur)
            out.append(item)
        except (OSError, ValueError, AttributeError, UnikopError):
            continue
    return out


def snapshot(sid):
    """The model config a snapshot holds, normalized like config.json."""
    from .model import ModelError, normalize
    if not sid.isdigit() or not os.path.exists(os.path.join(P.snapshots, sid + ".json")):
        raise UnikopError(tr("снимка нет — возможно, он удалён как слишком старый"))
    try:
        return normalize(read_json(os.path.join(P.snapshots, sid + ".json"))["config"])
    except (KeyError, TypeError, ValueError, ModelError) as exc:
        raise UnikopError(tr("снимок повреждён: %s") % exc)


def configured_language():
    """settings.language from config.json; Russian when it is missing or unreadable."""
    from .i18n import DEFAULT, LANGUAGES
    try:
        lang = (read_json(P.config, {}).get("settings") or {}).get("language")
    except (UnikopError, AttributeError, OSError, ValueError):
        return DEFAULT
    return lang if lang in LANGUAGES else DEFAULT


def save_language(lang):
    """Store settings.language alone. Nothing is rebuilt or restarted, and the file keeps its time, so
    a language switch does not show up as an unapplied change."""
    from .i18n import LANGUAGES
    if lang not in LANGUAGES:
        raise UnikopError(tr("язык %r: допустимо %s") % (lang, ", ".join(LANGUAGES)))
    with locked():
        cfg = read_json(P.config, None) if os.path.exists(P.config) else None
        if not isinstance(cfg, dict):
            raise UnikopError(tr("нет %s — выполните `unikop init`") % P.config)
        st = cfg.setdefault("settings", {})
        if not isinstance(st, dict):
            raise UnikopError("config.json: settings")
        if st.get("language") == lang:
            return
        times = os.stat(P.config)
        st["language"] = lang
        write_atomic(P.config, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
        os.utime(P.config, ns=(times.st_atime_ns, times.st_mtime_ns))


def rebuild_wanted():
    """0.8.5: the core runs a config of an older unikop, whose entries listed one address (see generator: with a
    torrent everything was slow). An update rebuilds nothing by itself, and with nothing changed the panel had no
    «Применить» to press. Told by the config itself: right after a rollback and after another update too."""
    try:
        return any(len(e.get("address") or []) < 2 for e in read_json(P.run_config, {}).get("endpoints") or []
                   if str(e.get("tag", "")).startswith("in-") and "listen_port" in e)  # not a server of a section «in-…»
    except (UnikopError, AttributeError, TypeError):
        return False


def _sb_entry_ports(sb):
    """Entry ports of a sing-box config: our WireGuard endpoints (tags "in-…")."""
    return [e["listen_port"] for e in (sb or {}).get("endpoints") or []
            if isinstance(e, dict) and e.get("type") == "wireguard" and str(e.get("tag", "")).startswith("in-")
            and isinstance(e.get("listen_port"), int)]


def entry_ports():
    """Ports sing-box listens on: from run/config.json, which is what runs (config.json may hold a
    saved change that failed and was rolled back). Before the first apply, from config.json."""
    try:
        ports = _sb_entry_ports(read_json(P.run_config)) if os.path.exists(P.run_config) else []
    except (UnikopError, AttributeError):
        ports = []
    if ports:
        return ports
    try:
        return [e["port"] for e in validate_entries(load_config())]
    except (ConfigError, UnikopError, KeyError, TypeError):
        return []


_ipt = threading.local()


@contextlib.contextmanager
def iptables_lock():
    """One firewall edit at a time across the timer, the API and ExecStartPre (re-entrant within a
    thread). Not P.lock: apply holds that while systemd runs ExecStartPre=guard."""
    depth = getattr(_ipt, "depth", 0)
    if depth:
        _ipt.depth = depth + 1
        try:
            yield
        finally:
            _ipt.depth -= 1
        return
    os.makedirs(P.root, exist_ok=True)
    with open(os.path.join(P.root, "iptables.lock"), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        _ipt.depth = 1
        try:
            yield
        finally:
            _ipt.depth = 0
            fcntl.flock(f, fcntl.LOCK_UN)


TMP_JUMP_COMMENT = "unikop-moving"


def ensure_first_jump(tool, table, parent, chain, ours=(), runner=None):
    """Our jump exactly once and ahead of everything but our own chains (`ours`) in a chain UniFi owns.
    Never deletes by rule number — UniFi may have changed the chain since we listed it — and never
    leaves a moment without the jump: a marked copy goes first, the old ones are deleted by their
    text, the plain jump takes the top, then the marked copy goes."""
    run_ = runner or run
    with iptables_lock():
        rules = [l.strip() for l in run_(tool, "-w", "-t", table, "-S", parent).stdout.splitlines()
                 if l.startswith("-A %s " % parent)]
        jump = "-A %s -j %s" % (parent, chain)
        allowed = {"-A %s -j %s" % (parent, c) for c in tuple(ours) + (chain,)}
        pos = rules.index(jump) if jump in rules else -1
        if pos >= 0 and rules.count(jump) == 1 and all(r in allowed for r in rules[:pos]):
            return False
        marked = ["-m", "comment", "--comment", TMP_JUMP_COMMENT, "-j", chain]
        base = (tool, "-w", "-t", table)
        run_(*base, "-I", parent, "1", *marked)
        for _ in range(rules.count(jump) + 1):
            if run_(*base, "-D", parent, "-j", chain, check=False).returncode != 0:
                break
        run_(*base, "-I", parent, "1", "-j", chain)
        for _ in range(8):  # one normally; leftovers of an interrupted run too
            if run_(*base, "-D", parent, *marked, check=False).returncode != 0:
                break
        return True


def guard():
    """Drop non-loopback packets to the WireGuard ports: sing-box binds them on all interfaces."""
    with iptables_lock():
        _guard()


def _guard():
    ports = entry_ports()
    ns = ns_core()
    for tool in ("iptables", "ip6tables"):
        if not shutil.which(tool):
            if tool == "iptables":
                raise UnikopError(tr("iptables не найден — порт WireGuard нельзя закрыть от сети"))
            continue
        want = []
        if tool == "iptables":  # replies from the AmneziaWG namespace to the main core
            want.append(["-i", "unikop-awg0", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])
            if ns:  # the core in the namespace asks the gateway's resolver (sidecar.main_firewall's DNAT)
                want.append(["-s", "%s/32" % NS_IP, "-i", "unikop-awg0", "-m", "conntrack", "--ctstate", "DNAT",
                             "-j", "ACCEPT"])  # in `iptables -S` order: compared with what is there
        for port in ports:
            want.append(["!", "-i", "lo", "-p", "udp", "-m", "udp", "--dport", str(port), "-j", "DROP"])
        dns = run_dns_port() if tool == "iptables" else None
        if dns:  # sing-box's DNS listens on all addresses: reachable only through our redirect
            for proto in ("udp", "tcp"):
                if not ns:  # 0.8.5: the second process asks for the sites behind AmneziaWG (sidecar.sidecar_config)
                    want.append(["-s", "%s/32" % NS_IP, "-i", "unikop-awg0", "-p", proto, "-m", proto, "--dport", str(dns),
                                 "-j", "ACCEPT"])
                # 0.7.1: not on lo: with the core on the gateway itself our own checks of its DNS
                # (dns_probe, applycheck) come this way, and read as a DNS that does not answer
                want.append(["!", "-i", "lo", "-p", proto, "-m", proto, "--dport", str(dns), "-m", "conntrack",
                             "!", "--ctstate", "DNAT", "-j", "DROP"])
        # The timer runs this every 30 s: touch the chain only when it differs, so the ports are never
        # open for the moment between a flush and the new rules (proxy-unifi checks before it edits).
        listed = run(tool, "-w", "-S", GUARD_CHAIN, check=False)
        have = [l.strip() for l in (listed.stdout or "").splitlines() if l.startswith("-A %s " % GUARD_CHAIN)]
        if listed.returncode != 0:
            run(tool, "-w", "-N", GUARD_CHAIN)
        if have != ["-A %s %s" % (GUARD_CHAIN, " ".join(r)) for r in want]:
            for i, r in enumerate(want, 1):  # new rules in front first, then the old ones go
                run(tool, "-w", "-I", GUARD_CHAIN, str(i), *r)
            for _ in have:
                run(tool, "-w", "-D", GUARD_CHAIN, str(len(want) + 1))
        # UniFi re-provisions INPUT; keep our jump first.
        ensure_first_jump(tool, "filter", "INPUT", GUARD_CHAIN)
    # The core in the namespace: UniFi's VPN Client still dials 127.0.0.1:<entry>, NAT takes it there.
    # Any other core: none of that may stay (127.0.0.1:<entry> is the core itself again).
    from . import sidecar
    sidecar.main_firewall(ports, on=ns)


def run_dns_port():
    """The port of sing-box's DNS inbound in the running config, or None (dns_mode "unifi")."""
    try:
        sb = read_json(P.run_config) if os.path.exists(P.run_config) else {}
        return next((i.get("listen_port") for i in sb.get("inbounds") or [] if i.get("tag") == "dns-in"), None)
    except (UnikopError, AttributeError):
        return None


def _dns_rules(port, ns=False, sources=()):
    # The core in the namespace (sing-box-extended) is reached by DNAT, not on a local port.
    # sources: «Только для устройств» of the DNS settings; the rest of the LAN keeps UniFi's resolver.
    to = ["-j", "DNAT", "--to-destination", "%s:%d" % (NS_IP, port)] if ns else ["-j", "REDIRECT", "--to-ports", str(port)]
    # in the order `iptables -S` prints them back (-s before -i), or every check would rewrite the chain
    return [(["-s", src] if src else []) + ["-i", "br+"] +
            ["-p", proto, "-m", proto, "--dport", "53", "-m", "addrtype", "--dst-type", "LOCAL"] + to
            for src in (list(sources) or [None]) for proto in ("udp", "tcp")]


def dns_sources():
    """«Только для устройств» of the applied DNS settings, as iptables writes them back (a host gets /32)."""
    from .model import parse_devices
    try:
        cfg = applied_config() or load_config()
        nets = parse_devices((cfg.get("settings") or {}).get("dns_devices"))
    except (UnikopError, ValueError, OSError, AttributeError):
        return []
    return [n for n in nets if ":" not in n]  # IPv4 only, like the redirect


def dns_fallback():
    """What the applied settings say about a silent sing-box DNS: "unifi" (go back to it meanwhile) or "none"."""
    try:
        cfg = applied_config() or load_config()
        value = (cfg.get("settings") or {}).get("dns_fallback", "unifi")
    except (UnikopError, ValueError, OSError, AttributeError):
        return "unifi"
    return value if value in ("unifi", "none") else "unifi"


DNS_FAILS_TO_DROP = 3   # maintenance ticks (30 s each) of an unanswered probe before devices go back to UniFi
DNS_OKS_TO_RETURN = 2


def _dns_health_path():
    return os.path.join(P.run, "dns-health.json")


def _dns_settings(cfg):
    return {k: v for k, v in (cfg.get("settings") or {}).items() if k.startswith("dns_") or k == "bootstrap_dns"}


def dns_suspended():
    """sing-box's DNS stopped answering (dns_health_tick): devices are on UniFi's resolver meanwhile."""
    try:
        return bool(read_json(_dns_health_path(), {}).get("down"))
    except (UnikopError, OSError, ValueError, AttributeError):
        return False


def _dns_probe_name():
    """0.7.1: the host of the latency test URL, where that is a name DNS can be asked for. An IP address
    («https://1.1.1.1/…») is answered NXDOMAIN, and a working DNS was taken for a dead one."""
    import ipaddress
    from .model import DOMAIN_RE
    try:
        host = urllib.parse.urlsplit(health_url()).hostname or ""
        ipaddress.ip_address(host)
    except ValueError:
        if "." in host and DOMAIN_RE.match(host) and "*" not in host:
            return host
    return urllib.parse.urlsplit(HEALTH_URL).hostname


def dns_probe(port, name=None, timeout=3.0):
    """One A query to the core's DNS inbound, down the path the devices' queries take (to the DNS
    servers of the settings, through a section if so set). True on an answer with an address."""
    import socket
    import struct
    name = name or _dns_probe_name()
    qid = int.from_bytes(os.urandom(2), "big")
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (core_host(), port))
        data = s.recv(4096)
    except OSError:
        return False
    finally:
        s.close()
    if len(data) < 12:
        return False
    rid, flags, _, ancount = struct.unpack(">HHHH", data[:8])
    return rid == qid and flags & 0x000F == 0 and ancount > 0


def dns_health_tick(probe=None):
    """DNS through sing-box goes to one server (DoH by default) the provider can throttle or block, and
    the core itself stays up through that. After DNS_FAILS_TO_DROP unanswered probes the devices go back
    to UniFi's resolver, and return after DNS_OKS_TO_RETURN answered ones. Returns a note on a change.
    Runs after health_tick(), which finds out whether there is internet at all."""
    port = run_dns_port()
    if not port or service_state() != "active":
        return None
    try:
        st = read_json(_dns_health_path(), {}) if os.path.exists(_dns_health_path()) else {}
    except (UnikopError, ValueError):
        st = {}
    ok = (probe or dns_probe)(port)
    if not ok and not (st.get("down") or st.get("failing")):
        # 0.8.5: as in health_tick: without internet no DNS server has failed. The chat was told of one after every outage.
        from .applycheck import online
        if not (online() if _internet is None else _internet):
            return None
    st["oks"], st["fails"] = (st.get("oks", 0) + 1, 0) if ok else (0, st.get("fails", 0) + 1)
    note = None
    if dns_fallback() == "none":
        # The devices stay on sing-box: no other resolver may see their names. Only say so, once.
        st.pop("down", None)
        if not st.get("failing") and st["fails"] >= DNS_FAILS_TO_DROP:
            st["failing"] = True
            note = tr("DNS через sing-box не отвечает — устройства остаются на нём без ответов "
                      "(при сбое DNS: не переключать)")
        elif st.get("failing") and st["oks"] >= DNS_OKS_TO_RETURN:
            st.pop("failing", None)
            note = tr("DNS через sing-box снова отвечает")
    elif not st.get("down") and st["fails"] >= DNS_FAILS_TO_DROP:
        st["down"], st["since"] = True, int(time.time())
        note = tr("DNS через sing-box не отвечает — устройства временно на DNS UniFi")
    elif st.get("down") and st["oks"] >= DNS_OKS_TO_RETURN:
        st["down"] = False
        st.pop("since", None)
        note = tr("DNS через sing-box снова отвечает — устройства вернулись на него")
    os.makedirs(P.run, mode=0o700, exist_ok=True)
    write_state(_dns_health_path(), json.dumps(st))
    dns_redirect()
    return note


def dns_redirect(wait=0, assume_up=False, off=False):
    """Point devices' DNS (port 53 on the gateway, from the LAN bridges) at sing-box — only while
    dns_mode is "singbox" and the core is up and listening. Anything else removes the redirect, so
    a stopped or crashed core leaves the LAN with UniFi's own resolver, never without DNS.
    Returns True when the redirect is on."""
    port = run_dns_port()
    want = bool(port) and not off and (assume_up or service_state() == "active") and not dns_suspended()
    deadline = time.time() + wait
    while want and not udp_listening(port, core_udp_files()):
        if time.time() >= deadline:
            want = False
            break
        time.sleep(0.5)
    with iptables_lock():
        for tool in ("iptables",):  # IPv4 only, like the tunnel and the DNS inbound
            if not shutil.which(tool):
                continue
            listed = run(tool, "-w", "-t", "nat", "-S", DNS_CHAIN, check=False)
            have = [l.strip() for l in (listed.stdout or "").splitlines() if l.startswith("-A %s " % DNS_CHAIN)]
            if not want:
                if listed.returncode == 0:
                    while run(tool, "-w", "-t", "nat", "-D", "PREROUTING", "-j", DNS_CHAIN, check=False).returncode == 0:
                        pass
                    run(tool, "-w", "-t", "nat", "-F", DNS_CHAIN, check=False)
                    run(tool, "-w", "-t", "nat", "-X", DNS_CHAIN, check=False)
                continue
            rules = _dns_rules(port, ns_core(), dns_sources())
            if listed.returncode != 0:
                run(tool, "-w", "-t", "nat", "-N", DNS_CHAIN)
            if have != ["-A %s %s" % (DNS_CHAIN, " ".join(r)) for r in rules]:
                run(tool, "-w", "-t", "nat", "-F", DNS_CHAIN)
                for r in rules:
                    run(tool, "-w", "-t", "nat", "-A", DNS_CHAIN, *r)
            ensure_first_jump(tool, "nat", "PREROUTING", DNS_CHAIN)
    return want


def ipv6_lan():
    """LAN bridges with a global IPv6 address: devices there reach IPv6 sites past the tunnel, which
    carries IPv4 only — sections and blocks do not apply to that traffic."""
    out = run("ip", "-6", "-o", "addr", "show", "scope", "global", check=False).stdout or ""
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1].startswith("br") and parts[1] not in found:
            found.append(parts[1])
    return found


def unguard():
    for tool in ("iptables", "ip6tables"):
        if shutil.which(tool):
            while run(tool, "-w", "-D", "INPUT", "-j", GUARD_CHAIN, check=False).returncode == 0:
                pass
            run(tool, "-w", "-F", GUARD_CHAIN, check=False)
            run(tool, "-w", "-X", GUARD_CHAIN, check=False)


def service_state():
    try:
        return run("systemctl", "is-active", SERVICE, check=False).stdout.strip() or "unknown"
    except UnikopError:
        return "unknown"


def unit_state(unit=SERVICE + ".service"):
    """(ActiveState, MainPID) of a unit; ("unknown", "") when systemctl cannot say."""
    p = run("systemctl", "show", unit, "-p", "ActiveState", "-p", "MainPID", check=False)
    props = dict(line.split("=", 1) for line in (p.stdout or "").splitlines() if "=" in line)
    return props.get("ActiveState", "unknown"), props.get("MainPID", "")


def restart(stable=2.0, timeout=12.0, sleep=time.sleep, clock=time.monotonic):
    """Restart the core and wait until it has stayed up with the same PID for `stable` seconds.

    With Restart=on-failure a core that dies right away is brought back after RestartSec and looks
    "active" again for a moment; the first "active" proves nothing. A new MainPID means it crashed."""
    run("systemctl", "restart", SERVICE + ".service")
    deadline = clock() + timeout
    pid, since = None, None
    while clock() < deadline:
        state, main_pid = unit_state()
        if state == "active" and main_pid not in ("", "0"):
            if main_pid != pid:
                pid, since = main_pid, clock()
            elif clock() - since >= stable:
                return
        else:
            pid, since = None, None
        sleep(0.5)
    raise UnikopError(tr("сервис не запустился или перезапускается, смотрите: journalctl -u %s -n 50") % SERVICE)


CACHE_GRACE_DAYS = 7


def prune_caches(cfg, now=None):
    """Remove downloads of lists and subscriptions the applied config no longer has. A week of grace:
    a file can come back with an undo, and an unused one stops being refreshed, so it only ages."""
    from .generator import wanted_rule_sets
    cutoff = (now if now is not None else time.time()) - CACHE_GRACE_DAYS * 86400
    keep_subs = {os.path.basename(f(key)) for key, _ in section_subscriptions(cfg, unused=True) for f in (sub_path, _source_path, _meta_path, _reader_path)}
    keep_rs = {key + ext for key, *_ in wanted_rule_sets(cfg) for ext in (".srs", ".json", DNS_TWIN_EXT)}
    removed = []
    # A list that changed format (JSON ↔ SRS) left its old file behind; once the applied config points
    # at the new one, the old one is of no use, not even to a rollback.
    try:
        in_use = {r.get("path") for r in read_json(P.run_config).get("route", {}).get("rule_set", [])}
    except (UnikopError, OSError, ValueError, AttributeError):
        in_use = set()
    rs_folder = os.path.join(P.root, "rulesets")
    for key, *_ in wanted_rule_sets(cfg):
        pair = [os.path.join(rs_folder, key + ext) for ext in (".srs", ".json")]
        used = [x for x in pair if x in in_use and os.path.exists(x)]
        for x in pair:
            # only an older file: a newer one is a download waiting for its rebuild
            if used and x not in used and os.path.exists(x) and os.path.getmtime(x) <= os.path.getmtime(used[0]):
                os.unlink(x)
                removed.append(os.path.basename(x))
    # 0.7.1: .src, .meta and .ver are written once and the list hourly: judged by the age of their list, or the
    # list would outlive its .src and pass for one of any address (refresh_subscriptions). A list set aside
    # (_keep_former) by its .src, written at that moment: the list may have been old already.
    ages = {}
    for path in (os.path.join(P.subs, n) for n in (os.listdir(P.subs) if os.path.isdir(P.subs) else [])):
        try:
            ages[path] = os.path.getmtime(path)
        except OSError:
            pass
    for folder, keep, ext in ((P.subs, keep_subs, (".txt", ".src", ".meta", ".ver")), (rs_folder, keep_rs, (".srs", ".json"))):
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if name in keep or not name.endswith(ext) or not os.path.isfile(path) or os.path.islink(path):
                continue
            stem = os.path.splitext(path)[0]
            if ages.get(stem + (".src" if stem.endswith(".was") else ".txt"), os.path.getmtime(path)) < cutoff:
                os.unlink(path)
                removed.append(name)
    return removed


def applied_path():
    """The model config behind run/config.json, written on every successful apply: the timer rebuilds
    from it, never from config.json, which may hold saved changes that did not run."""
    return os.path.join(P.run, "applied.json")


# Settings that take effect at once, without «Применить»: a change to them is nothing to apply.
IMMEDIATE_SETTINGS = ("language",)


def _comparable(cfg):
    cfg = json.loads(json.dumps(cfg))
    for k in IMMEDIATE_SETTINGS:
        (cfg.get("settings") or {}).pop(k, None)
    cfg.pop("core", None)  # switched from the panel at once (use_core)
    return cfg


def with_immediate(cfg, saved):
    """0.7.0: an older config about to run again without anybody looking at it: what the panel switches at
    once (the language, the core) stays as it is now."""
    cfg = json.loads(json.dumps(cfg))
    for k in IMMEDIATE_SETTINGS:
        if k in (saved.get("settings") or {}):
            cfg.setdefault("settings", {})[k] = saved["settings"][k]
    if saved.get("core"):
        cfg["core"] = saved["core"]
    return cfg


def snapshot_is_draft(sid):
    try:
        return bool(read_json(os.path.join(P.snapshots, sid + ".json")).get("draft"))
    except (OSError, ValueError, AttributeError, UnikopError):
        return False


def config_pending(cfg=None):
    """Whether config.json holds saved changes the running config does not have. Compared by content:
    the timer rebuilds run/config.json with fresh lists, which makes it newer than a saved change."""
    if not os.path.exists(P.run_config) or not os.path.exists(P.config):
        return False
    applied = applied_config()
    if applied is None:  # applied by a version before applied.json: the file times are all there is
        return os.path.getmtime(P.config) > os.path.getmtime(P.run_config)
    if cfg is None:
        try:
            cfg = load_config()
        except UnikopError:
            return True
    return _comparable(cfg) != _comparable(applied)


def schedule_path():
    return os.path.join(P.run, "schedule.json")


def scheduled_on(cfg, now=None):
    """0.5.0: the sections with a schedule that are on at this moment, by name."""
    from .model import schedule_on
    return sorted(s["name"] for s in cfg.get("sections") or []
                  if s.get("enabled", True) and s.get("schedule") and schedule_on(s, now))


SCHEDULE_RETRY = 600


def schedule_tick(now=None):
    """The timer's part: a section's window opened or closed since the last apply — rebuild what runs
    (the core restarts: a few seconds without the tunnel, at those moments only)."""
    if os.path.exists(stopped_path()) or service_state() != "active":
        return None  # stopped from the panel, or down: its own path brings it back
    cfg = applied_config()
    if cfg is None or not any(s.get("schedule") and s.get("enabled", True) for s in cfg.get("sections") or []):
        return None
    want = scheduled_on(cfg, now)
    try:
        had = read_json(schedule_path(), None)
    except UnikopError:
        had = None
    failed = os.path.join(P.run, "schedule-failed")
    if had == want:
        if os.path.exists(failed):
            os.unlink(failed)  # review: the window came back to what runs — a later edge is tried afresh
        return None
    revision = applied_revision()
    # a rebuild that failed (and rolled back) is not tried every 30 s, each try a restart: again after
    # SCHEDULE_RETRY (a subscription or a list may download by then), or at once if what is applied changed
    attempt = json.dumps([revision, want], ensure_ascii=False)
    t = now if now is not None else time.time()
    try:
        last = read_json(failed, None)
    except UnikopError:
        last = None
    if isinstance(last, dict) and last.get("key") == attempt and t - float(last.get("at") or 0) < SCHEDULE_RETRY:
        return None
    on = [n for n in want if n not in (had or [])]
    off = [n for n in (had or []) if n not in want]
    note = tr("расписание: %s — пересобираю конфиг") % "; ".join(
        ([tr("включена «%s»") % n for n in on]) + ([tr("выключена «%s»") % n for n in off]) or [tr("проверка")])
    try:
        apply(cfg=cfg, if_revision=revision)
    except Superseded:
        return None
    except UnikopError:
        write_atomic(failed, json.dumps({"key": attempt, "at": t}, ensure_ascii=False))
        raise
    if os.path.exists(failed):
        os.unlink(failed)
    return note


def applied_config():
    """The last successfully applied model config, or None (never applied by this version)."""
    from .model import ModelError, normalize
    if not os.path.exists(applied_path()):
        return None
    try:
        return _for_running_core(normalize(read_json(applied_path())))
    except (UnikopError, ModelError):
        return None


def applied_revision():
    """What is applied now, as a short hash of applied.json (None before the first apply): the timer
    reads it before its downloads and applies only if it is still the same afterwards."""
    try:
        with open(applied_path(), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return None


class Superseded(UnikopError):
    """The timer's rebuild was overtaken: another apply or a stop from the panel came first."""


def apply(force_subs=False, dry_run=False, log=print, cfg=None, if_revision=False):
    """Build, check, restart, verify; roll back on failure. cfg: apply this model config instead of
    config.json (the timer passes the last applied one). if_revision: the timer's applied_revision()
    from before its downloads — under the lock, a different one now (someone applied in between) or a
    stop from the panel means its config is stale, and it raises Superseded instead of applying."""
    with locked():
        if if_revision is not False:
            if applied_revision() != if_revision:
                raise Superseded(tr("применена более новая конфигурация — пересборка по таймеру отменена"))
            if os.path.exists(stopped_path()):
                raise Superseded(tr("ядро остановлено из панели — пересборка по таймеру отменена"))
        cfg = load_config() if cfg is None else cfg
        meta = {}
        now = time.time()  # 0.5.0: the sections on by their schedule, as built and as noted below
        sb, warnings, _, items = build(cfg, force_subs, with_items=True, meta=meta, now=now, asked=if_revision is False)
        os.makedirs(P.run, mode=0o700, exist_ok=True)
        staged = P.run_config + ".new"
        write_atomic(staged, json.dumps(sb, ensure_ascii=False, indent=2))
        note = singbox_check(staged)
        if note:
            warnings.append(note)
        if dry_run:
            return {"applied": False, "warnings": warnings, "staged": staged}
        # A port another program holds (UniFi's VPN Server, Teleport): refuse before touching anything,
        # also while our core runs — its own current ports are the only ones allowed to be taken.
        # 0.7.1: and while it is being brought back after a crash: the way back from such a config goes here
        ours = set(entry_ports()) if service_state() in ("active", "activating") else set()
        busy = [p for p in _sb_entry_ports(sb) if p not in ours and udp_listening(p)]
        if busy:
            raise UnikopError(tr("UDP-порт %s уже занят другой программой (например, WireGuard-сервером или "
                                 "Teleport UniFi). Выберите другой порт точки входа.") % ", ".join(map(str, busy)))
        # Sidecar first (AmneziaWG, xhttp): the main core's SOCKS outbounds point at it. Its failure
        # (say, sing-box-forkop cannot be downloaded without internet) must not block the main core:
        # those nodes then fail health checks and their sections fall back to direct.
        from . import sidecar
        had_prev = os.path.exists(P.run_config)
        if had_prev:  # before anything changes: a full disk stops us here, with nothing touched
            shutil.copy2(P.run_config, P.run_config + ".prev")
        # 0.7.1: written now, renamed once the core runs: a disk that fills up meanwhile must not leave the
        # new config running with the old one noted as applied
        write_atomic(applied_path() + ".new", json.dumps(cfg, ensure_ascii=False))
        ran, picked = applied_config(), _picked_before(sb)
        suspended = dns_suspended()
        same_dns = ran is not None and suspended and _dns_settings(ran) == _dns_settings(cfg)
        try:
            warnings += sidecar.apply(items, cfg["settings"], log=log)
        except UnikopError as exc:
            warnings.append(tr("AmneziaWG/xhttp не запущены: %s") % exc)
        try:
            with run_lock():
                os.replace(staged, P.run_config)
            guard()
            restart()
            restarts = service_restarts()  # for applycheck.begin: a crash from here on is this config's
            # The known way a core fails on UniFi is "running, port never opened" (sing-box 1.14):
            # the VPN Client would be dead, so that counts as a failed start and rolls back too.
            missing = check_ports()
            if missing:
                hint = (tr(" Ядро sing-box-forkop основано на 1.14, а 1.14 замечали не открывающим порт WireGuard"
                        " на ядре UniFi — вернитесь на sing-box: `unikop core use sing-box`.")
                        if cfg.get("core") == "forkop" else
                        tr(" Ядро sing-box-extended работает в отдельном сетевом пространстве; если порт так и не "
                           "открылся, вернитесь на sing-box: `unikop core use sing-box`.")
                        if cfg.get("core") == "extended" else "")
                raise UnikopError(tr("sing-box запущен, но порт(ы) %s не открыты — UniFi VPN Client не подключится.%s")
                               % (", ".join(map(str, missing)), hint))
        except (UnikopError, OSError) as exc:
            if not had_prev:
                # Nothing to go back to: stop rather than let Restart= retry a broken config forever.
                run("systemctl", "stop", SERVICE + ".service", check=False)
                if os.path.exists(P.run_config):
                    os.replace(P.run_config, P.run_config + ".failed")
                if sidecar.touched():
                    try:
                        sidecar.rollback()
                    except UnikopError:
                        pass
                raise UnikopError(tr("%s. Неудачный конфиг сохранён в %s") % (exc, P.run_config + ".failed"))
            # The new config passed `check` but the core would not run it: bring the old one back,
            # with the sidecar and the firewall guard that go with it. The copy of the failed config is
            # only for reading later: a full disk there must not stop the way back.
            failed = P.run_config + ".failed"
            try:
                shutil.copy2(P.run_config, failed)
            except OSError as copy_exc:
                failed = None
                try:
                    os.unlink(P.run_config + ".failed")  # a half-written copy
                except OSError:
                    pass
                log(tr("неудачный конфиг не сохранён: %s") % copy_exc)
            try:
                with run_lock():
                    os.replace(P.run_config + ".prev", P.run_config)  # a rename: needs no free space
            except OSError as back_exc:
                raise UnikopError(tr("%s. Прежний конфиг вернуть не удалось: %s") % (exc, back_exc))
            if sidecar.touched():
                try:
                    sidecar.rollback()
                except UnikopError:
                    pass
            problems = []
            for step in (guard, restart):
                try:
                    step()
                except (UnikopError, OSError) as step_exc:
                    problems.append(str(step_exc))
            why = "; ".join(problems)  # 0.8.5: each a message of its own, or it cannot be shown in the other language
            if failed:
                said = UnikopError(tr("%s. Неудачный конфиг сохранён в %s. Прежний восстановлен, но и он не запустился: %s")
                                   % (exc, failed, why) if why else
                                   tr("%s. Прежний конфиг восстановлен, неудачный сохранён в %s") % (exc, failed))
            else:
                said = UnikopError(tr("%s. Неудачный конфиг не сохранён (нет места на диске?). Прежний восстановлен, но и он не "
                                      "запустился: %s") % (exc, why) if why else
                                   tr("%s. Прежний конфиг восстановлен (неудачный не сохранён: нет места на диске?)") % exc)
            said.reason = str(exc)  # use_core has a way back of its own to tell about
            raise said
        os.replace(applied_path() + ".new", applied_path())
        note_subs_applied(meta["subs"])
        from . import bypass
        bypass.note(meta.get("bypass") or [], now, meta.get("through"))
        try:
            write_atomic(schedule_path(), json.dumps(scheduled_on(cfg, now), ensure_ascii=False))
        except OSError:
            pass  # the timer then rebuilds once more: no harm
        try:  # what the panel says about each server: a missing file only loses the labels
            write_atomic(formats_path(), json.dumps(meta.get("formats") or {}, ensure_ascii=False))
        except OSError:
            pass
        if os.path.exists(stopped_path()):
            os.unlink(stopped_path())
        reset_failover()
        warnings += _pick_again(picked, ran, cfg, sb)
        try:
            # a new config: its DNS gets a fresh start; 0.7.1: not when it asks the same servers that were
            # silent a moment ago — the devices would lose names until the timer noticed again
            if os.path.exists(_dns_health_path()) and not same_dns:
                os.unlink(_dns_health_path())
            if dns_redirect(wait=10) is False and run_dns_port() and not dns_suspended():
                warnings.append(tr("DNS через sing-box не включён: ядро не открыло порт DNS — устройства "
                                   "пользуются DNS UniFi"))
        except UnikopError as exc:
            warnings.append(tr("DNS через sing-box не включён: %s") % exc)
        try:
            prune_caches(cfg)
        except OSError:
            pass
        from . import srcip
        try:
            srcip.apply(bool(cfg["settings"].get("preserve_source_ip")))
        except UnikopError as exc:
            warnings.append(tr("IP устройств не сохраняются (условия «Только для устройств» не сработают): %s") % exc)
        return {"applied": True, "warnings": warnings, "restarts": restarts, "dns_lifted": suspended and not same_dns,
                "entries": len(sb["endpoints"]), "sections": len(cfg.get("sections") or [])}


def _groups(sb):
    """{section: [server tags]} of the groups whose server the owner picks by hand («s:…»); the first is the default."""
    return {o["tag"][2:]: o.get("outbounds") or [] for o in sb.get("outbounds") or []
            if o.get("type") == "selector" and str(o.get("tag")).startswith("s:") and len(o.get("outbounds") or []) > 1}


def _server_ids(sb):
    """{tag: what the server is, whatever it is called}: address, keys and the rest of its settings."""
    out = {}
    for ob in (sb.get("outbounds") or []) + (sb.get("endpoints") or []):
        body = {k: v for k, v in ob.items() if k not in ("tag", "domain_resolver")}
        if ob.get("type") == "parser":
            body["link"] = _sub_entry(str(ob.get("link")))[0]
        reality = (ob.get("tls") or {}).get("reality") if isinstance(ob.get("tls"), dict) else None
        if isinstance(reality, dict):  # the short ID some providers rotate (_sub_static)
            body["tls"] = dict(ob["tls"], reality={k: v for k, v in reality.items() if k != "short_id"})
        # the sidecar's servers are its local ports, given out by their order: told apart by name only
        side = ob.get("type") == "socks" and ob.get("server") == NS_IP
        out[ob.get("tag")] = _short(ob.get("tag")) if side else json.dumps(body, sort_keys=True)
    return out


def _short(tag):
    return str(tag).split("/", 1)[-1]


def _picked_before(sb):
    """0.7.1: [(section, tag, what the server is, its group's servers)] picked by hand in the config that
    runs, for the groups `sb` changes. The core remembers a choice by the names of the section and the
    server: after a new name for either the group would start from its first server, without a word."""
    try:
        old = read_json(P.run_config, {})
    except (UnikopError, OSError):
        return []
    was, now, groups = _server_ids(old), _server_ids(sb), _groups(sb)
    changed = {n: tags for n, tags in _groups(old).items()
               if any(t not in groups.get(n, ()) or was.get(t) != now.get(t) for t in tags)}
    selected = _selected() if changed else {}
    out = []
    for n, tags in changed.items():
        cur = selected.get("s:" + n)
        if cur in tags[1:]:  # the first one is where a group starts anyway
            out.append((n, cur, was.get(cur), {was.get(t) for t in tags}))
    return out


def _selected():
    """{group: its server now} for the groups picked by hand; of a VPN stopped from the panel or the chat, as
    noted at the stop (service_control). {} when nobody can say."""
    try:
        if service_state() != "active":
            return read_json(stopped_path(), {}).get("picked") or {}
        return {t: p.get("now") for t, p in clash("/proxies").get("proxies", {}).items() if t.startswith("s:")}
    except (UnikopError, OSError, ValueError, AttributeError):  # a mark of 0.7.0: a bare number
        return {}


def _pick_again(picked, ran, cfg, sb):
    """After an apply: the servers of _picked_before again, under their new names. The warnings name the
    sections where that was not possible."""
    warnings, groups, ids = [], _groups(sb), _server_ids(sb)
    before, after = ([s.get("name") for s in (c or {}).get("sections") or []] for c in (ran, cfg))
    rest = lambda c, i: {k: v for k, v in c["sections"][i].items() if k not in ("name", "connections")}  # noqa: E731
    for section, tag, server, servers in picked:
        if section in after:
            target = section
        else:
            # Renamed, not deleted: a section that was not there before, with the same servers, or in the same
            # place and otherwise the same but for some of them. More than one like that: none is taken for it.
            # The servers alone say nothing where every section has the same subscription: neither the place nor
            # the rest is the old one's, so it is a new section.
            kept = {n: section in before and (after.index(n) == before.index(section),
                                              rest(cfg, after.index(n)) == rest(ran, before.index(section)))
                    for n in after if n not in before}
            like = [n for n in kept if servers & {ids.get(t) for t in groups.get(n, ())}
                    and (kept[n] == (True, True) or servers == {ids.get(t) for t in groups[n]})]
            if not like or section in before and not any(any(kept[n]) for n in like):
                continue
            target = like[0] if len(like) == 1 else None
        if target and target not in groups:
            continue  # off, or it has nothing to pick from now
        tags = groups.get(target, [])
        same = [t for t in tags if ids.get(t) == server] or [t for t in tags if _short(t) == _short(tag)]
        if target == section and tag in same:
            continue  # the same names: the core has kept the choice
        new = next((t for t in same if _short(t) == _short(tag)), same[0] if same else None)
        for attempt in range(3 if new else 0):  # the core has just started
            try:
                select("s:" + target, new)
                break
            except UnikopError:
                time.sleep(1)
        else:
            warnings.append(tr("секция «%s»: выбор сервера «%s» вручную сброшен — проверьте, через какой сервер она "
                               "теперь идёт") % (target or section, _short(tag)))
    return warnings


def client_conf(entry_id):
    cfg = load_config()
    keys = ensure_keys(cfg)
    entry_id = entry_id or validate_entries(cfg)[0]["id"]
    try:
        return entry_id, _client_conf(cfg, keys, entry_id)
    except (ConfigError, KeyError) as exc:
        raise UnikopError(str(exc))


# ---------------------------------------------------------------- runtime (Clash API)

def clash(path, method="GET", body=None, timeout=5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(clash_url() + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + clash_secret(),
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
    except Exception as exc:
        raise UnikopError(tr("Clash API недоступен: %s") % exc)
    return json.loads(raw) if raw.strip() else {}


def parse_time(value):
    """Clash's ISO time ("…T12:00:00.123456789+03:00" or "…Z") as epoch seconds; None if unreadable.
    Python before 3.11 takes neither nanoseconds nor "Z", so both are trimmed first."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?$", str(value or "").strip())
    if not m:
        return None
    import datetime
    tz = m.group(3) or "+00:00"
    tz = "+00:00" if tz == "Z" else tz if ":" in tz else tz[:3] + ":" + tz[3:]
    try:
        t = datetime.datetime.fromisoformat(m.group(1) + "." + (m.group(2) or "0").ljust(6, "0")[:6] + tz)
    except ValueError:
        return None
    return round(t.timestamp(), 3)


def conn_item(c):
    """One Clash connection in the panel's shape: who, where to (name and address), how, how much, since when."""
    meta = c.get("metadata") or {}
    return {"id": c.get("id", ""), "host": meta.get("host") or meta.get("destinationIP", ""), "ip": meta.get("destinationIP", ""),
            "source": meta.get("sourceIP", ""), "port": meta.get("destinationPort", ""), "network": meta.get("network", ""),
            "inbound": meta.get("type", ""), "rule": c.get("rule", ""), "chain": list(reversed(c.get("chains") or [])),
            "up": c.get("upload", 0) or 0, "down": c.get("download", 0) or 0, "start": parse_time(c.get("start"))}


def formats_path():
    return os.path.join(P.run, "formats.json")


# (server of an auto-select found silent, the time of the check that said so).
_silent = frozenset()
SILENT_AFTER = 20  # a check gives up after 15 s


def _silent_members(proxies, probed):
    """{tag: time of the check} of the servers that do not answer the core's own checks. sing-box drops the
    history of a server whose check failed, so it looked like one never checked. An auto-select checks all of its
    servers together: when a neighbour was checked a while ago, the check of one without a history is over too.
    Once silent, it stays so through the neighbours' next check, until it answers.

    The time is of a check that server was in. The timer asks the group's current server alone, every 30 s, so
    that one's time says nothing of the others: while an unused group slept, a server that had missed its last
    check stayed «не отвечает · проверка 20 с назад» all night, and nobody was checking it. Without another
    neighbour to go by, it is the time it was first seen silent."""
    global _silent
    now, was, out = time.time(), dict(_silent), {}
    # «По приоритету»: the timer asks each of its servers
    by_timer = {m for tag, p in proxies.items() if tag.startswith("fb:") for m in p.get("all") or []}
    for p in proxies.values():
        if p.get("type") != "URLTest":
            continue
        members = p.get("all") or []
        times = [probed[m] for m in members if m in probed]
        # checked with the whole group, and by nobody else
        whole = [probed[m] for m in members if m in probed and m != p.get("now") and m not in by_timer]
        for m in members:
            q = proxies.get(m) or {}
            if times and not q.get("history") and q.get("type") not in (None, "URLTest", "Selector", "Direct") and \
                    (m in was or now - min(times) > SILENT_AFTER):
                at = max(times) if m in by_timer else max(whole) if whole else was.get(m, max(times))
                out[m] = max(at, out.get(m, 0))
    _silent = frozenset(out.items())
    return out


def probe_times(proxies):
    """{server: when it was last checked, epoch seconds}, of those the core has a delay for."""
    out = {}
    for tag, p in proxies.items():
        if p.get("type") not in ("URLTest", "Selector", "Direct", "Reject", "Block", "DNS") and p.get("history"):
            at = parse_time(p["history"][-1].get("time"))
            if at:
                out[tag] = int(at)
    return out


def note_silent(proxies):
    """For the panel's process, once a minute: a server found silent when the panel is opened in the morning may
    have been so since the evening, and by then the core no longer says when it was checked."""
    _silent_members(proxies, probe_times(proxies))


def runtime():
    """Groups with their current choice and delays, plus live connections."""
    proxies = clash("/proxies").get("proxies", {})
    try:
        formats = read_json(formats_path(), {})
    except UnikopError:
        formats = {}
    formats = formats if isinstance(formats, dict) else {}

    def delay(name):
        hist = (proxies.get(name, {}).get("history") or [])
        return hist[-1].get("delay") if hist else None

    groups = []
    for tag, p in proxies.items():
        if tag.startswith("fo:") or tag in OWN_SELECTORS:  # 0.5.0: the speed test's and the bot's, not a section's
            continue
        if tag.startswith("s:") and len(p.get("all") or []) < 2:
            continue  # 0.8.5: a shared WireGuard server under this section's name (build_section_target): nothing to choose
        if p.get("type") in ("URLTest", "Selector"):
            kind = "urltest" if p["type"] == "URLTest" else "fallback" if tag.startswith("fb:") else "selector"
            # 0.8.5: «Самый быстрый» of a group is "ut:<section>/<group>"
            groups.append({"tag": tag, "type": kind, "section": tag.split(":", 1)[1].split("/", 1)[0] if ":" in tag else tag,
                           "now": p.get("now"),
                           "members": [{"tag": m, "delay": delay(m), "type": (proxies.get(m) or {}).get("type") or "",
                                        "format": formats.get(m) or ""}
                                       for m in p.get("all", [])]})
    conns = clash("/connections")
    items = []
    for c in (conns.get("connections") or [])[:200]:
        items.append(conn_item(c))
    failover = {tag[3:]: p.get("now") for tag, p in proxies.items() if tag.startswith("fo:")}
    # The last measured delay of every single server (the health check probes them): the panel's
    # server card shows it even for a section with one server and no group to choose from.
    delays = {tag: delay(tag) for tag, p in proxies.items()
              if p.get("type") not in ("URLTest", "Selector", "Direct", "Reject", "Block", "DNS") and p.get("history")}
    # When each was last probed (epoch seconds), so the card can say how fresh its verdict is.
    probed = probe_times(proxies)
    silent = _silent_members(proxies, probed)
    # 0.8.5: the same of what only the timer asks (health_tick): the server of a section with one or with «Вручную», those of
    # «По приоритету», and an auto-select where nobody answers. With the time of that very check
    for tag, at in (_health_state().get("silent") or {}).items():
        p = proxies.get(tag) or {}
        if not p.get("history") and p.get("type") not in (None, "URLTest", "Selector", "Direct"):
            silent[tag] = max(at, silent.get(tag, 0))
    for tag, at in silent.items():  # 0.7.1: «нет ответа», not «не проверен»
        delays[tag], probed[tag] = 0, at
    return {"groups": sorted(groups, key=lambda g: g["tag"]), "failover": failover, "delays": delays,
            "probed": probed, "formats": {t: f for t, f in formats.items() if isinstance(f, str)},
            "connections": items,
            "total": {"up": conns.get("uploadTotal", 0), "down": conns.get("downloadTotal", 0),
                      "count": len(conns.get("connections") or [])}}


def select(group, name):
    clash("/proxies/" + urllib.parse.quote(group, safe=""), "PUT", {"name": name})


def _section_urls(proxies, urls):
    """0.8.5: {server or «По приоритету»: the own https:// address of its section}: its servers may not open the common
    one. urls: {auto-select: its address}."""
    out = {}
    for tag, p in proxies.items():
        kids = p.get("all") or []
        own = urls.get(tag) if p.get("type") == "URLTest" else next((urls[m] for m in kids if m in urls), None) if tag.startswith("fb:") else None
        if own and own.startswith("https://"):
            out.update({m: own for m in [tag] + kids if m != "direct" and m not in urls})
    return out


def test_group(group, url=None):
    """{server: its delay now} of those that answered."""
    try:
        was = clash("/proxies").get("proxies", {})
    except UnikopError:
        was = {}  # the check says so itself
    urls, auto = _urltest_urls(), (was.get(group) or {}).get("type") == "URLTest"
    own = url or urls.get(group) or health_url()

    began = time.time() - 1

    def check(by):
        q = urllib.parse.urlencode({"url": by, "timeout": 5000})
        return clash("/group/%s/delay?%s" % (urllib.parse.quote(group, safe=""), q), timeout=18 if auto else 15)
    try:
        got = check(own)
        section = None if url or auto or set(got) - {"direct"} else _section_urls(was, urls).get(group)
        if section and section != own:  # 0.8.5: as the timer does (health_tick)
            got = check(section)
    except UnikopError:
        if not auto:
            raise
        got = {}  # 0.8.5: the official core is busy with its silent servers, for 15 s each ten of them
    if not isinstance(got, dict):
        return got
    # 0.8.5: the official core passes over the servers of an auto-select it has checked within «Проверять каждые», and
    # names nobody while a check of its own goes on: «Проверить» said «нет ответа» of servers that work. Those it still
    # holds a delay of (a failed check wipes it) are asked one by one
    try:
        proxies = clash("/proxies").get("proxies", {})
    except UnikopError:
        return got
    last = {m: proxies[m]["history"][-1] for m in (proxies.get(group) or {}).get("all") or []
            if m not in got and (proxies.get(m) or {}).get("history")}
    if not auto:
        # 0.8.5: it names a step that is an auto-select, and not the server behind it: that one passed for silent. By what
        # it has noted since: sing-box-extended leaves a silent one its old delay
        return dict(got, **{m: x["delay"] for m, x in last.items() if x.get("delay") and (parse_time(x.get("time")) or 0) >= began})
    known = {m: x.get("delay") for m, x in last.items()}
    if own.startswith("http://"):  # the core asks a server by itself through another address: its word of a minute ago
        return dict(got, **{m: d for m, d in known.items() if d})
    until = time.monotonic() + 10  # of a long subscription, not each: a silent one takes 5 s
    asked = _parallel(lambda m: test_proxy(m, own)["delay"] if time.monotonic() < until else known[m], [m for m, d in known.items() if d])
    return dict(got, **{m: d for m, d in asked.items() if d})


def test_proxy(tag, url=None):
    """One server's delay now, in ms, or None when it did not answer."""
    def ask(by):
        q = urllib.parse.urlencode({"url": by, "timeout": 5000})
        try:
            return clash("/proxies/%s/delay?%s" % (urllib.parse.quote(tag, safe=""), q), timeout=8).get("delay")
        except UnikopError:
            return None
    delay = ask(url or health_url())
    urls = {} if delay or url else {t: u for t, u in _urltest_urls().items() if u != health_url()}
    if urls:  # 0.8.5: as the timer does: a section's own address is there because its servers do not open the common one
        try:
            own = _section_urls(clash("/proxies").get("proxies", {}), urls).get(tag)
        except UnikopError:
            own = None
        delay = ask(own) if own else None
    return {"delay": delay}


def status():
    try:
        cfg = load_config()
    except UnikopError:
        cfg = applied_config() or dict(DEFAULT_CONFIG)  # 0.7.1: a typo in the file: what runs, as /api/state shows
    state = service_state()
    out = {"service": state, "entries": [], "subscriptions": subscription_info(cfg),
           "applied_at": int(os.path.getmtime(P.run_config)) if os.path.exists(P.run_config) else None,
           # 0.8.5: as in /api/state: an open panel sees that another tab, a phone or SSH saved something
           "config_changed": False, "revision": config_revision()}
    try:
        out["entries"] = [{"id": e["id"], "name": e.get("name", e["id"]), "port": e["port"]}
                          for e in validate_entries(cfg)]
    except ConfigError:
        pass
    try:
        tun = tunnels()
    except Exception:  # no wg (tests, a box without it): the panel just cannot tell
        tun = None
    out["tunnels_known"] = tun is not None
    for e in out["entries"]:
        e.update((tun or {}).get(e["port"]) or {"iface": None, "handshake": None})
    out["since"] = service_since() if state == "active" else None
    out["stopped_by_user"] = state != "active" and os.path.exists(stopped_path())
    out["config_changed"] = config_pending(cfg)
    out["rebuild"] = state == "active" and rebuild_wanted()
    if state != "active":
        out["unit"] = service_detail()
    out["failover"] = failover_state()
    out["blocked_down"] = watch_down()  # 0.5.0: «Блокировать»: sections whose server is down drop their traffic
    try:
        out["ipv6_lan"] = ipv6_lan()
    except Exception:  # no `ip` (tests): nothing to warn about
        out["ipv6_lan"] = []
    out["dns_redirect"] = bool(run_dns_port())
    out["dns_suspended"] = out["dns_redirect"] and dns_suspended()
    # 0.7.1: «Не переключать»: the devices stay on a DNS that does not answer
    out["dns_failing"] = state == "active" and out["dns_redirect"] and not out["dns_suspended"] and dns_health() == "down"
    from . import bypass
    out["bypass"] = bypass.current() if state == "active" else []
    from .fixes import direct_until
    out["direct_until"] = direct_until() if state == "active" else None
    from .applycheck import shown
    out["apply_check"] = shown()
    return out


def tunnels():
    """{entry port: {"iface", "handshake"}} for the UniFi VPN Clients whose peer is one of our entries:
    the interface name and the last WireGuard handshake (unix time; None before the first one).
    None when `wg` cannot be asked."""
    if not shutil.which("wg"):
        return None
    from . import srcip
    out = {}
    for iface, port in srcip.entry_interfaces().items():
        p = run("wg", "show", iface, "latest-handshakes", check=False, timeout=5)
        stamps = [int(f[1]) for f in (l.split() for l in (p.stdout or "").splitlines()) if len(f) > 1 and f[1].isdigit()]
        out[port] = {"iface": iface, "handshake": max(stamps) if stamps and max(stamps) > 0 else None}
    return out


def service_since():
    """When the core last started (unix time), from systemd's monotonic stamp; None if unknown."""
    try:
        p = run("systemctl", "show", SERVICE + ".service", "-p", "ActiveEnterTimestampMonotonic", check=False, timeout=5)
        mono = int((p.stdout or "").strip().split("=", 1)[1]) / 1e6
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
    except (UnikopError, OSError, ValueError, IndexError):
        return None
    return int(time.time() - (up - mono)) if 0 < mono <= up else None


def stopped_path():
    """Marks a core stopped from the panel: the timer then leaves it stopped instead of rebuilding
    (and so restarting) it when a subscription changes. Any start or apply removes it."""
    return os.path.join(P.run, "stopped")


def service_control(action):
    """Start, stop or restart the core from the panel. The sidecar, the timer and the panel keep running."""
    if action not in ("start", "stop", "restart"):
        raise UnikopError(tr("неизвестное действие %r") % action)
    with locked():
        if action == "stop":
            picked = _selected()  # 0.7.1: for an apply on the stopped VPN: the core cannot be asked then
            run("systemctl", "stop", SERVICE + ".service")  # ExecStopPost hands DNS back to UniFi
            os.makedirs(P.run, mode=0o700, exist_ok=True)
            write_atomic(stopped_path(), json.dumps({"at": int(time.time()), "picked": picked}, ensure_ascii=False))
            return status()
        if not os.path.exists(P.run_config):
            raise UnikopError(tr("Ядро ещё не настроено: создайте секции и нажмите «Применить»"))
        if os.path.exists(stopped_path()):
            os.unlink(stopped_path())
        restart()  # `restart` starts a stopped unit too, and waits until it stays up
    reset_failover()
    return status()


def service_detail():
    """Why the core is not running, as systemd tells it: the panel turns this into a next step."""
    try:
        p = run("systemctl", "show", SERVICE + ".service", "-p", "SubState", "-p", "Result",
                "-p", "NRestarts", "-p", "ExecMainStatus", check=False, timeout=5)
        props = dict(line.split("=", 1) for line in (p.stdout or "").splitlines() if "=" in line)
    except Exception:  # no systemctl (tests, a broken box): the panel says what it knows
        return {}
    restarts = props.get("NRestarts", "")
    return {"sub": props.get("SubState", ""), "result": props.get("Result", ""),
            "exit": props.get("ExecMainStatus", ""), "restarts": int(restarts) if restarts.isdigit() else 0}


def service_restarts():
    """0.5.0: how many times systemd has restarted the core by itself (NRestarts); None if it cannot say.
    A restart by unikop (apply) or by hand is not counted."""
    try:
        p = run("systemctl", "show", SERVICE + ".service", "-p", "NRestarts", check=False, timeout=5)
    except Exception:  # no systemctl (tests, a broken box)
        return None
    v = dict(line.split("=", 1) for line in (p.stdout or "").splitlines() if "=" in line).get("NRestarts", "")
    return int(v) if v.isdigit() else None


# ---------------------------------------------------------------- cores

# Pinned builds. "extended" is sing-box-extended (github.com/shtorm-7/sing-box-extended), the default:
# upstream 1.14 with AmneziaWG and xhttp built in, a static Go binary. Being 1.14 it runs in our network
# namespace (NS_CORES): there it has a default route of its own and never pauses (see sidecar.py).
# The others are alternatives, downloaded only when chosen: "sing-box" is upstream 1.13 (runs on the
# gateway itself); "forkop" is sing-box-forkop (AmneziaWG), shipped by its author only as OpenWrt
# packages, whose base variant runs on UniFi OS — the sidecar for AmneziaWG and xhttp under "sing-box".
DEFAULT_CORE = "extended"
CORES = {
    "extended": {
        "title": "sing-box 1.14.10 · extended 2.7.6",
        "version": "1.14.10-extended-2.7.6",
        "file": "sing-box-extended",
        "url": "https://github.com/shtorm-7/sing-box-extended/releases/download/v1.14.10-extended-2.7.6/"
               "sing-box-1.14.10-extended-2.7.6-linux-arm64.tar.gz",
        "sha256": "f87f39da5377e2311726f78dd66cc3825028c4e4c66f116e311d65731b636d29",
        "format": "tgz",
    },
    "sing-box": {
        "title": "sing-box 1.13.21",
        "version": "1.13.21",
        "file": "sing-box",
        "url": "https://github.com/SagerNet/sing-box/releases/download/v1.13.21/sing-box-1.13.21-linux-arm64.tar.gz",
        "sha256": "3e30b876c9a93c19e503e2a2d6249cf05e6a26766553d4b61e1daf48223f304f",
        "format": "tgz",
    },
    "forkop": {
        "title": "sing-box-forkop 1.14.4-r1 (AmneziaWG)",
        "file": "sing-box-forkop",
        "url": "https://github.com/ushan0v/sing-box-forkop/releases/download/v1.14.4-r1/"
               "sing-box-forkop_1.14.4-r1_base_aarch64_generic.ipk",
        "sha256": "3c55fe443a435dca3d2a6dab2f59bb9f5f5387c651f8c530098b19087b7bff03",
        "format": "ipk",
    },
}
# NS_CORES (generator.py) run in the namespace and are reached through NAT (sidecar.main_firewall).
CORE_MAX_BYTES = 120 * 1024 * 1024


def core_path(name):
    return os.path.join(P.bin, CORES[name]["file"])


def current_core():
    try:
        target = os.path.basename(os.readlink(P.singbox))
    except OSError:
        return None
    return next((n for n, c in CORES.items() if c["file"] == target), None)


def native_core():
    """Does the selected core run AmneziaWG and xhttp itself (no sidecar)?"""
    return current_core() in ("forkop", "extended")


def ns_core(name=None):
    """Does the main core (the selected one, or `name`) run in the namespace?"""
    return (name or current_core()) in NS_CORES


# 0.5.0: «Замерить скорость». Cloudflare's own test file: big enough for a fast line, served from nearby.
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=%d"
SPEED_BYTES = 100 * 1000 * 1000
SPEED_SECONDS = 8
_speed_lock = threading.Lock()  # one test at a time: two would share the selector and the line


def speed_test(tag, seconds=SPEED_SECONDS):
    """Download through one server (or "direct") for a few seconds: {"tag", "mbps", "bytes", "seconds",
    "ttfb_ms"}. The speed-in proxy goes out through SPEED_TAG, set to that server for the test only."""
    if service_state() != "active":
        raise UnikopError(tr("служба не работает — замерить скорость можно, когда она запустится"))
    sel = clash("/proxies/" + urllib.parse.quote(SPEED_TAG, safe=""))
    if tag != "direct" and tag not in (sel.get("all") or []):
        raise UnikopError(tr("сервера %s нет в работающей конфигурации — нажмите «Применить» и попробуйте снова") % tag)
    with through_server(tag) as opener:
        req = urllib.request.Request(SPEED_URL % SPEED_BYTES, headers={"User-Agent": "unikop"})
        t0 = time.monotonic()
        got, first = 0, None
        try:
            with opener.open(req, timeout=10) as resp:
                end = None
                while True:
                    chunk = resp.read(64 * 1024)
                    now = time.monotonic()
                    if first is None:
                        first, end = now, now + seconds
                    if not chunk:
                        break
                    got += len(chunk)
                    if now >= end:
                        break
        except Exception as exc:
            if not got:
                raise UnikopError(tr("файл для замера не скачался через %s: %s") % (
                    tr("«напрямую»") if tag == "direct" else tag, str(getattr(exc, "reason", exc))[:200]))
        took = max(1e-3, time.monotonic() - (first or t0))
        return {"tag": tag, "bytes": got, "seconds": round(took, 2), "mbps": round(got * 8 / took / 1e6, 1),
                "ttfb_ms": round(((first or t0) - t0) * 1000)}


@contextlib.contextmanager
def through_server(tag, wait=0):
    """A urllib opener whose requests leave through one server of the running config, while the context is
    open. 0.5.11: Telegram alerts use it too, from the timer's process as well as the panel's: a file lock,
    or one would switch the selector under the other. wait: seconds to wait for the other one."""
    until = time.monotonic() + wait
    if not _speed_lock.acquire(timeout=wait) if wait else not _speed_lock.acquire(blocking=False):
        raise UnikopError(tr("уже идёт замер — дождитесь его"))
    try:
        os.makedirs(P.run, mode=0o700, exist_ok=True)
        with open(os.path.join(P.run, "speed.lock"), "a") as f:
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= until:
                        raise UnikopError(tr("уже идёт замер — дождитесь его"))
                    time.sleep(0.2)
            try:
                clash("/proxies/" + urllib.parse.quote(SPEED_TAG, safe=""), "PUT", {"name": tag})
                proxy = "http://%s:%d" % (core_host(), SPEED_PORT)
                yield urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                                  _HttpsOnlyRedirects)
            finally:
                try:
                    clash("/proxies/" + urllib.parse.quote(SPEED_TAG, safe=""), "PUT", {"name": "direct"})
                except UnikopError:
                    pass
    finally:
        _speed_lock.release()


def has_bot_way():
    """0.6.0: the running config has the Telegram bot's own way out (it appears with the first «Применить»
    after the update)."""
    try:
        sb = read_json(P.run_config, {}) if os.path.exists(P.run_config) else {}
        return any(i.get("tag") == "bot-in" for i in sb.get("inbounds") or [])
    except (UnikopError, AttributeError):
        return False


@contextlib.contextmanager
def bot_way(tag):
    """0.6.0: like through_server, by the bot's own selector: it stays on the server, so an open long poll
    holds nobody up, and a request that is under way keeps its connection when another one switches."""
    path = "/proxies/" + urllib.parse.quote(BOT_TAG, safe="")
    if clash(path).get("now") != tag:
        clash(path, "PUT", {"name": tag})
    proxy = "http://%s:%d" % (core_host(), BOT_PORT)
    yield urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}), _HttpsOnlyRedirects)


def working_servers():
    """0.5.11: servers to reach something the provider blocks, best first: the one each section uses now
    (sections in their order, those whose server does not answer last), then the other servers."""
    proxies = clash("/proxies").get("proxies") or {}
    usable = [t for t in (proxies.get(SPEED_TAG) or {}).get("all") or [] if t != "direct"]
    try:
        rules = ((read_json(P.run_config, {}) or {}).get("route") or {}).get("rules") or []
    except (UnikopError, AttributeError):
        rules = []
    health, good, bad = failover_health(), [], []
    for r in rules:
        tag = target = re.sub(r"^fo:", "", str(r.get("outbound") or ""))
        for _ in range(5):  # a group's choice may be a group: fb: → ut: → the server
            now = (proxies.get(tag) or {}).get("now")
            if not now:
                break
            tag = now
        if tag in usable and tag not in good + bad:
            (bad if health.get(target) == "down" else good).append(tag)
    return good + [t for t in usable if t not in good + bad] + bad


def core_host():
    """Where the gateway reaches the main core's local services (Clash API, the lists proxy)."""
    return NS_IP if ns_core() else "127.0.0.1"


def clash_url():
    return CLASH or "http://%s:9090" % core_host()


def core_udp_files():
    """The UDP socket tables the main core's ports show up in: in the namespace, its own (read through
    the process), else the gateway's."""
    if not ns_core():
        return ("/proc/net/udp", "/proc/net/udp6")
    pid = unit_state()[1]
    return ("/proc/%s/net/udp" % pid, "/proc/%s/net/udp6" % pid) if pid not in ("", "0") else ()


def extract_binary(blob, fmt):
    """The sing-box executable from a release archive, without trusting member paths."""
    def pick(tar, suffix):
        for m in tar.getmembers():
            if m.isfile() and (m.name == suffix.lstrip("/") or m.name.endswith(suffix)):
                if m.size > CORE_MAX_BYTES:
                    raise UnikopError(tr("бинарник ядра слишком большой"))
                return tar.extractfile(m).read()
        raise UnikopError(tr("в архиве нет %s") % suffix)

    if fmt == "tgz":
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
            return pick(t, "/sing-box")
    if fmt == "ipk":  # tar.gz of control.tar.gz + data.tar.gz
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as outer:
            data = pick(outer, "data.tar.gz")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as inner:
            return pick(inner, "/usr/bin/sing-box")
    raise UnikopError(tr("неизвестный формат архива"))


def _refused_by(binary):
    """0.7.1: why a core binary does not take the config that runs now (None: it does, or there is none).
    A server is named by its tag: the core only knows its number in the list."""
    if not os.path.exists(P.run_config):
        return None
    p = run(binary, "check", "-c", P.run_config, "-D", P.run, check=False, timeout=60)
    if p.returncode == 0:
        return None
    why = re.sub(r"\x1b\[[0-9;]*m", "", p.stdout or "").strip()[-300:]
    m = re.search(r"\b(outbound|endpoint)s?\[(\d+)\]", why)
    try:
        return "«%s» — %s" % (read_json(P.run_config)[m.group(1) + "s"][int(m.group(2))]["tag"], why) if m else why
    except (UnikopError, LookupError, TypeError):
        return why


def install_core(name, fetch=None, log=print, keep_if_refused=False):
    """keep_if_refused: a working binary is being replaced; it stays when the new one refuses the config
    that runs now (0.7.1: nothing showed until the next reboot, and then the core did not start)."""
    import hashlib
    spec = CORES[name]
    if fetch is None:
        def fetch(url):  # 0.4.8: through the proxy, and from the mirror when GitHub fails
            from . import mirror
            return mirror.fetch_pinned(url, CORE_MAX_BYTES, 120, 600, spec["sha256"])
    log(tr("скачиваю %s") % spec["title"])
    try:
        blob = fetch(spec["url"])
    except UnikopError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:  # no network, GitHub blocked, …
        raise UnikopError(tr("не удалось скачать %s: %s") % (spec["title"], exc))
    if len(blob) > CORE_MAX_BYTES:
        raise UnikopError(tr("архив ядра слишком большой"))
    got = hashlib.sha256(blob).hexdigest()
    if got != spec["sha256"]:
        raise UnikopError(tr("SHA-256 ядра не совпал: %s") % got)
    binary = extract_binary(blob, spec["format"])
    os.makedirs(P.bin, exist_ok=True)
    tmp = core_path(name) + ".new"
    # 0.8.5: the panel and a command over SSH may both get here: each took the other's file away, and neither installed
    lock = open(os.path.join(P.bin, ".install.lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with open(tmp, "wb") as f:  # up to ~120 MB: never leave a half-written one on a full /data
            f.write(binary)
            f.flush()
            os.fsync(f.fileno())  # 0.8.5: nor an empty one after a power cut (see write_atomic)
        os.chmod(tmp, 0o755)
        p = run(tmp, "version", check=False)
        if p.returncode != 0:
            raise UnikopError(tr("ядро %s не запускается на этом устройстве: %s") % (name, p.stdout.strip()[:200]))
        refused = _refused_by(tmp) if keep_if_refused else None
        if refused:
            log(tr("внимание: новое ядро не принимает работающую конфигурацию, поэтому осталось прежнее. "
                   "Причина: %s\nНажмите «Применить» в панели и исправьте сервер, если она на него укажет, затем выполните "
                   "по SSH: unikop core ensure") % refused)
            return None
        os.replace(tmp, core_path(name))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
        lock.close()  # after the file has gone
    return p.stdout.splitlines()[0] if p.stdout else name


def prune_cores(log=print):
    """Delete the binaries the selected core does not use (they are downloaded again when chosen):
    under sing-box-extended neither upstream sing-box nor the forkop sidecar runs. Returns the names."""
    cur = current_core()
    if cur != "extended":
        return []
    gone = []
    for name in CORES:
        path = core_path(name)
        if name != cur and os.path.exists(path):
            try:
                os.unlink(path)
                gone.append(name)
            except OSError as exc:
                log(tr("не удалось удалить %s: %s") % (path, exc))
    return gone


def core_runs(name):
    """0.8.5: whether the core's file is there and starts: one emptied by a power cut passed for an installed one."""
    try:
        return os.access(core_path(name), os.X_OK) and run(core_path(name), "version", check=False, timeout=20).returncode == 0
    except (UnikopError, OSError):
        return False


def installed_version(name):
    """The version the core's binary reports, or None (missing, does not run)."""
    try:
        p = run(core_path(name), "version", check=False, timeout=20)
    except (UnikopError, OSError):  # 0.8.5: an empty file: «Exec format error»
        return None
    first = (p.stdout or "").splitlines()[:1]
    parts = first[0].split() if first and p.returncode == 0 else []
    return parts[2] if len(parts) > 2 else None


def ensure_core(log=print):
    """install.sh: the selected core (sing-box-extended on a new install) at its pinned version, and
    no binaries it does not need. Returns the core's name."""
    name = current_core()
    if name is None:
        name = DEFAULT_CORE
        os.makedirs(P.bin, exist_ok=True)
        select_core_link(name)
    want = CORES[name].get("version")
    have = installed_version(name)
    if have is None:
        install_core(name, log=log)
    elif want and have != want:
        install_core(name, log=log, keep_if_refused=True)
    else:
        log(tr("%s: уже установлено") % CORES[name]["title"])
    for gone in prune_cores(log=log):
        log(tr("удалено ненужное ядро: %s (скачается снова, если его выбрать)") % CORES[gone]["title"])
    return name


def select_core_link(name):
    link_tmp = P.singbox + ".new"
    if os.path.lexists(link_tmp):
        os.unlink(link_tmp)
    os.symlink(CORES[name]["file"], link_tmp)
    os.replace(link_tmp, P.singbox)


FORKOP_MAIN_BLOCKED = ("sing-box-forkop не может быть основным ядром на UniFi: sing-box 1.14 ищет маршрут по "
                       "умолчанию только в таблице main, а UniFi держит его в таблицах WAN, и ядро усыпляет "
                       "WireGuard (проверено на UDM-SE 6.0.19). AmneziaWG будет подключаться отдельным процессом.")


def use_core(name, log=print, force=False):
    """Switch cores: install if missing, point bin/core at it, rebuild and restart; roll back on failure."""
    if name not in CORES:
        raise UnikopError(tr("ядро: %s") % ", ".join(CORES))
    if name == "forkop" and not force:
        raise UnikopError(tr(FORKOP_MAIN_BLOCKED))
    if not core_runs(name):
        install_core(name, log=log)
    from . import system
    with locked():  # 0.7.1: the way back puts config.json back too: not over what somebody else saved meanwhile
        previous = current_core()
        cfg = load_config()
        cfg["core"] = name
        switched, before = False, None
        try:
            before = _set_aside(P.config)
            save_config(cfg)
            switched = True
            select_core_link(name)
            system.install_core_unit()  # the core in the namespace is started differently
            res = apply(log=log)
        except (UnikopError, OSError) as exc:
            # 0.7.1: also on a full disk, and the link first: the firewall goes by it (ns_core), and the core
            # that still runs must not lose the way into its namespace. Each step on its own: a write that
            # fails must not cancel the rest.
            back = [lambda: os.replace(before, P.config)] if before else []
            if switched:
                back = ([lambda: select_core_link(previous)] if previous else []) + [system.install_core_unit] + back + [
                    lambda: apply(log=log)]
            returned = switched and bool(previous)
            for step in back:
                try:
                    step()
                except (UnikopError, OSError):
                    returned = False
            if isinstance(exc, OSError):
                raise UnikopError(os_reason(exc) + tr(". Ничего не применено: работает прежняя конфигурация."))
            if returned and getattr(exc, "reason", None):
                # 0.8.5: apply() has tried the old config with the new core and says that it does not start
                raise UnikopError(tr("%s. Прежнее ядро и конфигурация возвращены") % exc.reason)
            raise
        finally:
            if before and os.path.exists(before):
                os.unlink(before)
    prune_cores(log=log)
    return res


def udp_listening(port, proc_files=("/proc/net/udp", "/proc/net/udp6")):
    """Is something bound to this UDP port? Reads /proc so no `ss` binary is needed."""
    want = ":%04X" % port
    for path in proc_files:
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    fields = line.split()
                    if len(fields) > 1 and fields[1].endswith(want):
                        return True
        except OSError:
            continue
    return False


def check_ports(timeout=5.0):
    """Ports of entries that sing-box has not opened, after a restart."""
    deadline = time.time() + timeout
    missing = entry_ports()
    while missing and time.time() < deadline:
        files = core_udp_files()
        missing = [p for p in missing if not udp_listening(p, files)]
        if missing:
            time.sleep(0.5)
    return missing


# ---------------------------------------------------------------- health: fail open

HEALTH_URL = "https://www.gstatic.com/generate_204"
FAILS_TO_SWITCH = 2
# Going back up takes three good checks in a row (DjGreeZ/UniFi-AmneziaWG does the same): fail-open
# selectors interrupt connections on every switch, so a flapping node must not bounce a section.
OKS_TO_RETURN = 3
# 0.8.5: when a server that is about to be given up is asked again, in seconds. A poor way to it (a full uplink, a provider
# that loses packets) made two checks of 5 s fail in a row every half an hour: the section went past a working server for
# a minute and a half, and the chat was told each time.
LAST_ASKS = (0, 1.5, 3)


def health_path():
    return os.path.join(P.run, "health.json")


def _health_state():
    """health.json. 0.8.5: a damaged one (0.8.0 left it empty after a power cut) is as good as none: the checks stopped
    for good, and every «Применить» ended with an error over a config that was already running."""
    try:
        state = read_json(health_path(), {})
    except UnikopError:
        return {}
    return {k: v for k, v in state.items() if isinstance(v, dict)} if isinstance(state, dict) else {}


# 0.8.5: whether this run's health_tick() found internet; None: it had no servers to tell by, or has not looked
_internet = None


def health_url():
    """The latency test URL of the running config: URLTest uses it, so must the checks — servers that
    cannot reach gstatic would otherwise look dead forever and their sections stay direct."""
    cfg = applied_config()
    return ((cfg or {}).get("settings") or {}).get("latency_test_url") or HEALTH_URL


def _urltest_urls():
    """0.7.1: {ut: tag: the URL it checks its servers by}. A section may have its own (its servers do not open
    the common one), and must be judged by it."""
    try:
        sb = read_json(P.run_config, {}) if os.path.exists(P.run_config) else {}
        return {o["tag"]: str(o.get("url")) for o in sb.get("outbounds") or [] if o.get("type") == "urltest"}
    except (UnikopError, AttributeError, KeyError, TypeError):
        return {}


def _probe(tag, timeout_ms=5000, url=None):
    q = urllib.parse.urlencode({"url": url or HEALTH_URL, "timeout": timeout_ms})
    try:
        return bool(clash("/proxies/%s/delay?%s" % (urllib.parse.quote(tag, safe=""), q),
                          timeout=timeout_ms / 1000.0 + 3).get("delay"))
    except UnikopError:
        return False


HEALTH_WORKERS = 8
RETEST_WAIT = 6  # 0.8.5: s for the core's check of an auto-select while a server of it is known to answer: sing-box-extended takes 5


def _parallel(fn, items):
    """{item: fn(item)}, several at a time: one dead section must not delay the others' fail-open."""
    items = list(dict.fromkeys(items))
    if len(items) < 2:
        return {i: fn(i) for i in items}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(HEALTH_WORKERS, len(items))) as pool:
        return dict(zip(items, pool.map(fn, items)))


def _answers_yet(ask):
    """0.8.5: the last word on a server: ask(0), ask(1), ask(2) at the times of LAST_ASKS, one answer is enough."""
    answered = threading.Event()

    def once(i):
        if not answered.wait(LAST_ASKS[i]) and ask(i):
            answered.set()
    _parallel(once, range(len(LAST_ASKS)))
    return answered.is_set()


def health_tick(now=None, probe=None, log=print, url=None):
    """Flip each failover selector fo:<target> to direct after FAILS_TO_SWITCH failed checks of the
    target, and back after OKS_TO_RETURN good ones. An urltest target gets a full group test before it
    is declared down, so a single dead member that urltest has not yet replaced does not count.

    When the internet itself is gone (direct fails too, and so does every server) nothing is counted
    or switched: no server failed, and sending everything direct would only delay the way back.
    0.8.5: and the router itself has none past the core. The core reaches nothing at all, "direct" included, when the DNS
    server of the settings is dead or blocked: that looked the same, and no section ever went direct.

    direct | any server | the router | what the failed servers are, and a failed DNS probe (dns_health_tick)
    yes    | -          | -          | counted
    no     | answers    | -          | counted, but asked by an address without a name first: the name of the test URL may be
    no     | no         | online     | the only thing dead, by the DNS server (WireGuard finds names itself) or as a site
    no     | no         | offline    | not counted, nothing is switched or said

    0.8.5: before a section leaves its server, the server is asked again: see LAST_ASKS."""
    # One URL for every check of this tick: the servers, the URLTest group retest and direct. A direct
    # check against gstatic while the servers are checked against the admin's URL would read
    # "gstatic blocked here" as "the internet is down" and never fail a dead server over. 0.7.1: but for
    # a URLTest with a URL of its own.
    url = url or health_url()
    own_urls = _urltest_urls()
    # The Clash API asks gstatic instead of an http:// address: such a section is checked by the common URL, and
    # by its group when that one does not answer (target_alive)
    http = {t for t, u in own_urls.items() if u.startswith("http://")}
    own_urls = {t: u for t, u in own_urls.items() if u.startswith("https://")}
    if probe is None:
        def probe(tag, group=False, by=None):
            # 0.7.1: of an URLTest group, the server it uses now: a probe of the group itself counts as
            # traffic, and it went on checking all its servers day and night whatever its idle_timeout
            member = (proxies.get(tag) or {}).get("now") if (proxies.get(tag) or {}).get("type") == "URLTest" else None
            return _probe(tag if group else member or tag, url=by or own_urls.get(tag, url))
        direct_ok = lambda: _probe("direct", url=url)  # noqa: E731
        again = lambda t: probe(t, group=True)  # noqa: E731  (the retest has chosen anew: "now" above is old)
    else:
        asked = probe
        again, direct_ok = asked, lambda: asked("direct")
        probe = lambda tag, by=None: asked(tag)  # noqa: E731
    now = int(now if now is not None else time.time())
    global _internet
    _internet = None
    try:
        proxies = clash("/proxies").get("proxies", {})
    except UnikopError:
        return []  # core down: nothing to steer
    state = _health_state()
    events = []
    members = [m for tag, p in proxies.items() if tag.startswith("fb:") for m in (p.get("all") or [])
               if m != "direct"]
    # 0.8.5: the auto-selects whose servers stand after them one by one, and {server: the own address of its section}
    singly = {m for tag, p in proxies.items() if tag.startswith("fb:") for m in p.get("all") or []
              if (proxies.get(m) or {}).get("type") == "URLTest" and m not in http and set(proxies[m].get("all") or []) <= set(p["all"])}
    section_url = {m: u for m, u in _section_urls(proxies, own_urls).items() if u != url and m in members}

    def has_delay(group):
        try:
            px = clash("/proxies").get("proxies", {})
        except UnikopError:
            return False
        return any(((px.get(m) or {}).get("history") or [{}])[-1].get("delay") for m in (px.get(group) or {}).get("all") or [])

    def neighbours(group, current):
        """{server of an auto-select: does it answer}, of those that answered last time, the fastest first, until one does;
        not all of a long subscription."""
        delays = {m: ((proxies.get(m) or {}).get("history") or [{}])[-1].get("delay") for m in proxies[group].get("all") or [] if m != current}
        left, out, until = sorted((m for m, d in delays.items() if d), key=delays.get), {}, time.monotonic() + 14
        while left and not any(out.values()) and time.monotonic() < until:
            out.update(_parallel(lambda m: probe(m, by=own_urls.get(group)), left[:HEALTH_WORKERS]))
            del left[:HEALTH_WORKERS]
        return out

    def target_alive(target):
        current = (proxies.get(target) or {}).get("now")
        if target.startswith("fb:") and current in seen:
            # 0.7.1: «По приоритету» on its auto-select, which was just judged by its own address. Asked by the
            # common one, the section went direct for good while that auto-select worked. 0.8.5: so of any server of it
            return seen[current]
        by_group = target in http and target in state
        alive = not by_group and probe(target)
        if not alive and proxies.get(target, {}).get("type") == "URLTest":
            # 0.8.5: a silent server keeps its delay in the core until it is asked, and the core goes on choosing it: with
            # several silent at once, the section stood on one dead server after another. (Those of `singly` the timer asks)
            near = {} if by_group or target in singly else neighbours(target, current)
            t0, box = time.monotonic(), {}

            def retest():
                try:
                    box["got"] = clash("/group/%s/delay?%s" % (urllib.parse.quote(target, safe=""), urllib.parse.urlencode(
                        {"url": own_urls.get(target, url), "timeout": 5000})), timeout=15)
                except UnikopError:
                    pass
            checking = threading.Thread(target=retest, daemon=True)
            checking.start()
            # 0.8.5: the official core waits 15 s for the silent one, and names nobody else: the others were checked within
            # «Проверять каждые». A plain auto-select was half way to direct with a server of its own answering. It moves
            # when that check ends, whether it is waited for or not; in «По приоритету» its servers stand in till then
            if target in singly or any(near.values()):
                checking.join(RETEST_WAIT)
                if checking.is_alive():
                    return target not in singly
            checking.join()
            got = box.get("got")
            # 0.7.1: the core tests a group by the group's own address whatever we ask for, http:// included, and
            # names the servers that answered. Its word counts: asked by the common address alone, which its
            # servers may not open, a section with an http:// address went direct for good with its servers alive.
            answered = isinstance(got, dict) and any(isinstance(d, int) and d > 0 for d in got.values())
            if by_group and not answered and time.monotonic() - t0 < 1:
                # ... or named nobody because it is busy with a check of its own, which one silent server keeps going
                # for 15 s: what it knows of the servers now. A check that failed has wiped the delay. 0.8.5: but not one
                # that ran into the time limit: a section stayed on its dead servers by the delay of the day before
                answered = has_delay(target)
            if target in singly:  # by the server it is on now, whoever else has answered: they come next
                return (answered or has_delay(target)) and again(target)
            alive = by_group and answered or again(target)
            if target in http and not alive:
                # From now on the group is asked at once: a failed check wipes the server's delay, and the
                # group would move to another server at every tick
                state[target] = {"by_group": True}
            alive = alive or answered or any(near.values())
        return alive

    def behind(target):
        """0.8.5: for runtime(): the servers a check of it asks: all of an auto-select, or the one it goes through."""
        p = proxies.get(target) or {}
        return (p.get("all") or []) if p.get("type") == "URLTest" else [p.get("now") or target]

    for t in [t for t, v in state.items() if t not in http and isinstance(v, dict) and v.get("by_group")]:
        del state[t]
    seen = _parallel(target_alive, members)  # servers and auto-selects, never an fb: itself
    # 0.8.5: a section has an address of its own when its servers do not open the common one: with none of them answering by
    # that, by its own. Not instead: a server of two sections, or of a group without the auto-select, may open only the common
    common = {u for m, u in section_url.items() if seen[m]}
    section_url = {m: u for m, u in section_url.items() if u not in common}
    seen.update(_parallel(lambda m: probe(m, by=section_url[m]), list(section_url)))
    # 0.5.0: with «Блокировать» the sections route to their servers with no fo: selector; nothing is
    # switched for them, but they are watched the same way, so the alerts and «Обзор» know they are down
    watched = [t for t in watched_targets() if t in proxies]
    judged = [tag[3:] for tag in proxies if tag.startswith("fo:")] + watched
    targets = _parallel(target_alive, judged)
    groups = [t for t in targets if t.startswith("fb:") and proxies[t].get("now") in seen]  # judged by the server they are on
    named = True
    if seen or targets:
        from .applycheck import KNOWN_URLS, online
        some = any(seen.values()) or any(targets.values())
        if not (some and all(seen.values()) and all(targets.values())):
            named = direct_ok()
        _internet = bool(some or named or online())
        if not _internet:
            return []
        if not named:
            # not by target_alive: the core tests a group by the group's own address again, 10 s more for nothing
            by_address = lambda t: any(_parallel(lambda u: probe(t, by=u), KNOWN_URLS).values())  # noqa: E731
            seen.update(_parallel(by_address, [m for m, ok in seen.items() if not ok]))
            targets.update(_parallel(by_address, [t for t, ok in targets.items() if not ok and t not in groups]))

    def last_fail(target):
        """This failure would send the sections of the target past it, or call it dead."""
        if target in watched:
            st = state.get(WATCH_PREFIX + target) or {}
            return st.get("mode") != "down" and st.get("fails", 0) + 1 >= FAILS_TO_SWITCH
        return proxies["fo:" + target].get("now") != "direct" and (state.get("fo:" + target) or {}).get("fails", 0) + 1 >= FAILS_TO_SWITCH

    def answers_yet(target):
        if target in http and named:
            return target_alive(target)
        return _answers_yet(lambda i: probe(target, by=None if named else KNOWN_URLS[i]) or
                            target in section_url and probe(target, by=section_url[target]))

    # «По приоритету» leaves its server at the first failure when another one answers
    leaving = []
    for tag, p in proxies.items():
        if tag.startswith("fb:") and seen.get(p.get("now")) is False and \
                ((state.get(tag) or {}).get("fails") or {}).get(p.get("now"), 0) < FAILS_TO_SWITCH:
            # ... and when none of them did, the others are asked again too
            leaving += [p["now"]] if any(seen.get(m) for m in p["all"]) else [m for m in p["all"] if m in seen]
    seen.update(_parallel(answers_yet, leaving))
    targets.update(_parallel(answers_yet, [t for t, ok in targets.items() if not ok and t not in groups and last_fail(t)]))
    # Fallback groups first: keep each on its first working member, in the order the user set.
    for tag, p in proxies.items():
        if not tag.startswith("fb:"):
            continue
        order = p.get("all") or []
        now_tag = p.get("now")
        oks = state.setdefault(tag, {}).setdefault("ok", {})
        fails = state[tag].setdefault("fails", {})
        for book in (oks, fails):
            for m in list(book):
                if m not in order:
                    del book[m]
        cur = order.index(now_tag) if now_tag in order else len(order)
        choice, preferred, any_alive_above = None, None, None
        for i, m in enumerate(order):
            alive = m == "direct" or seen[m]
            oks[m] = oks.get(m, 0) + 1 if alive else 0
            fails[m] = 0 if alive else fails.get(m, 0) + 1
            if i < cur:
                if alive and any_alive_above is None:
                    any_alive_above = m
                if alive and preferred is None and oks[m] >= OKS_TO_RETURN:
                    preferred = m
            elif i == cur:
                if alive:
                    choice = preferred or now_tag  # current works: move up only to a steady member
                    break
            elif alive:
                choice = any_alive_above or m  # current is down: first working one, at once
                break
        if choice is None:
            choice = any_alive_above
        choice = choice or (order[0] if order else None)
        if choice == "direct" and now_tag in order and now_tag != "direct" and \
                fails.get(now_tag, 0) < FAILS_TO_SWITCH:
            choice = None  # the "Direct" step, like fail-open: only after FAILS_TO_SWITCH failed checks
        if choice and choice != p.get("now") and _try_select(tag, choice, events):
            events.append(tr("%s: переключение %s → %s") % (tag[3:], p.get("now"), choice))
            p["now"] = choice
        # 0.8.0: the step «Напрямую» is on while servers stand above it (bypass.py says so)
        if p.get("now") == "direct" and order and order[0] != "direct":
            state[tag].setdefault("direct_since", now)
        else:
            state[tag].pop("direct_since", None)
    for t in groups:  # after the move: the server the group has just been moved to counts, not what was lost through the one it left
        if proxies[t].get("now") in seen:
            targets[t] = seen[proxies[t]["now"]]
    # 0.8.0: a section on its step «Напрямую» does what it is set up to: sent direct once more, it was said to
    # have its server back as soon as a check went through that step
    on_step = {t for t in targets if t.startswith("fb:") and (state.get(t) or {}).get("direct_since")}
    for tag, p in proxies.items():
        if not tag.startswith("fo:"):
            continue
        target = tag[3:]
        st = state.setdefault(tag, {"fails": 0, "mode": "target", "since": now})
        alive = targets[target] or target in on_step
        current = p.get("now")
        if alive:
            st["fails"] = 0
            st["ok"] = st.get("ok", 0) + 1
            if current != target and st["ok"] >= OKS_TO_RETURN and _try_select(tag, target, events):
                st.update(mode="target", since=now)
                events.append(tr("%s снова доступен — секции вернулись на него") % target)
            elif current == target and st.get("mode") != "target":
                # 0.7.1: an apply gave the section its server back while this check ran and then wrote the
                # old state over it: «идёт напрямую» stayed on «Обзор» until the next apply
                st.update(mode="target", since=now)
        else:
            st["ok"] = 0
            st["fails"] = st.get("fails", 0) + 1
            if current != "direct" and st["fails"] >= FAILS_TO_SWITCH and _try_select(tag, "direct", events):
                st.update(mode="direct", since=now)
                events.append(tr("%s не отвечает — его секции временно идут напрямую") % target)
    for target in watched:
        st = state.setdefault(WATCH_PREFIX + target, {"fails": 0, "mode": "target", "since": now})
        if targets[target] or target in on_step:
            st["fails"], st["ok"] = 0, st.get("ok", 0) + 1
            if st.get("mode") == "down" and st["ok"] >= OKS_TO_RETURN:
                st.update(mode="target", since=now)
                events.append(tr("%s снова доступен") % target)
        else:
            st["ok"], st["fails"] = 0, st.get("fails", 0) + 1
            if st.get("mode") != "down" and st["fails"] >= FAILS_TO_SWITCH:
                st.update(mode="down", since=now)
                events.append(tr("%s не отвечает — трафик его секций блокируется («Блокировать трафик секции»)") % target)
    for tag in list(state):
        if tag not in proxies and not (tag.startswith(WATCH_PREFIX) and tag[len(WATCH_PREFIX):] in watched):
            del state[tag]
    state["silent"] = {m: now for t, ok in list(seen.items()) + list(targets.items()) if not ok for m in behind(t)}
    os.makedirs(P.run, exist_ok=True)
    write_state(health_path(), json.dumps(state))
    for e in events:
        log(e)
    return events


def reset_failover():
    """After an apply, give every section its server again. sing-box's cache brings back the last
    choice of each selector, so a section the health check had sent direct would stay direct with a
    fixed server for three more checks; a server that is still dead goes direct after two."""
    try:
        proxies = clash("/proxies").get("proxies", {})
    except UnikopError:
        return
    state = _health_state()
    for tag, p in proxies.items():
        if tag.startswith("fo:"):
            if p.get("now") == "direct":
                _try_select(tag, tag[3:], [])
        elif tag.startswith("fb:") and isinstance(state.get(tag), dict) and \
                (p.get("now") != "direct" or (p.get("all") or ["direct"])[0] == "direct"):
            state[tag].pop("direct_since", None)  # 0.8.0: off its step «Напрямую», or the owner put it first
    # 0.5.0: a new config: its servers are checked afresh. 0.8.0: those it does not have are forgotten too: of a
    # section closed by its schedule «не отвечает» was said
    for tag in [t for t in state if t.startswith(("fo:", WATCH_PREFIX)) or t == "silent"]:
        state.pop(tag, None)
    try:
        write_atomic(health_path(), json.dumps(state), 0o600)
    except OSError:
        pass


def _try_select(group, name, events):
    """select() that reports instead of raising: the core may be restarting under us (an apply from
    the panel), and the rest of the tick, and its saved state, must survive that."""
    try:
        select(group, name)
        return True
    except UnikopError as exc:
        events.append(tr("%s: не удалось переключить на %s — %s") % (group, name, exc))
        return False


def failover_health():
    """0.4.8: {target: "down" | "up"} for the sections' servers the health check has looked at since the
    last apply. A server not checked yet (an apply or a restart forgets them) is in neither: «снова
    отвечает» is said on a check that went through, not on a state that was wiped."""
    try:
        state = read_json(health_path(), {}) if os.path.exists(health_path()) else {}
    except UnikopError:
        return {}
    out = {}
    for k, v in (state.items() if isinstance(state, dict) else ()):
        name = k[3:] if k.startswith("fo:") else k[len(WATCH_PREFIX):] if k.startswith(WATCH_PREFIX) else None
        if name and isinstance(v, dict):
            if v.get("mode") in ("direct", "down"):
                out[name] = "down"
            elif isinstance(v.get("ok"), int) and v["ok"] >= 1:
                out[name] = "up"
    for k, v in (state.items() if isinstance(state, dict) else ()):
        if k.startswith("fb:") and k in out and isinstance(v, dict) and v.get("direct_since"):
            out[k] = "down"  # 0.8.0: on its step «Напрямую»: its servers do not answer
    return out


WATCH_PREFIX = "watch:"


def watch_down():
    """{target: {"since": ts}} of watched servers (on_failure: block) that are down now."""
    try:
        state = read_json(health_path(), {}) if os.path.exists(health_path()) else {}
    except UnikopError:
        return {}
    return {k[len(WATCH_PREFIX):]: {"since": v.get("since")} for k, v in (state.items() if isinstance(state, dict) else ())
            if k.startswith(WATCH_PREFIX) and isinstance(v, dict) and v.get("mode") == "down"}


def watched_targets(sb=None):
    """0.5.0: the sections' servers the running config routes to with no fo: selector (on_failure:
    block): every route-rule outbound but direct, a fo: selector and the speed test's — a group (ut:,
    fb:, s:) or, for a section with one server, that server itself (review: it was left out)."""
    if sb is None:
        try:
            sb = read_json(P.run_config, {}) if os.path.exists(P.run_config) else {}
        except UnikopError:
            return []
    rules = ((sb.get("route") or {}).get("rules") if isinstance(sb, dict) else None) or []
    out = []
    for r in rules if isinstance(rules, list) else ():
        t = r.get("outbound") if isinstance(r, dict) else None
        if isinstance(t, str) and t and t != "direct" and t not in OWN_SELECTORS and not t.startswith("fo:") and t not in out:
            out.append(t)
    return out


def failover_targets():
    """0.4.8: servers the running config watches (its fo: selectors). A section deleted or switched to
    «Блокировать» has none: what alerts remembered of its server is forgotten."""
    try:
        sb = read_json(P.run_config, {}) if os.path.exists(P.run_config) else {}
    except UnikopError:
        return set()
    outs = sb.get("outbounds") if isinstance(sb, dict) else None
    return {o["tag"][3:] for o in (outs if isinstance(outs, list) else ())
            if isinstance(o, dict) and isinstance(o.get("tag"), str) and o["tag"].startswith("fo:")} | set(watched_targets(sb))


def dns_health():
    """0.4.8: "down", "up" (a probe answered since the last apply) or None (not checked yet)."""
    try:
        st = read_json(_dns_health_path(), {}) if os.path.exists(_dns_health_path()) else {}
    except (UnikopError, OSError, ValueError):
        return None
    if not isinstance(st, dict):
        return None
    if st.get("down") or st.get("failing"):  # 0.7.1: failing: «Не переключать», no resolver to go back to
        return "down"
    return "up" if st.get("oks", 0) >= 1 else None


def failover_state():
    return {k[3:]: v for k, v in _health_state().items() if v.get("mode") == "direct"}
