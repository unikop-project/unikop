"""0.4.8: where GitHub is slow or blocked, the core and unikop's own updates still download.

Two settings, in /data/unikop/download.json (install.sh writes it from --mirror/--proxy, the panel from
Settings → «Обновления»):

    mirror   a prefix such as https://gh-proxy.com/ — GitHub's file URL is appended to it. Only for files
             whose SHA-256 is known from elsewhere: the core (pinned in core.CORES) and a release's
             archive (its SHA256SUMS comes from GitHub's API itself, never through the mirror). GitHub
             is tried first; the mirror only when it fails.
    proxy    http://host:port, for every request to GitHub (API, releases, the core). No credentials:
             the file is not a place for passwords.
"""
import json
import os
import urllib.parse
import urllib.request

from . import core
from .core import UnikopError
from .i18n import tr

GITHUB_FILES = ("https://github.com/", "https://objects.githubusercontent.com/", "https://codeload.github.com/")
EXAMPLES = ("https://gh-proxy.com/", "https://ghfast.top/")


def path():
    return os.path.join(core.P.root, "download.json")


def _stored():
    try:
        with open(path(), encoding="utf-8") as f:
            data = json.load(f)
        data = data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        data = {}
    return {k: str(data.get(k) or "") for k in ("mirror", "proxy")}


def get():
    """{"mirror": str, "proxy": str}; the environment (install.sh, UNIKOP_MIRROR/UNIKOP_PROXY) wins."""
    out = _stored()
    for k in out:
        env = os.environ.get("UNIKOP_" + k.upper())
        if env is not None:
            out[k] = env
    return out


def clean_mirror(value):
    v = str(value or "").strip()
    if not v:
        return ""
    u = urllib.parse.urlsplit(v)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise UnikopError(tr("зеркало: нужен адрес https://…/, без логина и параметров, например %s") % EXAMPLES[0])
    return v if v.endswith("/") else v + "/"


def clean_proxy(value):
    v = str(value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "http://" + v
    u = urllib.parse.urlsplit(v)
    try:
        port = u.port
    except ValueError:
        port = None
    if u.scheme != "http" or not u.hostname or not port or u.username or u.password or u.path not in ("", "/"):
        raise UnikopError(tr("прокси: нужен адрес http://хост:порт без логина и пароля"))
    return "http://%s:%d" % (u.netloc.rsplit(":", 1)[0], port)


def save(mirror=None, proxy=None):
    # 0.4.8: what is kept is the file's, not the shell's UNIKOP_* (unchecked, and only for that shell)
    cur = _stored()
    if mirror is not None:
        cur["mirror"] = clean_mirror(mirror)
    if proxy is not None:
        cur["proxy"] = clean_proxy(proxy)
    os.makedirs(core.P.root, exist_ok=True)
    if cur["mirror"] or cur["proxy"]:
        core.write_atomic(path(), json.dumps(cur) + "\n", 0o600)
    elif os.path.exists(path()):
        os.unlink(path())
    return cur


def opener():
    """urllib opener through the proxy (https-only redirects); None without a proxy: the usual path."""
    proxy = get()["proxy"]
    if not proxy:
        return None
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                       core._HttpsOnlyRedirects)


def fetch(req, limit, timeout, deadline):
    """core.fetch_bytes, through the proxy when one is set."""
    o = opener()
    return core.fetch_bytes(req, limit, timeout, deadline, **({"opener": o} if o else {}))


def candidates(url):
    """GitHub first, then the mirror (for a github.com file URL, when one is set)."""
    m = get()["mirror"]
    out = [url]
    if m and url.startswith(GITHUB_FILES):
        out.append(m + url)
    return out


def fetch_pinned(url, limit, timeout, deadline, sha256):
    """A file whose SHA-256 is known: from GitHub, else from the mirror; the hash decides, not the source.
    The last error is raised when no source gives the right file."""
    import hashlib
    last = None
    for i, u in enumerate(candidates(url)):
        try:
            blob = fetch(urllib.request.Request(u, headers={"User-Agent": "unikop"}), limit, timeout, deadline)
        except Exception as exc:  # network, HTTP, timeouts: the next source is tried
            last = exc
            continue
        if len(blob) > limit:  # 0.4.8: no blob leaves here unchecked; too big is told as such
            last = UnikopError(tr("файл больше %d МБ (%s)") % (limit // 1048576, tr("зеркало") if i else "GitHub"))
            continue
        if hashlib.sha256(blob).hexdigest() == sha256:
            return blob
        last = UnikopError(tr("SHA-256 не совпал (%s)") % (tr("зеркало") if i else "GitHub"))
    raise last


def info():
    """For the panel: the settings and examples."""
    return dict(get(), examples=list(EXAMPLES))
