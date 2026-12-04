"""Updates from the panel: find a newer GitHub release, or take an archive uploaded from the browser,
and install it with the same install.sh an SSH install uses.

    token        a GitHub token (read access to the repository's contents) for a private repository;
                 stored in /data/unikop/github.token, never sent back to the panel
    check()      the newest release that is newer than this one (pre-releases only while on one)
    download()   that release's tar.gz, checked against its SHA256SUMS, then staged
    upload()     a tar.gz or zip from the browser (a release archive or a dev build), staged
    apply()      install.sh of the staged copy, run as a unit of its own (systemd-run): it restarts
                 the panel API, which must not take the installer down with it
    rollback()   back to the version installed before (install.sh keeps it as app.prev)

A failed install is undone by the runner itself: if install.sh had already put the new code in place,
the previous one goes back.
"""
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

from . import __version__, core
from .core import UnikopError
from .i18n import tr

REPO = os.environ.get("UNIKOP_UPDATE_REPO") or "adkhomukha/unikop"
API = "https://api.github.com"
UNIT = core.SERVICE + "-update"
MAX_ARCHIVE = 32 * 1024 * 1024      # what an upload or a download may weigh
MAX_UNPACKED = 128 * 1024 * 1024    # and what it may unpack to
MAX_FILES = 5000
CHECK_EVERY = 24 * 3600             # the maintenance timer's own check
RETRY_AFTER = 3600                  # after a failed one
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.(0|[1-9]\d*))?$")
TOKEN_RE = re.compile(r"^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{20,255})$")
PRE_RANK = {"alpha": 0, "beta": 1, "rc": 2, None: 3}


# ---------------------------------------------------------------- paths

def folder():
    return os.path.join(core.P.root, "update")


def _p(name):
    return os.path.join(folder(), name)


def token_path():
    return os.path.join(core.P.root, "github.token")


def prev_app():
    return core.P.app + ".prev"


def _read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    core.write_atomic(path, json.dumps(data, ensure_ascii=False, indent=1) + "\n", 0o600)


# ---------------------------------------------------------------- versions

def parse_version(v):
    """'0.1.0-beta.2' -> a tuple that sorts by SemVer precedence; None for anything else."""
    m = VERSION_RE.match(str(v or "").strip().lstrip("v"))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), PRE_RANK[m.group(4)], int(m.group(5) or 0))


def is_newer(v, than):
    a, b = parse_version(v), parse_version(than)
    return a is not None and (b is None or a > b)


def version_in(app_dir):
    """The version of the unikop code in a folder (app, app.prev, a staged copy), or None."""
    try:
        with open(os.path.join(app_dir, "unikop", "__init__.py"), encoding="utf-8") as f:
            m = re.search(r'^__version__ = "([^"]+)"$', f.read(), re.M)
    except OSError:
        return None
    return m.group(1) if m else None


# ---------------------------------------------------------------- token

def token():
    try:
        with open(token_path()) as f:
            return f.read().strip() or None
    except OSError:
        return None


def token_info():
    t = token()
    return {"set": bool(t), "hint": ("…" + t[-4:]) if t else None}


def set_token(value):
    """Store a token; an empty one removes it. Only its shape is checked here: check() tries it."""
    value = str(value or "").strip()
    if not value:
        if os.path.exists(token_path()):
            os.unlink(token_path())
        return token_info()
    if not TOKEN_RE.match(value):
        raise UnikopError(tr("это не похоже на токен GitHub: он начинается с github_pat_ или ghp_"))
    core.write_atomic(token_path(), value + "\n", 0o600)
    return token_info()


# ---------------------------------------------------------------- GitHub

def _request(url, accept="application/vnd.github+json"):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "unikop/" + __version__,
                                               "X-GitHub-Api-Version": "2022-11-28"})
    t = token()
    if t:
        # Unredirected: an asset download is redirected to a signed storage URL, which must not get it.
        req.add_unredirected_header("Authorization", "Bearer " + t)
    return req


def _github(url, limit, deadline, accept="application/vnd.github+json"):
    try:
        return core.fetch_bytes(_request(url, accept), limit, 20, deadline)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise UnikopError(tr("GitHub не принял токен: проверьте его или выпустите новый"))
        if exc.code in (403, 429) and exc.headers.get("X-RateLimit-Remaining") == "0":
            raise UnikopError(tr("GitHub ограничил число запросов, попробуйте через час"))
        if exc.code in (403, 404):
            raise UnikopError((tr("репозиторий %s не найден: нужен токен с доступом к нему") if not token() else
                               tr("у токена нет доступа к %s: дайте ему этот репозиторий с правом Contents: Read")) % REPO)
        raise UnikopError(tr("GitHub ответил %s") % exc.code)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise UnikopError(tr("нет связи с GitHub: %s") % getattr(exc, "reason", exc))


def _release_of(rel):
    """A GitHub release -> what the panel needs, or None when it is not one of ours."""
    if rel.get("draft"):
        return None
    v = str(rel.get("tag_name") or "").lstrip("v")
    if parse_version(v) is None:
        return None
    assets = {a.get("name"): a for a in rel.get("assets") or []}
    tar, sums = assets.get("unikop-%s.tar.gz" % v), assets.get("SHA256SUMS")
    if not tar or not sums:
        return None
    return {"version": v, "tag": rel.get("tag_name"), "prerelease": bool(rel.get("prerelease")),
            "published_at": rel.get("published_at"), "url": rel.get("html_url"),
            "notes": str(rel.get("body") or "")[:20000],
            "tarball": {"name": tar["name"], "url": tar.get("url"), "size": tar.get("size")},
            "sums": {"url": sums.get("url")}}


def check(now=None):
    """Ask GitHub for the newest release; remembered for the panel and the timer."""
    now = now if now is not None else time.time()
    out = {"checked_at": now, "current": __version__, "latest": None, "newer": False, "error": None}
    try:
        data = json.loads(_github("%s/repos/%s/releases?per_page=30" % (API, REPO), 4 * 1024 * 1024, 30).decode("utf-8"))
        if not isinstance(data, list):
            raise UnikopError(tr("GitHub ответил не списком релизов"))
        # Pre-releases only for someone on one already: a stable install stays on stable versions.
        pre_ok = parse_version(__version__) is None or parse_version(__version__)[3] < 3
        found = [r for r in (_release_of(x) for x in data) if r and (pre_ok or not r["prerelease"])]
        if found:
            out["latest"] = max(found, key=lambda r: parse_version(r["version"]))
            out["newer"] = is_newer(out["latest"]["version"], __version__)
    except UnikopError as exc:
        out["error"] = str(exc)
    _write_json(_p("release.json"), out)
    return out


def cached():
    info = _read_json(_p("release.json"))
    if info:
        info["current"] = __version__  # an update since the check
        info["newer"] = bool(info.get("latest")) and is_newer(info["latest"]["version"], __version__)
    return info


def maint(now=None):
    """The timer's daily check, quiet: the panel shows what it found."""
    if os.environ.get("UNIKOP_UPDATE_CHECK") == "0":
        return None
    now = now if now is not None else time.time()
    info = _read_json(_p("release.json"), {})
    age = now - float(info.get("checked_at") or 0)
    if info and age < (RETRY_AFTER if info.get("error") else CHECK_EVERY):
        return None
    info = check(now)
    if info.get("newer"):
        return tr("доступна новая версия unikop: %s") % info["latest"]["version"]
    return None


# ---------------------------------------------------------------- staging

def _safe_name(name):
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or name.startswith("/") or ".." in parts:
        raise UnikopError(tr("в архиве недопустимый путь: %s") % name)
    return parts


def _unpack(data, dest):
    """A tar.gz or zip into dest: plain files and folders only, nothing outside it, within the limits."""
    total, count = 0, 0
    if data[:2] == b"\x1f\x8b":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                for m in tf:
                    count += 1
                    if count > MAX_FILES:
                        raise UnikopError(tr("в архиве слишком много файлов"))
                    if m.name in ("pax_global_header",) or m.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                        continue
                    parts = _safe_name(m.name)
                    path = os.path.join(dest, *parts)
                    if m.isdir():
                        os.makedirs(path, exist_ok=True)
                        continue
                    if not m.isfile():
                        continue  # links, devices: a release has none, a crafted archive gets nothing
                    total += m.size
                    if total > MAX_UNPACKED:
                        raise UnikopError(tr("архив распаковывается слишком большим"))
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with tf.extractfile(m) as src, open(path, "wb") as f:
                        shutil.copyfileobj(src, f)
                    os.chmod(path, 0o755 if m.mode & 0o111 else 0o644)
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise UnikopError(tr("архив повреждён: %s") % exc)
    elif data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    count += 1
                    if count > MAX_FILES:
                        raise UnikopError(tr("в архиве слишком много файлов"))
                    parts = _safe_name(info.filename)
                    path = os.path.join(dest, *parts)
                    if info.is_dir():
                        os.makedirs(path, exist_ok=True)
                        continue
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        continue  # a symlink
                    total += info.file_size
                    if total > MAX_UNPACKED:
                        raise UnikopError(tr("архив распаковывается слишком большим"))
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with zf.open(info) as src, open(path, "wb") as f:
                        shutil.copyfileobj(src, f)
                    os.chmod(path, 0o755 if (info.external_attr >> 16) & 0o111 else 0o644)
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            raise UnikopError(tr("архив повреждён: %s") % exc)
    else:
        raise UnikopError(tr("это не архив unikop: нужен .tar.gz или .zip"))


def _find_root(dest):
    """The folder with install.sh and unikop/cli.py: the archive's one top folder, or the archive itself."""
    for cand in [dest] + [os.path.join(dest, d) for d in sorted(os.listdir(dest))]:
        if os.path.isfile(os.path.join(cand, "install.sh")) and os.path.isfile(os.path.join(cand, "unikop", "cli.py")):
            return cand
    raise UnikopError(tr("это не архив unikop: в нём нет install.sh и unikop/cli.py"))


def stage(data, source, name, sha256=None):
    """Unpack an archive next to the install and remember it as the one to install."""
    if job()["running"]:
        raise UnikopError(tr("обновление уже идёт"))
    os.makedirs(folder(), mode=0o700, exist_ok=True)
    tmp = _p("stage.new")
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, mode=0o700)
    try:
        _unpack(data, tmp)
        root = _find_root(tmp)
        v = version_in(root)
        if parse_version(v) is None:
            raise UnikopError(tr("в архиве нет версии unikop"))
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    shutil.rmtree(_p("stage"), ignore_errors=True)
    os.rename(tmp, _p("stage"))
    info = {"version": v, "source": source, "name": name, "staged_at": time.time(),
            "sha256": sha256 or hashlib.sha256(data).hexdigest(),
            "root": os.path.relpath(root, tmp), "current": __version__}
    _write_json(_p("staged.json"), info)
    return info


def staged():
    info = _read_json(_p("staged.json"))
    if info and not os.path.isdir(_p("stage")):
        return None
    return info


def discard():
    shutil.rmtree(_p("stage"), ignore_errors=True)
    if os.path.exists(_p("staged.json")):
        os.unlink(_p("staged.json"))


def download():
    """The newest release's archive, checked against the release's SHA256SUMS, staged."""
    info = check()
    if info.get("error"):
        raise UnikopError(info["error"])
    rel = info.get("latest")
    if not rel:
        raise UnikopError(tr("в репозитории нет релизов unikop"))
    sums = _github(rel["sums"]["url"], 64 * 1024, 60, "application/octet-stream").decode("utf-8", "replace")
    want = None
    for line in sums.splitlines():
        f = line.split()
        if len(f) == 2 and f[1].lstrip("*") == rel["tarball"]["name"]:
            want = f[0].lower()
    if not want or not re.match(r"^[0-9a-f]{64}$", want):
        raise UnikopError(tr("в SHA256SUMS релиза нет %s") % rel["tarball"]["name"])
    data = _github(rel["tarball"]["url"], MAX_ARCHIVE, 300, "application/octet-stream")
    if len(data) > MAX_ARCHIVE:
        raise UnikopError(tr("архив релиза больше %d МБ") % (MAX_ARCHIVE // 1024 // 1024))
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise UnikopError(tr("SHA-256 архива не совпал с SHA256SUMS релиза — файл не установлен"))
    return stage(data, "github", rel["tarball"]["name"], got)


def upload(data, name):
    if not data:
        raise UnikopError(tr("пустой файл"))
    if len(data) > MAX_ARCHIVE:
        raise UnikopError(tr("файл больше %d МБ") % (MAX_ARCHIVE // 1024 // 1024))
    return stage(data, "upload", os.path.basename(str(name or ""))[:120] or "upload")


# ---------------------------------------------------------------- running

# The runner: a shell script, so that it keeps going while the code it came from is being replaced.
RUNNER = r"""#!/bin/sh
# written by unikop/update.py; runs as the unit {unit}
APP="{app}"
LOG="{log}"
RC="{rc}"
ino() {{ stat -c %i "$APP" 2>/dev/null || echo none; }}
back() {{
    # the code from before goes back; the copy that failed stays as app.prev
    [ -d "$APP.prev" ] || return 1
    rm -rf "$APP.bad" && mv "$APP" "$APP.bad" && mv "$APP.prev" "$APP" && mv "$APP.bad" "$APP.prev" || return 1
    "$APP/bin/unikop" install-units
    "$APP/bin/unikop" init
    systemctl try-restart {api}.service
}}
exec >>"$LOG" 2>&1
echo "== $(date '+%F %T') {what}"
before="$(ino)"
{body}
rc=$?
if [ "$rc" != 0 ] && [ "{mode}" = install ] && [ "$(ino)" != "$before" ]; then
    echo "== {failed}"
    back && echo "== {restored}"
fi
echo "$rc" > "$RC"
exit "$rc"
"""


def job():
    """The current or last run: {"running", "rc", "kind", "version", "started_at", "log"}."""
    info = _read_json(_p("job.json"), {}) or {}
    rc = None
    try:
        with open(_p("rc")) as f:
            rc = int(f.read().strip())
    except (OSError, ValueError):
        pass
    running = bool(info) and rc is None and _unit_active()
    log = ""
    try:
        with open(_p("log"), encoding="utf-8", errors="replace") as f:
            log = f.read()[-16000:]
    except OSError:
        pass
    lost = bool(info) and rc is None and not running  # the runner died without a word
    return dict(info, running=running, rc=rc, lost=lost, log=log)


def _unit_active():
    try:
        p = core.run("systemctl", "is-active", UNIT + ".service", check=False, timeout=10)
    except UnikopError:
        return False
    return (p.stdout or "").strip() in ("active", "activating", "reloading")


def _start(kind, version, body):
    if job()["running"]:
        raise UnikopError(tr("обновление уже идёт"))
    os.makedirs(folder(), mode=0o700, exist_ok=True)
    for name in ("rc", "log"):
        if os.path.exists(_p(name)):
            os.unlink(_p(name))
    script = RUNNER.format(unit=UNIT, app=core.P.app, log=_p("log"), rc=_p("rc"), api=core.SERVICE + "-api",
                           mode=kind, body=body,
                           what=(tr("установка unikop %s") if kind == "install" else tr("возврат к unikop %s")) % version,
                           failed=tr("установка не удалась — возвращаю прежнюю версию"),
                           restored=tr("прежняя версия на месте"))
    core.write_atomic(_p("run.sh"), script, 0o700)
    _write_json(_p("job.json"), {"kind": kind, "version": version, "from": __version__, "started_at": time.time()})
    # A unit of its own: install.sh restarts the panel API, and with it everything in the API's cgroup.
    core.run("systemctl", "reset-failed", UNIT + ".service", check=False, timeout=10)
    p = core.run("systemd-run", "--unit=" + UNIT, "--description=unikop update", "--collect",
                 "--setenv=UNIKOP_LANG=" + core.configured_language(), "/bin/sh", _p("run.sh"), check=False, timeout=20)
    if p.returncode != 0:
        os.unlink(_p("job.json"))
        raise UnikopError(tr("не удалось запустить установку: %s") % (p.stdout or "").strip())
    return job()


def apply():
    st = staged()
    if not st:
        raise UnikopError(tr("нечего устанавливать: сначала скачайте релиз или загрузите файл"))
    src = os.path.normpath(os.path.join(_p("stage"), st.get("root") or "."))
    if not src.startswith(_p("stage")) or not os.path.isfile(os.path.join(src, "install.sh")):
        raise UnikopError(tr("в загруженной копии нет install.sh"))
    body = 'cd "%s" && sh ./install.sh && rm -rf "%s" "%s"' % (src, _p("stage"), _p("staged.json"))
    return _start("install", st["version"], body)


def rollback():
    v = version_in(prev_app())
    if not v:
        raise UnikopError(tr("предыдущей версии нет: она появляется после первого обновления"))
    return _start("rollback", v, "back")


def status():
    return {"current": __version__, "repo": REPO, "token": token_info(), "check": cached(), "staged": staged(),
            "job": job(), "previous": version_in(prev_app())}
