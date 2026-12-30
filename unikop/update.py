"""Updates from the panel: find a newer GitHub release, or take an archive uploaded from the browser,
and install it with the same install.sh an SSH install uses.

    token        a GitHub token (read access to the repository's contents), only for a private fork or the API's rate limit;
                 stored in /data/unikop/github.token, never sent back to the panel
    channel      where updates come from: "main" (releases) or "dev" (the newest commit of the dev
                 branch, a beta before it is released); stored in /data/unikop/update/channel
    check()      main: the newest release that is newer than this one (pre-releases only while on one);
                 dev: the dev branch's newest commit, if it is not the one installed
    download()   main: that release's tar.gz, checked against its SHA256SUMS; dev: the commit's
                 tarball; then staged. A dev build carries unikop/BUILD.json (channel, commit).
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
import zlib

from . import __version__, core
from .core import UnikopError
from .i18n import tr

REPO = os.environ.get("UNIKOP_UPDATE_REPO") or "unikop-project/unikop"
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
CHANNELS = ("main", "dev")
DEV_BRANCH = "dev"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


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


def build_info(app_dir=None):
    """unikop/BUILD.json of a copy (this one by default): {"channel": "dev", "commit", "date"} for a dev
    build, None for a release."""
    path = (os.path.join(app_dir, "unikop", "BUILD.json") if app_dir
            else os.path.join(os.path.dirname(os.path.abspath(__file__)), "BUILD.json"))
    info = _read_json(path)
    if not isinstance(info, dict) or not SHA_RE.match(str(info.get("commit") or "")):
        return None
    return {"channel": "dev", "commit": info["commit"], "date": info.get("date")}


def label(version, build=None):
    """'0.1.0-beta.2', or '0.1.0-beta.2 · dev 1a2b3c4' for a dev build."""
    return "%s · dev %s" % (version, build["commit"][:7]) if build else str(version)


# ---------------------------------------------------------------- channel

def channel():
    try:
        with open(_p("channel")) as f:
            ch = f.read().strip()
    except OSError:
        return "main"
    return ch if ch in CHANNELS else "main"


def set_channel(ch):
    if ch not in CHANNELS:
        raise UnikopError(tr("канал обновлений %r: допустимо %s") % (ch, ", ".join(CHANNELS)))
    os.makedirs(folder(), mode=0o700, exist_ok=True)
    core.write_atomic(_p("channel"), ch + "\n", 0o600)
    return ch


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
        from . import mirror
        return mirror.fetch(_request(url, accept), limit, 20, deadline)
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
            "tarball": {"name": tar["name"], "url": tar.get("url"), "size": tar.get("size"),
                        "download_url": tar.get("browser_download_url")},
            "sums": {"url": sums.get("url")}}


def _latest_release():
    data = json.loads(_github("%s/repos/%s/releases?per_page=30" % (API, REPO), 4 * 1024 * 1024, 30).decode("utf-8"))
    if not isinstance(data, list):
        raise UnikopError(tr("GitHub ответил не списком релизов"))
    # Pre-releases only for someone on one already (a dev build counts): a stable install stays stable.
    pv = parse_version(__version__)
    pre_ok = pv is None or pv[3] < 3 or build_info() is not None
    found = [r for r in (_release_of(x) for x in data) if r and (pre_ok or not r["prerelease"])]
    return max(found, key=lambda r: parse_version(r["version"])) if found else None


def _latest_dev():
    """The dev branch's newest commit and the version its code carries."""
    data = json.loads(_github("%s/repos/%s/commits/%s" % (API, REPO, DEV_BRANCH), 4 * 1024 * 1024, 30).decode("utf-8"))
    sha = str((data or {}).get("sha") or "") if isinstance(data, dict) else ""
    if not SHA_RE.match(sha):
        raise UnikopError(tr("GitHub не назвал последний коммит ветки %s") % DEV_BRANCH)
    commit = data.get("commit") or {}
    raw = _github("%s/repos/%s/contents/unikop/__init__.py?ref=%s" % (API, REPO, sha), 64 * 1024, 30,
                  "application/vnd.github.raw+json").decode("utf-8", "replace")
    m = re.search(r'^__version__ = "([^"]+)"$', raw, re.M)
    if not m or parse_version(m.group(1)) is None:
        raise UnikopError(tr("в ветке %s нет версии unikop") % DEV_BRANCH)
    return {"version": m.group(1), "channel": "dev", "commit": sha, "prerelease": True,
            "published_at": (commit.get("committer") or {}).get("date"), "url": data.get("html_url"),
            "notes": str(commit.get("message") or "")[:20000],
            "label": label(m.group(1), {"commit": sha})}


def _is_update(latest):
    """Whether `latest` is worth offering over what is installed."""
    if not latest:
        return False
    mine = build_info()
    if latest.get("channel") == "dev":
        return not mine or mine["commit"] != latest["commit"]
    if mine:  # a dev build: back to releases from the same version on
        a, b = parse_version(latest["version"]), parse_version(__version__)
        return a is not None and (b is None or a >= b)
    return is_newer(latest["version"], __version__)


def check(now=None):
    """Ask GitHub for the newest release (or dev commit); remembered for the panel and the timer."""
    now = now if now is not None else time.time()
    ch = channel()
    out = {"checked_at": now, "channel": ch, "current": label(__version__, build_info()), "latest": None,
           "newer": False, "error": None}
    try:
        out["latest"] = _latest_dev() if ch == "dev" else _latest_release()
        if out["latest"] and not out["latest"].get("label"):
            out["latest"]["label"] = out["latest"]["version"]
        out["newer"] = _is_update(out["latest"])
    except UnikopError as exc:
        out["error"] = str(exc)
        # 0.7.1: the release already known stays: forgotten, it left the panel and was announced again
        out["latest"] = (cached() or {}).get("latest")
        out["newer"] = _is_update(out["latest"])
    _write_json(_p("release.json"), out)
    return out


def cached():
    info = _read_json(_p("release.json"))
    if info and info.get("channel", "main") != channel():
        return None  # checked for the other channel
    if info:
        info["current"] = label(__version__, build_info())  # an update since the check
        if info.get("latest") and not info["latest"].get("label"):
            info["latest"]["label"] = info["latest"]["version"]
        info["newer"] = _is_update(info.get("latest"))
    return info


def maint(now=None):
    """The timer's daily check, quiet: the panel shows what it found."""
    if os.environ.get("UNIKOP_UPDATE_CHECK") == "0":
        return None
    now = now if now is not None else time.time()
    info = cached() or {}
    age = now - float(info.get("checked_at") or 0)
    if info and 0 <= age < (RETRY_AFTER if info.get("error") else CHECK_EVERY):  # 0.8.1: not one made by a clock that ran ahead
        return None
    info = check(now)
    if info.get("newer") and not info.get("error"):
        return tr("доступна новая версия unikop: %s") % info["latest"]["label"]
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
                # 0.7.1: tarfile stops at the end mark of the tar; gzip checks its CRC only at the end of the
                # stream, so an archive damaged on the way was installed. Read to the end, within the limit.
                left = MAX_UNPACKED
                while left > 0:
                    chunk = tf.fileobj.read(65536)
                    if not chunk:
                        break
                    left -= len(chunk)
                else:
                    raise UnikopError(tr("архив распаковывается слишком большим"))
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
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
        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, zlib.error) as exc:
            raise UnikopError(tr("архив повреждён: %s") % exc)
    else:
        raise UnikopError(tr("это не архив unikop: нужен .tar.gz или .zip"))


def _find_root(dest):
    """The folder with install.sh and unikop/cli.py: the archive's one top folder, or the archive itself."""
    for cand in [dest] + [os.path.join(dest, d) for d in sorted(os.listdir(dest))]:
        if os.path.isfile(os.path.join(cand, "install.sh")) and os.path.isfile(os.path.join(cand, "unikop", "cli.py")):
            return cand
    raise UnikopError(tr("это не архив unikop: в нём нет install.sh и unikop/cli.py"))


def stage(data, source, name, sha256=None, build=None):
    """Unpack an archive next to the install and remember it as the one to install. build: a dev
    commit's {"commit", "date"}, written into the copy as unikop/BUILD.json (a release has none; an
    uploaded dev zip brings its own)."""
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
        marker = os.path.join(root, "unikop", "BUILD.json")
        if build:
            core.write_atomic(marker, json.dumps({"channel": "dev", "commit": build["commit"],
                                                  "date": build.get("date")}) + "\n", 0o644)
        b = build_info(root)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    shutil.rmtree(_p("stage"), ignore_errors=True)
    os.rename(tmp, _p("stage"))
    info = {"version": v, "build": b, "label": label(v, b), "source": source, "name": name, "staged_at": time.time(),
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
    """The newest release's archive, checked against the release's SHA256SUMS, staged; on the dev
    channel, the dev branch's newest commit (GitHub's own archive of it, over HTTPS)."""
    info = check()
    if info.get("error"):
        raise UnikopError(info["error"])
    rel = info.get("latest")
    if not rel:
        raise UnikopError(tr("в репозитории нет релизов unikop"))
    if rel.get("channel") == "dev":
        data = _github("%s/repos/%s/tarball/%s" % (API, REPO, rel["commit"]), MAX_ARCHIVE, 300)
        if len(data) > MAX_ARCHIVE:
            raise UnikopError(tr("архив релиза больше %d МБ") % (MAX_ARCHIVE // 1024 // 1024))
        return stage(data, "github-dev", "unikop-dev.%s.tar.gz" % rel["commit"][:7],
                     build={"commit": rel["commit"], "date": rel.get("published_at")})
    sums = _github(rel["sums"]["url"], 64 * 1024, 60, "application/octet-stream").decode("utf-8", "replace")
    want = None
    for line in sums.splitlines():
        f = line.split()
        if len(f) == 2 and f[1].lstrip("*") == rel["tarball"]["name"]:
            want = f[0].lower()
    if not want or not re.match(r"^[0-9a-f]{64}$", want):
        raise UnikopError(tr("в SHA256SUMS релиза нет %s") % rel["tarball"]["name"])
    try:
        data = _github(rel["tarball"]["url"], MAX_ARCHIVE, 300, "application/octet-stream")
    except UnikopError:
        # 0.4.8: the archive from the mirror when GitHub's file storage fails; SHA256SUMS above came
        # from GitHub's API, so the mirror cannot slip in another file
        from . import mirror
        if not (mirror.get()["mirror"] and rel["tarball"].get("download_url")):
            raise
        data = mirror.fetch_pinned(rel["tarball"]["download_url"], MAX_ARCHIVE, 20, 300, want)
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
    return _start("install", st.get("label") or st["version"], body)


def previous():
    v = version_in(prev_app())
    return label(v, build_info(prev_app())) if v else None


def rollback():
    v = previous()
    if not v:
        raise UnikopError(tr("предыдущей версии нет: она появляется после первого обновления"))
    return _start("rollback", v, "back")


def status():
    b = build_info()
    return {"current": label(__version__, b), "version": __version__, "build": b, "channel": channel(),
            "repo": REPO, "branch": DEV_BRANCH, "token": token_info(), "check": cached(), "staged": staged(),
            "job": job(), "previous": previous(), "persist": _persist(), "download": _download_info()}


def _download_info():
    from . import mirror
    return mirror.info()


def _persist():
    try:
        from . import persist
        return persist.status()
    except Exception as exc:  # the About card goes on without this row
        return {"state": "error", "error": str(exc)}
