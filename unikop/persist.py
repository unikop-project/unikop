"""Coming back after a UniFi OS firmware update.

A firmware update replaces the root filesystem: the units in /etc/systemd/system are gone, /data
(and unikop in /data/unikop) stays. UniFi keeps its own Debian packages across updates: the ones
named in DPKG_CACHE_UBNT_PKGS (/etc/default/ubnt-dpkg-cache) are kept as .deb files under
/persistent/dpkg/<distro>/packages/ and installed again after the update.

So unikop builds a tiny package, unikop-boot, with one unit in /lib/systemd/system that runs
`unikop restore` at boot, and puts it in that cache. After an update UniFi installs the package
again, its unit runs, `unikop restore` sees the units missing and does `unikop boot`.
`/data/on_boot.d/20-unikop.sh` (unifi-on-boot, udm-boot) stays as a second way back.

The package is written here, not with dpkg-deb: a .deb is an ar archive of three members, and
this way the result is the same byte for byte on every router and in the tests.
"""
import glob
import gzip
import io
import os
import re
import shutil
import subprocess
import tarfile

from . import __version__, core
from .core import UnikopError, write_atomic
from .i18n import tr

PKG = "unikop-boot"
UNIT_NAME = PKG + ".service"
CACHE_CONF = os.environ.get("UNIKOP_DPKG_CACHE_CONF", "/etc/default/ubnt-dpkg-cache")
PERSIST_DIR = os.environ.get("UNIKOP_PERSIST_DPKG", "/persistent/dpkg")
OS_RELEASE = "/etc/os-release"
CACHE_VAR = "DPKG_CACHE_UBNT_PKGS"
MTIME = 1700000000  # fixed: the same version gives the same .deb

UNIT = """[Unit]
Description=unikop: bring the units back after a UniFi OS firmware update
After=network-online.target local-fs.target
Wants=network-online.target
RequiresMountsFor=/data
ConditionPathExists={app}

[Service]
Type=oneshot
ExecStart={app} restore
RemainAfterExit=yes
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
"""

# UNIKOP_NO_START: set by unikop itself, which installs the package from `unikop boot` — the units
# are being written right then. Installed by UniFi after an update, the package starts its unit
# at once: the boot is already under way and an enable alone would wait for the next one.
POSTINST = """#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable {unit} >/dev/null 2>&1 || true
    if [ -z "$UNIKOP_NO_START" ] && [ -d /run/systemd/system ]; then
        systemctl start --no-block {unit} >/dev/null 2>&1 || true
    fi
fi
exit 0
"""

PRERM = """#!/bin/sh
set -e
if [ "$1" = remove ]; then
    systemctl disable {unit} >/dev/null 2>&1 || true
fi
exit 0
"""

# A package removed by hand must not come back with the next firmware update.
POSTRM = """#!/bin/sh
set -e
case "$1" in
remove|purge)
    if [ -f {conf} ]; then
        sed -i '/^{var}=/{{s/ {pkg}"/"/;s/"{pkg} /"/;s/"{pkg}"/""/;s/ {pkg} / /;}}' {conf} || true
    fi
    rm -f {persist}/*/status/{pkg} {persist}/*/packages/{pkg}_*.deb
    systemctl daemon-reload >/dev/null 2>&1 || true
    ;;
esac
exit 0
"""


def deb_version(v=__version__):
    """0.4.0-beta.1 → 0.4.0~beta.1: a "-" would be read as a Debian revision, "~" sorts before 0.4.0."""
    return re.sub(r"[^0-9A-Za-z.+~]", "~", v.replace("-", "~", 1))


def deb_name(version=None):
    return "%s_%s_all.deb" % (PKG, version or deb_version())


def backup_dir():
    return os.path.join(core.P.root, "boot")


def _tar(files):
    """files: [(path, text, mode)], directories end with "/". gzip with mtime 0: reproducible."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path, text, mode in files:
            info = tarfile.TarInfo("./" + path.rstrip("/") if path != "./" else ".")
            info.mtime, info.uid, info.gid, info.uname, info.gname = MTIME, 0, 0, "root", "root"
            info.mode = mode
            if path.endswith("/"):
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                data = text.encode("utf-8")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def _ar(members):
    out = [b"!<arch>\n"]
    for name, data in members:
        head = "%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name, MTIME, 0, 0, "100644", len(data))
        out += [head.encode("ascii"), data, b"\n" if len(data) % 2 else b""]
    return b"".join(out)


def build_deb(version=None):
    version = version or deb_version()
    app = core.P.app_bin
    unit = UNIT.format(app=app)
    sub = {"unit": UNIT_NAME, "pkg": PKG, "var": CACHE_VAR, "conf": CACHE_CONF, "persist": PERSIST_DIR}
    control = ("Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: unikop\nSection: admin\n"
               "Priority: optional\nInstalled-Size: 1\n"
               "Description: brings unikop back after a UniFi OS firmware update\n"
               " A boot unit that runs `%s restore`. unikop itself lives in /data/unikop;\n"
               " this package only puts its systemd units back.\n") % (PKG, version, app)
    ctrl = _tar([("./", "", 0o755), ("control", control, 0o644),
                 ("postinst", POSTINST.format(**sub), 0o755), ("prerm", PRERM.format(**sub), 0o755),
                 ("postrm", POSTRM.format(**sub), 0o755)])
    data = _tar([("./", "", 0o755), ("lib/", "", 0o755), ("lib/systemd/", "", 0o755),
                 ("lib/systemd/system/", "", 0o755), ("lib/systemd/system/" + UNIT_NAME, unit, 0o644)])
    return _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", ctrl), ("data.tar.gz", data)])


# ---------------------------------------------------------------- UniFi's package cache

def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def codename():
    text = _read(OS_RELEASE) or ""
    m = re.search(r"^VERSION_CODENAME=\"?([a-z0-9]+)", text, re.M) or re.search(r"^VERSION=\"?[^\n(]*\(([a-z0-9]+)\)", text, re.M)
    return m.group(1) if m else ""


def store():
    """/persistent/dpkg/<distro>: the one for this system's Debian, or the only one there is."""
    if not os.path.isdir(PERSIST_DIR):
        return None
    name = codename()
    if name and os.path.isdir(os.path.join(PERSIST_DIR, name)):
        return os.path.join(PERSIST_DIR, name)
    dirs = sorted(d for d in os.listdir(PERSIST_DIR) if os.path.isdir(os.path.join(PERSIST_DIR, d)))
    return os.path.join(PERSIST_DIR, dirs[0]) if len(dirs) == 1 else None


def _cache_line(text):
    return re.search(r"^(%s=)([\"'])(.*?)\2" % CACHE_VAR, text, re.M)


def registered():
    """True / False; None when the router has no such cache (or a file we do not understand)."""
    text = _read(CACHE_CONF)
    m = text is not None and _cache_line(text)
    if not m:
        return None
    return PKG in m.group(3).split()


def register():
    text = _read(CACHE_CONF)
    m = text is not None and _cache_line(text)
    if not m or PKG in m.group(3).split():
        return bool(m)
    words = m.group(3).split() + [PKG]
    text = text[:m.start()] + m.group(1) + m.group(2) + " ".join(words) + m.group(2) + text[m.end():]
    write_atomic(CACHE_CONF, text, os.stat(CACHE_CONF).st_mode & 0o777)
    return True


def unregister():
    text = _read(CACHE_CONF)
    m = text is not None and _cache_line(text)
    if not m or PKG not in m.group(3).split():
        return
    words = [w for w in m.group(3).split() if w != PKG]
    text = text[:m.start()] + m.group(1) + m.group(2) + " ".join(words) + m.group(2) + text[m.end():]
    write_atomic(CACHE_CONF, text, os.stat(CACHE_CONF).st_mode & 0o777)


def _keep_in_store(deb, version):
    """The .deb in /persistent/dpkg/<distro>/packages and its status ("enable", version), the way
    UniFi keeps its own packages. dpkg -i (not apt) does not run the cache's apt hook, so copy here."""
    where = store()
    if not where:
        return False
    pkgs = os.path.join(where, "packages")
    os.makedirs(pkgs, exist_ok=True)
    for old in glob.glob(os.path.join(pkgs, PKG + "_*.deb")):
        if os.path.basename(old) != os.path.basename(deb):
            os.unlink(old)
    target = os.path.join(pkgs, os.path.basename(deb))
    if _read_bytes(target) != _read_bytes(deb):
        shutil.copyfile(deb, target + ".tmp")
        os.replace(target + ".tmp", target)
    status = os.path.join(where, "status")
    os.makedirs(status, exist_ok=True)
    write_atomic(os.path.join(status, PKG), "enable\n%s\n" % version, 0o644)
    return True


def _read_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


# ---------------------------------------------------------------- install / status

def supported():
    """dpkg and UniFi's package cache: without the cache a package would not outlive the update."""
    return bool(shutil.which("dpkg")) and (os.path.exists(CACHE_CONF) or os.path.isdir(PERSIST_DIR))


def installed_version():
    p = core.run("dpkg-query", "-W", "-f=${Status}|${Version}", PKG, check=False)
    out = (p.stdout or "").strip()
    if p.returncode != 0 or "|" not in out:
        return None
    state, version = out.split("|", 1)
    return version if state.endswith(" installed") else None


def ensure(log=print):
    """Build, install, register and keep the package. Quiet when all is in place already."""
    if not supported():
        return False
    version = deb_version()
    os.makedirs(backup_dir(), exist_ok=True)
    deb = os.path.join(backup_dir(), deb_name(version))
    data = build_deb(version)
    if _read_bytes(deb) != data:
        write_atomic(deb, data, 0o644)
    for old in glob.glob(os.path.join(backup_dir(), PKG + "_*.deb")):
        if old != deb:
            os.unlink(old)
    if installed_version() != version:
        env = dict(os.environ, UNIKOP_NO_START="1")
        p = subprocess.run(["dpkg", "-i", deb], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, env=env)
        if p.returncode != 0:
            raise UnikopError("dpkg -i %s: %s" % (deb, (p.stdout or "").strip()[-400:]))
        log(tr("автозапуск после обновления прошивки: пакет %s %s установлен") % (PKG, version))
    else:
        core.run("systemctl", "enable", UNIT_NAME, check=False)
    register()
    _keep_in_store(deb, version)
    return True


def remove(log=print):
    unregister()
    for f in glob.glob(os.path.join(PERSIST_DIR, "*", "status", PKG)) + \
            glob.glob(os.path.join(PERSIST_DIR, "*", "packages", PKG + "_*.deb")):
        os.unlink(f)
    if shutil.which("dpkg") and installed_version():
        core.run("dpkg", "--purge", PKG)
        log(tr("пакет %s удалён") % PKG)
    shutil.rmtree(backup_dir(), ignore_errors=True)


def status():
    """For the panel and diag. state: ok | partial | off | unsupported."""
    from . import system
    hook = os.path.exists(os.path.join(system.ON_BOOT_DIR, "20-unikop.sh"))
    if not shutil.which("dpkg"):
        return {"state": "ok" if hook else "unsupported", "hook": hook, "package": None,
                "registered": None, "stored": False}
    version = installed_version()
    reg = registered()
    where = store()
    stored = bool(where and os.path.exists(os.path.join(where, "packages", deb_name(version or deb_version()))))
    if version and (reg or stored):
        state = "ok"
    elif hook:
        state = "ok"
    elif version or reg or stored:
        state = "partial"
    elif supported():
        state = "off"
    else:
        state = "unsupported"
    return {"state": state, "hook": hook, "package": version, "expected": deb_version(),
            "registered": reg, "stored": stored}
