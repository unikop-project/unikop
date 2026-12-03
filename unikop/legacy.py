"""Clean up what unifi-forkop (the project's name up to 0.8) left on a gateway.

install.sh stops the old services and moves /data/unifi-forkop to /data/unikop before the new code
is installed: the WireGuard keys travel along, so the VPN Client in UniFi keeps working. This module
then removes the rest under the old names: systemd units, nginx route files, iptables chains, the
AmneziaWG namespace, the boot hook and the `ufk` command. Every step tolerates "already gone".
"""
import os

from . import core
from .i18n import tr

OLD_ROOT = "/data/unifi-forkop"
OLD_UI_DIR = "/data/unifi-forkop-ui"
OLD_SERVICE = "unifi-forkop"
OLD_UNITS = ("unifi-forkop.service", "unifi-forkop-api.service", "unifi-forkop-maint.service",
             "unifi-forkop-maint.timer", "unifi-forkop-awg.service")
OLD_NGINX = ("shared-runnable-ufk.conf", "shared-runnable-ufk-ui.conf")
OLD_HOOK = "20-unifi-forkop.sh"
OLD_BIN = "/usr/local/bin/ufk"
OLD_NS, OLD_VETH = "ufk-awg", "ufk-awg0"
# (tool, table, parent chain, our chain)
OLD_CHAINS = (("iptables", "filter", "INPUT", "UFK_GUARD"), ("ip6tables", "filter", "INPUT", "UFK_GUARD"),
              ("iptables", "nat", "POSTROUTING", "UFK_SRC"), ("iptables", "filter", "FORWARD", "UFK_AWG_FWD"),
              ("iptables", "nat", "POSTROUTING", "UFK_AWG_NAT"))


def run(*args):
    try:
        return core.run(*args, check=False)
    except core.UnikopError:  # the tool itself is missing
        return None


def _remove(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
        return True
    return False


def present(systemd_dir=None, nginx_dir=None):
    """Is anything of unifi-forkop still around?"""
    from .system import NGINX_CONF, SYSTEMD_DIR
    systemd_dir = systemd_dir or SYSTEMD_DIR
    nginx_dir = nginx_dir or os.path.dirname(NGINX_CONF)
    return (os.path.isdir(OLD_ROOT) or os.path.isdir(OLD_UI_DIR) or os.path.lexists(OLD_BIN)
            or any(os.path.exists(os.path.join(systemd_dir, u)) for u in OLD_UNITS)
            or any(os.path.exists(os.path.join(nginx_dir, n)) for n in OLD_NGINX))


def cleanup(log=print, systemd_dir=None, nginx_dir=None, on_boot_dir=None):
    """Remove unifi-forkop's units, routes, firewall chains, namespace, hook and command. Returns the
    list of what was removed. The data folder is not touched here (install.sh moves it)."""
    import shutil
    from .system import NGINX_CONF, ON_BOOT_DIR, SYSTEMD_DIR
    systemd_dir = systemd_dir or SYSTEMD_DIR
    nginx_dir = nginx_dir or os.path.dirname(NGINX_CONF)
    on_boot_dir = on_boot_dir or ON_BOOT_DIR
    done = []

    units = [u for u in OLD_UNITS if os.path.exists(os.path.join(systemd_dir, u))]
    if units:
        run("systemctl", "disable", "--now", *units)
        for u in units:
            _remove(os.path.join(systemd_dir, u))
        run("systemctl", "daemon-reload")
        done.append(tr("службы ") + ", ".join(units))

    routes = [n for n in OLD_NGINX if _remove(os.path.join(nginx_dir, n))]
    if routes:
        run("nginx", "-s", "reload")
        done.append(tr("маршруты nginx ") + ", ".join(routes))

    for tool, table, parent, chain in OLD_CHAINS:
        listed = run(tool, "-w", "-t", table, "-S", chain)
        if listed is None or listed.returncode != 0:
            continue
        for _ in range(8):
            p = run(tool, "-w", "-t", table, "-D", parent, "-j", chain)
            if p is None or p.returncode != 0:
                break
        run(tool, "-w", "-t", table, "-F", chain)
        run(tool, "-w", "-t", table, "-X", chain)
        done.append(tr("цепочка %s %s") % (tool, chain))

    p = run("ip", "netns", "list")
    if p is not None and any(line.split()[:1] == [OLD_NS] for line in (p.stdout or "").splitlines()):
        run("ip", "link", "del", OLD_VETH)
        run("ip", "netns", "del", OLD_NS)
        done.append(tr("пространство ") + OLD_NS)
    shutil.rmtree("/etc/netns/" + OLD_NS, ignore_errors=True)

    if _remove(os.path.join(on_boot_dir, OLD_HOOK)):
        done.append(tr("хук ") + OLD_HOOK)
    if _remove(OLD_BIN):
        done.append(tr("команда ufk"))
    if os.path.isdir(OLD_UI_DIR):
        shutil.rmtree(OLD_UI_DIR, ignore_errors=True)
        done.append(OLD_UI_DIR)

    for item in done:
        log(tr("убрано от unifi-forkop: ") + item)
    return done
