"""systemd units, persistence hook and the UniFi nginx route for the panel."""
import os

from . import core
from .core import UnikopError, run, write_atomic
from .i18n import tr


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()

SYSTEMD_DIR = os.environ.get("UNIKOP_SYSTEMD_DIR", "/etc/systemd/system")
ON_BOOT_DIR = "/data/on_boot.d"
NGINX_CONF = os.environ.get("UNIKOP_NGINX_CONF", "/data/unifi-core/config/http/shared-runnable-unikop.conf")
NGINX_INCLUDES = os.environ.get("UNIKOP_NGINX_INCLUDES", "/usr/share/unifi-core/http")
SOCKET = os.environ.get("UNIKOP_SOCKET", "/run/unikop/api.sock")
PANEL_PATH = "/proxy/network/unikop/"
BEGIN, END = "# UNIKOP-BEGIN", "# UNIKOP-END"

UNIT = """[Unit]
Description=unikop (sing-box sections behind UniFi WireGuard VPN Client)
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/data
# Keep retrying forever: a core that failed while the network was down must come back by itself.
StartLimitIntervalSec=0

[Service]
# "+": the firewall guard runs outside the sandbox below (it needs iptables), the core inside it.
ExecStartPre=+{app} guard
ExecStart={singbox} run -c {run_config} -D {run}
# dns_mode "singbox": devices' DNS goes to the core only while it runs (and back to UniFi's after)
ExecStartPost=+{app} dns-redirect --up --wait 15
ExecStopPost=+{app} dns-redirect --off
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
# 0.8.1: out of memory: this one goes, and is back in seconds, before a bigger service of UniFi's
OOMScoreAdjust=200
# The core speaks userspace WireGuard and plain sockets: no root filesystem, no kernel knobs.
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths={run}
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
"""

API_UNIT = """[Unit]
Description=unikop panel API (unix socket behind UniFi nginx)
After=network.target
RequiresMountsFor=/data
StartLimitIntervalSec=0

[Service]
ExecStart={app} serve
RuntimeDirectory=unikop
RuntimeDirectoryMode=0755
Restart=on-failure
RestartSec=3
# The API applies configs (iptables, systemctl, the UniFi UI patch), so only the safe subset.
NoNewPrivileges=yes
ProtectHome=yes

[Install]
WantedBy=multi-user.target
"""

MAINT_UNIT = """[Unit]
Description=unikop maintenance (health and fail-open, firewall guard, panel route, subscriptions, rule-sets)

[Service]
Type=oneshot
ExecStart={app} maint
# Downloads have their own deadlines; this is the backstop, so one stuck run cannot stop the timer.
TimeoutStartSec=5min
"""

MAINT_TIMER = """[Unit]
Description=unikop maintenance timer

[Timer]
OnBootSec=20s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
"""

# The same core in our network namespace (sing-box-extended, see sidecar.py): `ip netns exec` needs
# CAP_SYS_ADMIN (setns, a /sys mount), so the sandbox above shrinks to what does not get in its way.
NS_UNIT = """[Unit]
Description=unikop (sing-box sections behind UniFi WireGuard VPN Client, in netns {ns})
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/data
# Keep retrying forever: a core that failed while the network was down must come back by itself.
StartLimitIntervalSec=0

[Service]
# The namespace first: the guard's NAT into it needs the veth.
ExecStartPre=+{app} awg-netns up
ExecStartPre=+{app} guard
ExecStart={ip} netns exec {ns} {singbox} run -c {run_config} -D {run}
# dns_mode "singbox": devices' DNS goes to the core only while it runs (and back to UniFi's after)
ExecStartPost=+{app} dns-redirect --up --wait 15
ExecStopPost=+{app} dns-redirect --off
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
# 0.8.1: out of memory: this one goes, and is back in seconds, before a bigger service of UniFi's
OOMScoreAdjust=200
NoNewPrivileges=yes
ProtectHome=yes
ProtectKernelModules=yes

[Install]
WantedBy=multi-user.target
"""


def core_unit_text():
    """The core's unit for the selected core: in the namespace or not."""
    from . import sidecar
    P = core.P
    fmt = {"app": P.app_bin, "singbox": P.singbox, "run_config": P.run_config, "run": P.run}
    if core.ns_core():
        ip = "/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "/sbin/ip"
        return NS_UNIT.format(ns=sidecar.NS, ip=ip, **fmt)
    return UNIT.format(**fmt)


def install_core_unit():
    """Rewrite the core's unit after a switch of cores; systemd reads it at the next restart."""
    write_atomic(os.path.join(SYSTEMD_DIR, core.SERVICE + ".service"), core_unit_text(), 0o644)
    run("systemctl", "daemon-reload")


ON_BOOT = """#!/bin/sh
# unifi-on-boot / udm-boot hook: bring unikop's units back after a firmware update wiped /etc.
# `restore` does nothing when they are in place.
[ -x {app} ] && {app} restore
"""
BIN_LINK = "/usr/local/bin/unikop"


def web_marker():
    return os.path.join(core.P.root, "web.enabled")


def unit_files():
    P = core.P
    fmt = {"app": P.app_bin, "singbox": P.singbox, "run_config": P.run_config, "run": P.run}
    return {
        core.SERVICE + ".service": core_unit_text(),
        core.SERVICE + "-api.service": API_UNIT.format(**fmt),
        core.SERVICE + "-maint.service": MAINT_UNIT.format(**fmt),
        core.SERVICE + "-maint.timer": MAINT_TIMER,
    }


def units_in_place():
    """The units as this version writes them, the command link and the service enabled: nothing a
    firmware update took away."""
    for name, text in unit_files().items():
        try:
            if _read(os.path.join(SYSTEMD_DIR, name)) != text:
                return False
        except OSError:
            return False
    if os.path.realpath(BIN_LINK) != os.path.realpath(core.P.app_bin):
        return False
    return run("systemctl", "is-enabled", "--quiet", core.SERVICE + ".service", check=False).returncode == 0


def install_units(log=print):
    P = core.P
    for name, text in unit_files().items():
        write_atomic(os.path.join(SYSTEMD_DIR, name), text, 0o644)
    os.makedirs(os.path.dirname(BIN_LINK), exist_ok=True)
    if os.path.islink(BIN_LINK) or os.path.exists(BIN_LINK):
        os.unlink(BIN_LINK)
    os.symlink(P.app_bin, BIN_LINK)
    if os.path.isdir(ON_BOOT_DIR):
        write_atomic(os.path.join(ON_BOOT_DIR, "20-unikop.sh"), ON_BOOT.format(app=P.app_bin), 0o755)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", core.SERVICE + ".service")
    # --now: until the next reboot nothing else starts the timer — no fail-open, no firewall repair
    # after UniFi re-provisions, no subscription updates
    run("systemctl", "enable", "--now", core.SERVICE + "-maint.timer")
    # 0.5.6: the API service whether the panel is published or not — it relays the DNS of the core in its
    # namespace and the servers' TCP masks. An install with UNIKOP_WEB=0 never enabled it, and one where
    # `web disable` stopped it (before 0.5.6) stayed so through updates.
    run("systemctl", "enable", "--now", core.SERVICE + "-api.service", check=False)
    ensure_persist(log)


def ensure_persist(log=print):
    """The unikop-boot package (persist.py). Never stops an install: without it `unikop boot` by hand
    after a firmware update still brings everything back."""
    from . import persist
    try:
        persist.ensure(log)
    except Exception as exc:
        log(tr("предупреждение: автозапуск после обновления прошивки не настроен (%s); после обновления выполните unikop boot") % exc)


# ---------------------------------------------------------------- nginx
#
# UniFi's shared-server-defaults.conf includes /data/unifi-core/config/http/shared-runnable-*.conf,
# so the panel route lives in a file of its own. UniFi Network rewrites its own
# shared-runnable-network.conf on every restart; ours it never touches. Nothing of UniFi's is edited.

def nginx_block():
    """Location for the panel. UniFi's own auth.conf gates it: no UniFi admin session, no panel."""
    auth = os.path.join(NGINX_INCLUDES, "auth.conf")
    if not os.path.exists(auth):
        raise UnikopError(tr("не найден %s — без авторизации UniFi панель не публикуется") % auth)
    includes = "".join("    include %s;\n" % os.path.join(NGINX_INCLUDES, name)
                       for name in ("security.conf", "auth.conf", "proxy.conf")
                       if os.path.exists(os.path.join(NGINX_INCLUDES, name)))
    return ("%s\n# unikop panel. Take it away with `unikop web disable`: the timer puts a deleted file back.\n"
            "location %s {\n%s    client_max_body_size 32m;\n    proxy_read_timeout 120s;\n"
            "    proxy_pass http://unix:%s:/;\n}\n%s\n") % (BEGIN, PANEL_PATH, includes, SOCKET, END)


def _reload_or_restore(path, previous):
    if run("nginx", "-t", check=False).returncode != 0:
        if previous is None:
            os.unlink(path)
        else:
            write_atomic(path, previous, 0o644)
        raise UnikopError(tr("nginx -t не прошёл, прежняя конфигурация восстановлена"))
    run("nginx", "-s", "reload")


def web_off_marker():
    """0.7.1: the owner turned the panel off: install.sh leaves it off, as with uipatch.off_marker()."""
    return os.path.join(core.P.root, "web.disabled")


def nginx_enable():
    if os.path.exists(web_off_marker()):
        os.unlink(web_off_marker())
    if not os.path.isdir(os.path.dirname(NGINX_CONF)):
        raise UnikopError(tr("нет %s — UniFi OS ещё не запущена?") % os.path.dirname(NGINX_CONF))
    text = nginx_block()
    previous = _read(NGINX_CONF) if os.path.exists(NGINX_CONF) else None
    if previous != text:
        write_atomic(NGINX_CONF, text, 0o644)
        _reload_or_restore(NGINX_CONF, previous)
    # Only once nginx took it: a marker left by a failed enable would make the timer retry every 30 s.
    write_atomic(web_marker(), "1\n", 0o600)
    return previous != text


def nginx_disable():
    if os.path.exists(web_marker()):
        os.unlink(web_marker())
    write_atomic(web_off_marker(), "1\n", 0o600)
    if os.path.exists(NGINX_CONF):
        os.unlink(NGINX_CONF)
        run("nginx", "-s", "reload", check=False)


def nginx_present():
    try:
        return BEGIN in _read(NGINX_CONF)
    except OSError:
        return False


def web_enable():
    run("systemctl", "enable", "--now", core.SERVICE + "-api.service")
    nginx_enable()


def web_disable():
    """The panel's route goes; its service stays. 0.5.6: the same process relays the DNS of the core in
    its namespace and the servers' TCP masks — stopping it took those servers down with the panel. On a
    unix socket nobody but root reaches without the route."""
    nginx_disable()


def maint_web():
    """unifi-core may regenerate its nginx file; put the route back if the panel is enabled."""
    if os.path.exists(web_marker()) and not nginx_present():
        nginx_enable()
        return True
    return False
