"""Unit tests. tools/preflight.py runs them on a live gateway, so nothing here may touch its firewall,
services or running core: commands that change the system are refused, the Clash API points nowhere,
every UDP port reads as free and the router has no internet, unless a test puts its own fakes in place. restore() undoes this
for preflight's own checks after the tests.

Run: python3 -m unittest discover -s tests -t .
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import applycheck, core, sidecar, system  # noqa: E402

SYSTEM_TOOLS = {"iptables", "ip6tables", "iptables-save", "ip6tables-save", "iptables-restore", "ip", "systemctl",
                "nginx", "wg", "sysctl", "modprobe", "conntrack", "ss", "systemd-run"}


class _Refused:
    returncode = 1
    stdout = ""


def _sandboxed(real):
    def run(*args, check=True, timeout=None):
        if os.path.basename(str(args[0])) in SYSTEM_TOOLS:
            if check:
                raise core.UnikopError("tests: %s is not run on this system" % args[0])
            return _Refused()
        return real(*args, check=check, timeout=timeout)
    run.sandboxed = True
    return run


def _free_ports(real):
    def udp_listening(port, proc_files=()):
        return real(port, proc_files)
    udp_listening.sandboxed = True
    return udp_listening


_SAVED = {(core, "run"): core.run, (system, "run"): system.run, (core, "udp_listening"): core.udp_listening,
          (core, "CLASH"): core.CLASH, (sidecar, "set_route_localnet"): sidecar.set_route_localnet,
          (sidecar, "private_mounts"): sidecar.private_mounts, (core, "dns_redirect"): core.dns_redirect,
          (applycheck, "_gateway_ok"): applycheck._gateway_ok, (applycheck, "_known_answers"): applycheck._known_answers,
          (core, "LAST_ASKS"): core.LAST_ASKS}
if not getattr(core.run, "sandboxed", False):
    core.run = _sandboxed(core.run)
    system.run = core.run
    core.udp_listening = _free_ports(core.udp_listening)
    core.CLASH = "http://127.0.0.1:9"  # discard port: nothing answers
    sidecar.set_route_localnet = lambda on: None  # a sysctl of the live veth
    sidecar.private_mounts = lambda: False  # a CI container's own mount namespace is not the panel API's
    applycheck._gateway_ok = applycheck._known_answers = lambda *a, **k: False  # nor does a test ask the real internet
    core.LAST_ASKS = (0, 0.001, 0.002)  # as many times, without the seconds between
    # DNS through sing-box is the default: apply would wait for a core that never listens here
    core.dns_redirect = (lambda real: lambda wait=0, assume_up=False, off=False: real(0, assume_up, off))(core.dns_redirect)


def restore():
    for (mod, name), value in _SAVED.items():
        setattr(mod, name, value)

os.environ.setdefault("UNIKOP_UPDATE_CHECK", "0")  # the maintenance timer's daily check: no GitHub from tests
