"""0.7.1: installing, updating and coming back after a reboot: what must not take the VPN down, undo the
owner's choice or lose the version that works."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock

from tests import test_tunnels, test_uipatch, test_update
from unikop import cli, core, i18n, mirror, sidecar, system, uipatch, update

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XHTTP = test_tunnels.GeneratorTunnels.X


def tool(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(REPO, "tools", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Patched(unittest.TestCase):
    """A root of its own; patches are undone before the root goes back."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root_before = core.P.root
        core.set_root(os.path.join(self.tmp.name, "unikop"))
        os.makedirs(core.P.run)
        os.makedirs(core.P.bin)
        self.patches = []

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        core.set_root(self.root_before)
        self.tmp.cleanup()

    def patch(self, *args):
        p = mock.patch.object(*args)
        p.start()
        self.patches.append(p)

    def write(self, path, text="1\n", mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()


class DiagTools(Patched):
    """tools/diag-*.py used the namespace of the running core and deleted it at the end."""

    def setUp(self):
        super().setUp()
        self.lang = i18n.language()
        self.fake, self.units, self.installed = test_tunnels.FakeIptables(), {}, []
        real_write = core.write_atomic

        def run(*args, **kw):
            if args[:2] == ("systemctl", "is-active"):
                return SimpleNamespace(returncode=0, stdout=self.units.get(args[2], "inactive") + "\n")
            return self.fake(*args, **kw)

        def install(name, **kw):
            self.installed.append(name)
            if name == "sing-box":
                raise core.UnikopError("far enough")
            return name
        self.patch(sidecar, "run", run)
        self.patch(core, "run", run)
        self.patch(sidecar, "set_route_localnet", lambda on: self.fake.cmds.append(("localnet", on)))
        self.patch(sidecar, "private_mounts", lambda: False)
        self.patch(core, "write_atomic", lambda path, text, mode=0o600: None if path.startswith("/etc/") else real_write(path, text, mode))
        self.patch(core, "install_core", install)
        self.patch(subprocess, "Popen", mock.Mock(side_effect=FileNotFoundError("ip")))

    def tearDown(self):
        super().tearDown()
        i18n.set_language(self.lang)

    def live(self):
        """The default install at work: sing-box-extended in the namespace."""
        core.select_core_link("extended")
        sidecar.ns_up()
        self.units["unikop"] = "active"
        self.fake.cmds.clear()

    def state(self):
        return json.dumps([self.fake.ns, sorted(self.fake.links), sorted(self.fake.ns_links),
                           sorted((t, c, r) for (t, c), r in self.fake.chains.items())])

    def main(self, name, *argv):
        mod, out = tool(name), io.StringIO()
        self.patch(sys, "argv", [name, *argv])
        end = None
        with contextlib.redirect_stdout(out):
            try:
                mod.main()
            except (SystemExit, core.UnikopError, OSError) as exc:
                end = exc
        return end, out.getvalue()

    def refused(self, name, *argv):
        self.live()
        before = self.state()
        end, _ = self.main(name, *argv)
        self.assertEqual(self.state(), before)
        self.assertNotIn(("localnet", False), self.fake.cmds)
        self.assertIsInstance(end, SystemExit)
        self.assertIn("unikop awg-netns down", str(end))
        self.assertEqual(self.installed, [])

    def test_awg_check_leaves_a_running_core_alone(self):
        self.refused("diag-awg-netns")

    def test_xhttp_check_leaves_a_running_core_alone(self):
        self.refused("diag-sub", "--url", XHTTP)

    def test_ordinary_links_are_still_checked(self):
        self.live()
        before = self.state()
        mod = tool("diag-sub")
        self.patch(mod, "read_links", lambda args: ([XHTTP, "trojan://pw@nl.example:443#NL"], False))
        self.patch(sys, "argv", ["diag-sub"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaisesRegex(core.UnikopError, "far enough"):
            mod.main()
        self.assertEqual(self.installed, ["sing-box"])
        self.assertIn("Узлы xhttp не проверяю", out.getvalue())
        self.assertEqual(self.state(), before)

    def test_what_counts_as_busy(self):
        core.select_core_link("sing-box")
        self.units["unikop"] = "active"  # sing-box 1.13 runs outside the namespace
        self.assertIsNone(sidecar.busy_note())
        self.units[sidecar.SERVICE] = "activating"
        self.assertIsNotNone(sidecar.busy_note())
        self.units.clear()
        self.fake.links.add(sidecar.VETH_ROOT)
        self.assertIsNotNone(sidecar.busy_note())

    def test_without_a_running_core_the_check_goes_on(self):
        core.select_core_link("extended")
        end, _ = self.main("diag-awg-netns")
        self.assertEqual(self.installed, ["forkop"])
        self.assertIsInstance(end, OSError)  # no process to start here
        self.assertFalse(self.fake.ns)


class CoreUpdate(Patched):
    """An update replaced the core by one that refuses the running config: seen only at the next reboot."""

    def setUp(self):
        super().setUp()
        core.select_core_link("extended")
        want = core.CORES["extended"]["version"]
        script = ("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'sing-box version %s'; exit 0; fi\n"
                  "echo \"$@\" > %s/checked\n"
                  "if grep -q stream \"$3\"; then printf '\\033[31mFATAL\\033[0m[0000] initialize outbound[1]: unsupported mode: stream\\n'; exit 1; fi\n"
                  % (want, self.tmp.name))
        self.new = want
        blob = test_tunnels._tgz({"pkg/sing-box": script.encode()})
        self.patch(core, "CORES", dict(core.CORES, extended=dict(core.CORES["extended"], sha256=hashlib.sha256(blob).hexdigest())))
        self.patch(mirror, "fetch_pinned", lambda *a, **kw: blob)
        self.said = []

    def old(self):
        self.write(core.core_path("extended"), "#!/bin/sh\necho 'sing-box version 1.14.0-extended-2.7.4'\n", 0o755)

    def config(self, mode):
        self.write(core.P.run_config, json.dumps({"outbounds": [{"tag": "direct"}, {"tag": "Видео/NL", "mode": mode}]}))

    def ensure(self):
        core.ensure_core(log=self.said.append)
        return core.installed_version("extended")

    def test_a_core_that_refuses_the_running_config_is_not_installed(self):
        self.old()
        self.config("stream")
        self.assertEqual(self.ensure(), "1.14.0-extended-2.7.4")
        said = "\n".join(self.said)
        for part in ("«Видео/NL»", "unsupported mode: stream", "unikop core ensure"):
            self.assertIn(part, said)
        self.assertNotIn("\x1b", said)
        self.assertEqual(os.listdir(core.P.bin).count("sing-box-extended.new"), 0)
        self.config("auto")  # the server is put right: the same command installs it
        self.assertEqual(self.ensure(), self.new)
        self.assertIn(core.P.run_config, self.read(os.path.join(self.tmp.name, "checked")))

    def test_without_a_working_core_the_new_one_always_goes_in(self):
        self.config("stream")
        self.assertEqual(self.ensure(), self.new)

    def test_without_a_running_config_there_is_nothing_to_check(self):
        self.old()
        self.assertEqual(self.ensure(), self.new)


class Card(unittest.TestCase):
    """The «Unikop» card went away for good after one hiccup of UniFi's."""
    setUp = test_uipatch.Enable.setUp
    write_chunks = test_uipatch.Enable.write_chunks
    conf = test_uipatch.Enable.conf

    def tearDown(self):
        test_uipatch.Enable.tearDown(self)

    def test_network_folder_missing_for_a_while(self):
        uipatch.enable(self.js)
        os.rename(self.js, self.js + ".away")
        self.assertIsNone(uipatch.maint(self.js))
        self.assertTrue(os.path.exists(uipatch.NGINX_UI_CONF))
        os.rename(self.js + ".away", self.js)
        self.assertIsNone(uipatch.maint(self.js))
        self.assertEqual({k: uipatch.status(self.js)[k] for k in ("enabled", "active", "current")},
                         {"enabled": True, "active": True, "current": True})

    def test_a_lost_conf_comes_back(self):
        uipatch.enable(self.js)
        os.unlink(uipatch.NGINX_UI_CONF)
        self.assertIsNotNone(uipatch.maint(self.js))
        self.assertTrue(os.path.exists(uipatch.NGINX_UI_CONF))

    def test_nginx_refusing_once_is_tried_again(self):
        uipatch.enable(self.js)
        self.write_chunks("1111111111111111aaaa", "2222222222222222bbbb")
        self.nginx_ok = False
        for _ in range(2):
            with self.assertRaises(core.UnikopError):
                uipatch.maint(self.js)
            self.assertFalse(os.path.exists(uipatch._failure_path()))
            self.assertIn("через минуту", uipatch.refresh_html(self.js))
        self.nginx_ok = True
        self.assertIn("обновлено", uipatch.maint(self.js))
        self.assertIn("settings.1111111111111111aaaa.js", self.conf())
        self.assertIsNone(uipatch.maint(self.js))

    def test_a_card_turned_off_is_noted(self):
        uipatch.enable(self.js)
        off = os.path.join(core.P.root, "ui.disabled")
        self.assertFalse(os.path.exists(off))
        uipatch.disable()
        self.assertTrue(os.path.exists(off))
        self.assertFalse(os.path.exists(uipatch.manifest_path()))
        self.nginx_ok = False
        with self.assertRaises(core.UnikopError):  # wanted again, even if it does not work yet
            uipatch.enable(self.js)
        self.assertFalse(os.path.exists(off))
        self.assertFalse(os.path.exists(uipatch.manifest_path()))


class PanelOff(Patched):
    def test_a_panel_turned_off_is_noted(self):
        self.patch(system, "NGINX_CONF", os.path.join(self.tmp.name, "http", "shared-runnable-unikop.conf"))
        self.patch(system, "nginx_block", lambda: "x")
        self.patch(system, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout=""))
        os.makedirs(os.path.dirname(system.NGINX_CONF))
        off = os.path.join(core.P.root, "web.disabled")
        system.nginx_enable()
        self.assertFalse(os.path.exists(off))
        system.nginx_disable()
        self.assertTrue(os.path.exists(off))
        system.nginx_enable()
        self.assertFalse(os.path.exists(off))


STUB = r"""#!/bin/sh
# unikop as install.sh sees it: says which copy was called, notes what the real one notes
copy="$(basename "$(dirname "$(dirname "$0")")")"
root="$(dirname "$(dirname "$(dirname "$0")")")"
echo "$copy $*" >> "$root/calls"
case "$*" in
    "core ensure") exit "${CORE_RC:-0}" ;;
    init) echo '{}' > "$root/config.json" ;;
    "web enable") [ "${WEB_RC:-0}" = 0 ] || exit 1; rm -f "$root/web.disabled"; echo 1 > "$root/web.enabled" ;;
    "web disable" | "ui disable") rm -f "$root/$1.enabled"; echo 1 > "$root/$1.disabled" ;;
    "ui enable") rm -f "$root/ui.disabled"; [ "${UI_RC:-0}" = 0 ] || exit 1; echo 1 > "$root/ui.enabled" ;;
esac
"""
SHELLS = sorted({os.path.realpath(shutil.which(s)) for s in ("sh", "dash") if shutil.which(s)})


@unittest.skipUnless(SHELLS, "no sh")
class Install(unittest.TestCase):
    """The real install.sh in a folder of its own: only its root and the look at the machine are replaced."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def fresh(self):
        self.dir = tempfile.mkdtemp(dir=self.tmp.name)
        self.root = os.path.join(self.dir, "data", "unikop")
        fake = os.path.join(self.dir, "fakebin")
        os.makedirs(fake)
        os.makedirs(os.path.dirname(self.root))
        for name, body in (("id", "echo 0"), ("uname", "echo aarch64"), ("systemctl", ":"), ("iptables", ":"), ("curl", "exit 7")):
            path = os.path.join(fake, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(path, 0o755)

    def install(self, version, shell, **env):
        src = os.path.join(self.dir, "src-" + version)
        if not os.path.isdir(src):
            for name, text in (("unikop/__init__.py", '__version__ = "%s"\n' % version), ("unikop/cli.py", ""), ("bin/unikop", STUB)):
                os.makedirs(os.path.dirname(os.path.join(src, name)), exist_ok=True)
                with open(os.path.join(src, name), "w") as f:
                    f.write(text)
            with open(os.path.join(REPO, "install.sh"), encoding="utf-8") as f:
                text = f.read()
            for was, now in (('ROOT="/data/unikop"', 'ROOT="%s"' % self.root), ("[ -d /data ]", "[ -d '%s' ]" % os.path.dirname(self.root))):
                self.assertEqual(text.count(was), 1)
                text = text.replace(was, now)
            with open(os.path.join(src, "install.sh"), "w", encoding="utf-8") as f:
                f.write(text)
        calls = os.path.join(self.root, "calls")
        if os.path.exists(calls):
            os.unlink(calls)
        e = {k: v for k, v in os.environ.items() if not k.startswith("UNIKOP_")}
        e.update(env, PATH=os.path.join(self.dir, "fakebin") + ":" + os.environ["PATH"])
        p = subprocess.run([shell, os.path.join(src, "install.sh")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, env=e)
        self.out = p.stdout
        with open(calls) as f:
            self.calls = f.read().splitlines()
        return p.returncode

    def versions(self):
        return update.version_in(os.path.join(self.root, "app")), update.version_in(os.path.join(self.root, "app.prev"))

    def off(self, *names, manifest=False):
        for name in names:
            os.unlink(os.path.join(self.root, name + ".enabled"))
        if manifest:
            os.makedirs(self.root + "-ui", exist_ok=True)
            open(os.path.join(self.root + "-ui", "manifest.json"), "w").close()

    def each(self):
        for shell in SHELLS:
            self.fresh()
            yield shell

    def test_a_core_that_does_not_download_leaves_the_old_version(self):
        for sh in self.each():
            self.assertEqual(self.install("1.0.0", sh), 0, self.out)
            self.assertEqual(self.versions(), ("1.0.0", None))
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            for _ in range(2):
                self.assertEqual(self.install("3.0.0", sh, CORE_RC="1"), 1)
                self.assertEqual(self.versions(), ("2.0.0", "1.0.0"))
                self.assertEqual(self.calls, ["app.new core ensure"])
            self.assertEqual(self.install("3.0.0", sh), 0, self.out)
            self.assertEqual(self.versions(), ("3.0.0", "2.0.0"))
            self.assertIn("app install-units", self.calls)

    def test_the_same_version_again_keeps_the_previous_one(self):
        for sh in self.each():
            self.install("1.0.0", sh)
            self.install("2.0.0", sh)
            os.makedirs(os.path.join(self.root, "app", "unikop", "__pycache__"))
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertEqual(self.versions(), ("2.0.0", "1.0.0"))
            self.assertFalse(os.path.exists(os.path.join(self.root, "app.new")))
            with open(os.path.join(self.root, "app", "unikop", "cli.py"), "w") as f:
                f.write("damaged")
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            with open(os.path.join(self.root, "app", "unikop", "cli.py")) as f:
                self.assertEqual(f.read(), "")

    def test_a_card_turned_off_stays_off(self):
        for sh in self.each():
            self.install("1.0.0", sh)
            self.assertIn("app ui enable", self.calls)
            self.install("2.0.0", sh)
            self.assertIn("app ui enable", self.calls)  # on: patched anew by the new code
            self.off("ui")
            open(os.path.join(self.root, "ui.disabled"), "w").close()
            self.assertEqual(self.install("3.0.0", sh), 0, self.out)
            self.assertIn("app web enable", self.calls)
            self.assertNotIn("app ui enable", self.calls)
            self.assertIn("unikop ui enable", self.out)
            self.assertEqual(self.install("4.0.0", sh, UNIKOP_UI="1"), 0, self.out)
            self.assertIn("app ui enable", self.calls)

    def test_a_card_turned_off_before_071(self):
        """No ui.disabled yet: the manifest of the patched copies says that the card had been there."""
        for sh in self.each():
            self.install("0.7.0", sh)
            self.off("ui", manifest=True)
            for version in ("1.0.0", "2.0.0"):  # noted by the first: the second does not look at the manifest
                self.assertEqual(self.install(version, sh), 0, self.out)
                self.assertIn("app web enable", self.calls)
                self.assertNotIn("app ui enable", self.calls)
                self.assertIn("не встроена", self.out)  # 0.7.0 leaves the same files where nginx refused the card
                self.assertNotIn("выключена", self.out)

    def test_from_071_on_only_what_was_turned_off_stays_off(self):
        """The manifest is there, but the owner's last word was «on»: nginx refused once, unifi-core was not up yet."""
        for sh in self.each():
            for name in ("ui", "web"):
                self.fresh()
                self.install("0.7.1", sh)
                self.off(name, manifest=True)
                self.assertEqual(self.install("0.7.2", sh), 0, self.out)
                self.assertIn("app %s enable" % name, self.calls)

    def test_0_turns_off_what_was_on(self):
        for sh in self.each():
            self.install("1.0.0", sh)
            self.assertEqual(self.install("2.0.0", sh, UNIKOP_UI="0"), 0, self.out)
            self.assertIn("app ui disable", self.calls)
            self.assertIn("не встроена", self.out)
            self.assertTrue(os.path.exists(os.path.join(self.root, "web.enabled")))
            self.assertEqual(self.install("3.0.0", sh, UNIKOP_WEB="0"), 0, self.out)
            self.assertIn("app web disable", self.calls)
            self.assertIn("Панель выключена", self.out)
            self.assertEqual(self.install("4.0.0", sh), 0, self.out)
            self.assertFalse([c for c in self.calls if c.endswith("able")], self.calls)

    def test_no_card_is_remembered_without_the_panel_too(self):
        """UNIKOP_UI=0 next to UNIKOP_WEB=0, or where the panel did not come up: the card came with the panel later."""
        for sh in self.each():
            for before in (None, "1.0.0"):
                for env in ({"UNIKOP_WEB": "0"}, {"WEB_RC": "1"}):
                    self.fresh()
                    if before:
                        self.install(before, sh)
                    self.assertEqual(self.install("2.0.0", sh, UNIKOP_UI="0", **env), 0, self.out)
                    self.assertEqual(self.install("3.0.0", sh, UNIKOP_WEB="1"), 0, self.out)
                    self.assertIn("app web enable", self.calls)
                    self.assertNotIn("app ui enable", self.calls)
                    self.assertFalse(os.path.exists(os.path.join(self.root, "ui.enabled")))

    def test_a_card_that_never_worked_is_tried_again(self):
        for sh in self.each():
            self.assertEqual(self.install("1.0.0", sh, UI_RC="1"), 0, self.out)
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertIn("app ui enable", self.calls)

    def test_copies_left_by_an_uninstall_do_not_count(self):
        for sh in self.each():
            self.off(manifest=True)
            self.assertEqual(self.install("1.0.0", sh), 0, self.out)
            self.assertIn("app ui enable", self.calls)

    def test_a_panel_turned_off_stays_off(self):
        for sh in self.each():
            self.install("0.7.0", sh)
            self.off("web", manifest=True)  # `web disable` before 0.7.1: the card's files are still there
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertNotIn("app web enable", self.calls)
            self.assertIn("unikop web enable", self.out)
            self.assertEqual(self.install("3.0.0", sh, UNIKOP_WEB="1", UNIKOP_UI="1"), 0, self.out)
            self.assertIn("app web enable", self.calls)
            self.assertIn("app ui enable", self.calls)

    def test_an_install_without_the_panel_is_remembered(self):
        for sh in self.each():
            self.assertEqual(self.install("1.0.0", sh, UNIKOP_WEB="0"), 0, self.out)
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertFalse([c for c in self.calls if c.startswith("app web")])

    def test_a_panel_that_did_not_come_up_is_tried_again(self):
        for sh in self.each():
            self.assertEqual(self.install("1.0.0", sh, WEB_RC="1"), 0, self.out)
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertIn("app web enable", self.calls)


class Boot(Patched):
    """After a firmware update the core waited for every list and subscription to download."""

    def setUp(self):
        super().setUp()
        self.did = []

        def run(*args, **kw):
            self.did.append(" ".join(args))
            return SimpleNamespace(returncode=0, stdout="")
        self.patch(core, "run", run)
        self.patch(core, "guard", lambda: None)
        self.patch(core, "apply", lambda **kw: self.did.append("apply") or {"warnings": []})
        self.patch(system, "install_units", lambda: self.did.append("units"))
        self.patch(sidecar, "install_unit", lambda: self.did.append("sidecar unit"))

    def boot(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.cmd_boot(None)
        return self.did[:self.did.index("apply")] if "apply" in self.did else None

    def test_the_config_on_disk_runs_before_the_downloads(self):
        core.select_core_link("extended")
        self.write(core.P.run_config, "{}")
        self.write(sidecar.config_path(), "{}")  # left from sing-box 1.13: nothing for this core
        self.assertEqual(self.boot(), ["units", "systemctl restart unikop.service"])

    def test_with_the_process_for_amneziawg(self):
        core.select_core_link("sing-box")
        self.write(core.P.run_config, "{}")
        self.write(sidecar.config_path(), "{}")
        self.assertEqual(self.boot(), ["units", "systemctl restart unikop.service", "sidecar unit",
                                       "systemctl enable --now unikop-awg"])

    def test_nothing_applied_yet(self):
        core.select_core_link("extended")
        self.assertIsNone(self.boot())
        self.assertNotIn("systemctl restart unikop.service", self.did)

    def test_a_failed_rebuild_still_ends_with_the_old_config(self):
        core.select_core_link("extended")
        self.write(core.P.run_config, "{}")
        self.patch(core, "apply", mock.Mock(side_effect=ValueError("x")))
        self.boot()
        self.assertEqual(self.did.count("systemctl restart unikop.service"), 2)


class DamagedArchive(Patched):
    """A damaged .tar.gz was offered for installing: tarfile does not reach gzip's checksum."""

    def refused(self, data):
        with self.assertRaises(core.UnikopError) as cm:
            update.upload(data, "x")
        self.assertIn("архив повреждён", str(cm.exception))
        self.assertIsNone(update.staged())

    def test_tar_gz(self):
        good = test_update.tar_gz(dict(test_update.project(), **{"unikop/x.py": "a = 1\n"}))
        tar = gzip.decompress(good)
        self.assertEqual(update.upload(good, "x")["version"], "9.9.9")
        update.discard()
        # other bytes in a file, the checksum of the right ones: what damage in a stored block looks like
        bad = gzip.compress(tar.replace(b"a = 1\n", b"a = 2\n"))
        self.refused(bad[:-8] + good[-8:])
        self.refused(good[:-6])  # cut off inside the checksum
        self.refused(good[:20] + bytes([good[20] ^ 0xFF, good[21] ^ 0xFF]) + good[22:])

    def test_the_rest_after_the_tar_is_limited(self):
        tar = gzip.decompress(test_update.tar_gz(test_update.project()))
        self.patch(update, "MAX_UNPACKED", 1 << 20)
        with self.assertRaisesRegex(core.UnikopError, "слишком большим"):
            update.upload(gzip.compress(tar + bytes(3 << 20)), "x")

    def test_zip(self):
        self.patch(update.shutil, "copyfileobj", mock.Mock(side_effect=zlib.error("invalid block type")))
        self.refused(test_update.zipped(test_update.project()))


if __name__ == "__main__":
    unittest.main()
