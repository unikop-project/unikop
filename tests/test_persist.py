"""Coming back after a UniFi OS firmware update: the unikop-boot package, UniFi's package cache and
`unikop restore`."""
import gzip
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from unikop import cli, core, persist, system


def ar_members(data):
    assert data.startswith(b"!<arch>\n")
    pos, out = 8, {}
    while pos < len(data):
        head = data[pos:pos + 60]
        name, size = head[:16].decode().strip().rstrip("/"), int(head[48:58])
        out[name] = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)
    return out


def tar_files(blob):
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(blob))) as tar:
        return {m.name: (tar.extractfile(m).read().decode() if m.isfile() else None, m.mode, m.uid)
                for m in tar.getmembers()}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = (persist.CACHE_CONF, persist.PERSIST_DIR, persist.OS_RELEASE, core.P.root)
        persist.CACHE_CONF = os.path.join(self.tmp, "ubnt-dpkg-cache")
        persist.PERSIST_DIR = os.path.join(self.tmp, "persistent", "dpkg")
        persist.OS_RELEASE = os.path.join(self.tmp, "os-release")
        core.set_root(os.path.join(self.tmp, "unikop"))

    def tearDown(self):
        persist.CACHE_CONF, persist.PERSIST_DIR, persist.OS_RELEASE, root = self.saved
        core.set_root(root)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def read(self, path):
        with open(path) as f:
            return f.read()


class Package(Base):
    def test_layout_and_reproducible(self):
        deb = persist.build_deb("1.2.3")
        self.assertEqual(deb, persist.build_deb("1.2.3"))
        m = ar_members(deb)
        self.assertEqual(list(m), ["debian-binary", "control.tar.gz", "data.tar.gz"])
        self.assertEqual(m["debian-binary"], b"2.0\n")
        ctrl = tar_files(m["control.tar.gz"])
        self.assertIn("Package: unikop-boot\nVersion: 1.2.3\nArchitecture: all\n", ctrl["./control"][0])
        for script in ("./postinst", "./prerm", "./postrm"):
            self.assertEqual(ctrl[script][1], 0o755)
            self.assertTrue(ctrl[script][0].startswith("#!/bin/sh\n"))
        self.assertIn("systemctl enable unikop-boot.service", ctrl["./postinst"][0])
        self.assertIn("UNIKOP_NO_START", ctrl["./postinst"][0])
        # an upgrade keeps the cache entry; only remove/purge takes it away
        self.assertIn("remove|purge)", ctrl["./postrm"][0])
        self.assertIn(persist.CACHE_CONF, ctrl["./postrm"][0])
        data = tar_files(m["data.tar.gz"])
        unit, mode, uid = data["./lib/systemd/system/unikop-boot.service"]
        self.assertEqual((mode, uid), (0o644, 0))
        self.assertIn("ExecStart=%s restore\n" % core.P.app_bin, unit)
        self.assertIn("RequiresMountsFor=/data\n", unit)
        self.assertIn("ConditionPathExists=%s\n" % core.P.app_bin, unit)
        self.assertIn("WantedBy=multi-user.target", unit)

    @unittest.skipUnless(shutil.which("dpkg-deb"), "no dpkg-deb")
    def test_dpkg_deb_reads_it(self):
        path = os.path.join(self.tmp, persist.deb_name("1.2.3"))
        with open(path, "wb") as f:
            f.write(persist.build_deb("1.2.3"))
        info = subprocess.run(["dpkg-deb", "-f", path, "Package", "Version"], stdout=subprocess.PIPE,
                              universal_newlines=True, check=True).stdout
        self.assertEqual(info, "Package: unikop-boot\nVersion: 1.2.3\n")
        files = subprocess.run(["dpkg-deb", "-c", path], stdout=subprocess.PIPE, universal_newlines=True, check=True).stdout
        self.assertIn("./lib/systemd/system/unikop-boot.service", files)

    @unittest.skipUnless(shutil.which("sh"), "no sh")
    def test_postrm_takes_the_name_out(self):
        for before, after in (('"a unikop-boot b"', '"a b"'), ('"unikop-boot"', '""'), ('"a unikop-boot"', '"a"'),
                              ('"unikop-boot a"', '"a"'), ('"a unikop-booty"', '"a unikop-booty"')):
            self.write(persist.CACHE_CONF, "DPKG_CACHE_UBNT_PKGS=%s\nX=unikop-boot\n" % before)
            self.write(os.path.join(persist.PERSIST_DIR, "bullseye", "status", "unikop-boot"), "enable\n1\n")
            script = os.path.join(self.tmp, "postrm")
            self.write(script, persist.POSTRM.format(unit=persist.UNIT_NAME, pkg=persist.PKG, var=persist.CACHE_VAR,
                                                     conf=persist.CACHE_CONF, persist=persist.PERSIST_DIR))
            env = dict(os.environ, PATH="/usr/bin:/bin", SYSTEMD_OFFLINE="1")
            subprocess.run(["sh", script, "remove"], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.assertEqual(self.read(persist.CACHE_CONF), "DPKG_CACHE_UBNT_PKGS=%s\nX=unikop-boot\n" % after)
            self.assertFalse(os.path.exists(os.path.join(persist.PERSIST_DIR, "bullseye", "status", "unikop-boot")))

    def test_version(self):
        self.assertEqual(persist.deb_version("0.3.2"), "0.3.2")
        self.assertEqual(persist.deb_version("0.4.0-beta.1"), "0.4.0~beta.1")
        self.assertEqual(persist.deb_name("0.3.2"), "unikop-boot_0.3.2_all.deb")


class Cache(Base):
    def test_register_keeps_the_rest(self):
        self.write(persist.CACHE_CONF, '# ubnt\nDPKG_CACHE_UBNT_PKGS="unifi-core unifi"\nOTHER="x"\n')
        self.assertIs(persist.registered(), False)
        self.assertTrue(persist.register())
        self.assertTrue(persist.register())
        self.assertEqual(self.read(persist.CACHE_CONF), '# ubnt\nDPKG_CACHE_UBNT_PKGS="unifi-core unifi unikop-boot"\nOTHER="x"\n')
        self.assertIs(persist.registered(), True)
        persist.unregister()
        self.assertEqual(self.read(persist.CACHE_CONF), '# ubnt\nDPKG_CACHE_UBNT_PKGS="unifi-core unifi"\nOTHER="x"\n')

    def test_unknown_file_left_alone(self):
        self.assertIsNone(persist.registered())
        self.assertFalse(persist.register())
        self.write(persist.CACHE_CONF, "SOMETHING_ELSE=1\n")
        self.assertIsNone(persist.registered())
        self.assertFalse(persist.register())
        self.assertEqual(self.read(persist.CACHE_CONF), "SOMETHING_ELSE=1\n")

    def test_store_by_codename_or_only_one(self):
        self.assertIsNone(persist.store())
        os.makedirs(os.path.join(persist.PERSIST_DIR, "bullseye"))
        self.assertTrue(persist.store().endswith("/bullseye"))
        os.makedirs(os.path.join(persist.PERSIST_DIR, "bookworm"))
        self.assertIsNone(persist.store())  # two and no os-release: unknown
        self.write(persist.OS_RELEASE, 'NAME="Debian GNU/Linux"\nVERSION="12 (bookworm)"\n')
        self.assertTrue(persist.store().endswith("/bookworm"))
        self.write(persist.OS_RELEASE, "VERSION_CODENAME=bullseye\n")
        self.assertTrue(persist.store().endswith("/bullseye"))


class Ensure(Base):
    def setUp(self):
        super().setUp()
        self.installed = None
        self.dpkg = []
        self.write(persist.CACHE_CONF, 'DPKG_CACHE_UBNT_PKGS="unifi"\n')
        os.makedirs(os.path.join(persist.PERSIST_DIR, "bullseye", "packages"))
        self.write(os.path.join(persist.PERSIST_DIR, "bullseye", "packages", "unikop-boot_0.0.1_all.deb"), "old")
        self.patches = [mock.patch.object(persist.shutil, "which", lambda n: "/usr/bin/" + n),
                        mock.patch.object(persist, "installed_version", lambda: self.installed),
                        mock.patch.object(persist.subprocess, "run", self.fake_run),
                        mock.patch.object(persist.core, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=""))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        super().tearDown()

    def fake_run(self, args, **kw):
        self.dpkg.append((args, kw.get("env", {}).get("UNIKOP_NO_START")))
        self.installed = persist.deb_version()
        return SimpleNamespace(returncode=0, stdout="")

    def test_installs_registers_and_keeps(self):
        logs = []
        self.assertTrue(persist.ensure(logs.append))
        version = persist.deb_version()
        deb = os.path.join(core.P.root, "boot", persist.deb_name(version))
        self.assertEqual(self.dpkg, [(["dpkg", "-i", deb], "1")])
        self.assertIn("unikop-boot", self.read(persist.CACHE_CONF))
        pkgs = os.listdir(os.path.join(persist.PERSIST_DIR, "bullseye", "packages"))
        self.assertEqual(pkgs, [persist.deb_name(version)])  # the old one is gone
        self.assertEqual(self.read(os.path.join(persist.PERSIST_DIR, "bullseye", "status", "unikop-boot")), "enable\n%s\n" % version)
        self.assertEqual(len(logs), 1)
        # second time: nothing to install, nothing to say
        self.assertTrue(persist.ensure(logs.append))
        self.assertEqual(len(self.dpkg), 1)
        self.assertEqual(len(logs), 1)
        st = persist.status()
        self.assertEqual((st["state"], st["package"], st["registered"], st["stored"]), ("ok", version, True, True))

    def test_after_firmware_update_cache_reset(self):
        """UniFi put the package back but its own config came back from the firmware: register again."""
        self.installed = persist.deb_version()
        persist.ensure(lambda *_: None)
        self.write(persist.CACHE_CONF, 'DPKG_CACHE_UBNT_PKGS="unifi"\n')
        persist.ensure(lambda *_: None)
        self.assertEqual(self.dpkg, [])
        self.assertIs(persist.registered(), True)

    def test_dpkg_failure_raises(self):
        self.fake_run = lambda args, **kw: SimpleNamespace(returncode=1, stdout="dpkg: error")
        with mock.patch.object(persist.subprocess, "run", self.fake_run):
            with self.assertRaises(core.UnikopError):
                persist.ensure()

    def test_not_a_unifi_router(self):
        os.unlink(persist.CACHE_CONF)
        shutil.rmtree(os.path.join(self.tmp, "persistent"))
        self.assertFalse(persist.ensure())
        self.assertEqual(self.dpkg, [])
        self.assertEqual(persist.status()["state"], "unsupported")

    def test_remove(self):
        persist.ensure(lambda *_: None)
        calls = []
        with mock.patch.object(persist.core, "run", lambda *a, **k: calls.append(a)):
            persist.remove(lambda *_: None)
        self.assertIn(("dpkg", "--purge", "unikop-boot"), calls)
        self.assertIs(persist.registered(), False)
        self.assertEqual(os.listdir(os.path.join(persist.PERSIST_DIR, "bullseye", "packages")), [])
        self.assertFalse(os.path.exists(os.path.join(core.P.root, "boot")))


class Restore(Base):
    def setUp(self):
        super().setUp()
        self.saved_sys = (system.SYSTEMD_DIR, system.ON_BOOT_DIR, system.BIN_LINK, system.run)
        system.SYSTEMD_DIR = os.path.join(self.tmp, "systemd")
        system.ON_BOOT_DIR = os.path.join(self.tmp, "on_boot.d")
        system.BIN_LINK = os.path.join(self.tmp, "bin", "unikop")
        self.calls = []
        system.run = lambda *a, **k: self.calls.append(a) or SimpleNamespace(returncode=0, stdout="")
        os.makedirs(system.SYSTEMD_DIR)
        os.makedirs(system.ON_BOOT_DIR)

    def tearDown(self):
        system.SYSTEMD_DIR, system.ON_BOOT_DIR, system.BIN_LINK, system.run = self.saved_sys
        super().tearDown()

    def test_units_in_place(self):
        self.assertFalse(system.units_in_place())
        with mock.patch.object(system, "ensure_persist", lambda log=print: None):
            system.install_units()
        hook = self.read(os.path.join(system.ON_BOOT_DIR, "20-unikop.sh"))
        self.assertIn("%s restore" % core.P.app_bin, hook)
        self.assertTrue(system.units_in_place())
        self.write(os.path.join(system.SYSTEMD_DIR, core.SERVICE + "-api.service"), "old\n")
        self.assertFalse(system.units_in_place())

    def test_restore_boots_only_when_units_are_gone(self):
        booted, ensured = [], []
        with mock.patch.object(cli, "cmd_boot", lambda args: booted.append(1)), \
                mock.patch.object(system, "ensure_persist", lambda log=print: ensured.append(1)):
            with mock.patch.object(system, "units_in_place", lambda: True):
                cli.cmd_restore(None)
            self.assertEqual((booted, ensured), ([], [1]))
            with mock.patch.object(system, "units_in_place", lambda: False):
                cli.cmd_restore(None)
            self.assertEqual(booted, [1])

    def test_install_survives_a_broken_package_step(self):
        logs = []
        with mock.patch.object(persist, "ensure", mock.Mock(side_effect=core.UnikopError("dpkg: locked"))):
            system.install_units(logs.append)
        self.assertTrue(any("dpkg: locked" in line and "unikop boot" in line for line in logs))
        self.assertIn(("systemctl", "enable", core.SERVICE + ".service"), self.calls)


if __name__ == "__main__":
    unittest.main()
