"""Versions and release files: the version, the CHANGELOG entry and the installer a release carries."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import release  # noqa: E402
from unikop import __version__  # noqa: E402


class Version(unittest.TestCase):
    def test_version_is_semver(self):
        self.assertRegex(__version__, release.VERSION_RE)
        self.assertEqual(release.version(), __version__)

    def test_changelog_has_this_version(self):
        self.assertTrue(release.changelog_entry(__version__).strip())

    def test_prerelease(self):
        self.assertTrue(release.is_prerelease("0.1.0-beta.1"))
        self.assertFalse(release.is_prerelease("1.0.0"))
        for bad in ("0.1", "v0.1.0", "0.1.0-beta", "0.1.0-dev.1", "01.0.0"):
            self.assertIsNone(release.VERSION_RE.match(bad), bad)

    def test_changelog_entry_stops_at_the_next_version(self):
        text = "# x\n\n## [0.2.0] — d\n\nnew\n\n## [0.1.0] — d\n\nold\n\n[0.2.0]: https://x\n"
        self.assertEqual(release.changelog_entry("0.2.0", text), "new\n")
        self.assertEqual(release.changelog_entry("0.1.0", text), "old\n")
        with self.assertRaises(release.ReleaseError):
            release.changelog_entry("0.3.0", text)


class Installer(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "install.sh")) as f:
            self.src = f.read()

    def test_source_installer_names_no_release(self):
        for name in ("REL_REPO", "REL_VERSION", "REL_SHA256"):
            self.assertEqual(self.src.count('\n%s=""\n' % name), 1, name)

    def test_bake(self):
        out = release.bake_installer(self.src, "o/r", "0.1.0-beta.1", "ab" * 32)
        self.assertIn('\nREL_REPO="o/r"\n', out)
        self.assertIn('\nREL_VERSION="0.1.0-beta.1"\n', out)
        self.assertIn('\nREL_SHA256="%s"\n' % ("ab" * 32), out)
        with self.assertRaises(release.ReleaseError):
            release.bake_installer(out, "o/r", "0.1.0", "x")  # already baked: nothing left to fill

    @unittest.skipUnless(shutil.which("sh"), "no sh")
    def test_installer_parses(self):
        subprocess.run(["sh", "-n", os.path.join(ROOT, "install.sh")], check=True)


@unittest.skipUnless(os.path.isdir(os.path.join(ROOT, ".git")) and shutil.which("git"), "not a git checkout")
class Build(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory() as out:
            r = release.build(out, "o/r", tag="v" + __version__)
            names = sorted(os.listdir(out))
            self.assertEqual(names, sorted(["unikop-%s.tar.gz" % __version__, "install.sh", "SHA256SUMS", "NOTES.md"]))
            with open(os.path.join(out, "SHA256SUMS")) as f:
                sums = f.read()
            self.assertIn("%s  unikop-%s.tar.gz\n" % (r["sha256"], __version__), sums)
            with open(os.path.join(out, "NOTES.md")) as f:
                self.assertIn("releases/download/v%s/install.sh | sh" % __version__, f.read())
            listing = subprocess.run(["tar", "-tzf", r["tarball"]], check=True, stdout=subprocess.PIPE,
                                     universal_newlines=True).stdout.split()
            self.assertIn("unikop/install.sh", listing)
            self.assertIn("unikop/unikop/cli.py", listing)
            self.assertFalse([n for n in listing if n.startswith("unikop/.github")])

    def test_dev_zip(self):
        import zipfile
        with tempfile.TemporaryDirectory() as out:
            path, digest = release.dev_zip(out)
            self.assertRegex(os.path.basename(path), r"^unikop-%s-dev\.[0-9a-f]{7,}\.zip$" % re.escape(__version__))
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            self.assertIn("unikop/install.sh", names)
            self.assertFalse([n for n in names if n.startswith("unikop/.github")])
            with zipfile.ZipFile(path) as z:  # an installed test build knows its commit
                build = json.loads(z.read("unikop/unikop/BUILD.json"))
            self.assertEqual(build["channel"], "dev")
            self.assertRegex(build["commit"], r"^[0-9a-f]{40}$")
            with open(path + ".sha256") as f:
                self.assertTrue(f.read().startswith(digest + "  "))

    def test_wrong_tag(self):
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(release.ReleaseError):
                release.build(out, "o/r", tag="v9.9.9")


if __name__ == "__main__":
    unittest.main()
