"""Updates from the panel: versions, the token, GitHub's answer, archives, the runner and its rollback."""
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile

from unikop import __version__, core, update

SHA = "a" * 64


def tar_gz(files, prefix="unikop/", links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(prefix + name)
            info.size, info.mode = len(data), 0o755 if name.endswith(".sh") else 0o644
            tf.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(prefix + name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return buf.getvalue()


def zipped(files, prefix="unikop/"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(prefix + name, text)
    return buf.getvalue()


def project(version="9.9.9"):
    return {"install.sh": "#!/bin/sh\necho installed\n", "unikop/cli.py": "",
            "unikop/__init__.py": '__version__ = "%s"\n' % version, "bin/unikop": "#!/bin/sh\n"}


def release(v, pre=False, draft=False, assets=True):
    out = {"tag_name": "v" + v, "prerelease": pre, "draft": draft, "html_url": "https://github.com/x/y/releases/v" + v,
           "body": "notes " + v, "published_at": "2026-12-04T10:00:00Z", "assets": []}
    if assets:
        out["assets"] = [{"name": "unikop-%s.tar.gz" % v, "url": "https://api.github.com/a/1", "size": 10},
                         {"name": "SHA256SUMS", "url": "https://api.github.com/a/2"}]
    return out


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(os.path.join(self.tmp.name, "root"))
        core.init(log=lambda *_: None)
        self.saved = (core.fetch_bytes, core.run)
        self.runs = []

        class R:
            returncode, stdout = 0, ""

        def run(*args, check=True, timeout=None):
            self.runs.append(args)
            return R()
        core.run = run

    def tearDown(self):
        core.fetch_bytes, core.run = self.saved
        self.tmp.cleanup()


class Versions(unittest.TestCase):
    def test_order(self):
        order = ["0.1.0-alpha.1", "0.1.0-beta.1", "0.1.0-beta.2", "0.1.0-beta.10", "0.1.0-rc.1", "0.1.0", "0.1.1", "0.2.0", "1.0.0"]
        self.assertEqual(sorted(order, key=update.parse_version), order)
        self.assertTrue(update.is_newer("0.1.0-beta.3", "0.1.0-beta.2"))
        self.assertFalse(update.is_newer("0.1.0-beta.2", "0.1.0-beta.2"))
        self.assertFalse(update.is_newer("junk", "0.1.0"))
        self.assertIsNone(update.parse_version("0.1"))


class Token(Root):
    def test_set_and_remove(self):
        with self.assertRaises(core.UnikopError):
            update.set_token("hunter2")
        info = update.set_token("  github_pat_" + "A1b2" * 10 + "  ")
        self.assertEqual(info, {"set": True, "hint": "…A1b2"})
        self.assertEqual(stat.S_IMODE(os.stat(update.token_path()).st_mode), 0o600)
        self.assertNotIn("github_pat_", json.dumps(update.status()))  # never back to the panel
        self.assertEqual(update.set_token(""), {"set": False, "hint": None})
        self.assertFalse(os.path.exists(update.token_path()))

    def test_header_not_carried_over_redirects(self):
        update.set_token("ghp_" + "x" * 36)
        req = update._request("https://api.github.com/x")
        self.assertNotIn("Authorization", req.headers)  # urllib copies these to the redirected request
        self.assertEqual(req.unredirected_hdrs["Authorization"], "Bearer ghp_" + "x" * 36)


class Check(Root):
    def answer(self, releases):
        core.fetch_bytes = lambda req, limit, timeout, deadline, via_proxy=False: json.dumps(releases).encode()

    def beta(self):
        # pre-releases are offered only to a beta: what these tests install, not the version in the tree
        saved = update.__version__
        update.__version__ = "0.1.0-beta.2"
        self.addCleanup(setattr, update, "__version__", saved)

    def test_newest_of_ours(self):
        self.beta()
        self.answer([release("0.1.0-beta.1", pre=True), release("9.0.0", draft=True), release("8.0.0", assets=False),
                     release("7.0.0-beta.1", pre=True), release("not-a-version")])
        info = update.check(now=100)
        self.assertEqual((info["latest"]["version"], info["newer"], info["error"]), ("7.0.0-beta.1", True, None))
        self.assertEqual(update.cached()["latest"]["notes"], "notes 7.0.0-beta.1")

    def test_stable_install_skips_pre_releases(self):
        self.answer([release("7.0.0-beta.1", pre=True), release("6.0.0")])
        saved = update.__version__
        update.__version__ = "0.1.0"
        try:
            self.assertEqual(update.check()["latest"]["version"], "6.0.0")
        finally:
            update.__version__ = saved

    def test_nothing_newer(self):
        self.answer([release(__version__, pre=True)])
        self.assertFalse(update.check()["newer"])

    def test_errors_explained(self):
        for code, words in ((401, "токен"), (404, "не найден")):
            def boom(*a, code=code, **k):
                raise urllib.error.HTTPError("u", code, "x", {}, None)
            core.fetch_bytes = boom
            self.assertIn(words, update.check()["error"])
        update.set_token("ghp_" + "x" * 36)
        self.assertIn("нет доступа", update.check()["error"])

    def test_timer_checks_once_a_day(self):
        calls = []
        core.fetch_bytes = lambda *a, **k: calls.append(1) or b"[]"
        os.environ["UNIKOP_UPDATE_CHECK"] = "1"
        try:
            update.maint(now=1000)
            update.maint(now=2000)
            self.assertEqual(len(calls), 1)
            update.maint(now=1000 + update.CHECK_EVERY + 1)
            self.assertEqual(len(calls), 2)
        finally:
            os.environ["UNIKOP_UPDATE_CHECK"] = "0"


class Stage(Root):
    def test_tar_and_zip(self):
        info = update.upload(tar_gz(project("9.9.9")), "unikop-9.9.9.tar.gz")
        self.assertEqual((info["version"], info["source"], info["root"]), ("9.9.9", "upload", "unikop"))
        self.assertTrue(os.access(os.path.join(update._p("stage"), "unikop", "install.sh"), os.X_OK))
        info = update.upload(zipped(project("9.9.8")), "dev.zip")
        self.assertEqual(update.staged()["version"], "9.9.8")
        update.discard()
        self.assertIsNone(update.staged())

    def test_refused(self):
        bad = [(b"hello", "не архив"), (tar_gz({"x": ""}), "нет install.sh"),
               (tar_gz({"../evil": "x"}, prefix=""), "недопустимый путь"),
               (zipped({"/etc/x": "x"}, prefix=""), "недопустимый путь"),
               (tar_gz(dict(project(), **{"unikop/__init__.py": ""})), "нет версии"), (b"", "пустой")]
        for data, words in bad:
            with self.assertRaises(core.UnikopError) as cm:
                update.upload(data, "x")
            self.assertIn(words, str(cm.exception))
        self.assertIsNone(update.staged())
        self.assertFalse(os.path.exists(update._p("stage.new")))

    def test_links_left_out(self):
        update.upload(tar_gz(project(), links=[("evil", "/etc/shadow")]), "x.tgz")
        self.assertFalse(os.path.lexists(os.path.join(update._p("stage"), "unikop", "evil")))

    def test_download_checks_the_hash(self):
        saved = update.__version__
        update.__version__ = "0.1.0-beta.2"  # a beta: the 7.0.0-beta.1 below is offered to it
        self.addCleanup(setattr, update, "__version__", saved)
        data = tar_gz(project("7.0.0-beta.1"))
        import hashlib
        good = hashlib.sha256(data).hexdigest()

        def fetch(req, limit, timeout, deadline, via_proxy=False):
            if "releases?" in req.full_url:
                return json.dumps([release("7.0.0-beta.1", pre=True)]).encode()
            if req.full_url.endswith("/2"):
                return ("%s  unikop-7.0.0-beta.1.tar.gz\n%s  install.sh\n" % (self.sum, SHA)).encode()
            self.assertEqual(req.headers.get("Accept"), "application/octet-stream")
            return data
        core.fetch_bytes = fetch
        self.sum = SHA
        with self.assertRaises(core.UnikopError) as cm:
            update.download()
        self.assertIn("SHA-256", str(cm.exception))
        self.assertIsNone(update.staged())
        self.sum = good
        self.assertEqual(update.download()["sha256"], good)


class Channel(Root):
    """The dev channel: the dev branch's newest commit instead of releases; a dev build knows its commit."""
    HEAD = "b" * 40

    def setUp(self):
        super().setUp()
        self.mine = None
        self.orig_build = update.build_info
        update.build_info = lambda app_dir=None: self.mine if app_dir is None else self.orig_build(app_dir)
        self.urls = []

        def fetch(req, limit, timeout, deadline, via_proxy=False):
            u = req.full_url
            self.urls.append(u)
            if "/commits/dev" in u:
                return json.dumps({"sha": self.HEAD, "html_url": "https://github.com/x/y/commit/" + self.HEAD,
                                   "commit": {"message": "Fix things\n\nmore", "committer": {"date": "2026-12-04T12:00:00Z"}}}).encode()
            if "/contents/unikop/__init__.py?ref=" + self.HEAD in u:
                self.assertIn("raw", req.headers.get("Accept"))
                return ('__version__ = "%s"\n' % __version__).encode()
            if "/tarball/" + self.HEAD in u:
                return tar_gz(project(__version__), prefix="x-unikop-bbbbbbb/")
            if "releases?" in u:
                return json.dumps([release(__version__, pre=True)]).encode()
            raise AssertionError(u)
        core.fetch_bytes = fetch

    def tearDown(self):
        update.build_info = self.orig_build
        super().tearDown()

    def test_default_is_releases(self):
        self.assertEqual(update.channel(), "main")
        with self.assertRaises(core.UnikopError):
            update.set_channel("nightly")
        self.assertEqual(update.status()["channel"], "main")

    def test_dev_head_offered_until_installed(self):
        update.set_channel("dev")
        info = update.check(now=5)
        self.assertEqual((info["channel"], info["newer"], info["latest"]["commit"]), ("dev", True, self.HEAD))
        self.assertEqual(info["latest"]["label"], __version__ + " · dev bbbbbbb")
        self.assertEqual(info["latest"]["notes"], "Fix things\n\nmore")
        self.mine = {"channel": "dev", "commit": self.HEAD, "date": None}
        self.assertFalse(update.cached()["newer"])  # that very commit is installed
        self.assertEqual(update.cached()["current"], __version__ + " · dev bbbbbbb")
        self.mine = {"channel": "dev", "commit": "c" * 40, "date": None}
        self.assertTrue(update.cached()["newer"])

    def test_check_belongs_to_its_channel(self):
        update.check()
        self.assertEqual(update.cached()["channel"], "main")
        update.set_channel("dev")
        self.assertIsNone(update.cached())  # the release check says nothing about dev

    def test_dev_download_is_marked(self):
        update.set_channel("dev")
        st = update.download()
        self.assertEqual((st["label"], st["source"]), (__version__ + " · dev bbbbbbb", "github-dev"))
        root = os.path.join(update._p("stage"), st["root"])
        self.assertEqual(self.orig_build(root)["commit"], self.HEAD)
        self.assertEqual(update.staged()["build"]["commit"], self.HEAD)
        update.apply()
        self.assertEqual(update.job()["version"], __version__ + " · dev bbbbbbb")

    def test_back_to_releases_from_a_dev_build(self):
        # a dev build of version X: the X release is offered (same version, release code)
        self.mine = {"channel": "dev", "commit": self.HEAD, "date": None}
        info = update.check()
        self.assertEqual((info["latest"]["version"], info["newer"]), (__version__, True))
        self.mine = None
        self.assertFalse(update.cached()["newer"])  # the release itself is installed

    def test_release_upload_has_no_marker_and_prev_label(self):
        st = update.upload(tar_gz(project("9.9.9")), "x.tgz")
        self.assertEqual((st["build"], st["label"]), (None, "9.9.9"))
        os.makedirs(os.path.join(update.prev_app(), "unikop"))
        with open(os.path.join(update.prev_app(), "unikop", "__init__.py"), "w") as f:
            f.write('__version__ = "0.0.1"\n')
        with open(os.path.join(update.prev_app(), "unikop", "BUILD.json"), "w") as f:
            json.dump({"channel": "dev", "commit": "d" * 40}, f)
        self.assertEqual(update.status()["previous"], "0.0.1 · dev ddddddd")


class Run(Root):
    def test_apply_starts_a_unit(self):
        with self.assertRaises(core.UnikopError):
            update.apply()  # nothing staged
        update.upload(tar_gz(project("9.9.9")), "x.tgz")
        update.apply()
        run = [a for a in self.runs if a[0] == "systemd-run"][0]
        self.assertIn("--unit=unikop-update", run)
        self.assertEqual(run[-1], update._p("run.sh"))
        with open(update._p("run.sh")) as f:
            self.assertIn("sh ./install.sh", f.read())
        self.assertEqual(update.job()["version"], "9.9.9")

    def test_rollback_needs_a_previous_version(self):
        with self.assertRaises(core.UnikopError):
            update.rollback()
        os.makedirs(os.path.join(update.prev_app(), "unikop"))
        with open(os.path.join(update.prev_app(), "unikop", "__init__.py"), "w") as f:
            f.write('__version__ = "0.0.1"\n')
        self.assertEqual(update.status()["previous"], "0.0.1")
        update.rollback()
        self.assertEqual(update.job()["kind"], "rollback")

    def test_job_result(self):
        os.makedirs(update.folder(), exist_ok=True)
        with open(update._p("job.json"), "w") as f:
            json.dump({"kind": "install", "version": "9"}, f)
        with open(update._p("rc"), "w") as f:
            f.write("1\n")
        j = update.job()
        self.assertEqual((j["running"], j["rc"], j["lost"]), (False, 1, False))


@unittest.skipUnless(shutil.which("sh") and shutil.which("stat"), "needs sh")
class Runner(Root):
    """The runner script itself, with an install.sh that puts the new code in place and then fails."""

    def script(self, install):
        app = core.P.app
        for d, v in ((app, "1.0.0"), (app + ".new", "2.0.0")):
            os.makedirs(os.path.join(d, "unikop"), exist_ok=True)
            os.makedirs(os.path.join(d, "bin"), exist_ok=True)
            with open(os.path.join(d, "unikop", "__init__.py"), "w") as f:
                f.write('__version__ = "%s"\n' % v)
            with open(os.path.join(d, "bin", "unikop"), "w") as f:
                f.write("#!/bin/sh\necho unikop \"$@\"\n")
            os.chmod(os.path.join(d, "bin", "unikop"), 0o755)
        fake = os.path.join(self.tmp.name, "fakebin")
        os.makedirs(fake)
        with open(os.path.join(fake, "systemctl"), "w") as f:
            f.write("#!/bin/sh\necho systemctl \"$@\"\n")
        os.chmod(os.path.join(fake, "systemctl"), 0o755)
        os.makedirs(update.folder(), exist_ok=True)
        body = install.replace("APP", app)
        text = update.RUNNER.format(unit="u", app=app, log=update._p("log"), rc=update._p("rc"), api="unikop-api",
                                    mode="install", body=body, what="w", failed="FAILED", restored="RESTORED")
        path = update._p("run.sh")
        with open(path, "w") as f:
            f.write(text)
        p = subprocess.run(["sh", path], env=dict(os.environ, PATH=fake + ":" + os.environ["PATH"]))
        with open(update._p("log")) as f:
            log = f.read()
        return p.returncode, log

    def test_failed_install_goes_back(self):
        rc, log = self.script('rm -rf "APP.prev"; mv "APP" "APP.prev"; mv "APP.new" "APP"; false')
        self.assertEqual(rc, 1)
        self.assertIn("RESTORED", log)
        self.assertEqual(update.version_in(core.P.app), "1.0.0")
        self.assertEqual(update.version_in(update.prev_app()), "2.0.0")
        self.assertIn("systemctl try-restart unikop-api.service", log)
        self.assertEqual(update.job()["rc"], 1)

    def test_failure_before_the_swap_leaves_the_code(self):
        rc, log = self.script("false")
        self.assertEqual(rc, 1)
        self.assertNotIn("RESTORED", log)
        self.assertEqual(update.version_in(core.P.app), "1.0.0")

    def test_success(self):
        rc, log = self.script('rm -rf "APP.prev"; mv "APP" "APP.prev"; mv "APP.new" "APP"')
        self.assertEqual((rc, update.version_in(core.P.app)), (0, "2.0.0"))
        self.assertNotIn("FAILED", log)


if __name__ == "__main__":
    unittest.main()
