import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, system, uipatch  # noqa: E402

# Minimal fragments with the structure of UniFi Network 11.1 chunks (names are arbitrary on purpose).
SETTINGS = ('"use strict";(self.w=self.w||[]).push([[1],{1(e,t,s){var i=s(1),Rx=s(2);'
            'const Eq=(0,Rx.lazy)(()=>s.e(2).then(()=>s(3))),Dq=(0,Rx.lazy)(()=>s.e(4).then(()=>s(5)));'
            'const routes=[{id:"[site]/settings/vpn",routerPath:":site/settings/vpn",bracketPath:"[site]/settings/vpn",'
            'page:Dq,layouts:[Lq,Lx],ancestorConfigs:[Ag]},{id:"[site]/settings/vpn/client",routerPath:":site/settings/vpn/client",'
            'bracketPath:"[site]/settings/vpn/client",page:Eq,layouts:[Lq,Lx],ancestorConfigs:[Ag]}];}}]);')
LAYOUT = ('"use strict";(self.w=self.w||[]).push([[2],{1(e,t,n){var J=n(1);'
          'const K=["server","client","siteToSite"],P={server:"[site]/settings/vpn/server",client:"[site]/settings/vpn/client",'
          'siteToSite:"[site]/settings/vpn/site-to-site"};const H=({children:e})=>(0,J.jsxs)(S.A,{children:[(0,J.jsxs)(Y.A,'
          '{children:[(0,J.jsx)(Cc.A,{title:(0,J.jsx)(Tr.sA,{id:"COMMON_VPN_SERVER"}),to:P.server}),(0,J.jsx)(Cc.A,{title:'
          '(0,J.jsx)(Tr.sA,{id:"COMMON_VPN_CLIENT"}),to:P.client}),(0,J.jsx)(Cc.A,{title:(0,J.jsx)(Tr.sA,'
          '{id:"COMMON_SITE_TO_SITE_VPN"}),to:P.siteToSite,children:null})]}),(0,J.jsx)(Gz,{height:"100%",width:"100%",'
          'flex:1,overflowY:"auto",children:e})]});}}]);')

PROBE = "/home/claude/probe2/bundles"  # real UDM-SE chunks, if present on this machine (never committed)


@contextlib.contextmanager
def embedded():
    """The card is in place, as uipatch.status() sees it on a router."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "manifest.json")
        with open(path, "w") as f:
            json.dump({"settings": {"name": "settings.0123.js"}, "layout": {"name": "settings-vpn-layout.4567.js"}}, f)
        with mock.patch.object(uipatch, "status", lambda js_dir=None: {"enabled": True, "active": True, "current": True, "error": None}), \
                mock.patch.object(uipatch, "manifest_path", lambda: path):
            yield


def node():
    return shutil.which("node")


class Patches(unittest.TestCase):
    def test_settings_route(self):
        out = uipatch.patch_settings(SETTINGS)
        self.assertIn('{id:"[site]/settings/vpn/sections"', out)
        self.assertIn("(0,Rx.lazy)(()=>Promise.resolve({default:function(){return Rx.createElement(\"iframe\"", out)
        self.assertIn("layouts:[Lq,Lx],ancestorConfigs:[Ag]}]", out)
        self.assertIn('src:"/proxy/network/unikop/?embed=1"', out)
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.patch_settings(out)

    def test_layout_card(self):
        out = uipatch.patch_layout(LAYOUT)
        self.assertIn('K=["server","client","siteToSite","sections"]', out)
        self.assertIn('sections:"[site]/settings/vpn/sections"}', out)
        self.assertIn('(0,J.jsx)(Cc.A,{title:"Unikop",description:"VLESS, VMess', out)
        self.assertIn("to:P.sections})]}),(0,J.jsx)(Gz,", out)

    def test_changed_structure_refused(self):
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.patch_settings(SETTINGS.replace("vpn/client", "vpn/clients"))
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.patch_layout(LAYOUT.replace('"siteToSite"]', '"s2s"]'))
        twice = LAYOUT.replace('to:P.siteToSite,children:null', 'to:P.siteToSite,children:null}),(0,J.jsx)(Cc.A,'
                               '{title:(0,J.jsx)(Tr.sA,{id:"COMMON_VPN_CLIENT"}),to:P.client')
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.patch_layout(twice)

    @unittest.skipUnless(node(), "node is not installed")
    def test_fragments_still_parse(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("s.js", uipatch.patch_settings(SETTINGS)), ("l.js", uipatch.patch_layout(LAYOUT))):
                p = os.path.join(d, name)
                with open(p, "w") as f:
                    f.write(text)
                r = subprocess.run([node(), "--check", p], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(r.returncode, 0, r.stdout)

    @unittest.skipUnless(os.path.isdir(PROBE), "no real UniFi chunks on this machine")
    def test_real_udm_se_chunks(self):
        chunks = uipatch.find_chunks(PROBE)
        for key, path in chunks.items():
            with open(path, encoding="utf-8") as f:
                uipatch.PATCHERS[key](f.read())


class Enable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        os.chmod(t, 0o755)  # like /data on the gateway; TemporaryDirectory makes it 0700
        self.js = os.path.join(t, "js")
        os.makedirs(self.js)
        self.write_chunks("0123456789abcdef0123", "fedcba9876543210fedc")
        inc = os.path.join(t, "inc")
        os.makedirs(inc)
        for n in ("security.conf", "auth.conf"):
            open(os.path.join(inc, n), "w").close()
        core.set_root(os.path.join(t, "root"))
        os.makedirs(core.P.root)
        self.saved = (uipatch.NGINX_UI_CONF, uipatch.run, system.NGINX_INCLUDES, uipatch._node)
        uipatch.NGINX_UI_CONF = os.path.join(t, "shared-runnable-unikop-ui.conf")
        system.NGINX_INCLUDES = inc
        uipatch._node = lambda: None
        self.calls = []
        self.nginx_ok = True

        class R:
            def __init__(s, rc):
                s.returncode, s.stdout = rc, ""

        def fake_run(*args, check=True):
            self.calls.append(args)
            return R(0 if (args[:2] != ("nginx", "-t") or self.nginx_ok) else 1)
        uipatch.run = fake_run

    def tearDown(self):
        uipatch.NGINX_UI_CONF, uipatch.run, system.NGINX_INCLUDES, uipatch._node = self.saved
        self.tmp.cleanup()

    def write_chunks(self, h1, h2):
        for f in os.listdir(self.js):
            os.unlink(os.path.join(self.js, f))
        with open(os.path.join(self.js, "settings.%s.js" % h1), "w") as f:
            f.write(SETTINGS)
        with open(os.path.join(self.js, "settings-vpn-layout.%s.js" % h2), "w") as f:
            f.write(LAYOUT)
        with open(os.path.join(self.js, "settings-vpn-client.aaaaaaaaaaaaaaaaaaaa.js"), "w") as f:
            f.write("x")

    def conf(self):
        with open(uipatch.NGINX_UI_CONF) as f:
            return f.read()

    def test_enable_serves_copies_vendor_untouched(self):
        uipatch.enable(self.js)
        c = self.conf()
        self.assertIn("location = /app-assets/network/react/js/settings.0123456789abcdef0123.js {", c)
        self.assertIn("alias %s;" % os.path.join(core.P.root + "-ui", "settings-vpn-layout.fedcba9876543210fedc.js"), c)
        ui = core.P.root + "-ui"
        self.assertEqual(oct(os.stat(ui).st_mode & 0o777), "0o755")
        self.assertTrue(uipatch._readable_by_others(os.path.join(ui, "settings.0123456789abcdef0123.js")))
        self.assertIn("auth.conf;", c)
        self.assertIn('Cache-Control "no-store"', c)
        with open(os.path.join(self.js, "settings.0123456789abcdef0123.js")) as f:
            self.assertEqual(f.read(), SETTINGS)
        self.assertTrue(uipatch.status(self.js)["current"])
        self.assertIn(("nginx", "-s", "reload"), self.calls)

    def test_private_root_does_not_matter_but_unreadable_copy_is_refused(self):
        os.chmod(core.P.root, 0o700)  # as the installer leaves it
        uipatch.enable(self.js)       # copies live outside it, so this works
        saved = uipatch._readable_by_others
        uipatch._readable_by_others = lambda path: False
        try:
            with self.assertRaises(uipatch.UiPatchError):
                uipatch.build(self.js)
        finally:
            uipatch._readable_by_others = saved

    def test_failed_nginx_rolls_back(self):
        self.nginx_ok = False
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.enable(self.js)
        self.assertFalse(os.path.exists(uipatch.NGINX_UI_CONF))

    def test_network_update_repatches(self):
        uipatch.enable(self.js)
        self.write_chunks("1111111111111111aaaa", "2222222222222222bbbb")
        self.assertFalse(uipatch.status(self.js)["current"])
        self.assertIn("обновлено", uipatch.maint(self.js))
        self.assertIn("settings.1111111111111111aaaa.js", self.conf())
        self.assertIsNone(uipatch.maint(self.js))

    def test_network_update_with_new_structure_steps_aside(self):
        uipatch.enable(self.js)
        for f in os.listdir(self.js):
            os.unlink(os.path.join(self.js, f))
        with open(os.path.join(self.js, "settings.3333333333333333cccc.js"), "w") as f:
            f.write(SETTINGS.replace("vpn/client", "vpn/clients"))
        with open(os.path.join(self.js, "settings-vpn-layout.4444444444444444dddd.js"), "w") as f:
            f.write(LAYOUT)
        note = uipatch.maint(self.js)
        self.assertIn("выключено", note)
        self.assertFalse(os.path.exists(uipatch.NGINX_UI_CONF))

    def test_refresh_page_says_what_is_wrong(self):
        """0.5.10: /refresh opened the card's address even with no card there: UniFi's «Страница не найдена»."""
        card = "/network/default/settings/vpn/sections"
        page = uipatch.refresh_html(self.js)
        self.assertNotIn(card, page)
        self.assertIn("не встроена", page)
        self.assertIn('href="/proxy/network/unikop/#settings/system"', page)
        uipatch.enable(self.js)
        page = uipatch.refresh_html(self.js)
        self.assertIn(card, page)
        for name in ("settings.0123456789abcdef0123.js", "settings-vpn-layout.fedcba9876543210fedc.js"):
            self.assertIn('"/app-assets/network/react/js/%s"' % name, page)
        self.write_chunks("1111111111111111aaaa", "2222222222222222bbbb")  # Network updated, the timer has not come yet
        page = uipatch.refresh_html(self.js)
        self.assertNotIn(card, page)
        self.assertIn("через минуту", page)
        uipatch.maint(self.js)
        self.assertIn("settings.1111111111111111aaaa.js", uipatch.refresh_html(self.js))
        with open(os.path.join(self.js, "settings.1111111111111111aaaa.js"), "w") as f:
            f.write(SETTINGS.replace("vpn/client", "vpn/clients"))
        self.assertIn("выключено", uipatch.maint(self.js))
        page = uipatch.refresh_html(self.js)
        self.assertNotIn(card, page)
        self.assertIn("интерфейс UniFi изменился", page)

    def test_disable(self):
        uipatch.enable(self.js)
        uipatch.disable()
        self.assertFalse(os.path.exists(uipatch.NGINX_UI_CONF))
        self.assertFalse(uipatch.status(self.js)["enabled"])
        self.assertIsNone(uipatch.maint(self.js))


if __name__ == "__main__":
    unittest.main()
