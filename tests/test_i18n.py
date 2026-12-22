"""Russian / English: every message has a translation with the same placeholders, and the language
follows the panel (API), the config (CLI) and settings.language."""
import ast
import glob
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from unikop import core, history, i18n, model, uipatch  # noqa: E402
from unikop.i18n_en import EN  # noqa: E402

PLACEHOLDER = re.compile(r"%(\([^)]*\))?[-#0 +]*\d*(\.\d+)?[sdrifx%]")
CYR = re.compile("[А-Яа-яЁё]")
PANEL = os.path.join(REPO, "unikop", "panel", "index.html")


def backend_messages():
    found = set()
    for path in glob.glob(os.path.join(REPO, "unikop", "*.py")) + glob.glob(os.path.join(REPO, "tools", "*.py")):
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "tr"
                    and node.args and isinstance(node.args[0], ast.Constant)):
                found.add(node.args[0].value)
    # module-level texts translated where they are used
    found.update(note for _, note in model.COMMUNITY_LISTS.values() if note)
    from unikop import catalog
    found.update(t for t, _ in model.COMMUNITY_LISTS.values() if re.search("[а-яё]", t, re.I))
    found.update(s["note"] for s in catalog.SOURCES.values())
    found.add(core.FORKOP_MAIN_BLOCKED)
    found.update(history.REASONS)
    return found


def panel_parts():
    with open(PANEL, encoding="utf-8") as f:
        html = f.read()
    m = re.search(r'<script type="application/json" id="en-strings">(.*?)</script>', html, re.S)
    en = json.loads(m.group(1))
    script = html[m.end():]
    script = script[script.index("<script>"):]
    script = re.sub(r"(?m)^\s*//.*$", "", script)
    strings = {json.loads('"%s"' % s) for s in re.findall(r'"((?:[^"\\\n]|\\.)*)"', script)}
    return en, {s for s in strings if CYR.search(s) or "«" in s or "»" in s} - {"Русский"}


class Catalogs(unittest.TestCase):
    def test_backend_messages_translated(self):
        msgs = backend_messages()
        self.assertEqual(sorted(msgs - set(EN)), [], "no English text")
        self.assertEqual(sorted(set(EN) - msgs), [], "translated but no longer used")
        for ru, en in EN.items():
            self.assertTrue(en.strip(), ru)
            self.assertEqual([m.group(0) for m in PLACEHOLDER.finditer(ru)],
                             [m.group(0) for m in PLACEHOLDER.finditer(en)], ru)

    def test_panel_strings_translated(self):
        en, strings = panel_parts()
        self.assertEqual(sorted(strings - set(en)), [], "no English text")
        self.assertEqual(sorted(set(en) - strings), [], "translated but no longer used")
        for ru, text in en.items():
            self.assertTrue(text.strip(), ru)
            self.assertFalse(CYR.search(text), ru)
            self.assertEqual((ru[:1].isspace(), ru[-1:].isspace()), (text[:1].isspace(), text[-1:].isspace()), ru)

    def test_no_cyrillic_left_untranslated_in_english(self):
        for ru, en in EN.items():
            self.assertFalse(CYR.search(en), ru)


class Shell(unittest.TestCase):
    def test_shell_scripts_speak_both(self):
        """install.sh and collect-ui.sh: every Russian line goes through t "ru" "en" (or is a comment)."""
        for name in ("install.sh", os.path.join("tools", "collect-ui.sh")):
            with open(os.path.join(REPO, name), encoding="utf-8") as f:
                text = f.read()
            # a t call may span lines: drop them whole, then look for Russian left outside
            rest = re.sub(r'\$\(t (?:"[^"]*"|\S+) (?:"(?:[^"\\]|\\.)*"|\S+)\)', "", text)
            left = [l for l in rest.splitlines() if CYR.search(l) and not l.lstrip().startswith("#")]
            self.assertEqual(left, [], name)


class Switching(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("ru")

    def test_tr_follows_language(self):
        i18n.set_language("en")
        with self.assertRaises(model.ModelError) as cm:
            model.parse_ports("70000")
        self.assertIn("Ports", str(cm.exception))
        i18n.set_language("ru")
        with self.assertRaises(model.ModelError) as cm:
            model.parse_ports("70000")
        self.assertIn("Порты", str(cm.exception))
        i18n.set_language("de")  # unknown: Russian
        self.assertEqual(i18n.language(), "ru")

    def test_card_title_in_english(self):
        from tests.test_uipatch import LAYOUT, SETTINGS, embedded
        i18n.set_language("en")
        self.assertIn('{title:"Unikop",description:"' + EN["VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard и AmneziaWG для UniFi"] + '"', uipatch.patch_layout(LAYOUT))
        self.assertIn('"aria-label":"Unikop"', uipatch.patch_settings(SETTINGS))
        with embedded():
            self.assertIn(EN["Обновляю интерфейс UniFi…"], uipatch.refresh_html())

    def test_settings_language_checked(self):
        cfg = model.normalize({"version": 2, "sections": []})
        self.assertEqual(cfg["settings"]["language"], "ru")
        with self.assertRaises(model.ModelError):
            model.normalize({"version": 2, "sections": [], "settings": {"language": "de"}})


class Stored(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved_root = core.P.root
        core.set_root(os.path.join(self.tmp.name, "root"))
        core.init(log=lambda *_: None)

    def tearDown(self):
        core.set_root(self.saved_root)
        self.tmp.cleanup()

    def test_save_language_keeps_file_time(self):
        self.assertEqual(core.configured_language(), "ru")
        os.utime(core.P.config, (1000000000, 1000000000))
        core.save_language("en")
        self.assertEqual(core.configured_language(), "en")
        self.assertEqual(os.path.getmtime(core.P.config), 1000000000)
        with self.assertRaises(core.UnikopError):
            core.save_language("de")

    def test_broken_config_reads_as_russian(self):
        with open(core.P.config, "w") as f:
            f.write("{")
        self.assertEqual(core.configured_language(), "ru")


class LogLines(unittest.TestCase):
    """unikop's own journal lines, written in Russian, read in English on the Logs page."""

    def tearDown(self):
        i18n.set_language("ru")

    def test_messages_with_and_without_placeholders(self):
        i18n.set_language("en")
        self.assertEqual(i18n.translate_line("скачиваю sing-box 1.13.21"), "downloading sing-box 1.13.21")
        self.assertEqual(i18n.translate_line("sing-box 1.13.21: уже установлено"), "sing-box 1.13.21: already installed")
        self.assertEqual(i18n.translate_line("протокол 'foo' не поддерживается: подходят vless, vmess, trojan, ss, hysteria2 и tuic"),
                         EN["протокол %r не поддерживается: подходят vless, vmess, trojan, ss, hysteria2 и tuic"] % "foo")

    def test_unknown_lines_and_russian_stay(self):
        i18n.set_language("en")
        for line in ("что-то своё", "plain english", "Traceback (most recent call last):"):
            self.assertEqual(i18n.translate_line(line), line)
        i18n.set_language("ru")
        self.assertEqual(i18n.translate_line("скачиваю x"), "скачиваю x")



class StoredErrors(unittest.TestCase):
    """0.4.6: an error kept on the router is shown in the language of whoever reads it."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.subs, exist_ok=True)

    def tearDown(self):
        i18n.set_language("ru")
        self.tmp.cleanup()

    def test_subscription_error_follows_the_reader(self):
        i18n.set_language("en")
        reason = i18n.tr("прокси, заданный роутеру (HTTPS_PROXY), не пропустил запрос (ответ %s)") % "403"
        core._note_sub_error("P", reason)
        self.assertEqual(core._sub_error("P")["error"], reason)
        i18n.set_language("ru")
        self.assertEqual(core._sub_error("P")["error"], "прокси, заданный роутеру (HTTPS_PROXY), не пропустил запрос (ответ 403)")

    def test_unknown_text_is_kept(self):
        i18n.set_language("en")
        self.assertEqual(i18n.to_russian("HTTP Error 502: Bad Gateway"), "HTTP Error 502: Bad Gateway")


if __name__ == "__main__":
    unittest.main()
