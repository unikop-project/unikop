"""0.7.1: what the panel's sources promise and a browser is not needed to check (the rest: tests/e2e/v071_panela.js)."""
import json
import os
import re
import unittest

from unikop import model

PANEL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "panel")


def read(name):
    with open(os.path.join(PANEL, name), encoding="utf-8") as f:
        return f.read()


@unittest.skipUnless(os.path.isdir(PANEL), "no panel sources")
class ChangeWords(unittest.TestCase):
    """The list of changes names every field of a section in words, not by its key in the config."""

    def test_every_section_field_has_a_word(self):
        core = read("1-core.js")
        words = dict(re.findall(r'(\w+): "([^"]+)"', re.search(r"const SECTION_FIELDS = \{(.*?)\};", core, re.S).group(1)))
        known = set(re.findall(r'"(\w+)"', re.search(r"const known = new Set\(\[(.*?)\]\)", core).group(1)))
        # the fields as the router keeps them: an old config on disk brings its own along
        cfg = {"version": 2, "entries": [{"id": "main", "name": "main", "port": 51821}], "settings": {}, "servers": [],
               "sections": [{"name": "A", "action": "bypass", "tls_fragment": "record", "destinations": "a.example", "color": 1,
                             "schedule": {"days": [0], "from": "09:00", "to": "18:00"}}]}
        new = re.search(r"function newSection\(over\) \{(.*?)\n\}", read("3-sections.js"), re.S).group(1)
        new = re.sub(r"\{ enabled: false[^}]*\}", "{}", new)  # the fields inside «urltest» and «fallback» are not the section's
        fields = set(model.normalize(cfg)["sections"][0]) | set(re.findall(r"(\w+): ", new))
        self.assertIn("all_traffic", fields)
        self.assertEqual(sorted(fields - known - set(words)), [])
        en = json.loads(read("en.json"))
        self.assertEqual([w for w in words.values() if w not in en], [])


if __name__ == "__main__":
    unittest.main()
