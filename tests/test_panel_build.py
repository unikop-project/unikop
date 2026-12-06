"""The panel page is built from panel/: it must be up to date and fully translated."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "panel", "build.py")


@unittest.skipUnless(os.path.exists(SRC), "no panel sources")
class PanelBuild(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("panel_build", SRC)
        self.b = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.b)

    def test_index_is_built_from_the_sources(self):
        html, missing, _ = self.b.build()
        self.assertEqual(missing, [], "Russian strings without English in panel/en.json")
        with open(self.b.OUT, encoding="utf-8") as f:
            self.assertTrue(f.read() == html, "unikop/panel/index.html is stale: run python3 panel/build.py")
