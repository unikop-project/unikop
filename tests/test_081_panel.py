"""0.8.5: what the panel's sources promise and a browser is not needed to check (the rest: tests/e2e/v081_panel.js)."""
import glob
import json
import os
import re
import unittest

PANEL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "panel")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def lines():
    """(file:line, text) of the panel's scripts, comments left out."""
    for path in sorted(glob.glob(os.path.join(PANEL, "[0-9]-*.js"))):
        for n, line in enumerate(read(path).splitlines(), 1):
            if not line.lstrip().startswith("//"):
                yield "%s:%d" % (os.path.basename(path), n), line


@unittest.skipUnless(os.path.isdir(PANEL), "no panel sources")
class PanelSources(unittest.TestCase):
    def test_english_names_a_control_as_it_is_called(self):
        """«Нажмите «Проверить»» said "Press Check" beside a button called "Test"."""
        en = json.loads(read(os.path.join(PANEL, "en.json")))
        # words that are also a label elsewhere, but name no control here
        common = {"сейчас", "через сервер"}
        wrong = []
        for ru, text in en.items():
            for name in re.findall("«([^«»]+)»", ru):
                label = en.get(name) or en.get(name + "…")
                if label and name not in common and label.strip().rstrip("…").lower() not in text.lower():
                    wrong.append("«%s» is %s: %s" % (name, json.dumps(label), text[:120]))
        self.assertEqual(wrong, [])

    def test_the_router_time_is_not_compared_with_this_computers(self):
        """A computer an hour ahead read working tunnels as lost: what the router stamped goes by nowSec()."""
        own = re.compile(r"nowSec = |linkAt|lastApply|a\.at < UNDO_MIN|ac\.until|fmtClock\(Date\.now|snapshotAt")
        self.assertEqual([at for at, line in lines() if "Date.now() / 1000" in line and not own.search(line)], [])
        self.assertEqual([at for at, line in lines() if "new Date().toDateString()" in line], [])

    def test_a_way_back_into_the_draft_goes_with_it(self):
        """«Вернуть» pressed after «Применить» put the old draft's numbers over the new configuration."""
        actions = [(at, line) for at, line in lines() if re.search(r'label: T\("(Вернуть|Отменить|Оставить)[^"]*"\)', line)]
        self.assertGreater(len(actions), 6)
        self.assertEqual([at for at, line in actions if "draft: true" not in line], [])


if __name__ == "__main__":
    unittest.main()
