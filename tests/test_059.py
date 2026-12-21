"""0.5.9: the addresses of a section as the panel and the router read them; the notes of the lists."""
import json
import os
import unittest

from unikop import catalog
from unikop.model import ModelError, parse_destinations, parse_hosts

TABLE = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "destinations.json"), encoding="utf-8"))


class Destinations(unittest.TestCase):
    """The same table is read by the panel's destClean() in tests/e2e/v059.js: what one takes, the other does."""

    def test_taken(self):
        for line in TABLE["ok"]:
            with self.subTest(line=line):
                parse_destinations(line)

    def test_refused(self):
        for line in TABLE["bad"]:
            with self.subTest(line=line), self.assertRaises(ModelError):
                parse_destinations(line)

    def test_cleaned_by_the_panel(self):
        for line, clean in TABLE["clean"]:
            with self.subTest(line=line):
                self.assertRaises(ModelError, parse_destinations, line)
                parse_destinations(clean)

    def test_refusal_quotes_what_was_written(self):
        with self.assertRaises(ModelError) as e:
            parse_destinations("https://example.com/watch")
        self.assertIn("https://example.com/watch", str(e.exception))

    def test_comments_as_before(self):
        self.assertEqual(parse_destinations("a.com // x\nb.com//y\nc.com # https://z"), {"domain_suffix": ["a.com", "b.com", "c.com"]})
        self.assertEqual(parse_hosts("10.0.0.1 nas // дом"), {"nas": ["10.0.0.1"]})


class Lists(unittest.TestCase):
    def test_notes_are_sentences(self):
        for key, src in catalog.SOURCES.items():
            self.assertTrue(src["note"][0].isupper(), key)

    def test_ads_note_names_the_action(self):
        notes = [x["note"] for x in catalog.LISTS.values() if x.get("note")]
        self.assertFalse([n for n in notes if "секции Block" in n])


if __name__ == "__main__":
    unittest.main()
