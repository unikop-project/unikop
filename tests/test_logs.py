"""The Logs page's reading of journald: sources, levels out of sing-box's text, the clear mark."""
import json
import tempfile
import unittest

from unikop import core, logs


def entry(unit, msg, prio=6, ts=1700000000.5, field="_SYSTEMD_UNIT"):
    return {"__REALTIME_TIMESTAMP": str(int(ts * 1e6)), "PRIORITY": str(prio), field: unit, "MESSAGE": msg}


class Parse(unittest.TestCase):
    def test_sing_box_level_from_text(self):
        e = logs.parse_entry(entry("unikop.service", "+0300 2026-12-04 10:00:00 ERROR [123 1.2s] inbound/x: dial tcp: i/o timeout"))
        self.assertEqual((e["source"], e["level"], e["text"]), ("core", "error", "[123 1.2s] inbound/x: dial tcp: i/o timeout"))
        self.assertEqual(logs.parse_entry(entry("unikop-awg.service", "WARN slow"))["level"], "warning")
        self.assertEqual(logs.parse_entry(entry("unikop.service", "DEBUG x"))["level"], "debug")

    def test_colour_codes_dropped(self):
        e = logs.parse_entry(entry("unikop.service", "\x1b[31mERROR\x1b[0m boom"))
        self.assertEqual((e["level"], e["text"]), ("error", "boom"))

    def test_python_errors(self):
        self.assertEqual(logs.parse_entry(entry("unikop-api.service", "Traceback (most recent call last):"))["level"], "error")
        self.assertEqual(logs.parse_entry(entry("unikop-maint.service", "подписка обновлена"))["level"], "info")
        self.assertEqual(logs.parse_entry(entry("unikop-maint.service", "x", prio=3))["level"], "error")

    def test_systemd_lines_and_others(self):
        e = logs.parse_entry(entry("unikop.service", "Started unikop.service.", field="UNIT"))
        self.assertEqual(e["source"], "core")
        self.assertIsNone(logs.parse_entry(entry("nginx.service", "x")))
        self.assertIsNone(logs.parse_entry(entry("unikop.service", "   ")))
        # the maintenance timer's every-30-seconds runs are routine: debug; a failed run is not
        name = "unikop-maint.service - unikop maintenance (health and fail-open)"
        for msg in ("Starting %s..." % name, "unikop-maint.service: Deactivated successfully.", "Finished %s." % name,
                    "unikop-maint.service: Consumed 312ms CPU time."):
            self.assertEqual(logs.parse_entry(entry("unikop-maint.service", msg, field="UNIT"))["level"], "debug", msg)
        raw = entry("unikop-maint.service", "x", field="UNIT")
        raw["MESSAGE_ID"] = "7ad2d189f7e94e70a38c781354912448"
        self.assertEqual(logs.parse_entry(raw)["level"], "debug")
        self.assertEqual(logs.parse_entry(entry("unikop-maint.service", "unikop-maint.service: Failed with result 'exit-code'.",
                                                prio=4, field="UNIT"))["level"], "warning")
        self.assertEqual(logs.parse_entry(entry("unikop-maint.service", "Starting x...", field="_SYSTEMD_UNIT"))["level"], "info")
        self.assertEqual(logs.parse_entry(entry("unikop.service", "Started unikop.service.", field="UNIT"))["level"], "info")
        raw = entry("unikop.service", None)
        raw["MESSAGE"] = list("ок".encode())
        self.assertEqual(logs.parse_entry(raw)["text"], "ок")


class Read(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        core.init(log=lambda *_: None)
        self.saved = core.run
        self.calls = []
        lines = [entry("unikop.service", "INFO a", ts=100), entry("unikop.service", "ERROR b", ts=200),
                 entry("unikop-maint.service", "c", ts=300)]

        class R:
            returncode = 0
            stdout = "\n".join(json.dumps(x) for x in lines) + "\nnot json\n"

        def run(*args, check=True, timeout=None):
            self.calls.append(args)
            return R()
        core.run = run

    def tearDown(self):
        core.run = self.saved
        self.tmp.cleanup()

    def test_levels_and_limit(self):
        self.assertEqual([e["text"] for e in logs.read(level="info")["entries"]], ["a", "b", "c"])
        self.assertEqual([e["text"] for e in logs.read(level="error")["entries"]], ["b"])
        r = logs.read(lines=1)
        self.assertEqual(([e["text"] for e in r["entries"]], r["truncated"]), (["c"], True))
        with self.assertRaises(core.UnikopError):
            logs.read(level="loud")

    def test_sources(self):
        logs.read(sources=["core", "nope"])
        args = self.calls[-1]
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "-u"], ["unikop.service"])
        logs.read(sources=["nope"])  # nothing known: all of them
        self.assertEqual(sum(1 for a in self.calls[-1] if a == "-u"), len(logs.SOURCES))

    def test_clear_hides_older_entries(self):
        logs.clear(now=150.5)
        r = logs.read()
        self.assertEqual([e["text"] for e in r["entries"]], ["b", "c"])
        self.assertEqual(r["cleared_at"], 150.5)
        self.assertIn("@150", self.calls[-1])

    def test_no_journalctl(self):
        def boom(*a, **k):
            raise FileNotFoundError("journalctl")
        core.run = boom
        r = logs.read()
        self.assertEqual(r["entries"], [])
        self.assertIn("journalctl", r["error"])


if __name__ == "__main__":
    unittest.main()
