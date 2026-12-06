"""The panel's «Проверить и включить» for «Сохранять IP устройств» (srcip.check)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unikop import core, srcip  # noqa: E402
from unikop.model import normalize  # noqa: E402
from test_audit2 import Root  # noqa: E402


def conns(*ips):
    return {"connections": [{"metadata": {"inboundName": "in-main", "sourceIP": ip}} for ip in ips]}


class Check(Root):
    def setUp(self):
        super().setUp()
        self.saved = srcip.entry_interfaces, srcip.apply
        self.applied = []
        srcip.entry_interfaces = lambda ports=None: {"wgclt1": 51821}
        srcip.apply = lambda on, ifaces=None: self.applied.append(on)
        self.t = [0]

    def tearDown(self):
        srcip.entry_interfaces, srcip.apply = self.saved
        super().tearDown()

    def run_check(self, answer, on=False):
        core.save_config(normalize({"version": 3, "settings": {"preserve_source_ip": on}, "sections": []}))
        clock = lambda: self.t[0]  # noqa: E731

        def sleep(n):
            self.t[0] += n
        return srcip.check(6, clash=lambda path: answer, sleep=sleep, clock=clock)

    def test_preserved_and_switched_back_off(self):
        r = self.run_check(conns("192.168.1.5", "192.168.1.5", "192.168.1.9"))
        self.assertEqual(r["verdict"], "preserved")
        self.assertEqual(r["sources"][0], ["192.168.1.5", 2])
        self.assertEqual(self.applied, [True, False])

    def test_kept_on_when_the_setting_is_on(self):
        self.run_check(conns("10.77.0.2"), on=True)
        self.assertEqual(self.applied, [True])

    def test_masqueraded_and_no_traffic(self):
        self.assertEqual(self.run_check(conns("10.77.0.2"))["verdict"], "masqueraded")
        self.assertEqual(self.run_check({"connections": []})["verdict"], "no-traffic")

    def test_no_entry(self):
        srcip.entry_interfaces = lambda ports=None: {}
        self.assertEqual(self.run_check({})["verdict"], "no-entry")
        self.assertEqual(self.applied, [])

    def test_one_at_a_time(self):
        srcip._checking.acquire()
        try:
            with self.assertRaises(core.UnikopError):
                self.run_check({})
        finally:
            srcip._checking.release()
