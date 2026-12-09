"""Traffic per device: sampled from live connections, summed per minute, served by /api/clients."""
import os
import tempfile
import unittest

from unikop.history import History, KEEP_CLIENT_SECONDS


def conn(cid, ip, up, down, host="yt.com", chains=("nl", "ut:Видео"), rule="rule_set=[list-video] => route(ut:Видео)"):
    return {"id": cid, "upload": up, "download": down, "chains": list(chains), "rule": rule,
            "metadata": {"sourceIP": ip, "host": host}}


class Traffic(unittest.TestCase):
    def test_first_read_is_a_baseline_then_deltas_per_device(self):
        h = History()
        h.record_traffic([conn("a", "10.0.0.5", 1000, 50000)], now=600)  # bytes from before we watched
        h.record_traffic([conn("a", "10.0.0.5", 1100, 54000),
                          conn("b", "10.0.0.5", 10, 20, host="ya.ru", chains=["direct"], rule="rule_set=[list-ru] => route(direct)"),
                          conn("c", "10.0.0.7", 5, 5, host="x.org")], now=610)
        self.assertEqual(h.live["10.0.0.5"], {"up": 11, "down": 402, "count": 2})
        h.record_traffic([], now=660)  # next minute: the first one is kept
        snap = h.clients_snapshot()
        c5 = snap["clients"]["10.0.0.5"]
        self.assertEqual(c5["series"], [[600, 110, 4020, {"ut:Видео": 4100, "direct|rule_set=[list-ru] => route(direct)": 30}]])
        self.assertEqual(c5["targets"], {"ut:Видео": 4100, "direct|rule_set=[list-ru] => route(direct)": 30})
        self.assertEqual(c5["hosts"], [["yt.com", 4100], ["ya.ru", 30]])
        self.assertIn("10.0.0.7", snap["clients"])
        self.assertEqual(snap["live"], {})  # nothing open now
        self.assertEqual(snap["live_at"], 660)

    def test_live_total_is_the_speed_of_all_devices_now(self):
        h = History()
        self.assertEqual(h.live_total(), {"up": 0, "down": 0, "at": None})
        h.record_traffic([conn("a", "10.0.0.5", 0, 0), conn("c", "10.0.0.7", 0, 0)], now=600)
        h.record_traffic([conn("a", "10.0.0.5", 100, 5000), conn("c", "10.0.0.7", 50, 1000)], now=610)
        self.assertEqual(h.live_total(), {"up": 15, "down": 600, "at": 610})

    def test_counter_reset_and_missing_fields_do_not_count_negative(self):
        h = History()
        h.record_traffic([conn("a", "10.0.0.5", 500, 500)], now=0)
        h.record_traffic([conn("a", "10.0.0.5", 100, 100), {"upload": 9}, {"id": "z", "metadata": {}}], now=10)
        h.record_traffic([], now=60)
        self.assertEqual(h.clients_snapshot()["clients"], {})

    def test_old_minutes_drop_and_since_filters(self):
        h = History()
        h.record_traffic([conn("a", "10.0.0.5", 0, 0)], now=0)
        h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=10)
        h.record_traffic([conn("a", "10.0.0.5", 0, 300)], now=70)
        h.record_traffic([conn("a", "10.0.0.5", 0, 300)], now=130)
        self.assertEqual(h.clients_snapshot(since=60)["clients"]["10.0.0.5"]["series"], [[60, 0, 200, {"ut:Видео": 200}]])
        later = KEEP_CLIENT_SECONDS + 600
        h.record_traffic([conn("a", "10.0.0.5", 0, 400)], now=later)
        h.record_traffic([], now=later + 60)
        self.assertEqual([p[0] for p in h.clients["10.0.0.5"]["series"]], [later - later % 60])

    def test_block_and_reject_keep_their_rule(self):
        self.assertEqual(History.target_of({"chains": ["REJECT"], "rule": "rule_set=[list-ads] => reject"}), "block|rule_set=[list-ads] => reject")
        self.assertEqual(History.target_of({"chains": [], "rule": ""}), "direct|")
        self.assertEqual(History.target_of({"chains": ["nl", "s:A"]}), "s:A")

    def test_persisted_with_the_history(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "h.json")
            h = History(p)
            h.record_traffic([conn("a", "10.0.0.5", 0, 0)], now=0)
            h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=10)
            h.record_traffic([], now=60)
            h.save()
            self.assertEqual(History(p).clients_snapshot()["clients"]["10.0.0.5"]["series"], [[0, 0, 100, {"ut:Видео": 100}]])


class ForgetDevices(unittest.TestCase):
    def two_devices(self):
        h = History()
        h.record_traffic([conn("a", "10.0.0.5", 0, 0), conn("b", "10.0.0.7", 0, 0)], now=0)
        h.record_traffic([conn("a", "10.0.0.5", 0, 100), conn("b", "10.0.0.7", 0, 100)], now=10)
        h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=60)  # .7 closed its connection
        return h

    def test_forget_inactive_keeps_the_active(self):
        h = self.two_devices()
        h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=900)  # .5 has an open connection still
        self.assertEqual(h.forget_clients(ips=["10.0.0.5", "10.0.0.7"], now=900), ["10.0.0.7"])
        self.assertEqual(sorted(h.clients), ["10.0.0.5"])

    def test_recent_traffic_is_active_without_an_open_connection(self):
        h = self.two_devices()
        h.record_traffic([], now=120)
        both = ["10.0.0.5", "10.0.0.7"]
        self.assertEqual(h.forget_clients(ips=both, now=300), [])
        self.assertEqual([ip for ip, c in h.clients_snapshot(now=300)["clients"].items() if not c["active"]], [])
        self.assertEqual(sorted(h.forget_clients(ips=both, now=1300)), both)

    def test_forget_never_takes_more_than_confirmed(self):
        """0.2.2 audit 7: the core went silent 20 min ago; the panel showed one device as inactive."""
        h = self.two_devices()
        h.record_traffic([], now=120)
        snap = h.clients_snapshot(now=1300)
        idle = [ip for ip, c in snap["clients"].items() if not c["active"]]
        self.assertEqual(sorted(idle), ["10.0.0.5", "10.0.0.7"])  # the router's own verdict, by its clock
        self.assertEqual(h.forget_clients(ips=["10.0.0.7"], now=1300), ["10.0.0.7"])
        self.assertIn("10.0.0.5", h.clients)
        h.record_traffic([conn("a", "10.0.0.5", 0, 900)], now=1310)  # active again before the confirm
        self.assertEqual(h.forget_clients(ips=["10.0.0.5"], now=1320), [])

    def test_forget_one(self):
        h = self.two_devices()
        self.assertEqual(h.forget_clients(ip="10.0.0.5", now=70), ["10.0.0.5"])
        self.assertEqual(h.forget_clients(ip="10.0.0.9", now=70), [])
        self.assertEqual(sorted(h.clients), ["10.0.0.7"])

    def test_idle_devices_leave_after_the_chosen_time(self):
        h = self.two_devices()
        h.set_idle_minutes(30)
        with self.assertRaises(ValueError):
            h.set_idle_minutes(7)
        h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=29 * 60)
        h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=30 * 60)
        self.assertEqual(sorted(h.clients), ["10.0.0.5", "10.0.0.7"])
        for m in (31, 32):
            h.record_traffic([conn("a", "10.0.0.5", 0, 100)], now=m * 60)
        self.assertEqual(sorted(h.clients), ["10.0.0.5"])  # idle but connected: stays
        snap = h.clients_snapshot()
        self.assertEqual((snap["idle_minutes"], snap["active_seconds"]), (30, 600))

    def test_idle_time_is_persisted(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "h.json")
            History(p).set_idle_minutes(60)
            self.assertEqual(History(p).idle_minutes, 60)


class SaveOrder(unittest.TestCase):
    def test_a_stale_background_save_cannot_bring_a_forgotten_device_back(self):
        """0.2.2 audit 3: snapshot and write are one step for every caller."""
        import threading
        from unittest import mock
        from unikop import core
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "h.json")
            h = History(p)
            h.record_traffic([conn("a", "10.0.0.7", 0, 0)], now=0)
            h.record_traffic([conn("a", "10.0.0.7", 0, 100)], now=10)
            h.record_traffic([], now=60)
            real, entered, release = core.write_atomic, threading.Event(), threading.Event()

            def slow(path, data, mode=0o600):
                if not entered.is_set():  # the background save: snapshot taken, write held back
                    entered.set()
                    release.wait(5)
                real(path, data, mode)
            with mock.patch.object(core, "write_atomic", slow):
                t = threading.Thread(target=h.save)
                t.start()
                entered.wait(5)
                f = threading.Thread(target=h.forget_clients, kwargs={"ip": "10.0.0.7"})
                f.start()
                release.set()
                t.join(5)
                f.join(5)
            self.assertNotIn("10.0.0.7", History(p).clients)


class ConnLog(unittest.TestCase):
    def test_closed_connection_is_logged_with_times_and_addresses(self):
        h = History()
        c = conn("a", "10.0.0.5", 10, 20)
        c["metadata"].update({"destinationIP": "142.250.1.1", "destinationPort": "443", "network": "tcp"})
        c["start"] = "2026-12-03T10:00:00.123456789+03:00"
        h.record_traffic([c], now=1000)
        self.assertEqual(h.connlog()["closed"], [])
        c = dict(c, upload=50, download=900)
        h.record_traffic([c], now=1010)
        h.record_traffic([], now=1020)
        (item,) = h.connlog()["closed"]
        self.assertEqual((item["host"], item["ip"], item["port"], item["source"], item["up"], item["down"], item["end"]),
                         ("yt.com", "142.250.1.1", "443", "10.0.0.5", 50, 900, 1020))
        self.assertEqual(item["start"], 1796281200.123)
        self.assertEqual(item["chain"], ["ut:Видео", "nl"])

    def test_errors_from_the_log_stream(self):
        h = History()
        h.record_log({"type": "error", "payload": "[3712394712 5.0s] inbound/tun[in-main]: process connection from 192.168.0.5:51234: "
                                                  "open outbound connection: dial tcp 142.250.1.1:443: i/o timeout"}, now=50)
        h.record_log({"type": "info", "payload": "ignored"}, now=51)
        h.record_log({"type": "warning", "payload": "outbound/vless[Видео/NL]: connection to rr4.googlevideo.com:443 refused"}, now=52)
        h.record_log({"type": "warning", "payload": "outbound/vless[Видео/NL]: connection to rr4.googlevideo.com:443 refused"}, now=53)
        h.record_log({"type": "warning", "payload": "outbound/vless[Видео/NL]: connection to rr4.googlevideo.com:443 refused"}, now=100)
        errs = h.connlog()["errors"]
        self.assertEqual(len(errs), 2)
        self.assertEqual((errs[0]["source"], errs[0]["host"], errs[0]["port"], errs[0]["level"]), ("192.168.0.5", "142.250.1.1", "443", "error"))
        self.assertTrue(errs[0]["text"].startswith("inbound/tun"))
        self.assertEqual((errs[1]["host"], errs[1]["outbound"], errs[1]["repeat"], errs[1]["ts"]), ("rr4.googlevideo.com", "Видео/NL", 3, 100))
        self.assertEqual(errs[1]["first"], 52)

    def test_noise_is_left_out_and_dns_errors_name_the_query(self):
        h = History()
        for i, text in enumerate([
                "connection: connection download closed: close tcp 169.254.77.2:443->192.168.77.142:51000: endpoint not connected",
                "router: process DNS packet: unpack request: bad question name: dns: buffer size too small",
                "router: process DNS packet: unpack request: bad question name: dns: bad rdata"]):
            h.record_log({"type": "error", "payload": text}, now=10 + i)
        self.assertEqual(h.connlog()["errors"], [])
        h.record_log({"type": "error", "payload": "[2603595166 1.33s] router: process DNS packet: clck.yandex.net.: "
                                                  "read udp 169.254.77.2:54405->169.254.77.1:53: read: connection refused"}, now=20)
        (e,) = h.connlog()["errors"]
        self.assertEqual((e["host"], e["port"]), ("clck.yandex.net", "53"))

    def test_outbound_error_is_attributed_to_the_device_that_went_there(self):
        h = History()
        h.record_traffic([conn("a", "10.0.0.31", 0, 0, host="rr4.googlevideo.com")], now=100)
        h.record_log({"type": "warning", "payload": "outbound/vless[Видео/NL]: connection to rr4.googlevideo.com:443 refused"}, now=104)
        h.record_log({"type": "error", "payload": "outbound/vless[Видео/NL]: dial tcp other.example:443: i/o timeout"}, now=105)
        e = h.connlog()["errors"]
        self.assertEqual((e[0]["source"], e[0].get("guess"), e[0]["chain"]), ("10.0.0.31", True, ["ut:Видео", "nl"]))
        self.assertEqual(e[1]["source"], "")
        h.record_traffic([conn("b", "10.0.0.20", 0, 0, host="x.org"), conn("c", "10.0.0.21", 0, 0, host="x.org")], now=110)
        h.record_log({"type": "error", "payload": "dial tcp x.org:443: connection reset by peer"}, now=111)
        self.assertEqual(h.connlog()["errors"][-1]["maybe"], ["10.0.0.20", "10.0.0.21"])

    def test_parse_time(self):
        from unikop.core import parse_time
        self.assertEqual(parse_time("1970-01-01T00:01:00Z"), 60)
        self.assertEqual(parse_time("1970-01-01T03:01:00.5+0300"), 60.5)
        self.assertIsNone(parse_time("yesterday"))
        self.assertIsNone(parse_time(None))


if __name__ == "__main__":
    unittest.main()
