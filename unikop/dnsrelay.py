"""The namespace's way to the gateway's own resolver (UniFi's dnsmasq: DHCP hostnames, local zones).

UniFi's dnsmasq binds its sockets to its interfaces (lo, br0, br77, ...). A query from the namespace
arrives on our veth: DNAT to 127.0.0.1:53 gets it to the gateway, but no dnsmasq socket takes a packet
from that interface and the kernel answers "port unreachable". So the core's "local" DNS goes

    169.254.77.1:53 --DNAT (sidecar.main_firewall)--> 127.0.0.1:RELAY_PORT  (this relay, in the API)
                    --> the gateway's resolver from /etc/resolv.conf (127.0.0.1:53, over lo)

A plain UDP forwarder: one datagram in, the same datagram to the resolver, its answer back. Nothing is
parsed or cached. Only the namespace is answered: the relay listens on loopback, and the namespace's
address is the only remote source it accepts.
"""
import socket
import sys
import threading
import time

RELAY_HOST, RELAY_PORT = "127.0.0.1", 5398
NS_IP = "169.254.77.2"
TIMEOUT = 4.0
MAX_INFLIGHT = 64
_RESOLVER_TTL = 30.0


class Relay(object):
    def __init__(self, host=RELAY_HOST, port=RELAY_PORT, allowed=(NS_IP,), resolver=None):
        self.addr = (host, port)
        self.allowed = set(allowed)
        self._resolver = resolver  # () -> (ip, port) or None; tests pass their own
        self._cached = (None, None)  # (monotonic time, value); None: never looked up
        self._slots = threading.BoundedSemaphore(MAX_INFLIGHT)
        self._stop = threading.Event()
        self.sock = None

    def resolver(self):
        if self._resolver is not None:
            return self._resolver()
        at, value = self._cached
        if at is None or time.monotonic() - at > _RESOLVER_TTL:  # monotonic starts near 0 at boot
            from . import sidecar
            target = sidecar.root_resolvers()[1]
            value = (target, 53) if target else None
            self._cached = (time.monotonic(), value)
        return value

    def bind(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(self.addr)
        s.settimeout(1.0)
        self.sock = s
        return s

    def _answer(self, data, client):
        try:
            target = self.resolver()
            if not target:
                return
            up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                up.settimeout(TIMEOUT)
                up.connect(target)
                up.send(data)
                while True:
                    reply = up.recv(65535)
                    if reply[:2] == data[:2]:  # the same query id: not a stray late answer
                        break
                self.sock.sendto(reply, client)
            finally:
                up.close()
        except (OSError, socket.timeout):
            pass  # the client retries or asks its next server
        finally:
            self._slots.release()

    def serve(self):
        while not self._stop.is_set():
            try:
                data, client = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(1)
                continue
            if client[0] not in self.allowed or len(data) < 12:
                continue
            if not self._slots.acquire(False):
                continue  # too many in flight: drop, the client retries
            threading.Thread(target=self._answer, args=(data, client), daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.sock is not None:
            self.sock.close()


def start():
    """Run the relay in a daemon thread for the life of the process; retry the bind if it fails."""
    relay = Relay()

    def loop():
        while True:
            try:
                relay.bind()
                break
            except OSError as e:
                sys.stderr.write("dns relay: %s:%d: %s\n" % (relay.addr[0], relay.addr[1], e))
                time.sleep(30)
        relay.serve()
    threading.Thread(target=loop, name="dns-relay", daemon=True).start()
    return relay
