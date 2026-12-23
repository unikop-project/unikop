"""The namespace's way to the gateway's own resolver (UniFi's dnsmasq: DHCP hostnames, local zones).

UniFi's dnsmasq binds its sockets to its interfaces (lo, br0, br77, ...). A query from the namespace
arrives on our veth: DNAT to 127.0.0.1:53 gets it to the gateway, but no dnsmasq socket takes a packet
from that interface and the kernel answers "port unreachable". So the core's "local" DNS goes

    169.254.77.1:53 --DNAT (sidecar.main_firewall)--> 127.0.0.1:RELAY_PORT  (this relay, in the API)
                    --> the gateway's resolver from /etc/resolv.conf (127.0.0.1:53, over lo)

A plain forwarder, UDP and TCP (a truncated UDP answer is asked again over TCP): the same message to
the resolver, its answer back. Nothing is parsed or cached. Only the namespace is answered: the relay
listens on loopback, and the namespace's address is the only remote source it accepts.
"""
import errno
import socket
import struct
import sys
import threading
import time

RELAY_HOST, RELAY_PORT = "127.0.0.1", 5398
NS_IP = "169.254.77.2"
TIMEOUT = 4.0
TCP_IDLE = 10.0
MAX_INFLIGHT = 64
_RESOLVER_TTL = 30.0
_NO_RESOLVER_TTL = 3.0  # /etc/resolv.conf without a loopback resolver yet (boot): look again soon


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


class Relay(object):
    def __init__(self, host=RELAY_HOST, port=RELAY_PORT, allowed=(NS_IP,), resolver=None):
        self.addr = (host, port)
        self.allowed = set(allowed)
        self._resolver = resolver  # () -> (ip, port) or None; tests pass their own
        self._cached = (None, None)  # (monotonic time, value); None: never looked up
        self._slots = threading.BoundedSemaphore(MAX_INFLIGHT)
        self._stop = threading.Event()
        self.sock = None
        self.tcp = None

    def resolver(self):
        if self._resolver is not None:
            return self._resolver()
        at, value = self._cached
        ttl = _RESOLVER_TTL if value else _NO_RESOLVER_TTL
        if at is None or time.monotonic() - at > ttl:  # monotonic starts near 0 at boot
            from . import sidecar
            target = sidecar.root_resolvers()[1]
            value = (target, 53) if target else None
            self._cached = (time.monotonic(), value)
        return value

    def bind(self):
        """Both sockets, or neither: the caller retries. 0.5.6: any port (the tests) is tried a few times —
        the one the UDP socket got can be taken for TCP, and a test failed now and then on it."""
        for left in range(4, -1, -1) if self.addr[1] == 0 else (0,):
            try:
                return self._bind()
            except OSError as exc:
                if not left or exc.errno != errno.EADDRINUSE:
                    raise

    def _bind(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(self.addr)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((self.addr[0], s.getsockname()[1]))  # the same port as UDP, also when the tests ask for any
            t.listen(16)
        except OSError:
            s.close()
            t.close()
            raise
        s.settimeout(1.0)
        t.settimeout(1.0)
        self.sock, self.tcp = s, t
        return s

    # ---------------------------------------------------------------- UDP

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
        if self.tcp is not None:
            threading.Thread(target=self.serve_tcp, name="dns-relay-tcp", daemon=True).start()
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
            try:
                threading.Thread(target=self._answer, args=(data, client), daemon=True).start()
            except RuntimeError:  # 0.7.1: no thread to be had: this query is lost, the relay goes on
                self._slots.release()

    # ---------------------------------------------------------------- TCP

    def _tcp_client(self, conn):
        """Length-prefixed messages (RFC 1035 4.2.2), one upstream connection for the client's."""
        up = None
        try:
            conn.settimeout(TCP_IDLE)
            target = self.resolver()
            if not target:
                return
            up = socket.create_connection(target, timeout=TIMEOUT)
            while not self._stop.is_set():
                try:
                    head = _recv_exact(conn, 2)
                except (OSError, socket.timeout):
                    return
                query = _recv_exact(conn, struct.unpack(">H", head)[0])
                up.sendall(head + query)
                rhead = _recv_exact(up, 2)
                conn.sendall(rhead + _recv_exact(up, struct.unpack(">H", rhead)[0]))
        except (OSError, socket.timeout):
            pass
        finally:
            if up is not None:
                up.close()
            conn.close()
            self._slots.release()

    def serve_tcp(self):
        while not self._stop.is_set():
            try:
                conn, client = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(1)
                continue
            if client[0] not in self.allowed or not self._slots.acquire(False):
                conn.close()
                continue
            try:
                threading.Thread(target=self._tcp_client, args=(conn,), daemon=True).start()
            except RuntimeError:  # 0.7.1: as in serve
                conn.close()
                self._slots.release()

    def stop(self):
        self._stop.set()
        for s in (self.sock, self.tcp):
            if s is not None:
                s.close()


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
