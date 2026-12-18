"""0.5.4: the relay that dials servers with Xray's TCP mask header-custom (finalmask.py) for the core.

The core reaches such a server through a SOCKS5 outbound (its "detour"), whose password is the mask:

    core --SOCKS5 (user unikop, password = the mask)--> this relay, in the API
         --TCP--> the server: the mask exchanged first, then the connection passed on byte for byte

The core in our namespace (sing-box-extended) dials 169.254.77.1:RELAY_PORT, which sidecar.main_firewall
DNATs here, as the DNS relay; any other core dials 127.0.0.1:RELAY_PORT. Only those two sources are
answered, and only CONNECT. The SOCKS answer waits for the exchange: a server that answers with
something else than its sequence fails the core's dial, and the server is marked down as any other.

A subscription names the address and the bytes sent there, and the relay runs as root next to services
that listen on loopback only (UniFi's MongoDB among them): it never dials the gateway itself — loopback,
link-local, our own subnets and the gateway's addresses are refused, after the name is resolved.
"""
import ipaddress
import socket
import sys
import threading
import time

from . import finalmask

RELAY_HOST, RELAY_PORT = "127.0.0.1", 5397
NS_ROOT_IP, NS_IP = "169.254.77.1", "169.254.77.2"
USER = "unikop"
DIAL_TIMEOUT = 10.0      # the server's TCP connect, then the whole exchange
HANDSHAKE_TIMEOUT = 10.0
HALF_CLOSE_WAIT = 300.0  # one way ended: how long the other may still go on before both are closed
MAX_CONNECTIONS = 1024
BUF = 32768  # 0.5.6: half the memory per connection for a tenth of the speed (about 10 Gbit/s on x86)
_SPEC_CACHE = 64
# The gateway's own: what generator.GATEWAY_ONLY keeps routed connections from, and link-local
GATEWAY_NETS = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "10.77.0.0/16", "169.254.0.0/16",
                                                  "::/128", "::1/128", "fe80::/10")]
_LOCAL_TTL = 30.0
FIB_TRIE, IF_INET6 = "/proc/net/fib_trie", "/proc/net/if_inet6"
_local = {"at": 0.0, "addrs": frozenset()}
_local_lock = threading.Lock()


def read_local_addresses(fib_trie=None, if_inet6=None):
    """The gateway's own addresses: IPv4 from the kernel's LOCAL routes (/proc/net/fib_trie), IPv6 from
    /proc/net/if_inet6 — no program to run."""
    found = set()
    try:
        with open(fib_trie or FIB_TRIE) as f:
            last = None
            for line in f:
                word = line.strip()
                if word.startswith("|-- "):
                    last = word[4:]
                elif last and word.startswith("/32 host LOCAL"):
                    found.add(last)
    except OSError:
        pass
    try:
        with open(if_inet6 or IF_INET6) as f:
            for line in f:
                raw = line.split()[0] if line.strip() else ""
                if len(raw) == 32:
                    found.add(str(ipaddress.ip_address(bytes.fromhex(raw))))
    except (OSError, ValueError):
        pass
    return frozenset(found)


def local_addresses():
    """read_local_addresses, looked up again every 30 s (its LAN and WAN addresses can change)."""
    with _local_lock:
        if time.monotonic() - _local["at"] >= _LOCAL_TTL:
            _local.update(at=time.monotonic(), addrs=read_local_addresses())
        return _local["addrs"]


def public_target(ip):
    """May the relay dial this address? Not the gateway itself, nor what only it should reach."""
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return False
    if any(addr in net for net in GATEWAY_NETS if net.version == addr.version):
        return False
    return str(addr) not in local_addresses()


class TargetRefused(OSError):
    pass


def socks_outbound(tag, spec, ns):
    """The core's way to the relay for one mask; ns: the core runs in our namespace."""
    return {"type": "socks", "tag": tag, "server": NS_ROOT_IP if ns else RELAY_HOST, "server_port": RELAY_PORT,
            "version": "5", "username": USER, "password": spec}


def _recv_exact(sock, n, deadline=None):
    """n bytes; deadline (time.monotonic()): for all of them, not each recv — a client sending a byte
    every few seconds would otherwise hold a slot for as long as it likes."""
    buf = b""
    while len(buf) < n:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("handshake")
            sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def _tune(sock):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, value in (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4)):
        if hasattr(socket, opt):
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), value)


def _reply(conn, code):
    conn.sendall(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))


def _pump(src, dst, done, activity):
    """src to dst until src ends; then dst is told there is no more (half-close), as the peer did.
    activity[0]: when bytes last went either way. done: an Event set once this way has ended."""
    buf = bytearray(BUF)
    view = memoryview(buf)
    try:
        while True:
            n = src.recv_into(buf)
            if not n:
                break
            dst.sendall(view[:n])
            activity[0] = time.monotonic()
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    except OSError:
        for s in (src, dst):  # a reset on either side ends both directions
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    finally:
        done.set()


def _linger(other, activity, socks, wait):
    """One way has ended; the other may go on. A peer that never closes it would hold both sockets and
    the thread for good: once nothing has gone either way for wait seconds, both are shut.
    0.5.6: run by whichever way ended first — with the server's way first, nothing watched before."""
    while not other.wait(timeout=wait):
        if time.monotonic() - activity[0] >= wait:
            for s in socks:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            other.wait()
            return


def _both_ways(conn, up, wait):
    activity = [time.monotonic()]
    down_done, up_done = threading.Event(), threading.Event()

    def server_to_core():
        _pump(up, conn, down_done, activity)
        _linger(up_done, activity, (conn, up), wait)
    threading.Thread(target=server_to_core, daemon=True).start()
    _pump(conn, up, up_done, activity)
    _linger(down_done, activity, (conn, up), wait)


class Relay(object):
    def __init__(self, host=RELAY_HOST, port=RELAY_PORT, allowed=(RELAY_HOST, NS_IP), check_target=public_target,
                 sleep=time.sleep, max_connections=MAX_CONNECTIONS):
        self.addr = (host, port)
        self.allowed = set(allowed)
        self.sock = None
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(max_connections)
        self._check = check_target
        self._sleep = sleep
        self.half_close_wait = HALF_CLOSE_WAIT
        self._specs = {}  # password -> decoded spec (the core sends the same few again and again)
        self._lock = threading.Lock()

    def bind(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(self.addr)
        s.listen(128)
        s.settimeout(1.0)
        self.sock = s
        self.addr = s.getsockname()

    def _spec(self, password):
        with self._lock:
            spec = self._specs.get(password)
        if spec is None:
            spec = finalmask.decode(password)
            with self._lock:
                if len(self._specs) >= _SPEC_CACHE:
                    self._specs.clear()
                self._specs[password] = spec
        return spec

    def _greet(self, conn):
        """SOCKS5 with username/password (RFC 1928, 1929) -> (spec, (host, port)) or None, answered.
        0.5.6: all of it within HANDSHAKE_TIMEOUT."""
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT

        def rx(n):
            return _recv_exact(conn, n, deadline)
        ver, n = rx(2)
        methods = rx(n)
        if ver != 5 or 2 not in methods:
            conn.sendall(b"\x05\xff")
            return None
        conn.sendall(b"\x05\x02")
        if rx(1) != b"\x01":
            return None
        user = rx(rx(1)[0])
        password = rx(rx(1)[0])
        try:
            if user.decode() != USER:
                raise finalmask.MaskError("user")
            spec = self._spec(password.decode("ascii"))
        except (finalmask.MaskError, UnicodeDecodeError):
            conn.sendall(b"\x01\x01")
            return None
        conn.sendall(b"\x01\x00")
        ver, cmd, _, atyp = rx(4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, rx(4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, rx(16))
        elif atyp == 3:
            host = rx(rx(1)[0]).decode("idna")
        else:
            _reply(conn, 8)
            return None
        port = int.from_bytes(rx(2), "big")
        if ver != 5 or cmd != 1:  # CONNECT only: the masks are for TCP
            _reply(conn, 7)
            return None
        return spec, (host, port)

    def _dial(self, target):
        """The server's TCP connection, to an address checked after the name is resolved (a name could
        point at the gateway as well as an address can)."""
        host, port = target
        refused, last = False, None
        for family, kind, proto, _, addr in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
            if not self._check(addr[0]):
                refused = True
                continue
            s = socket.socket(family, kind, proto)
            s.settimeout(DIAL_TIMEOUT)
            try:
                s.connect(addr)
                return s
            except OSError as exc:
                s.close()
                last = exc
        raise last if last else TargetRefused("refused") if refused else OSError("no address")

    def _client(self, conn):
        up = None
        try:
            conn.settimeout(HANDSHAKE_TIMEOUT)
            asked = self._greet(conn)
            if not asked:
                return
            spec, target = asked
            try:
                up = self._dial(target)
            except TargetRefused:
                _reply(conn, 2)  # not allowed
                return
            except (OSError, UnicodeError):
                _reply(conn, 5)  # connection refused, unreachable or timed out: a dial error for the core
                return
            try:
                up.settimeout(DIAL_TIMEOUT)
                finalmask.client_exchange(up, spec, self._sleep)
            except (OSError, finalmask.MaskError):
                _reply(conn, 1)
                return
            _reply(conn, 0)
            conn.settimeout(None)
            up.settimeout(None)
            _tune(conn)
            _tune(up)
            _both_ways(conn, up, self.half_close_wait)
        except (OSError, ValueError, UnicodeError, RuntimeError):
            pass
        finally:
            for s in (up, conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
            self._slots.release()

    def serve(self):
        while not self._stop.is_set():
            try:
                conn, client = self.sock.accept()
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
                threading.Thread(target=self._client, args=(conn,), daemon=True).start()
            except RuntimeError:  # no thread to be had: this connection fails, the relay goes on
                conn.close()
                self._slots.release()

    def stop(self):
        self._stop.set()
        if self.sock is not None:
            self.sock.close()


def _raise_file_limit():
    """Each connection holds two sockets, and the API's service starts with the soft limit of 1024 open
    files: past ~500 connections the panel and the DNS relay in the same process would fail too. The soft
    limit goes up to the hard one (at most 65536); the relay takes what that leaves room for."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
        if soft != resource.RLIM_INFINITY and soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            soft = want
    except (ImportError, ValueError, OSError):
        return MAX_CONNECTIONS // 4
    return max(16, min(MAX_CONNECTIONS, (soft - 256) // 2))


def start():
    """Run the relay in a daemon thread for the life of the process; retry the bind if it fails."""
    relay = Relay(max_connections=_raise_file_limit())

    def loop():
        while True:
            try:
                relay.bind()
                break
            except OSError as e:
                sys.stderr.write("mask relay: %s:%d: %s\n" % (relay.addr[0], relay.addr[1], e))
                time.sleep(30)
        relay.serve()
    threading.Thread(target=loop, name="mask-relay", daemon=True).start()
    return relay


def local_detours(outbounds):
    """For the tools that run a core of their own on links (diag-sub, formats-bench): the outbounds with
    a mask (links.MASK_DETOUR) go through a relay started here, on a free port. Returns the SOCKS outbounds
    to add."""
    from .links import MASK_DETOUR
    added, relay = {}, None
    for ob in outbounds:
        detour = str(ob.get("detour") or "")
        if not detour.startswith(MASK_DETOUR):
            continue
        if relay is None:
            relay = Relay(port=0)
            relay.bind()
            threading.Thread(target=relay.serve, name="mask-relay", daemon=True).start()
        spec = detour[len(MASK_DETOUR):]
        tag = "mask-%d" % (len(added) + 1) if spec not in added else added[spec]["tag"]
        if spec not in added:
            added[spec] = dict(socks_outbound(tag, spec, ns=False), server_port=relay.addr[1])
        ob["detour"] = tag
    return list(added.values())

