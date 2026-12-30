"""Config model v3, shaped after Forkop: a section is a rule with an action; its servers are kept in the
config's own "servers" list and the section points at the ones it uses.

    {
      "version": 3,
      "entries":  [{"id": "main", "name": "Основной", "port": 51821}],
      "servers":  [                            # every server, kept once (see move_servers_to_list)
          {"type": "link", "name": "NL", "link": "vless://…"},
          {"type": "wireguard", "name": "Дом", "conf": "[Interface]…"},      # WireGuard or AmneziaWG
          {"type": "subscription", "name": "Провайдер", "url": "https://…", "user_agent": "Happ/3.6.0",
           "hwid": "", "update_interval": "1h", "prefix": "", "suffix": "", "rename": "", "patch": {},
           "filter": {"mode": "all"}},
          {"type": "json", "name": "Свой", "outbound": {...}}],
      "settings": {...},                       # DNS, traffic, updates, service (see DEFAULT_SETTINGS)
      "sections": [{
        "name": "Заблокированное", "enabled": true,
        "action": "connection" | "bypass" | "block",
        "tls_fragment": "record" | "tcp",      # «Напрямую» only: split the TLS handshake (against DPI)
        "connections": [{"type": "server", "name": "NL"}, {"type": "server", "name": "Провайдер"}],
        "urltest":  {"enabled": false, "filter": {"mode": "all"}, "url": "", "interval": "3m",
                     "tolerance": 50, "idle_timeout": "30m", "interrupt": false},
        "fallback": {"enabled": false, "groups": [{"name": "…", "mode": "only|except|rest|direct",
                     "include": [], "include_regex": "", "exclude": [], "exclude_regex": "",
                     "order": [],              # 0.8.5: servers tried first, by name (generator.group_order)
                     "urltest": false}]},
        "destinations": "example.com\\n.ru\\nfull:api.x.com\\nkeyword:google\\nregex:…\\n1.1.1.1\\n10.0.0.0/8",
        "lists": ["ru_blocked_all"],           # catalog.py: forkop, itdog:…, rf:…
        "rule_sets": [{"url": "https://…", "with_ips": false}],
        "ports": "443, 50000-65535",
        "devices": ["192.168.0.20"],           # «Только для устройств»
        "all_traffic_devices": [],             # «Весь трафик устройств»
        "entries": [],                         # UniFi: limit to these entries (empty = all)
        "all_traffic": false,                  # UniFi: everything that comes in through the entries
        "schedule": {"days": [0, 1, 2, 3, 4], "from": "09:00", "to": "18:00"}  # 0.5.0: on only then
      }]
    }

Version 1 configs (global connections and groups) are migrated on load.
"""
import copy
import ipaddress
import os
import re
from .i18n import tr

VERSION = 3  # 3: DNS through sing-box (DoH) and FakeIP by default; older configs keep UniFi DNS
ACTIONS = ("connection", "bypass", "block")
# 0.4.8: a «Напрямую» section can split the TLS handshake (sing-box ≥ 1.12): "record" — into several TLS
# records (cheap, tried first), "tcp" — into TCP segments. Against DPI that matches the server name.
TLS_FRAGMENT = ("", "record", "tcp")
CONNECTION_TYPES = ("link", "wireguard", "subscription", "json")
SHARED = "server"  # a section's reference to a server in the config's own "servers" list
FILTER_MODES = ("all", "except", "only")
FALLBACK_MODES = ("only", "except", "rest", "direct")
DNS_STRATEGIES = ("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only")
# unifi: devices ask UniFi's resolver (the ISP sees every name); singbox: their queries to the gateway
# are redirected into sing-box and resolved by the DNS servers below (DoH, through a section).
DNS_MODES = ("unifi", "singbox")
TEST_URL = "https://www.gstatic.com/generate_204"

DEFAULT_SETTINGS = {
    "dns_mode": "singbox",
    # The redirect into sing-box only for these devices or subnets (empty: the whole LAN), and FakeIP
    # only ever for them: a device routed past unikop could not reach a 198.18.x.x address.
    "dns_devices": [],
    "fakeip": True,               # the sections' domains get 198.18.x.x, dialled by name (needs dns_devices)
    # sing-box's DNS stops answering: "unifi" — devices go to UniFi's resolver meanwhile (it sees the
    # names, and so does its upstream); "none" — they stay on sing-box and get no answers until it is back
    "dns_fallback": "unifi",
    "dns_servers": ["https://1.1.1.1/dns-query"],  # empty: the gateway's own resolver
    "bootstrap_dns": [],          # empty: the gateway's own resolver
    "dns_strategy": "prefer_ipv4",
    "dns_detour_section": "",
    "static_hosts": "",
    "excluded_devices": [],
    "disable_quic": False,
    "bittorrent_direct": False,
    "update_interval": "1d",
    "latency_test_url": TEST_URL,
    "lists_via_section": "",
    "on_failure": "direct",
    "private_direct": True,
    # Off until checked on the gateway (`unikop srcip check`): see srcip.py.
    "preserve_source_ip": False,
    "log_level": "warn",
    "language": "ru",             # panel and messages: ru or en
}

V2_DNS = {"dns_mode": "unifi", "dns_servers": [], "fakeip": False}

# Built-in lists (catalog.py): forkop-lists, itdoginfo (podkop), runetfreedom. id -> (title, note).
from .catalog import LISTS as _CATALOG  # noqa: E402
COMMUNITY_LISTS = {k: (v["title"], v["note"]) for k, v in _CATALOG.items()}
# A list -> the lists it already holds: refused next to it in one section, as Forkop does.
LIST_PARTS = {k: v["parts"] for k, v in _CATALOG.items() if v["parts"]}


class ModelError(ValueError):
    pass


# Local files (subscriptions, rule sets) may only come from /data, and never from our own folder:
# it holds the WireGuard keys and the Clash secret. Tests point LOCAL_DIR elsewhere.
LOCAL_DIR = "/data"


def private_root():
    return os.path.normpath(os.environ.get("UNIKOP_ROOT", "/data/unikop"))


def local_path_ok(path):
    """Is a user-supplied local path acceptable? Plain normalized path, inside LOCAL_DIR, outside our root."""
    path = str(path)
    if not path.startswith(LOCAL_DIR.rstrip("/") + "/") or os.path.normpath(path) != path:
        return False
    root = private_root()
    return path != root and not path.startswith(root + "/")


# ---------------------------------------------------------------- field parsers (Forkop syntax)

def _lines(text):
    out = []
    for line in str(text or "").replace("\r", "").split("\n"):
        # 0.5.9: not the "//" of https://…: the refusal quoted 'https:' instead of what was written
        line = re.sub(r"\s*(#|(?<!https:)(?<!http:)//).*$", "", line).strip()
        if line:
            out.append(line)
    return out


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_*]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_-]{1,63}$")


def parse_destinations(text, where=None):
    """Forkop's «Домены и IP-адреса»: example.com, .ru, full:, keyword:, regex:, IP, subnet.
    Returns {"domain_suffix": [...], "domain": [...], "domain_keyword": [...], "domain_regex": [...],
    "ip_cidr": [...]} with only the non-empty keys."""
    where = where or tr("Домены и IP-адреса")
    out = {}

    def add(kind, value):
        out.setdefault(kind, [])
        if value not in out[kind]:
            out[kind].append(value)

    for line in _lines(text):
        low = line.lower()
        for prefix, kind in (("full:", "domain"), ("keyword:", "domain_keyword"), ("regex:", "domain_regex")):
            if low.startswith(prefix):
                value = line[len(prefix):].strip()
                if not value:
                    raise ModelError(tr("%s: пустое значение после %s") % (where, prefix))
                if kind == "domain_regex":
                    try:
                        re.compile(value)
                    except re.error as exc:
                        raise ModelError(tr("%s: неверное регулярное выражение %r — %s") % (where, value, exc))
                    if re2_problem(value):
                        raise ModelError(tr("%s: регулярное выражение %r — sing-box (RE2) не поддерживает %s")
                                         % (where, value, re2_problem(value)))
                    add(kind, value)
                elif kind == "domain":
                    add(kind, _domain(value.lower(), where))
                else:
                    add(kind, value.lower())
                break
        else:
            try:
                add("ip_cidr", str(ipaddress.ip_network(line, strict=False)))
                continue
            except ValueError:
                pass
            add("domain_suffix", _domain(low.lstrip("."), where, line))
    return out


def _domain(value, where, original=None):
    value = value.strip().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii") if any(ord(c) > 127 for c in value) else value
    except UnicodeError:
        pass
    # "*" never matches in a domain rule, and a numeric last label is a mistyped IP (1.2.3.256): Forkop
    # refuses both instead of writing a rule that silently matches nothing.
    if not DOMAIN_RE.match(value) or "*" in value or value.rsplit(".", 1)[-1].isdigit():
        raise ModelError(tr("%s: не похоже на домен или адрес: %r") % (where, original or value))
    return value


def parse_ports(text, where=None):
    """'443, 50000-65535' -> (ports, ranges as 'a:b')."""
    where = where or tr("Порты")
    ports, ranges = [], []
    for item in re.split(r"[\s,;]+", str(text or "").strip()):
        if not item:
            continue
        m = re.match(r"^(\d{1,5})(?:-(\d{1,5}))?$", item)
        if not m:
            raise ModelError(tr("%s: %r — нужен порт или диапазон вида 50000-65535") % (where, item))
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else None
        if not 0 < a < 65536 or (b is not None and not a <= b < 65536):
            raise ModelError(tr("%s: %r вне диапазона 1–65535") % (where, item))
        if b is None or a == b:
            ports.append(a)
        else:
            ranges.append("%d:%d" % (a, b))
    return ports, ranges


def parse_devices(values, where=None):
    where = where or tr("Устройства")
    out = []
    for v in values or []:
        v = re.sub(r"\s*#.*$", "", str(v)).strip()  # "192.168.0.20 # Apple TV"
        if not v:
            continue
        try:
            out.append(str(ipaddress.ip_network(v, strict=False)))
        except ValueError:
            raise ModelError(tr("%s: %r — нужен IP-адрес или подсеть") % (where, v))
    return out


def parse_hosts(text):
    """Forkop's «Статичные DNS записи»: 'address name [name...]' per line -> {name: [addresses]}."""
    hosts = {}
    for line in _lines(text):
        parts = line.split()
        try:
            addr = str(ipaddress.ip_address(parts[0]))
        except ValueError:
            raise ModelError(tr("Статичные DNS записи: %r — строка начинается с IP-адреса") % line)
        if len(parts) < 2:
            raise ModelError(tr("Статичные DNS записи: %r — после адреса нужен домен") % line)
        for name in parts[1:]:
            name = _domain(name.lower(), tr("Статичные DNS записи"))
            hosts.setdefault(name, [])
            if addr not in hosts[name]:
                hosts[name].append(addr)
    return hosts


def parse_rename(text):
    """«Переименование серверов»: 'pattern => replacement' per line, Go-style $1 / ${1}."""
    rules = []
    for line in str(text or "").replace("\r", "").split("\n"):
        if not line.strip() or line.strip().startswith("#"):
            continue
        if "=>" not in line:
            raise ModelError(tr("Переименование: %r — нужен формат «шаблон => замена»") % line.strip())
        pattern, repl = line.split("=>", 1)
        pattern, repl = pattern.strip(), repl.strip()
        try:
            rx = re.compile(go_regex(pattern))
        except re.error as exc:
            raise ModelError(tr("Переименование: неверный шаблон %r — %s") % (pattern, exc))
        # Go's expansion: $1 / ${1} are groups, $$ is a dollar, a backslash is just a character.
        groups = [int(m.group(1) or m.group(2)) for m in re.finditer(r"\$\$|\$\{(\d+)\}|\$(\d+)", repl)
                  if m.group(0) != "$$"]
        if any(g > rx.groups for g in groups):
            raise ModelError(tr("Переименование: в замене %r группа $%d, а в шаблоне групп %d")
                             % (repl, max(groups), rx.groups))
        repl = re.sub(r"\$\$|\$\{(\d+)\}|\$(\d+)|\\",
                      lambda m: "$" if m.group(0) == "$$" else "\\\\" if m.group(0) == "\\"
                      else "\\g<%s>" % (m.group(1) or m.group(2)), repl)
        rules.append((rx, repl))
    return rules


GO_DURATION_RE = re.compile(r"^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$")
INTERVAL_RE = re.compile(r"^\d+(\.\d+)?[smhd]$")
LOG_LEVELS = ("trace", "debug", "info", "warn", "error", "fatal", "panic")
# Python accepts these, Go's RE2 (sing-box domain_regex) does not: the config would pass here and
# fail `sing-box check`, taking the whole apply down.
RE2_UNSUPPORTED = ((re.compile(r"\(\?<?[=!]"), "lookaround"), (re.compile(r"\(\?>"), "atomic group"),
                   (re.compile(r"\(\?P=|\\[1-9]"), "backreference"),
                   (re.compile(r"[*+?}]\+"), "possessive quantifier"))


def re2_problem(pattern):
    for rx, what in RE2_UNSUPPORTED:
        if rx.search(pattern):
            return what
    return None


# 0.7.1: more of the same, refused where a section's rules are built (generator.py) and not on load. An odd number
# of backslashes makes the escape: "\\\\Z" is a backslash and a Z, "\\(?a" an optional bracket.
_ODD = r"(?<!\\)(?:\\\\)*"
RE2_REFUSED = ((re.compile(_ODD + r"\\([ZuUN])"), "\\%s"),
               (re.compile(_ODD + r"\(\?\("), "(?(…)"),
               (re.compile(_ODD + r"\(\?([a-zA-Z-]*[aLux][a-zA-Z-]*)[:)]"), "(?%s)"))
RE2_REPEAT = re.compile(_ODD + r"\{(\d+)(?:,(\d*))?\}")


def re2_refused(pattern):
    for rx, what in RE2_REFUSED:
        m = rx.search(pattern)
        if m:
            return what % m.group(1) if "%" in what else what
    for m in RE2_REPEAT.finditer(pattern):
        if max(int(m.group(1)), int(m.group(2) or 0)) > 1000:
            return m.group(0).lstrip("\\")
    return None


def duration_seconds(value):
    """A Go duration («1h30m», «1.5h»), as GO_DURATION_RE accepts it, in seconds."""
    unit = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600}
    return sum(float(n) * unit[u] for n, u in re.findall(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)", str(value)))


def _check_duration(value, where, rx=GO_DURATION_RE):
    if not rx.match(str(value or "").strip()):
        raise ModelError(tr("%s: %r — нужна длительность вроде 30s, 3m, 1h") % (where, value))


def go_regex(pattern):
    """Go RE2 patterns as Forkop documents them; (?i) at the start works in Python as is."""
    return pattern


def name_filter(f):
    """Filter object -> predicate(name). Modes: all, except, only (Forkop «Фильтр серверов»)."""
    f = f or {}
    mode = f.get("mode", "all")
    include = set(f.get("include") or [])
    exclude = set(f.get("exclude") or [])
    inc_rx = re.compile(go_regex(f["include_regex"])) if f.get("include_regex") else None
    exc_rx = re.compile(go_regex(f["exclude_regex"])) if f.get("exclude_regex") else None

    def ok(name):
        if name in exclude or (exc_rx and exc_rx.search(name)):
            return False
        if mode == "only":
            return name in include or bool(inc_rx and inc_rx.search(name))
        return True
    return ok


def _check_connection(c, seen, where, types):
    """One server: of a section or of the shared list. Names are unique within where they stand."""
    _expect(c, dict, tr("%s: сервер") % where)
    ctype, cname = c.get("type"), str(c.get("name", "")).strip()
    if ctype not in types:
        raise ModelError(tr("%s: неизвестный тип сервера %r") % (where, ctype))
    if not cname or "/" in cname:
        raise ModelError(tr("%s: у сервера нет имени или в нём «/»") % where)
    if cname in seen:
        raise ModelError(tr("%s: два сервера с именем %r") % (where, cname))
    seen.add(cname)
    c["name"] = cname
    # 0.5.2: «REALITY для новых серверов» — a yes or nothing, of a link or a subscription only
    pq = c.get("reality_pq")
    if pq is not None and not isinstance(pq, bool):
        raise ModelError(tr("%s: у сервера %r «REALITY для новых серверов» (reality_pq) — не true/false") % (where, cname))
    if not pq or ctype not in ("link", "subscription"):
        c.pop("reality_pq", None)
    # 0.5.3: which servers of a subscription it is for — a filter like «Фильтр серверов»; «все» is said by
    # none. Dropped unchecked where it means nothing; check_subscription checks the one that stays.
    if not reality_pq_filter_kept(c):
        c.pop("reality_pq_filter", None)
    if ctype == "json":
        from .generator import ConfigError, check_outbound
        try:
            check_outbound(c.get("outbound"), tr("сервер %r") % cname, plugin=False)
        except ConfigError as exc:
            raise ModelError(str(exc))
    if ctype == "subscription":
        check_subscription(c, cname)


def reality_pq_filter_kept(c):
    """0.5.3: does the server's reality_pq_filter say anything (the switch on, a subscription, not «все»)?"""
    pf = c.get("reality_pq_filter")
    return (bool(c.get("reality_pq")) and c.get("type") == "subscription" and bool(pf)
            and not (isinstance(pf, dict) and pf.get("mode", "all") == "all"))


def check_reality_pq_filter(c, cname):
    if reality_pq_filter_kept(c):
        _check_filter(c["reality_pq_filter"], tr("подписка %r: «REALITY для новых серверов»") % cname)


def _same_server(a, b):
    # 0.5.2: "reality_pq": false is the same as none (it is dropped once the server is checked);
    # 0.5.3: so is a reality_pq_filter that says nothing
    strip = lambda c: {k: v for k, v in c.items() if k not in ("name", "shared") and not (k == "reality_pq" and v is False)
                       and not (k == "reality_pq_filter" and not reality_pq_filter_kept(c))}
    return strip(a) == strip(b)


def move_servers_to_list(cfg):
    """Servers live only in the config's own list; a section refers to them by name. A section's own
    server (older configs, an edit over SSH, a draft from an older panel) moves there in place: the
    same server under the same name is kept once, another one with a taken name becomes «NL (Секция)»,
    and the section's URLTest and Fallback name lists follow the new name. Works in place."""
    servers = cfg.setdefault("servers", [])
    if not isinstance(servers, list):
        return cfg
    for s in cfg.get("sections") or []:
        if not isinstance(s, dict) or not isinstance(s.get("connections"), list):
            continue
        renamed = {}
        for i, c in enumerate(s["connections"]):
            if not isinstance(c, dict) or c.get("type") not in CONNECTION_TYPES:
                continue
            name = str(c.get("name", "")).strip()
            have = next((x for x in servers if isinstance(x, dict) and x.get("name") == name), None)
            if have is None or not _same_server(have, c):
                if have is not None:
                    base = "%s (%s)" % (name, str(s.get("name", "")).strip())
                    new, n = base, 2
                    while any(isinstance(x, dict) and x.get("name") == new for x in servers):
                        new, n = "%s %d" % (base, n), n + 1
                    renamed[name] = new
                    name = new
                servers.append(dict(c, name=name))
            s["connections"][i] = {"type": SHARED, "name": name}
        if renamed:
            filters = [(s.get("urltest") or {}).get("filter")] + list((s.get("fallback") or {}).get("groups") or [])
            for f in filters:
                if isinstance(f, dict):
                    for key in ("include", "exclude", "order"):
                        if isinstance(f.get(key), list):
                            f[key] = [renamed.get(x, x) for x in f[key]]
    return cfg


def section_connections(cfg, s):
    """A section's servers with the shared ones in place of their references, in the section's order.
    A shared server keeps its own name and is marked "shared" (its subscription is cached once)."""
    shared = {c["name"]: c for c in cfg.get("servers") or []}
    out = []
    for c in s.get("connections") or []:
        if c.get("type") == SHARED:
            if c.get("name") in shared:
                out.append(dict(shared[c["name"]], shared=True))
        else:
            out.append(c)
    return out


def check_subscription(c, cname):
    """Validate a subscription connection in place (fills its defaults). Also used by the panel's
    «Проверить», before the connection is saved."""
    patch = c.get("patch") or {}
    _expect(patch, dict, tr("подписка %r: patch") % cname)
    if "type" in patch:
        raise ModelError(tr("подписка %r: patch не может менять type") % cname)
    from .generator import _forbidden_field
    field = _forbidden_field(patch)
    if field:
        raise ModelError(tr("подписка %r: поле %s в patch не разрешено — ядро не читает файлы и не запускает программы")
                         % (cname, field))
    c.setdefault("user_agent", "Happ/3.6.0")
    c.setdefault("update_interval", "1h")
    _check_duration(c["update_interval"], tr("подписка %r: update_interval") % cname, INTERVAL_RE)
    c.setdefault("filter", {"mode": "all"})
    url = str(c.get("url", "")).strip()
    from .links import LinkError, app_link_url, is_app_link
    if is_app_link(url):  # 0.4.7: «Add to Happ» links carry the subscription's address
        try:
            url = c["url"] = app_link_url(url)[0]
        except LinkError as exc:
            raise ModelError(tr("подписка %r: %s") % (cname, exc))
    if not (url.startswith("https://") or local_path_ok(url)):
        raise ModelError(tr("подписка %r: нужен https-адрес или путь к файлу в %s") % (cname, LOCAL_DIR))
    parse_rename(c.get("rename", ""))
    _check_filter(c["filter"], tr("подписка %r") % cname)
    check_reality_pq_filter(c, cname)


# ---------------------------------------------------------------- normalize / validate

# 0.5.0: a section's schedule. Days 0 (Monday) … 6; a window that ends before it starts runs past
# midnight and belongs to the day it starts on; from == to is the whole day.
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def _check_schedule(s, name):
    sch = s.get("schedule")
    if not sch:
        s.pop("schedule", None)
        return
    _expect(sch, dict, tr("секция %r: расписание") % name)
    days = sch.get("days")
    if not isinstance(days, list) or not days or any(isinstance(d, bool) or d not in range(7) for d in days):
        raise ModelError(tr("секция %r: дни расписания — числа от 0 (пн) до 6 (вс), хотя бы один") % name)
    for key in ("from", "to"):
        if not TIME_RE.match(str(sch.get(key) or "")):
            raise ModelError(tr("секция %r: время расписания — ЧЧ:ММ, например 09:00") % name)
    s["schedule"] = {"days": sorted(set(days)), "from": sch["from"], "to": sch["to"]}


def schedule_on(s, now=None):
    """Whether a section is on at this moment by its schedule (always, without one)."""
    sch = s.get("schedule")
    if not sch:
        return True
    import time
    time.tzset()  # 0.7.1: the panel runs for weeks: without this it kept the time zone it was started with
    lt = time.localtime(now if now is not None else time.time())
    t = lt.tm_hour * 60 + lt.tm_min
    a, b = (int(x[:2]) * 60 + int(x[3:]) for x in (sch["from"], sch["to"]))
    today, yesterday = lt.tm_wday, (lt.tm_wday - 1) % 7
    if a == b:
        return today in sch["days"]
    if a < b:
        return today in sch["days"] and a <= t < b
    return (today in sch["days"] and t >= a) or (yesterday in sch["days"] and t < b)


def _test_url(value):
    """0.7.1: «cp.cloudflare.com/generate_204» means https://: without it the core fails every check, direct
    included, which reads as «the internet is gone», and no dead server is ever left. Mended, not
    refused: a config saved before must load."""
    if not isinstance(value, str):
        return value
    value = value.strip()
    return "https://" + value.lstrip("/") if value and "://" not in value else value


def normalize(cfg):
    """Fill defaults, migrate v1, validate. Returns a new dict; raises ModelError."""
    if not isinstance(cfg, dict):
        raise ModelError(tr("конфиг должен быть объектом"))
    version = cfg.get("version", 1)
    if not isinstance(version, int) or isinstance(version, bool):
        raise ModelError(tr("version должен быть числом"))
    if version < 2:
        cfg = migrate_v1(cfg)
    cfg = copy.deepcopy(cfg)
    if version < 3 and isinstance(cfg.get("settings", {}), dict):
        # what v2 meant by a missing key: an update must not move a working network to another DNS
        cfg["settings"] = dict(V2_DNS, **(cfg.get("settings") or {}))
    cfg["version"] = VERSION
    _expect(cfg.get("settings") or {}, dict, "settings")
    settings = dict(DEFAULT_SETTINGS)
    settings.update(cfg.get("settings") or {})
    cfg["settings"] = settings
    cfg.setdefault("entries", [{"id": "main", "name": tr("Основной"), "port": 51821}])
    _expect(cfg["entries"], list, "entries")
    for e in cfg["entries"]:
        _expect(e, dict, tr("точка входа"))
    # Servers kept once and used by any section: a provider's subscription is added (and downloaded) once.
    servers = cfg.setdefault("servers", [])
    _expect(servers, list, "servers")
    move_servers_to_list(cfg)
    shared = set()
    for c in servers:
        _check_connection(c, shared, tr("список серверов"), CONNECTION_TYPES)
    if cfg.get("core", "sing-box") not in ("sing-box", "forkop", "extended"):
        raise ModelError(tr("ядро %r: допустимо sing-box, extended или forkop") % cfg["core"])
    sections = cfg.get("sections") or []
    _expect(sections, list, "sections")
    names = set()
    for i, s in enumerate(sections):
        if not isinstance(s, dict):
            raise ModelError(tr("секция №%d должна быть объектом") % (i + 1))
        name = str(s.get("name", "")).strip()
        if not name:
            raise ModelError(tr("у секции №%d нет названия") % (i + 1))
        if "/" in name or ":" in name:
            raise ModelError(tr("название секции %r не может содержать «/» или «:»") % name)
        if name in names:
            raise ModelError(tr("две секции называются %r") % name)
        names.add(name)
        s["name"] = name
        s.setdefault("enabled", True)
        s.setdefault("action", "connection")
        # 0.4.6: the panel's colour for the section (1–8), kept whatever its place; nothing else reads it
        if "color" in s and (isinstance(s["color"], bool) or not isinstance(s["color"], int) or not 1 <= s["color"] <= 8):
            raise ModelError(tr("секция %r: цвет — число от 1 до 8") % name)
        if s["action"] not in ACTIONS:
            raise ModelError(tr("секция %r: действие %r — допустимо connection, bypass, block") % (name, s["action"]))
        if s.get("tls_fragment", "") not in TLS_FRAGMENT:
            raise ModelError(tr("секция %r: tls_fragment — допустимо record, tcp или пусто") % name)
        if not s.get("tls_fragment") or s["action"] != "bypass":
            s.pop("tls_fragment", None)  # only a «Напрямую» section splits handshakes
        _check_schedule(s, name)
        s.setdefault("connections", [])
        _expect(s["connections"], list, tr("секция %r: connections") % name)
        child = set()
        for c in s["connections"]:
            _check_connection(c, child, tr("секция %r") % name, CONNECTION_TYPES + (SHARED,))
            if c["type"] == SHARED:
                if c["name"] not in shared:
                    raise ModelError(tr("секция %r: сервера %r нет в списке серверов") % (name, c["name"]))
                for k in list(c):  # a reference carries nothing of its own
                    if k not in ("type", "name"):
                        del c[k]
        ut = s.setdefault("urltest", {"enabled": False})
        _expect(ut, dict, tr("URLTest секции %r") % name)
        if ut.get("url"):
            ut["url"] = _test_url(ut["url"])
        for key in ("interval", "idle_timeout"):
            if ut.get(key):
                _check_duration(ut[key], tr("URLTest секции %r: %s") % (name, key))
        tol = ut.get("tolerance", 50)
        if isinstance(tol, bool) or not isinstance(tol, (int, float)) or not 0 <= tol <= 10000:
            raise ModelError(tr("URLTest секции %r: tolerance — целое число мс от 0 до 10000") % name)
        ut["tolerance"] = int(tol)
        _check_filter(ut.get("filter"), tr("URLTest секции %r") % name)
        fb = s.setdefault("fallback", {"enabled": False, "groups": []})
        _expect(fb, dict, tr("Fallback секции %r") % name)
        _expect(fb.get("groups") or [], list, tr("Fallback секции %r: groups") % name)
        for g in fb.get("groups") or []:
            _expect(g, dict, tr("Fallback секции %r: группа") % name)
            if g.get("mode", "only") not in FALLBACK_MODES:
                raise ModelError(tr("Fallback секции %r: режим группы %r") % (name, g.get("mode")))
            _check_filter(dict(g, mode="only" if g.get("mode") == "only" else "except"), tr("Fallback секции %r") % name)
            if g.get("order"):  # 0.8.5
                _expect(g["order"], list, tr("Fallback секции %r: группа") % name + ", order")
                g["order"] = [str(x) for x in g["order"]]
        parse_destinations(s.get("destinations", ""), tr("секция %r, «Домены и IP-адреса»") % name)
        lists = s.setdefault("lists", [])
        _expect(lists, list, tr("секция %r: lists") % name)
        _expect(s.setdefault("rule_sets", []), list, tr("секция %r: rule_sets") % name)
        for l in lists:
            if l not in COMMUNITY_LISTS:
                raise ModelError(tr("секция %r: неизвестный встроенный список %r") % (name, l))
        for big, parts in LIST_PARTS.items():
            if big in lists:
                clash = sorted(parts & set(lists))
                if clash:
                    from .catalog import title
                    raise ModelError(tr("секция %r: %s уже входят в %s — выберите их в отдельной секции выше")
                                     % (name, ", ".join(title(c) for c in clash), title(big)))
        for rs in s.setdefault("rule_sets", []):
            if not isinstance(rs, dict):
                raise ModelError(tr("секция %r: набор правил должен быть объектом") % name)
            url = str(rs.get("url", ""))
            if not (url.startswith("https://") or local_path_ok(url)):
                raise ModelError(tr("секция %r: набор правил %r — нужен https-адрес или путь в %s") % (name, url, LOCAL_DIR))
        parse_ports(s.get("ports", ""), tr("секция %r, «Порты»") % name)
        parse_devices(s.get("devices"), tr("секция %r, «Только для устройств»") % name)
        parse_devices(s.get("all_traffic_devices"), tr("секция %r, «Весь трафик устройств»") % name)
    st = cfg["settings"]
    st["latency_test_url"] = _test_url(st["latency_test_url"])
    if st["dns_mode"] not in DNS_MODES:
        raise ModelError(tr("Режим DNS: %r") % st["dns_mode"])
    if st["dns_strategy"] not in DNS_STRATEGIES:
        raise ModelError(tr("Стратегия DNS: %r") % st["dns_strategy"])
    if st.get("dns_fallback", "unifi") not in ("unifi", "none"):
        raise ModelError(tr("dns_fallback: unifi или none"))
    if st["on_failure"] not in ("direct", "block"):
        raise ModelError(tr("on_failure: direct или block"))
    if st["log_level"] not in LOG_LEVELS:
        raise ModelError(tr("log_level %r: допустимо %s") % (st["log_level"], ", ".join(LOG_LEVELS)))
    _check_duration(st["update_interval"], "update_interval", INTERVAL_RE)
    if st["language"] not in ("ru", "en"):
        raise ModelError(tr("язык %r: допустимо %s") % (st["language"], "ru, en"))
    parse_devices(st.get("excluded_devices"), tr("Исключённые устройства"))
    if any(":" in n for n in parse_devices(st.get("dns_devices"), tr("DNS, «Только для устройств»"))):
        # the redirect and the tunnel are IPv4 only: an IPv6-only list would end up meaning the whole LAN
        raise ModelError(tr("DNS, «Только для устройств»: только IPv4-адреса и подсети"))
    if st["dns_mode"] == "singbox" and st["dns_strategy"] == "ipv6_only":
        # it applies to the devices' own queries too: none would get an IPv4 address, and the tunnel is IPv4
        raise ModelError(tr("Стратегия DNS «Только IPv6» не сочетается с DNS через sing-box: устройства "
                            "не получат IPv4-адресов, а туннель несёт только IPv4"))
    parse_hosts(st.get("static_hosts", ""))
    for key in ("dns_detour_section", "lists_via_section"):
        if st.get(key) and st[key] not in names:
            raise ModelError(tr("%s: нет секции %r") % (key, st[key]))
        sec = next((s for s in cfg["sections"] if s.get("name") == st.get(key)), None) if st.get(key) else None
        if sec is not None and sec.get("action") != "connection":
            # a direct or blocking section has no server: the queries or downloads would just go direct
            raise ModelError(tr("%s: секция %r не «через сервер» — выберите секцию с сервером") % (key, st[key]))
    from .generator import ConfigError, dns_server
    for ip in st.get("bootstrap_dns") or []:
        try:
            server = dns_server(ip, "bootstrap", "local")
            ipaddress.ip_address(server["server"])
        except (ConfigError, ValueError):
            raise ModelError(tr("Bootstrap DNS: %r — только IP-адреса") % ip)
    st["dns_servers"] = _split_dns(st.get("dns_servers"))
    for spec in st.get("dns_servers") or []:
        if str(spec).strip():
            try:
                dns_server(spec, "dns", "local")
            except ConfigError as exc:
                raise ModelError(str(exc))
    return cfg


def _split_dns(values):
    """0.7.1: «1.1.1.1, 8.8.8.8» and «1.1.1.1 # Cloudflare» on one line of «DNS-серверы» went to the core as one
    name, and no device had DNS. Only a line all of whose parts are servers is split: any other stays as
    it is, so that a config which loads today still does."""
    from .generator import ConfigError, dns_server
    if not isinstance(values, list):
        return values
    out = []
    for line in values:
        parts = [p for p in re.split(r"[\s,;]+", re.sub(r"(^|\s)#.*$", "", str(line))) if p]
        try:
            for p in parts:
                dns_server(p, "dns", "local")
        except ConfigError:
            parts = [line]
        out += parts
    return out


def _expect(value, kind, where):
    if not isinstance(value, kind):
        raise ModelError(tr("%s: ожидается %s") % (where, {dict: tr("объект"), list: tr("список")}[kind]))


def _check_filter(f, where):
    f = f or {}
    _expect(f, dict, where)
    if f.get("mode", "all") not in FILTER_MODES:
        raise ModelError(tr("%s: режим фильтра %r") % (where, f.get("mode")))
    for key in ("include_regex", "exclude_regex"):
        if f.get(key):
            try:
                re.compile(go_regex(f[key]))
            except re.error as exc:
                raise ModelError(tr("%s: неверный шаблон %r — %s") % (where, f[key], exc))


# ---------------------------------------------------------------- v1 -> v2

def _v1_connection(c):
    if "wg_conf" in c:
        return {"type": "wireguard", "name": c["tag"], "conf": c["wg_conf"]}
    if "outbound" in c:
        return {"type": "json", "name": c["tag"], "outbound": c["outbound"]}
    out = {"type": "link", "name": c["tag"], "link": c.get("link", "")}
    if c.get("allow_insecure"):
        out["allow_insecure"] = True
    return out


def _v1_subscription(sub):
    out = {"type": "subscription", "name": sub["tag"], "url": sub.get("url", ""),
           "user_agent": sub.get("user_agent", "Happ/3.6.0"), "filter": {"mode": "all"}}
    if sub.get("update_hours"):
        out["update_interval"] = "%dh" % int(sub["update_hours"])
    if sub.get("allow_insecure"):
        out["allow_insecure"] = True
    return out


def _v1_resolve(cfg, target, seen=None):
    """A v1 outbound tag -> (connections, urltest settings or None)."""
    seen = seen or set()
    conns = {c.get("tag"): c for c in cfg.get("connections") or []}
    subs = {s.get("tag"): s for s in cfg.get("subscriptions") or []}
    groups = {g.get("tag"): g for g in cfg.get("groups") or []}
    if target in conns:
        return [_v1_connection(conns[target])], None
    if target in groups and target not in seen:
        seen.add(target)
        g = groups[target]
        out, names = [], set()
        for m in g.get("members") or []:
            if m.endswith("/*") and m[:-2] in subs:
                items = [_v1_subscription(subs[m[:-2]])]
            else:
                items = _v1_resolve(cfg, m, seen)[0]
            for it in items:
                if it["name"] not in names:
                    names.add(it["name"])
                    out.append(it)
        ut = None
        if g.get("type", "urltest") == "urltest":
            ut = {"enabled": True, "url": g.get("url", TEST_URL), "interval": g.get("interval", "3m"),
                  "tolerance": int(g.get("tolerance", 50))}
        return out, ut
    return [], None


def migrate_v1(cfg):
    out = {"version": VERSION, "entries": cfg.get("entries") or [{"id": "main", "name": tr("Основной"), "port": 51821}],
           "settings": dict(DEFAULT_SETTINGS, **V2_DNS), "sections": []}
    if cfg.get("core"):
        out["core"] = cfg["core"]
    st = out["settings"]
    dns = cfg.get("dns") or {}
    if dns.get("server"):
        st["dns_servers"] = [dns["server"]]
    for key in ("on_failure", "private_direct", "log_level"):
        if key in cfg:
            st[key] = cfg[key]
    rule_sets = {r.get("tag"): r for r in cfg.get("rule_sets") or []}
    for i, s in enumerate(cfg.get("sections") or []):
        target = s.get("outbound", "direct")
        sec = {"name": (s.get("name") or tr("Секция %d") % (i + 1)).replace("/", "-").replace(":", "-"),
               "enabled": s.get("enabled", True)}
        if target == "block":
            sec["action"] = "block"
        elif target == "direct":
            sec["action"] = "bypass"
        else:
            sec["action"] = "connection"
            sec["connections"], ut = _v1_resolve(cfg, target)
            if ut:
                sec["urltest"] = ut
        lines = []
        for v in s.get("domain_suffix") or []:
            lines.append(v)
        for v in s.get("domain") or []:
            lines.append("full:" + v)
        for v in s.get("domain_keyword") or []:
            lines.append("keyword:" + v)
        for v in s.get("domain_regex") or []:
            lines.append("regex:" + v)
        lines += list(s.get("ip_cidr") or [])
        if lines:
            sec["destinations"] = "\n".join(lines)
        sec["rule_sets"] = [{"url": rule_sets[t]["url"], "with_ips": True} for t in s.get("rule_sets") or []
                            if t in rule_sets]
        ports = [str(p) for p in s.get("port") or []] + [str(r).replace(":", "-") for r in s.get("port_range") or []]
        if ports:
            sec["ports"] = ", ".join(ports)
        if s.get("entries"):
            sec["entries"] = list(s["entries"])
        if s.get("match_all"):
            sec["all_traffic"] = True
        sec["name"] = _unique_name(sec["name"], out["sections"])  # "A/B" and "A:B" both became "A-B"
        out["sections"].append(sec)
    final = cfg.get("final", "direct")
    if final != "direct":
        # A v1 kill switch (final: block) stays one: everything else is blocked, not sent direct.
        if final == "block":
            sec = {"name": tr("Остальное"), "action": "block", "all_traffic": True}
        else:
            conns, ut = _v1_resolve(cfg, final)
            sec = {"name": tr("Остальное"), "action": "connection", "connections": conns, "all_traffic": True}
            if ut:
                sec["urltest"] = ut
        sec["name"] = _unique_name(sec["name"], out["sections"])
        out["sections"].append(sec)
    return out


def _unique_name(name, sections):
    names = {x["name"] for x in sections}
    base, n = name, 2
    while name in names:
        name, n = "%s %d" % (base, n), n + 1
    return name
