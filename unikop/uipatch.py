"""Embed the panel into UniFi Network: Settings -> VPN gets a fourth card, "Unikop".

Nothing of UniFi's is modified. Two Network UI chunks are read, patched copies are written to
/data/unikop/ui/, and nginx serves those copies at the original URLs through exact-match
locations in our own shared-runnable-unikop-ui.conf. Remove that file and UniFi is as before.

Anchors are matched by structure, never by minified names or file hashes: each must match
exactly once, or nothing is embedded (the panel stays reachable at /proxy/network/unikop/).
A Network update renames the chunks; the maintenance timer notices and patches the new ones.
Verified against UniFi Network 11.1.61 (UniFi OS 6.0.19).
"""
import hashlib
import html
import json
import os
import re

from . import core
from .core import UnikopError, run, write_atomic
from .i18n import tr

JS_DIR = os.environ.get("UNIKOP_UI_JS_DIR", "/usr/lib/unifi/webapps/ROOT/app-unifi/react/js")
URL_PREFIX = "/app-assets/network/react/js/"
NGINX_UI_CONF = os.environ.get("UNIKOP_NGINX_UI_CONF", "/data/unifi-core/config/http/shared-runnable-unikop-ui.conf")
PANEL_URL = "/proxy/network/unikop/"
ROUTE = "[site]/settings/vpn/sections"
CARD_TITLE = "Unikop"  # the product's name: the same in every language
MARK = "/*UNIKOP-UI*/"
CHUNKS = {
    "settings": re.compile(r"^settings\.[A-Za-z0-9]+\.js$"),
    "layout": re.compile(r"^settings-vpn-layout\.[A-Za-z0-9]+\.js$"),
}


class UiPatchError(UnikopError):
    pass


def _one(pattern, text, what):
    found = list(re.finditer(pattern, text))
    if len(found) != 1:
        raise UiPatchError(tr("интерфейс UniFi изменился: %s найдено %d раз(а) вместо 1") % (what, len(found)))
    return found[0]


def patch_settings(text):
    """Add the route [site]/settings/vpn/sections next to the VPN Client route, rendering the panel."""
    if MARK in text:
        raise UiPatchError(tr("чанк уже пропатчен"))
    client = _one(r'\{id:"\[site\]/settings/vpn/client",routerPath:":site/settings/vpn/client",'
                  r'bracketPath:"\[site\]/settings/vpn/client",page:([\w$]+),layouts:\[([\w$,]+)\],'
                  r'ancestorConfigs:\[([\w$,]*)\]\}', text, tr("маршрут VPN Client"))
    page, layouts, ancestors = client.group(1), client.group(2), client.group(3)
    react = _one(r"\b%s=\(0,([\w$]+)\.lazy\)" % re.escape(page), text, tr("ленивая страница VPN Client")).group(1)
    frame = ('(0,%(r)s.lazy)(()=>Promise.resolve({default:function(){return %(r)s.createElement("iframe",'
             '{src:"%(url)s?embed=1","aria-label":%(title)s,style:{border:0,width:"100%%",display:"block",'
             'height:"calc(100vh - 230px)",minHeight:"560px",background:"transparent"}})}}))'
             % {"r": react, "url": PANEL_URL, "title": _js(CARD_TITLE)})
    route = (',%s{id:"%s",routerPath:":site/settings/vpn/sections",bracketPath:"%s",page:%s,layouts:[%s],'
             'ancestorConfigs:[%s]}' % (MARK, ROUTE, ROUTE, frame, layouts, ancestors))
    return text[:client.end()] + route + text[client.end():]


def patch_layout(text):
    """Fourth card in the VPN layout, selectable like the other three."""
    if MARK in text:
        raise UiPatchError(tr("чанк уже пропатчен"))
    keys = _one(r'([\w$]+)=\["server","client","siteToSite"\]', text, tr("список вкладок VPN"))
    text = text[:keys.start()] + '%s=["server","client","siteToSite","sections"]' % keys.group(1) + text[keys.end():]
    paths = _one(r'siteToSite:"\[site\]/settings/vpn/site-to-site"\}', text, tr("адреса вкладок VPN"))
    text = text[:paths.end() - 1] + ',sections:"%s"}' % ROUTE + text[paths.end():]
    card = _one(r'\(0,([\w$]+)\.jsx\)\(([\w$]+)\.A,\{title:\(0,\1\.jsx\)\(([\w$]+)\.sA,\{id:"COMMON_VPN_CLIENT"\}\)',
                text, tr("карточка VPN Client"))
    jsx, card_component = card.group(1), card.group(2)
    to_map = _one(r'to:([\w$]+)\.siteToSite,children:', text, tr("ссылка карточки Site-to-Site")).group(1)
    # The cards' list is closed right before the scrollable content area that holds the sub-page.
    end = _one(r'\]\}\),\(0,%s\.jsx\)\([\w$]+,\{height:"100%%",width:"100%%",flex:1,overflowY:"auto"'
               % re.escape(jsx), text, tr("конец списка карточек"))
    new_card = (',%s(0,%s.jsx)(%s.A,{title:%s,description:%s,to:%s.sections})'
                % (MARK, jsx, card_component, _js(CARD_TITLE),
                   _js(tr("VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard и AmneziaWG для UniFi")), to_map))
    return text[:end.start()] + new_card + text[end.start():]


PATCHERS = {"settings": patch_settings, "layout": patch_layout}


def ui_dir():
    """Outside the 0700 root (keys live there): nginx runs as user nginx and must read these files.
    They are only copies of UniFi's public UI chunks, nothing secret."""
    return core.P.root.rstrip("/") + "-ui"


def _readable_by_others(path):
    """Every directory on the way must be o+x and the file o+r — nginx is neither owner nor group."""
    import stat
    st = os.stat(path)
    if not st.st_mode & stat.S_IROTH:
        return False
    d = os.path.dirname(os.path.abspath(path))
    while d and d != "/":
        if not os.stat(d).st_mode & stat.S_IXOTH:
            return False
        d = os.path.dirname(d)
    return True


def manifest_path():
    return os.path.join(ui_dir(), "manifest.json")


def _active_names(js_dir):
    """Chunk names the running Network build loads, from app-unifi/manifest.json ("prefetch"), or None.
    After an update old chunks may stay on disk; only the manifest says which ones are live
    (DjGreeZ/UniFi-AmneziaWG reads the same file for the same reason)."""
    import json as _json
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(js_dir))), "manifest.json")
    try:
        with open(path, encoding="utf-8") as f:
            prefetch = _json.load(f).get("prefetch") or []
    except (OSError, ValueError, AttributeError):
        return None
    return [p.rsplit("/", 1)[-1] for p in prefetch if isinstance(p, str) and p.startswith("react/js/")]


def find_chunks(js_dir=None):
    js_dir = js_dir or JS_DIR
    try:
        names = os.listdir(js_dir)
    except OSError:
        raise UiPatchError(tr("нет каталога интерфейса Network %s") % js_dir)
    active = _active_names(js_dir)
    found = {}
    for key, rx in CHUNKS.items():
        matches = [n for n in names if rx.match(n)]
        if active is not None:
            live = [n for n in matches if n in active]
            matches = live or matches  # a manifest without this chunk: fall back to what is on disk
        if len(matches) != 1:
            raise UiPatchError(tr("чанк %s: найдено %d файлов") % (key, len(matches)))
        found[key] = os.path.join(js_dir, matches[0])
    return found


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build(js_dir=None, check_js=True):
    """Patch current chunks into ui/. Returns the manifest {key: {name, vendor_sha256}}."""
    chunks = find_chunks(js_dir)
    out_dir = ui_dir()
    os.makedirs(out_dir, exist_ok=True)
    os.chmod(out_dir, 0o755)
    legacy = os.path.join(core.P.root, "ui")  # 0.5–0.7 kept them inside the private root
    if os.path.isdir(legacy):
        import shutil
        shutil.rmtree(legacy, ignore_errors=True)
    manifest = {}
    patched = {}
    for key, path in chunks.items():
        with open(path, encoding="utf-8") as f:
            patched[key] = PATCHERS[key](f.read())
        manifest[key] = {"name": os.path.basename(path), "vendor_sha256": _sha(path)}
    for key, text in patched.items():
        dest = os.path.join(out_dir, manifest[key]["name"])
        write_atomic(dest, text, 0o644)
        if not _readable_by_others(dest):
            raise UiPatchError(tr("nginx не сможет прочитать %s (права доступа); встраивание не включено") % dest)
        if check_js and _node():
            p = run(_node(), "--check", dest, check=False)
            if p.returncode != 0:
                raise UiPatchError(tr("пропатченный %s не прошёл проверку синтаксиса: %s") % (key, p.stdout[-300:]))
    write_atomic(manifest_path(), json.dumps(manifest, indent=2), 0o644)
    return manifest


def _node():
    for cand in ("node", "/usr/bin/node"):
        from shutil import which
        path = which(cand)
        if path:
            return path
    return None


def nginx_text(manifest):
    from .system import NGINX_INCLUDES
    includes = "".join("    include %s;\n" % os.path.join(NGINX_INCLUDES, n)
                       for n in ("security.conf", "auth.conf")
                       if os.path.exists(os.path.join(NGINX_INCLUDES, n)))
    blocks = ["# UNIKOP-UI-BEGIN — unikop: patched copies of two Network UI chunks.",
              "# Delete this file (or run `unikop ui disable`) and UniFi serves its own files again."]
    for entry in manifest.values():
        blocks.append(
            "location = %s%s {\n%s    alias %s;\n    default_type application/javascript;\n"
            "    add_header Cache-Control \"no-store\" always;\n}" % (
                URL_PREFIX, entry["name"], includes, os.path.join(ui_dir(), entry["name"])))
    blocks.append("# UNIKOP-UI-END\n")
    return "\n".join(blocks)


def enable(js_dir=None):
    manifest = build(js_dir)
    previous = None
    if os.path.exists(NGINX_UI_CONF):
        with open(NGINX_UI_CONF, encoding="utf-8") as f:
            previous = f.read()
    text = nginx_text(manifest)
    if text != previous:
        write_atomic(NGINX_UI_CONF, text, 0o644)
        if run("nginx", "-t", check=False).returncode != 0:
            if previous is None:
                os.unlink(NGINX_UI_CONF)
            else:
                write_atomic(NGINX_UI_CONF, previous, 0o644)
            raise UiPatchError(tr("nginx -t не прошёл, встраивание откатано"))
        run("nginx", "-s", "reload")
    write_atomic(os.path.join(core.P.root, "ui.enabled"), "1\n", 0o600)
    _clear_failure()
    return manifest


def _failure_path():
    return os.path.join(core.P.root, "ui.failed")


def _clear_failure():
    if os.path.exists(_failure_path()):
        os.unlink(_failure_path())


def _chunk_signature(js_dir=None):
    """Names of the Network chunks now on disk: a failed patch is retried only when they change."""
    try:
        return ",".join(sorted(os.path.basename(p) for p in find_chunks(js_dir).values()))
    except UiPatchError:
        try:
            names = sorted(os.listdir(js_dir or JS_DIR))
        except OSError:
            return ""
        return ",".join(n for n in names if any(rx.match(n) for rx in CHUNKS.values()))


def disable():
    _clear_failure()
    marker = os.path.join(core.P.root, "ui.enabled")
    if os.path.exists(marker):
        os.unlink(marker)
    if os.path.exists(NGINX_UI_CONF):
        os.unlink(NGINX_UI_CONF)
        run("nginx", "-s", "reload", check=False)


def status(js_dir=None):
    enabled = os.path.exists(os.path.join(core.P.root, "ui.enabled"))
    out = {"enabled": enabled, "active": os.path.exists(NGINX_UI_CONF), "current": None, "error": None}
    try:
        with open(manifest_path()) as f:
            manifest = json.load(f)
        chunks = find_chunks(js_dir)
        out["current"] = all(os.path.basename(chunks[k]) == v["name"] and _sha(chunks[k]) == v["vendor_sha256"]
                             for k, v in manifest.items())
    except (OSError, ValueError, UnikopError) as exc:
        out["error"] = str(exc)
    return out


def maint(js_dir=None):
    """Network updated (chunks renamed or changed): re-patch, or step aside if anchors moved."""
    st = status(js_dir)
    if not st["enabled"] or st["current"]:
        return None
    signature = _chunk_signature(js_dir)
    try:
        with open(_failure_path(), encoding="utf-8") as f:
            if f.read() == signature:
                return None  # already failed on exactly these chunks; said so once
    except OSError:
        pass
    try:
        enable(js_dir)
        return tr("встраивание обновлено под новую версию Network")
    except UiPatchError as exc:
        if os.path.exists(NGINX_UI_CONF):
            os.unlink(NGINX_UI_CONF)
            run("nginx", "-s", "reload", check=False)
        write_atomic(_failure_path(), signature, 0o600)
        return tr("встраивание выключено: %s. Панель доступна по %s") % (exc, PANEL_URL)


def relabel():
    """After a language switch: patch the chunks again so the card's title follows. Errors are only
    reported: the old copies keep working."""
    try:
        if os.path.exists(os.path.join(core.P.root, "ui.enabled")) and os.path.exists(NGINX_UI_CONF):
            enable()
    except (UnikopError, OSError) as exc:
        return str(exc)
    return None


def refresh_html():
    """The page behind /refresh: Clear-Site-Data drops the cached chunks, then it opens the card."""
    return ('<!DOCTYPE html><meta charset="utf-8"><title>%s</title>\n'
            '<p style="font:14px system-ui;padding:24px">%s</p>\n'
            '<script>setTimeout(function(){location.replace("/network/default/settings/vpn/sections")},400)</script>\n'
            % (html.escape(CARD_TITLE), html.escape(tr("Обновляю интерфейс UniFi…"))))


def _js(text):
    """A JavaScript string literal for text spliced into a chunk (JSON is valid JS; no '</' to close a tag)."""
    return json.dumps(text, ensure_ascii=False).replace("</", "<\\/")
