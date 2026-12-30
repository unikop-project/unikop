#!/bin/sh
# unikop installer for UniFi OS gateways (UDM-SE, UDM-Pro, UCG, UDR...).
#
#   From a checkout copied to the gateway:   sh ./install.sh
#   From a GitHub release:                   UNIKOP_REPO=owner/repo UNIKOP_VERSION=0.1.0-beta.1 sh install.sh
#     (the install.sh attached to a release already names its repository, version and archive hash:
#      curl -fsSL https://github.com/<owner>/<repo>/releases/download/v<version>/install.sh | sh)
#   From a commit:                           UNIKOP_REPO=owner/repo UNIKOP_REF=<commit> UNIKOP_SHA256=<sha256 of the tar.gz>
#   Messages in English:                     UNIKOP_LANG=en sh install.sh
#   Where GitHub is slow or blocked:         ... | sh -s -- --mirror https://gh-proxy.com/ [--proxy http://host:port]
#     (or UNIKOP_MIRROR=… UNIKOP_PROXY=…). The mirror is tried after GitHub, and only for files whose
#     SHA-256 is known beforehand: the release archive and the core. Both are kept for the panel's updates.
#
# Installs into /data/unikop (survives reboots), downloads the pinned core (sing-box-extended),
# verifies its SHA-256, writes systemd units and runs `unikop init`.
set -eu
# Everything runs from main(), called on the last line: piped from curl, the shell has then read the
# whole script before the first command, so a dropped download cannot run half of it.
main() {

# --mirror URL, --proxy URL (also --mirror=URL); the environment's UNIKOP_MIRROR / UNIKOP_PROXY otherwise
# Only what was given is saved: --proxy alone keeps a mirror saved before.
MIRROR_GIVEN=0
PROXY_GIVEN=0
[ -n "${UNIKOP_MIRROR+x}" ] && MIRROR_GIVEN=1
[ -n "${UNIKOP_PROXY+x}" ] && PROXY_GIVEN=1
while [ $# -gt 0 ]; do
    case "$1" in
        --mirror|--proxy)
            # 0.4.8: «shift 2» with one argument left is a fatal error in dash
            [ $# -ge 2 ] || { printf '%s: a URL is needed after it\n' "$1" >&2; exit 2; }
            if [ "$1" = --mirror ]; then UNIKOP_MIRROR="$2"; MIRROR_GIVEN=1; else UNIKOP_PROXY="$2"; PROXY_GIVEN=1; fi
            shift 2 ;;
        --mirror=*) UNIKOP_MIRROR="${1#*=}"; MIRROR_GIVEN=1; shift ;;
        --proxy=*) UNIKOP_PROXY="${1#*=}"; PROXY_GIVEN=1; shift ;;
        *) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done
UNIKOP_MIRROR="${UNIKOP_MIRROR:-}"
UNIKOP_PROXY="${UNIKOP_PROXY:-}"
# 0.4.8: checked before anything is downloaded, by the same rules as `unikop source` (unikop/mirror.py):
# a value curl takes but unikop refuses would stop the install half-way, after the old version is gone.
case "$UNIKOP_MIRROR" in
    "") ;;
    *[!A-Za-z0-9._~:/%+=,-]*|*://*@*) printf -- '--mirror: https://host/… without a login or parameters\n' >&2; exit 2 ;;
    https://[A-Za-z0-9]*) ;;
    *) printf -- '--mirror: https://host/… without a login or parameters\n' >&2; exit 2 ;;
esac
case "$UNIKOP_MIRROR" in ""|*/) ;; *) UNIKOP_MIRROR="$UNIKOP_MIRROR/" ;; esac
case "$UNIKOP_PROXY" in "") ;; http://*) ;; *://*) UNIKOP_PROXY="bad" ;; *) UNIKOP_PROXY="http://$UNIKOP_PROXY" ;; esac
case "${UNIKOP_PROXY%/}" in
    "") ;;
    http://[A-Za-z0-9]*:[0-9]*)
        _hp="${UNIKOP_PROXY#http://}"; _hp="${_hp%/}"
        case "$_hp" in
            *[!A-Za-z0-9.:-]*|*:*:*|*:|*:*[!0-9]*) printf -- '--proxy: http://host:port without a login or password\n' >&2; exit 2 ;;
        esac
        _port="${_hp##*:}"
        while [ "${#_port}" -gt 1 ] && [ "${_port#0}" != "$_port" ]; do _port="${_port#0}"; done
        if [ "${#_port}" -gt 5 ] || [ "$_port" -lt 1 ] || [ "$_port" -gt 65535 ]; then
            printf -- '--proxy: the port is 1-65535\n' >&2; exit 2
        fi ;;
    *) printf -- '--proxy: http://host:port without a login or password\n' >&2; exit 2 ;;
esac

ROOT="/data/unikop"
APP="$ROOT/app"
BIN="$ROOT/bin"

# Filled in by tools/release.py in the install.sh attached to a release; empty in the source.
REL_REPO=""
REL_VERSION=""
REL_SHA256=""

UNIKOP_REPO="${UNIKOP_REPO:-$REL_REPO}"
# A commit asked for by UNIKOP_REF wins over the release this script came with.
if [ -z "${UNIKOP_VERSION:-}" ] && [ -z "${UNIKOP_REF:-}" ]; then UNIKOP_VERSION="$REL_VERSION"; fi
UNIKOP_VERSION="${UNIKOP_VERSION:-}"
UNIKOP_VERSION="${UNIKOP_VERSION#v}"
UNIKOP_REF="${UNIKOP_REF:-main}"
UNIKOP_SHA256="${UNIKOP_SHA256:-}"
# the hash baked into a release's install.sh is for that release's archive only
if [ -z "$UNIKOP_SHA256" ] && [ -n "$REL_VERSION" ] && [ "$UNIKOP_VERSION" = "$REL_VERSION" ]; then
    UNIKOP_SHA256="$REL_SHA256"
fi

# Language: UNIKOP_LANG, else settings.language of an existing install, else Russian.
if [ -z "${UNIKOP_LANG:-}" ]; then
    if [ -f "$ROOT/config.json" ]; then
        UNIKOP_LANG="$(sed -n 's/.*"language"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "$ROOT/config.json" | head -n 1)"
    fi
    LANG_GIVEN=0
else
    LANG_GIVEN=1
fi
case "${UNIKOP_LANG:-}" in en) ;; *) UNIKOP_LANG=ru ;; esac
export UNIKOP_LANG  # the unikop commands below speak the same language

say() { printf '%s\n' "$*"; }
# t "русский" "English": the text in the chosen language
t() { if [ "$UNIKOP_LANG" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
die() { printf '%s: %s\n' "$(t ошибка error)" "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "$(t "запускайте от root" "run as root")"
[ -d /data ] || die "$(t "нет /data — это не похоже на UniFi OS" "no /data — this does not look like UniFi OS")"
case "$(uname -m)" in
    aarch64|arm64) ARCH=arm64 ;;
    *) die "$(t "поддерживается только arm64, а здесь" "only arm64 is supported, this is") $(uname -m)" ;;
esac
command -v python3 >/dev/null 2>&1 || die "$(t "нужен" "required:") python3"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' || die "$(t "нужен" "required:") python3 >= 3.7"
command -v iptables >/dev/null 2>&1 || die "$(t "нужен" "required:") iptables"
command -v curl >/dev/null 2>&1 || die "$(t "нужен" "required:") curl"
command -v systemctl >/dev/null 2>&1 || die "$(t "нужен" "required:") systemd"

# Printed on every install and update (the panel's updates run this script too, without a terminal: no prompt).
say "$(t "unikop — проект в ранней стадии разработки. Используйте на свой страх и риск: автор не несёт ответственности" "unikop is an early-stage project. Use at your own risk: the author is not responsible")"
say "$(t "за сбои сети, потерю доступа к шлюзу, данных или настроек и другие возможные проблемы. ПО предоставляется «как есть»." "for network outages, losing access to the gateway, data or settings, or any other problems. The software is provided as is.")"
say ""

TMP="$(mktemp -d /tmp/unikop-install.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

sha256() { sha256sum "$1" | awk '{print $1}'; }
# curl through the proxy, when one is given
dl() { if [ -n "$UNIKOP_PROXY" ]; then curl -fsSL -x "$UNIKOP_PROXY" "$@"; else curl -fsSL "$@"; fi; }
# A file whose SHA-256 is known: from GitHub, else from the mirror. dl_pinned URL OUT SHA256
dl_pinned() {
    if dl "$1" -o "$2" && [ "$(sha256 "$2")" = "$3" ]; then return 0; fi
    [ -n "$UNIKOP_MIRROR" ] || return 1
    say "$(t "GitHub не отдал файл — пробую зеркало" "GitHub did not give the file — trying the mirror") $UNIKOP_MIRROR"
    dl "$UNIKOP_MIRROR$1" -o "$2" && [ "$(sha256 "$2")" = "$3" ]
}

# --- application code -------------------------------------------------------
# A local copy only when this script is a file in one: piped from curl, $0 is the shell, and whatever
# folder the shell stands in must not be installed unchecked in place of the release.
SRC_DIR=""
case "$(basename -- "$0")" in
    sh|-sh|bash|-bash|dash|-dash|ash|-ash|zsh|-zsh) ;;
    *) [ -f "$0" ] && SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)" ;;
esac
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/unikop/cli.py" ]; then
    say "$(t "код: из локальной копии" "code: from the local copy") $SRC_DIR"
else
    [ -n "$UNIKOP_REPO" ] || die "$(t "запустите install.sh из папки проекта или задайте UNIKOP_REPO=owner/repo" "run install.sh from the project folder or set UNIKOP_REPO=owner/repo")"
    if [ -n "$UNIKOP_VERSION" ]; then
        rel="https://github.com/$UNIKOP_REPO/releases/download/v$UNIKOP_VERSION"
        say "$(t "код: скачиваю релиз" "code: downloading release") $UNIKOP_REPO v$UNIKOP_VERSION"
        if [ -z "$UNIKOP_SHA256" ]; then
            # never from the mirror: the hash is what makes the mirror's archive safe to take
            dl "$rel/SHA256SUMS" -o "$TMP/SHA256SUMS" || die "$(t "не скачался SHA256SUMS релиза (с GitHub, не с зеркала): возьмите install.sh этого релиза — в нём хеш уже записан" "the release's SHA256SUMS did not download (from GitHub, not the mirror): use this release's install.sh — it carries the hash")"
            UNIKOP_SHA256="$(awk -v f="unikop-$UNIKOP_VERSION.tar.gz" '$2 == f || $2 == "*" f {print $1}' "$TMP/SHA256SUMS")"
            [ -n "$UNIKOP_SHA256" ] || die "$(t "в SHA256SUMS нет" "not in SHA256SUMS:") unikop-$UNIKOP_VERSION.tar.gz"
        fi
        dl_pinned "$rel/unikop-$UNIKOP_VERSION.tar.gz" "$TMP/src.tgz" "$UNIKOP_SHA256" || \
            die "$(t "не скачался архив релиза или его SHA-256 не совпал" "the release archive did not download or its SHA-256 does not match"): $rel/unikop-$UNIKOP_VERSION.tar.gz"
    else
        say "$(t "код: скачиваю" "code: downloading") $UNIKOP_REPO@$UNIKOP_REF"
        src="https://codeload.github.com/$UNIKOP_REPO/tar.gz/$UNIKOP_REF"
        if [ -n "$UNIKOP_SHA256" ]; then
            dl_pinned "$src" "$TMP/src.tgz" "$UNIKOP_SHA256" || true  # checked just below, with its message
        else
            dl "$src" -o "$TMP/src.tgz"
        fi
    fi
    if [ -n "$UNIKOP_SHA256" ]; then
        [ "$(sha256 "$TMP/src.tgz")" = "$UNIKOP_SHA256" ] || \
            die "$(t "SHA-256 архива кода не совпадает с UNIKOP_SHA256" "the code archive SHA-256 does not match UNIKOP_SHA256")"
    else
        say "$(t "внимание: код не закреплён — задайте UNIKOP_VERSION=<релиз> или UNIKOP_REF=<коммит> и UNIKOP_SHA256, чтобы ставить проверенную версию" "warning: the code is not pinned; set UNIKOP_VERSION=<release> or UNIKOP_REF=<commit> with UNIKOP_SHA256 to install a verified version")"
    fi
    mkdir "$TMP/src"
    tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1
    SRC_DIR="$TMP/src"
    [ -f "$SRC_DIR/unikop/cli.py" ] || die "$(t "в архиве нет" "not in the archive:") unikop/cli.py"
fi

# --- application files ------------------------------------------------------
mkdir -p "$ROOT" "$BIN"
chmod 700 "$ROOT"
rm -rf "$APP.new"
mkdir -p "$APP.new"
cp -R "$SRC_DIR/unikop" "$SRC_DIR/bin" "$APP.new/"
[ -d "$SRC_DIR/examples" ] && cp -R "$SRC_DIR/examples" "$APP.new/"
find "$APP.new" -name '__pycache__' -type d -prune -exec rm -rf {} +
chmod 755 "$APP.new/bin/unikop"
# --- where GitHub's files come from (0.4.8) -----------------------------------
# Kept for the panel's updates and the core; exported so the commands below use it already.
# 0.4.8: saved by the new code before it replaces the old one: a refused value leaves the old version in place.
# One call: both are saved or neither.
if [ "$MIRROR_GIVEN" = 1 ] && [ "$PROXY_GIVEN" = 1 ]; then
    export UNIKOP_MIRROR UNIKOP_PROXY
    "$APP.new/bin/unikop" source --mirror "$UNIKOP_MIRROR" --proxy "$UNIKOP_PROXY" || die "$(t "неверное зеркало или прокси (см. выше)" "a wrong mirror or proxy (see above)")"
elif [ "$MIRROR_GIVEN" = 1 ]; then
    export UNIKOP_MIRROR
    "$APP.new/bin/unikop" source --mirror "$UNIKOP_MIRROR" || die "$(t "неверное зеркало (см. выше)" "a wrong mirror (see above)")"
elif [ "$PROXY_GIVEN" = 1 ]; then
    export UNIKOP_PROXY
    "$APP.new/bin/unikop" source --proxy "$UNIKOP_PROXY" || die "$(t "неверный прокси (см. выше)" "a wrong proxy (see above)")"
fi

# --- core ---------------------------------------------------------------------
# sing-box-extended (1.14 with AmneziaWG and xhttp, in its own network namespace) is the core of a new
# install; an existing choice is kept. The pinned build and its SHA-256 are in unikop/core.py (CORES),
# the download is checked against them. Upstream sing-box 1.13 and sing-box-forkop are alternatives,
# downloaded only when chosen (Settings → «Ядро» or `unikop core use NAME`).
# 0.7.1: by the new code before it replaces the old one: a core that does not download leaves the old
# version in place, and trying again does not push the last working one out of app.prev.
say "$(t "ядро: проверяю" "core: checking")"
"$APP.new/bin/unikop" core ensure || die "$(t "не удалось установить ядро (см. выше)" "could not install the core (see above)")"

# --- what the owner turned off (0.7.1) -------------------------------------------
# An update leaves it off: *.disabled. Before 0.7.1 nothing was noted, but the manifest of the patched chunks
# says that the panel and the card had been on once, so it is noted here, while the old version still tells
# itself. From 0.7.1 on the manifest says nothing: what only did not work is tried again.
if [ -f "$ROOT/config.json" ] && [ -f "$ROOT-ui/manifest.json" ] && [ -f "$APP/unikop/__init__.py" ]; then
    case "$(sed -n 's/^__version__ = "\(.*\)".*/\1/p' "$APP/unikop/__init__.py")" in
        0.[0-6].*|0.7.0*)
            for x in web ui; do
                [ -f "$ROOT/$x.enabled" ] || printf '1\n' > "$ROOT/$x.disabled"
            done ;;
    esac
fi

# --- the new code in place -----------------------------------------------------
if diff -r -x __pycache__ "$APP" "$APP.new" >/dev/null 2>&1; then
    # 0.7.1: the same code once more: app.prev keeps the version that was here before it
    rm -rf "$APP.new"
else
    # 0.8.1: the new files on the disk before the folder takes its place: a power cut within half a minute left
    # every one of them empty, and nothing could start.
    sync
    # The version from before stays as app.prev: the panel's «Вернуть предыдущую версию» goes back to it.
    rm -rf "$APP.prev"
    [ -d "$APP" ] && mv "$APP" "$APP.prev"
    mv "$APP.new" "$APP"
fi

# --- units, config, keys ----------------------------------------------------
"$APP/bin/unikop" install-units
"$APP/bin/unikop" init
sync  # 0.8.1: and the units, the config and the keys, when they are new
[ "$LANG_GIVEN" = 1 ] && "$APP/bin/unikop" language "$UNIKOP_LANG"
# An update: the running panel API still has the old code loaded; give it the new one.
systemctl try-restart unikop-api.service >/dev/null 2>&1 || true

# 0.7.1: turn_on web|ui VALUE: the value of UNIKOP_WEB / UNIKOP_UI when given (it wins, and the next update must know)
turn_on() {
    case "$2" in
        1) ;;
        "") [ -f "$ROOT/$1.enabled" ] || [ ! -f "$ROOT/$1.disabled" ] ;;
        *)
            if [ -f "$ROOT/$1.enabled" ]; then
                "$APP/bin/unikop" "$1" disable || true  # it is on: only saying that it is off would not be true
            else
                printf '1\n' > "$ROOT/$1.disabled"
            fi
            return 1 ;;
    esac
}
PANEL_NOTE=""
CARD=1
turn_on ui "${UNIKOP_UI:-}" || CARD=0  # before the panel: UNIKOP_UI=0 counts without the panel too
if turn_on web "${UNIKOP_WEB:-}"; then
    if "$APP/bin/unikop" web enable; then
        PANEL_NOTE="$(t "Панель: https://<IP шлюза>/proxy/network/unikop/ (вход под администратором UniFi)" "Panel: https://<gateway IP>/proxy/network/unikop/ (sign in as a UniFi administrator)")"
        if [ "$CARD" = 1 ]; then
            if UI_OUT="$("$APP/bin/unikop" ui enable 2>&1)"; then
                PANEL_NOTE="$PANEL_NOTE
$(t "Встроено в UniFi: Settings → VPN → «Unikop». Один раз откройте https://<IP шлюза>/proxy/network/unikop/refresh
(если раздел не появился — сбросьте кеш браузера для этого адреса)" "Embedded in UniFi: Settings → VPN → \"Unikop\". Open https://<gateway IP>/proxy/network/unikop/refresh once
(if the card does not show up, clear the browser cache for this address)")"
            else
                PANEL_NOTE="$PANEL_NOTE
$(t "Встроить в меню UniFi не удалось" "Could not embed into the UniFi menu"): $UI_OUT
$(t "Панель работает по прямой ссылке. Повторить: unikop ui enable" "The panel works by its direct link. To retry: unikop ui enable")"
            fi
        else
            PANEL_NOTE="$PANEL_NOTE
$(t "Карточка «Unikop» не встроена в меню UniFi. Встроить: unikop ui enable" "The \"Unikop\" card is not embedded in the UniFi menu. To embed it: unikop ui enable")"
        fi
    else
        PANEL_NOTE="$(t "Панель не включилась (см. ошибку выше); ядро работает. Повторить: unikop web enable" "The panel was not enabled (see the error above); the core is running. To retry: unikop web enable")"
    fi
else
    PANEL_NOTE="$(t "Панель выключена. Включить: unikop web enable" "The panel is off. To turn it on: unikop web enable")"
fi

say ""
say "$(t "Установлено" "Installed"): $("$APP/bin/unikop" --version 2>/dev/null || echo unikop)"
[ -n "$PANEL_NOTE" ] && say "$PANEL_NOTE"
say ""
say "$(t "Дальше (в панели или по SSH):" "Next (in the panel or over SSH):")"
say "  1. $(t "Добавьте подключения и секции, нажмите «Применить» (или правьте $ROOT/config.json и unikop apply)" "Add connections and sections, press \"Apply\" (or edit $ROOT/config.json and run unikop apply)")"
say "  2. $(t "Скачайте .conf точки входа (Обзор → «Скачать .conf» или unikop wg-conf main -o /tmp/main.conf)" "Download the entry point .conf (Overview → \"Download .conf\" or unikop wg-conf main -o /tmp/main.conf)")"
say "     $(t "и загрузите его в UniFi" "and upload it to UniFi"): Settings → VPN → VPN Client → Create New → WireGuard"
say "  3. Policy Engine → Policy Table: $(t "направьте устройства/VLAN в этот VPN Client" "send devices/VLANs to this VPN Client")"
# A firmware update wipes /etc/systemd/system; install-units above put the unikop-boot package into
# UniFi's package cache, which brings it (and with it the units) back. Say so either way.
PERSIST="$("$APP/bin/unikop" persist status 2>/dev/null | sed -n 's/.*"state": "\([a-z]*\)".*/\1/p' | head -n 1)"
say ""
if [ "$PERSIST" = ok ]; then
    say "$(t "После обновления прошивки UniFi OS unikop вернётся сам." "After a UniFi OS firmware update unikop comes back by itself.")"
else
    say "$(t "Примечание: обновление прошивки UniFi OS стирает юниты systemd, а вернуть их автоматически здесь не получилось." "Note: a UniFi OS firmware update wipes the systemd units, and bringing them back automatically could not be set up here.")"
    say "$(t "После обновления выполните" "After an update run"): $APP/bin/unikop boot"
fi
}

main "$@"
