#!/bin/sh
# unikop installer for UniFi OS gateways (UDM-SE, UDM-Pro, UCG, UDR...).
#
#   From a checkout copied to the gateway:   sh ./install.sh
#   From a GitHub release:                   UNIKOP_REPO=owner/repo UNIKOP_VERSION=0.1.0-beta.1 sh install.sh
#     (the install.sh attached to a release already names its repository, version and archive hash:
#      curl -fsSL https://github.com/<owner>/<repo>/releases/download/v<version>/install.sh | sh)
#   From a commit:                           UNIKOP_REPO=owner/repo UNIKOP_REF=<commit> UNIKOP_SHA256=<sha256 of the tar.gz>
#   Messages in English:                     UNIKOP_LANG=en sh install.sh
#
# Installs into /data/unikop (survives reboots), downloads a pinned sing-box,
# verifies its SHA-256, writes systemd units and runs `unikop init`.
set -eu

ROOT="/data/unikop"
APP="$ROOT/app"
BIN="$ROOT/bin"

# Pinned, not "latest": sing-box 1.14.x was seen not to open its WireGuard port on
# UniFi kernels (5.4), 1.13 does. Raise only after testing on a gateway.
SB_VERSION="1.13.21"
SB_SHA256="3e30b876c9a93c19e503e2a2d6249cf05e6a26766553d4b61e1daf48223f304f"

# Filled in by tools/release.py in the install.sh attached to a release; empty in the source.
REL_REPO=""
REL_VERSION=""
REL_SHA256=""

UNIKOP_REPO="${UNIKOP_REPO:-$REL_REPO}"
UNIKOP_VERSION="${UNIKOP_VERSION:-$REL_VERSION}"
UNIKOP_VERSION="${UNIKOP_VERSION#v}"
UNIKOP_REF="${UNIKOP_REF:-main}"
UNIKOP_SHA256="${UNIKOP_SHA256:-}"
# the hash baked into a release's install.sh is for that release's archive only
if [ -z "$UNIKOP_SHA256" ] && [ -n "$REL_VERSION" ] && [ "$UNIKOP_VERSION" = "$REL_VERSION" ]; then
    UNIKOP_SHA256="$REL_SHA256"
fi

# Language: UNIKOP_LANG, else settings.language of an existing install, else Russian.
if [ -z "${UNIKOP_LANG:-}" ]; then
    for f in "$ROOT/config.json" /data/unifi-forkop/config.json; do
        [ -f "$f" ] || continue
        UNIKOP_LANG="$(sed -n 's/.*"language"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "$f" | head -n 1)"
        break
    done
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

TMP="$(mktemp -d /tmp/unikop-install.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

sha256() { sha256sum "$1" | awk '{print $1}'; }

# --- application code -------------------------------------------------------
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/unikop/cli.py" ]; then
    say "$(t "код: из локальной копии" "code: from the local copy") $SRC_DIR"
else
    [ -n "$UNIKOP_REPO" ] || die "$(t "запустите install.sh из папки проекта или задайте UNIKOP_REPO=owner/repo" "run install.sh from the project folder or set UNIKOP_REPO=owner/repo")"
    if [ -n "$UNIKOP_VERSION" ]; then
        rel="https://github.com/$UNIKOP_REPO/releases/download/v$UNIKOP_VERSION"
        say "$(t "код: скачиваю релиз" "code: downloading release") $UNIKOP_REPO v$UNIKOP_VERSION"
        curl -fsSL "$rel/unikop-$UNIKOP_VERSION.tar.gz" -o "$TMP/src.tgz" || \
            die "$(t "нет такого релиза" "no such release"): $rel/unikop-$UNIKOP_VERSION.tar.gz"
        if [ -z "$UNIKOP_SHA256" ]; then
            curl -fsSL "$rel/SHA256SUMS" -o "$TMP/SHA256SUMS" || die "$(t "в релизе нет" "not in the release:") SHA256SUMS"
            UNIKOP_SHA256="$(awk -v f="unikop-$UNIKOP_VERSION.tar.gz" '$2 == f || $2 == "*" f {print $1}' "$TMP/SHA256SUMS")"
            [ -n "$UNIKOP_SHA256" ] || die "$(t "в SHA256SUMS нет" "not in SHA256SUMS:") unikop-$UNIKOP_VERSION.tar.gz"
        fi
    else
        say "$(t "код: скачиваю" "code: downloading") $UNIKOP_REPO@$UNIKOP_REF"
        curl -fsSL "https://codeload.github.com/$UNIKOP_REPO/tar.gz/$UNIKOP_REF" -o "$TMP/src.tgz"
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

# --- unifi-forkop (the name up to 0.8) -> unikop ------------------------------
# Same keys, so the VPN Client in UniFi keeps working; the old units go first so the ports are free.
OLD_ROOT="/data/unifi-forkop"
MIGRATED=0
if [ -d "$OLD_ROOT" ] && [ ! -e "$ROOT" ]; then
    say "$(t перенос moving): $OLD_ROOT -> $ROOT ($(t "ключи и настройки сохраняются" "keys and settings are kept"))"
    # the timer and a run of it that may be going on right now, then the rest
    for u in unifi-forkop-maint.timer unifi-forkop-maint.service unifi-forkop.service unifi-forkop-api.service \
             unifi-forkop-awg.service; do
        systemctl disable --now "$u" >/dev/null 2>&1 || true
    done
    mv "$OLD_ROOT" "$ROOT"
    MIGRATED=1
elif [ -d "$OLD_ROOT" ]; then
    say "$(t "внимание: есть и $OLD_ROOT, и $ROOT — переносить нечего, старую папку удалите сами" "warning: both $OLD_ROOT and $ROOT exist — nothing is moved, remove the old folder yourself")"
fi
# The running configs name files by absolute path. Rewrite the old root in them (also on a re-run
# after an install that stopped half-way), so they work even if the rebuild below does not.
if [ -d "$ROOT/run" ] && grep -rqs "$OLD_ROOT/" "$ROOT/run"; then
    grep -rls "$OLD_ROOT/" "$ROOT/run" | while IFS= read -r f; do
        sed -i "s#$OLD_ROOT/#$ROOT/#g" "$f"
    done
    MIGRATED=1
fi

mkdir -p "$ROOT" "$BIN"
chmod 700 "$ROOT"
rm -rf "$APP.new"
mkdir -p "$APP.new"
cp -R "$SRC_DIR/unikop" "$SRC_DIR/bin" "$APP.new/"
[ -d "$SRC_DIR/examples" ] && cp -R "$SRC_DIR/examples" "$APP.new/"
find "$APP.new" -name '__pycache__' -type d -prune -exec rm -rf {} +
chmod 755 "$APP.new/bin/unikop"
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"
rm -rf "$APP.old"

# --- sing-box ---------------------------------------------------------------
want_ver="$SB_VERSION"
have_ver="$("$BIN/sing-box" version 2>/dev/null | awk 'NR==1{print $3}' || true)"
if [ "$have_ver" != "$want_ver" ]; then
    asset="sing-box-${SB_VERSION}-linux-${ARCH}.tar.gz"
    say "sing-box: $(t скачиваю downloading) $asset"
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SB_VERSION}/${asset}" -o "$TMP/sb.tgz"
    got_sha="$(sha256 "$TMP/sb.tgz")"
    [ "$got_sha" = "$SB_SHA256" ] || die "$(t "SHA-256 sing-box не совпал" "sing-box SHA-256 mismatch"): $got_sha"
    mkdir "$TMP/sb"
    tar -xzf "$TMP/sb.tgz" -C "$TMP/sb"
    sb="$(find "$TMP/sb" -type f -name sing-box | head -n 1)"
    [ -n "$sb" ] || die "$(t "в архиве нет бинарника sing-box" "no sing-box binary in the archive")"
    chmod 755 "$sb"
    "$sb" version >/dev/null || die "$(t "sing-box не запускается на этом устройстве" "sing-box does not run on this device")"
    mv -f "$sb" "$BIN/sing-box"
else
    say "sing-box: $have_ver $(t "уже установлен" "already installed")"
fi
# bin/core points at the selected core (sing-box or sing-box-forkop); keep an existing choice.
[ -L "$BIN/core" ] || ln -sfn sing-box "$BIN/core"

# --- units, config, keys ----------------------------------------------------
"$APP/bin/unikop" migrate-legacy || true
"$APP/bin/unikop" install-units
"$APP/bin/unikop" init
[ "$LANG_GIVEN" = 1 ] && "$APP/bin/unikop" language "$UNIKOP_LANG"
# An update: the running panel API still has the old code loaded; give it the new one.
systemctl try-restart unikop-api.service >/dev/null 2>&1 || true
if [ "$MIGRATED" = 1 ] && [ -f "$ROOT/run/config.json" ]; then
    # the old runtime config points at /data/unifi-forkop: rebuild it under the new paths
    "$APP/bin/unikop" apply || say "$(t "предупреждение: unikop apply не прошёл, повторите после установки" "warning: unikop apply failed, run it again after the install")"
fi

PANEL_NOTE=""
if [ "${UNIKOP_WEB:-1}" = 1 ]; then
    if "$APP/bin/unikop" web enable; then
        PANEL_NOTE="$(t "Панель: https://<IP шлюза>/proxy/network/unikop/ (вход под администратором UniFi)" "Panel: https://<gateway IP>/proxy/network/unikop/ (sign in as a UniFi administrator)")"
        if [ "${UNIKOP_UI:-1}" = 1 ]; then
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
        fi
    else
        PANEL_NOTE="$(t "Панель не включилась (см. ошибку выше); ядро работает. Повторить: unikop web enable" "The panel was not enabled (see the error above); the core is running. To retry: unikop web enable")"
    fi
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
if [ ! -d /data/on_boot.d ]; then
    say ""
    say "$(t "Примечание: после обновления прошивки UniFi OS юниты systemd стираются." "Note: a UniFi OS firmware update wipes the systemd units.")"
    say "$(t "Тогда выполните" "Then run"): $APP/bin/unikop boot  ($(t "или поставьте unifi-common для автоматического восстановления" "or install unifi-common to restore them automatically"))."
fi
