#!/bin/sh
# unifi-forkop installer for UniFi OS gateways (UDM-SE, UDM-Pro, UCG, UDR...).
#
#   From a checkout copied to the gateway:   sh ./install.sh
#   From GitHub (once published):            UFK_REPO=owner/repo sh install.sh
#
# Installs into /data/unifi-forkop (survives reboots), downloads a pinned sing-box,
# verifies its SHA-256, writes systemd units and runs `ufk init`.
set -eu

ROOT="/data/unifi-forkop"
APP="$ROOT/app"
BIN="$ROOT/bin"

# Pinned, not "latest": sing-box 1.14.x was seen not to open its WireGuard port on
# UniFi kernels (5.4), 1.13 does. Raise only after testing on a gateway.
SB_VERSION="1.13.21"
SB_SHA256="3e30b876c9a93c19e503e2a2d6249cf05e6a26766553d4b61e1daf48223f304f"

UFK_REPO="${UFK_REPO:-}"
UFK_REF="${UFK_REF:-main}"

say() { printf '%s\n' "$*"; }
die() { printf 'ошибка: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "запускайте от root"
[ -d /data ] || die "нет /data — это не похоже на UniFi OS"
case "$(uname -m)" in
    aarch64|arm64) ARCH=arm64 ;;
    *) die "поддерживается только arm64, а здесь $(uname -m)" ;;
esac
command -v python3 >/dev/null 2>&1 || die "нужен python3"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' || die "нужен python3 >= 3.7"
command -v iptables >/dev/null 2>&1 || die "нужен iptables"
command -v curl >/dev/null 2>&1 || die "нужен curl"
command -v systemctl >/dev/null 2>&1 || die "нужен systemd"

TMP="$(mktemp -d /tmp/ufk-install.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

sha256() { sha256sum "$1" | awk '{print $1}'; }

# --- application code -------------------------------------------------------
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/ufk/cli.py" ]; then
    say "код: из локальной копии $SRC_DIR"
else
    [ -n "$UFK_REPO" ] || die "запустите install.sh из папки проекта или задайте UFK_REPO=owner/repo"
    say "код: скачиваю $UFK_REPO@$UFK_REF"
    curl -fsSL "https://codeload.github.com/$UFK_REPO/tar.gz/$UFK_REF" -o "$TMP/src.tgz"
    mkdir "$TMP/src"
    tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1
    SRC_DIR="$TMP/src"
    [ -f "$SRC_DIR/ufk/cli.py" ] || die "в архиве нет ufk/cli.py"
fi

mkdir -p "$ROOT" "$BIN"
chmod 700 "$ROOT"
rm -rf "$APP.new"
mkdir -p "$APP.new"
cp -R "$SRC_DIR/ufk" "$SRC_DIR/bin" "$APP.new/"
[ -d "$SRC_DIR/examples" ] && cp -R "$SRC_DIR/examples" "$APP.new/"
find "$APP.new" -name '__pycache__' -type d -prune -exec rm -rf {} +
chmod 755 "$APP.new/bin/ufk"
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"
rm -rf "$APP.old"

# --- sing-box ---------------------------------------------------------------
want_ver="$SB_VERSION"
have_ver="$("$BIN/sing-box" version 2>/dev/null | awk 'NR==1{print $3}' || true)"
if [ "$have_ver" != "$want_ver" ]; then
    asset="sing-box-${SB_VERSION}-linux-${ARCH}.tar.gz"
    say "sing-box: скачиваю $asset"
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SB_VERSION}/${asset}" -o "$TMP/sb.tgz"
    got_sha="$(sha256 "$TMP/sb.tgz")"
    [ "$got_sha" = "$SB_SHA256" ] || die "SHA-256 sing-box не совпал: $got_sha"
    mkdir "$TMP/sb"
    tar -xzf "$TMP/sb.tgz" -C "$TMP/sb"
    sb="$(find "$TMP/sb" -type f -name sing-box | head -n 1)"
    [ -n "$sb" ] || die "в архиве нет бинарника sing-box"
    chmod 755 "$sb"
    "$sb" version >/dev/null || die "sing-box не запускается на этом устройстве"
    mv -f "$sb" "$BIN/sing-box"
else
    say "sing-box: $have_ver уже установлен"
fi
# bin/core points at the selected core (sing-box or sing-box-forkop); keep an existing choice.
[ -L "$BIN/core" ] || ln -sfn sing-box "$BIN/core"

# --- units, config, keys ----------------------------------------------------
"$APP/bin/ufk" install-units
"$APP/bin/ufk" init

PANEL_NOTE=""
if [ "${UFK_WEB:-1}" = 1 ]; then
    if "$APP/bin/ufk" web enable; then
        PANEL_NOTE="Панель: https://<IP шлюза>/proxy/network/ufk/ (вход под администратором UniFi)"
        if [ "${UFK_UI:-1}" = 1 ]; then
            if UI_OUT="$("$APP/bin/ufk" ui enable 2>&1)"; then
                PANEL_NOTE="$PANEL_NOTE
Встроено в UniFi: Settings → VPN → «Секции». Один раз откройте https://<IP шлюза>/proxy/network/ufk/refresh
(если раздел не появился — сбросьте кеш браузера для этого адреса)"
            else
                PANEL_NOTE="$PANEL_NOTE
Встроить в меню UniFi не удалось: $UI_OUT
Панель работает по прямой ссылке. Повторить: ufk ui enable"
            fi
        fi
    else
        PANEL_NOTE="Панель не включилась (см. ошибку выше); ядро работает. Повторить: ufk web enable"
    fi
fi

say ""
say "Установлено."
[ -n "$PANEL_NOTE" ] && say "$PANEL_NOTE"
say ""
say "Дальше (в панели или по SSH):"
say "  1. Добавьте подключения и секции, нажмите «Применить» (или правьте $ROOT/config.json и ufk apply)"
say "  2. Скачайте .conf точки входа (Обзор → «Скачать .conf» или ufk wg-conf main -o /tmp/main.conf)"
say "     и загрузите его в UniFi: Settings → VPN → VPN Client → Create New → WireGuard"
say "  3. Policy Engine → Policy Table: направьте устройства/VLAN в этот VPN Client"
if [ ! -d /data/on_boot.d ]; then
    say ""
    say "Примечание: после обновления прошивки UniFi OS юниты systemd стираются."
    say "Тогда выполните: $APP/bin/ufk boot  (или поставьте unifi-common для автоматического восстановления)."
fi
