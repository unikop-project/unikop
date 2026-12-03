#!/bin/sh
# unikop installer for UniFi OS gateways (UDM-SE, UDM-Pro, UCG, UDR...).
#
#   From a checkout copied to the gateway:   sh ./install.sh
#   From GitHub (once published):            UNIKOP_REPO=owner/repo sh install.sh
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

UNIKOP_REPO="${UNIKOP_REPO:-}"
UNIKOP_REF="${UNIKOP_REF:-main}"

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

TMP="$(mktemp -d /tmp/unikop-install.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

sha256() { sha256sum "$1" | awk '{print $1}'; }

# --- application code -------------------------------------------------------
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
if [ -n "$SRC_DIR" ] && [ -f "$SRC_DIR/unikop/cli.py" ]; then
    say "код: из локальной копии $SRC_DIR"
else
    [ -n "$UNIKOP_REPO" ] || die "запустите install.sh из папки проекта или задайте UNIKOP_REPO=owner/repo"
    say "код: скачиваю $UNIKOP_REPO@$UNIKOP_REF"
    curl -fsSL "https://codeload.github.com/$UNIKOP_REPO/tar.gz/$UNIKOP_REF" -o "$TMP/src.tgz"
    mkdir "$TMP/src"
    tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1
    SRC_DIR="$TMP/src"
    [ -f "$SRC_DIR/unikop/cli.py" ] || die "в архиве нет unikop/cli.py"
fi

# --- unifi-forkop (the name up to 0.8) -> unikop ------------------------------
# Same keys, so the VPN Client in UniFi keeps working; the old units go first so the ports are free.
OLD_ROOT="/data/unifi-forkop"
MIGRATED=0
if [ -d "$OLD_ROOT" ] && [ ! -e "$ROOT" ]; then
    say "перенос: $OLD_ROOT -> $ROOT (ключи и настройки сохраняются)"
    for u in unifi-forkop-maint.timer unifi-forkop.service unifi-forkop-api.service unifi-forkop-awg.service; do
        systemctl disable --now "$u" >/dev/null 2>&1 || true
    done
    mv "$OLD_ROOT" "$ROOT"
    MIGRATED=1
elif [ -d "$OLD_ROOT" ]; then
    say "внимание: есть и $OLD_ROOT, и $ROOT — переносить нечего, старую папку удалите сами"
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
"$APP/bin/unikop" migrate-legacy || true
"$APP/bin/unikop" install-units
"$APP/bin/unikop" init
if [ "$MIGRATED" = 1 ] && [ -f "$ROOT/run/config.json" ]; then
    # the old runtime config points at /data/unifi-forkop: rebuild it under the new paths
    "$APP/bin/unikop" apply || say "предупреждение: unikop apply не прошёл, повторите после установки"
fi

PANEL_NOTE=""
if [ "${UNIKOP_WEB:-1}" = 1 ]; then
    if "$APP/bin/unikop" web enable; then
        PANEL_NOTE="Панель: https://<IP шлюза>/proxy/network/unikop/ (вход под администратором UniFi)"
        if [ "${UNIKOP_UI:-1}" = 1 ]; then
            if UI_OUT="$("$APP/bin/unikop" ui enable 2>&1)"; then
                PANEL_NOTE="$PANEL_NOTE
Встроено в UniFi: Settings → VPN → «Секции». Один раз откройте https://<IP шлюза>/proxy/network/unikop/refresh
(если раздел не появился — сбросьте кеш браузера для этого адреса)"
            else
                PANEL_NOTE="$PANEL_NOTE
Встроить в меню UniFi не удалось: $UI_OUT
Панель работает по прямой ссылке. Повторить: unikop ui enable"
            fi
        fi
    else
        PANEL_NOTE="Панель не включилась (см. ошибку выше); ядро работает. Повторить: unikop web enable"
    fi
fi

say ""
say "Установлено."
[ -n "$PANEL_NOTE" ] && say "$PANEL_NOTE"
say ""
say "Дальше (в панели или по SSH):"
say "  1. Добавьте подключения и секции, нажмите «Применить» (или правьте $ROOT/config.json и unikop apply)"
say "  2. Скачайте .conf точки входа (Обзор → «Скачать .conf» или unikop wg-conf main -o /tmp/main.conf)"
say "     и загрузите его в UniFi: Settings → VPN → VPN Client → Create New → WireGuard"
say "  3. Policy Engine → Policy Table: направьте устройства/VLAN в этот VPN Client"
if [ ! -d /data/on_boot.d ]; then
    say ""
    say "Примечание: после обновления прошивки UniFi OS юниты systemd стираются."
    say "Тогда выполните: $APP/bin/unikop boot  (или поставьте unifi-common для автоматического восстановления)."
fi
