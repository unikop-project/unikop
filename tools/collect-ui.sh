#!/bin/sh
# Read-only probe of a UniFi OS device (UDM-SE etc.) or UniFi OS Server container.
# Collects what is needed to embed the panel into the UniFi Network UI:
# versions, nginx include files, the Network UI bundles that define Settings → VPN.
# Changes nothing. Output: /tmp/unikop-ui-probe.tar.gz
#
#   sh collect-ui.sh            # on the gateway, as root
#
# No keys, passwords or configs with secrets are collected. routing.txt shows the gateway's routes
# (including the WAN address). Review the archive before sending.
set -u

# Messages: UNIKOP_LANG=en, else settings.language of the install, else Russian.
UNIKOP_LANG="${UNIKOP_LANG:-$(sed -n 's/.*"language"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' /data/unikop/config.json 2>/dev/null | head -n 1)}"
t() { if [ "$UNIKOP_LANG" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

OUT="$(mktemp -d /tmp/unikop-ui-probe.XXXXXX)"
trap 'rm -rf "$OUT"' EXIT INT TERM
mkdir -p "$OUT/nginx" "$OUT/bundles" "$OUT/portal"

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "uname: $(uname -srm)"
    [ -r /usr/lib/version ] && echo "firmware: $(cat /usr/lib/version)"
    command -v ubnt-device-info >/dev/null 2>&1 && {
        echo "model: $(ubnt-device-info model 2>/dev/null)"
        echo "firmware_short: $(ubnt-device-info firmware 2>/dev/null)"
    }
    command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='pkg: ${Package} ${Version}\n' \
        unifi unifi-core unifi-native ubios-udapi-server nginx 2>/dev/null
    echo "python3: $(python3 --version 2>&1)"
    echo "iptables: $(iptables -V 2>&1)"
    echo "nft: $(command -v nft >/dev/null 2>&1 && nft --version 2>&1 || echo absent)"
    echo "nginx_group: $(getent group nginx 2>/dev/null || echo absent)"
    echo "nginx_procs:"; ps -eo user,group,args 2>/dev/null | grep '[n]ginx' | sed 's/^/  /'
    echo "on_boot.d: $([ -d /data/on_boot.d ] && echo present || echo absent)"
    echo "tun: $([ -c /dev/net/tun ] && echo present || echo absent)"
    echo "tproxy_modules:"; lsmod 2>/dev/null | grep -iE 'tproxy|nft_|xt_TPROXY' | sed 's/^/  /'
} > "$OUT/info.txt" 2>&1

# nginx: UniFi's include files and the file the panel route goes into
for f in /usr/share/unifi-core/http/*.conf; do
    [ -f "$f" ] && cp "$f" "$OUT/nginx/" 2>/dev/null
done
NGX=/data/unifi-core/config/http/shared-runnable-network.conf
[ -f "$NGX" ] && cp "$NGX" "$OUT/nginx/"
ls -la /data/unifi-core/config/http/ > "$OUT/nginx/ls-data-http.txt" 2>&1
grep -rn "shared-runnable" /etc/nginx /usr/share/unifi-core 2>/dev/null | head -20 > "$OUT/nginx/includes.txt"

# Network UI: bundle listing and the bundles that define the VPN settings pages
JS=/usr/lib/unifi/webapps/ROOT/app-unifi/react/js
if [ -d "$JS" ]; then
    ls -la "$JS" > "$OUT/bundles/ls.txt" 2>&1
    for f in $(grep -l -E 'VPN_CLIENT|COMMON_SITE_TO_SITE_VPN' "$JS"/*.js 2>/dev/null); do
        cp "$f" "$OUT/bundles/"
    done
    ls "$JS"/main*.js "$JS"/runtime*.js 2>/dev/null | head -3 | while read -r f; do cp "$f" "$OUT/bundles/"; done
    # route tables of the settings area (where Settings -> VPN sub-pages are registered)
    for f in "$JS"/settings.*.js "$JS"/settings-vpn.*.js "$JS"/settings-layout.*.js "$JS"/settings-vpn-*.js; do
        [ -f "$f" ] && cp "$f" "$OUT/bundles/"
    done
else
    echo "no $JS" > "$OUT/bundles/missing.txt"
fi
find /usr/lib/unifi/webapps/ROOT/app-unifi -maxdepth 3 -name '*.html' 2>/dev/null | head -10 > "$OUT/bundles/html.txt"

PORTAL=/usr/share/unifi-core/app/node_modules/@ubnt/unifi-portal/dist/local/index.html
[ -f "$PORTAL" ] && cp "$PORTAL" "$OUT/portal/"

# Routing: where the default route lives (sing-box 1.14 looks only at table main)
{
    echo "## ip rule"; ip rule show 2>&1
    echo; echo "## ip route (main)"; ip route show table main 2>&1
    echo; echo "## default routes, all tables"; ip -4 route show table all 2>/dev/null | grep -E '^default' 
    echo; echo "## ip -6 default routes"; ip -6 route show table all 2>/dev/null | grep -E '^default'
} > "$OUT/routing.txt" 2>&1

# Is any other integration already patching the UI? (UniFi-AmneziaWG etc.)
grep -l -E 'AWG-NATIVE|UNIKOP-' "$NGX" "$JS"/*.js 2>/dev/null > "$OUT/existing-patches.txt"

tar -czf /tmp/unikop-ui-probe.tar.gz -C "$OUT" .
echo "$(t Готово Done): /tmp/unikop-ui-probe.tar.gz ($(du -h /tmp/unikop-ui-probe.tar.gz | cut -f1))"
echo "$(t "Скачайте его: scp root@<IP шлюза>:/tmp/unikop-ui-probe.tar.gz ." "Download it: scp root@<gateway IP>:/tmp/unikop-ui-probe.tar.gz .")"
