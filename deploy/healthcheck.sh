#!/bin/sh
# Muse-IPTV container health probe (Dockerfile HEALTHCHECK and
# docker-compose healthcheck both call this).
# 作者: Passwd Word
# M10: assert the body, not just HTTP 200 -- the API healthz
# returns 200 with "status":"degraded" when the DB is broken, and
# a status-code-only probe reported such a container healthy.
# L9: gateway port follows GATEWAY_BIND_ADDR; entrypoint MODE=all
# fixes portal/admin at 18081/18082, so those stay literal. The
# worker has no HTTP port: entrypoint supervision exits the
# container if any of the five processes dies.
# L2: probe by MODE -- a single-service container (MODE=api etc.)
# used to run the MODE=all three-route probe and stay unhealthy
# forever. wget gets an explicit timeout/tries instead of
# relying on the HEALTHCHECK timeout to kill it.
set -u
port_of() { # port_of 地址 默认端口
  _p="${1##*:}"
  case "$_p" in
    ''|*[!0-9]*) echo "$2" ;;
    *) echo "$_p" ;;
  esac
}
fetch() { wget -q --timeout=3 --tries=1 -O - "$1" 2>/dev/null; }
check_gateway() {
  _gw_port="$(port_of "${GATEWAY_BIND_ADDR:-0.0.0.0:8081}" 8081)"
  # G-M3: probe via 127.0.0.2 first (Linux loopback /8) so the
  # probe peer differs from a same-host reverse proxy on
  # 127.0.0.1 and can use the gateway reserve pools even when
  # 127.0.0.1 is a trusted proxy; fall back to 127.0.0.1 when
  # the gateway binds that exact address only.
  fetch "http://127.0.0.2:$_gw_port/healthz" | grep -q '"status":"ok"' && return 0
  fetch "http://127.0.0.1:$_gw_port/healthz" | grep -q '"status":"ok"'
}
check_exact_ok() { [ "$(fetch "$1")" = "ok" ]; }
case "${MODE:-all}" in
  all)
    check_gateway || exit 1
    check_exact_ok "http://127.0.0.1:18081/healthz" || exit 1
    check_exact_ok "http://127.0.0.1:18082/healthz" || exit 1
    ;;
  gateway)
    check_gateway || exit 1
    ;;
  api)
    _api_port="$(port_of "${BIND_ADDR:-0.0.0.0:8080}" 8080)"
    fetch "http://127.0.0.1:$_api_port/healthz" | grep -q '"status":"ok"' || exit 1
    ;;
  portal)
    # B37-M6: same precedence as the binary/entrypoint:
    # IPTV_PORTAL_ADDR > LEPTOS_SITE_ADDR > 8081.
    _portal_port="$(port_of "${IPTV_PORTAL_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8081}}" 8081)"
    check_exact_ok "http://127.0.0.1:$_portal_port/healthz" || exit 1
    ;;
  admin)
    _admin_port="$(port_of "${IPTV_ADMIN_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8082}}" 8082)"
    check_exact_ok "http://127.0.0.1:$_admin_port/healthz" || exit 1
    ;;
  worker)
    # No HTTP port: healthy iff the worker process exists.
    _found=0
    for _comm in /proc/[0-9]*/comm; do
      [ -r "$_comm" ] || continue
      if [ "$(cat "$_comm" 2>/dev/null)" = "iptv-worker" ]; then
        _found=1
        break
      fi
    done
    [ "$_found" = "1" ] || exit 1
    ;;
  *)
    echo "unknown MODE=${MODE:-} (api|worker|portal|admin|gateway|all)" >&2
    exit 1
    ;;
esac
exit 0
