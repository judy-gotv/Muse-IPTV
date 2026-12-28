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
set -u
_gw_port="${GATEWAY_BIND_ADDR:-0.0.0.0:8081}"
_gw_port="${_gw_port##*:}"
case "$_gw_port" in
  ''|*[!0-9]*) _gw_port=8081 ;;
esac
wget -q -O - "http://127.0.0.1:$_gw_port/healthz" 2>/dev/null | grep -q '"status":"ok"' || exit 1
[ "$(wget -q -O - http://127.0.0.1:18081/healthz 2>/dev/null)" = "ok" ] || exit 1
[ "$(wget -q -O - http://127.0.0.1:18082/healthz 2>/dev/null)" = "ok" ] || exit 1
exit 0
