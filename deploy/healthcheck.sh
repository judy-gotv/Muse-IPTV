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
# B44-L15: never route the loopback probe through a proxy from
# the environment (HTTP_PROXY etc. are now passable via compose).
fetch() { env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u all_proxy -u ALL_PROXY wget -q --no-proxy --timeout=3 --tries=1 -O - "$1" 2>/dev/null; }
host_of() { # host_of 地址 -> 绑定主机（通配则空）
  # B42-L17: a gateway bound to a specific non-loopback IP
  # (or IPv6) used to be probed on 127.0.0.1 forever and
  # reported permanently unhealthy.
  case "$1" in
    \[\]*\]:*) _h="${1%%\]:*}]" ;;
    *:*) _h="${1%:*}" ;;
    *) _h="" ;;
  esac
  case "$_h" in
    ''|0.0.0.0|'[::]'|::) echo "" ;;
    *) echo "$_h" ;;
  esac
}
check_gateway() {
  # B42-M14/L17: MODE=all pins the gateway to 0.0.0.0:8081 in
  # the entrypoint, so probe loopback 8081 regardless of any
  # GATEWAY_BIND_ADDR in the env file. Single-service
  # MODE=gateway follows the actual bind host/port.
  if [ "${MODE:-all}" = "all" ]; then
    _gw_port=8081
    _gw_host=""
  else
    _gw_port="$(port_of "${GATEWAY_BIND_ADDR:-0.0.0.0:8081}" 8081)"
    _gw_host="$(host_of "${GATEWAY_BIND_ADDR:-0.0.0.0:8081}")"
  fi
  if [ -n "$_gw_host" ]; then
    fetch "http://$_gw_host:$_gw_port/healthz" | grep -q '"status":"ok"'
    return
  fi
  # G-M3: probe via 127.0.0.2 first (Linux loopback /8) so the
  # probe peer differs from a same-host reverse proxy on
  # 127.0.0.1 and can use the gateway reserve pools even when
  # 127.0.0.1 is a trusted proxy; fall back to 127.0.0.1 when
  # the gateway binds that exact address only.
  fetch "http://127.0.0.2:$_gw_port/healthz" | grep -q '"status":"ok"' && return 0
  fetch "http://127.0.0.1:$_gw_port/healthz" | grep -q '"status":"ok"'
}
check_bind_ok() { # check_bind_ok 地址 默认端口 期望body(ok|status)
  _port="$(port_of "$1" "$2")"
  _host="$(host_of "$1")"
  [ -n "$_host" ] || _host="127.0.0.1"
  if [ "$3" = "ok" ]; then
    [ "$(fetch "http://$_host:$_port/healthz")" = "ok" ]
  else
    fetch "http://$_host:$_port/healthz" | grep -q '"status":"ok"'
  fi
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
    check_bind_ok "${BIND_ADDR:-0.0.0.0:8080}" 8080 status || exit 1
    ;;
  portal)
    # B37-M6: same precedence as the binary/entrypoint:
    # IPTV_PORTAL_ADDR > LEPTOS_SITE_ADDR > 8081.
    check_bind_ok "${IPTV_PORTAL_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8081}}" 8081 ok || exit 1
    ;;
  admin)
    check_bind_ok "${IPTV_ADMIN_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8082}}" 8082 ok || exit 1
    ;;
  worker)
    # No HTTP port: healthy iff the worker process exists.
    # B42-L17: match the exe path basename first; comm alone
    # let any same-name process in the container fake health.
    _found=0
    for _exe in /proc/[0-9]*/exe; do
      # B44-L15: a zombie worker is dead, not healthy; its exe
      # link/comm linger until reaped.
      _pid_dir="${_exe%/exe}"
      if [ -r "$_pid_dir/status" ] && grep -q '^State:[[:space:]]*Z' "$_pid_dir/status" 2>/dev/null; then
        continue
      fi
      _target="$(readlink "$_exe" 2>/dev/null || true)"
      _target="${_target% (deleted)}"
      case "$_target" in
        */iptv-worker) _found=1; break ;;
      esac
      if [ -z "$_target" ]; then
        _comm="${_exe%/exe}/comm"
        if [ -r "$_comm" ] && [ "$(cat "$_comm" 2>/dev/null)" = "iptv-worker" ]; then
          _found=1
          break
        fi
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
