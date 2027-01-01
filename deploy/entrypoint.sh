#!/bin/sh
# Muse-IPTV 容器入口。MODE=all（默认）: worker 后台 + api + 门户 + 后台，
# 再由 iptv-gateway 在 :8081 对外统一收口——MODE=all 时 API 只绑 127.0.0.1:8080、
# 门户/后台只走内部端口 18081/18082，容器外看不到它们，只看到网关一个端口。
# 对外只暴露一个端口：门户 http://服务器IP:8081、后台 http://服务器IP:8081/admin、
# 健康检查 curl http://127.0.0.1:8081/healthz；域名反代只需指到 :8081。
# MODE=api|worker|portal|admin|gateway: 只跑指定服务（compose 里分服务用；
# 单跑 portal/admin 时仍默认 8081/8082，老用法不变）。
# 作者: Passwd Word
set -e
mkdir -p /app/data

# N3/M-C：密钥持久化。优先级：显式环境变量（非空）> 数据卷持久文件
# /app/data/.secrets（每行 KEY=值）> 生成一次并写入文件复用。
# 生成只用 /dev/urandom + od（镜像内必有，不依赖 openssl/xxd）；只记
# 日志“已生成”，绝不打印值。轮换：删 /app/data/.secrets + 重启，
# 全体会话随之失效。MODE=all 单容器内五个进程共享同一份 env。
# 注意：这里只补齐密钥；Config::from_env 仍是 fail-closed 的最后一道，
# 密钥最终仍为空时 API 会拒绝启动（不要把本段逻辑绕过去）。
SECRETS_FILE=/app/data/.secrets
# B-L5: serialize secret init across containers sharing the volume
# (mkdir is atomic); stale lock from a crashed init is broken after
# ~10s so boot cannot hang forever. Lock removed on every exit path
# of this section.
SECRETS_LOCK=/app/data/.secrets.lock.d
# M6: lock ownership token. Breaking a stale lock must never let a
# waiter enter the critical section without holding the lock (the
# old `mkdir || break` did exactly that, and the original holder's
# unconditional `rm -rf` could delete a new holder's lock, forking
# the secrets across containers). Stale break = atomic rename of
# the lock dir aside (only one breaker wins the rename), then loop
# back and win a fresh mkdir before touching the secrets file.
# The lock is only removed by its owner (token match).
LOCK_TOKEN="$$-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LOCK_HELD=0
release_secrets_lock() {
  # B42-L16: also release when we hold the lock but died
  # before writing the owner file (trap is armed right after
  # mkdir now); a waiter cannot have broken it inside the
  # 10s same-owner observation window.
  if [ -f "$SECRETS_LOCK/owner" ] && [ "$(cat "$SECRETS_LOCK/owner" 2>/dev/null)" = "$LOCK_TOKEN" ]; then
    rm -rf "$SECRETS_LOCK"
  elif [ "$LOCK_HELD" = "1" ] && [ ! -f "$SECRETS_LOCK/owner" ]; then
    rm -rf "$SECRETS_LOCK"
  fi
  LOCK_HELD=0
}
# L1: breaking a stale lock must not race a fresh holder.
# The waiter records the owner token it first saw and only
# breaks the lock when the SAME token has been observed for
# >=10s of waiter time AND the lock mtime is >=30s old (a
# shared-volume clock running fast cannot make a live lock
# look stale on first sight). After the atomic rename, the
# moved lock's owner is verified against the inspected token;
# a mismatch means we moved a new holder's lock, so it is put
# back. The 120s cap is never reset by a break.
_lock_i=0
_seen_token=""
_seen_since=0
_uptime_secs() {
  _up="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"
  case "$_up" in ''|*[!0-9]*) echo 0 ;; *) echo "$_up" ;; esac
}
# B42-L16: pick the clock source ONCE. Mixing /proc/uptime
# and wall clock between rounds (uptime unreadable one round,
# readable the next) made the same-owner observation jump by
# the epoch/uptime difference and could break a live lock or
# never break a stale one.
if [ "$(_uptime_secs)" != "0" ]; then
  _clock_mode="uptime"
else
  _clock_mode="wall"
fi
_now_secs() {
  if [ "$_clock_mode" = "uptime" ]; then _uptime_secs; else date +%s; fi
}
while ! mkdir "$SECRETS_LOCK" 2>/dev/null; do
  _lock_i=$((_lock_i + 1))
  if [ "$_lock_i" -ge 120 ]; then
    echo "error: secrets lock $SECRETS_LOCK held for over 120s, refusing to start unlocked" >&2
    exit 1
  fi
  _cur_token="$(cat "$SECRETS_LOCK/owner" 2>/dev/null || true)"
  _now_up="$(_now_secs)"
  # B-L2: owner file missing (holder crashed between mkdir
  # and writing owner) used to reset the observation timer
  # every round and never break. Empty token gets a sentinel
  # so the same-token observation can complete.
  if [ -z "$_cur_token" ]; then _cur_token="__empty__"; fi
  if [ "$_cur_token" != "$_seen_token" ]; then
    _seen_token="$_cur_token"
    _seen_since="$_now_up"
  elif [ "$_now_up" != "0" ] && [ $((_now_up - _seen_since)) -ge 10 ]; then
    _lock_mtime="$(stat -c %Y "$SECRETS_LOCK" 2>/dev/null || stat -f %m "$SECRETS_LOCK" 2>/dev/null || echo 0)"
    _now="$(date +%s)"
    # B37-L9: a future mtime (shared-volume clock skew) made
    # age negative forever; the 10s same-owner observation
    # above is the real guard, so future mtime also breaks.
    if [ "$_lock_mtime" != "0" ] && { [ $((_now - _lock_mtime)) -ge 30 ] || [ "$_lock_mtime" -gt "$_now" ]; }; then
      echo "warning: stale secrets lock (same owner observed 10s+, age $((_now - _lock_mtime))s), breaking it"
      _aside="$SECRETS_LOCK.stale.$$"
      if mv "$SECRETS_LOCK" "$_aside" 2>/dev/null; then
        _moved_token="$(cat "$_aside/owner" 2>/dev/null || true)"
        if [ -z "$_moved_token" ]; then _moved_token="__empty__"; fi
        if [ "$_moved_token" = "$_seen_token" ]; then
          rm -rf "$_aside" 2>/dev/null || true
        elif [ ! -e "$SECRETS_LOCK" ] && mv "$_aside" "$SECRETS_LOCK" 2>/dev/null; then
          echo "warning: secrets lock changed owner while breaking; restored the new holder's lock and keep waiting"
        else
          echo "error: secrets lock state inconsistent ($_aside left in place), refusing to start unlocked" >&2
          exit 1
        fi
      fi
      _seen_token=""
      _seen_since=0
    fi
  fi
  sleep 1
done
LOCK_HELD=1
# L1/B42-L16: arm the release trap immediately after winning
# mkdir, before writing the owner file; a kill/write failure
# in between used to leave an ownerless lock that the next
# boot had to wait out as stale.
trap 'release_secrets_lock' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
printf '%s\n' "$LOCK_TOKEN" > "$SECRETS_LOCK/owner"
ensure_secret() {
  _key="$1"
  case "$_key" in
    PLAY_SECRET) _val="${PLAY_SECRET:-}" ;;
    ADMIN_SECRET) _val="${ADMIN_SECRET:-}" ;;
    *) echo "unknown secret key: $_key"; release_secrets_lock; exit 1 ;;
  esac
  _from_env=0
  if [ -n "$_val" ]; then _from_env=1; fi
  if [ "$_from_env" = "1" ]; then
    # B44-L14: validate env-supplied secrets with the same shape
    # rules as file values BEFORE syncing into .secrets. A
    # trailing space/quote used to run once, then fail its own
    # file-shape check on the next boot; a newline corrupted
    # the file format outright.
    _tab="$(printf '\t')"
    _cr="$(printf '\r')"
    _nl="$(printf '\n.')"
    _nl="${_nl%.}"
    case "$_val" in
      *"$_nl"*|*"$_cr"*|'"'*|"'"*|' '*|*' '|*'"'|*"'"|"$_tab"*|*"$_tab")
        echo "error: $_key from the environment is quote-wrapped or space/tab/newline-padded; set it as a plain value with no surrounding quotes or whitespace." >&2
        exit 1
        ;;
    esac
  fi
  if [ "$_from_env" = "0" ] && [ -f "$SECRETS_FILE" ]; then
    chmod 600 "$SECRETS_FILE"
    # B37-L9: parse like env_parse (last line wins, CR
    # stripped); a quote-wrapped or space-padded hand edit is
    # a hard error, not a silently different secret.
    _val="$(sed -n "s/^$_key=//p" "$SECRETS_FILE" | tail -1 | tr -d '\r')"
    # B42-L16: trailing quote / tab padding too -- they used
    # to silently become a different secret than written.
    _tab="$(printf '\t')"
    case "$_val" in
      '"'*|"'"*|' '*|*' '|*'"'|*"'"|"$_tab"*|*"$_tab")
        echo "error: $_key in $SECRETS_FILE is quote-wrapped or space/tab-padded; write it as plain KEY=value with no quotes, or delete $SECRETS_FILE and restart to regenerate." >&2
        exit 1
        ;;
    esac
  fi
  if [ -z "$_val" ]; then
    _val="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    # Create with 600 BEFORE writing the value (no world-readable
    # window), and replace an existing empty KEY= line instead of
    # appending a duplicate that regenerates on every restart.
    (umask 077; touch "$SECRETS_FILE")
    chmod 600 "$SECRETS_FILE"
    _tmp="$(mktemp /app/data/.secrets.tmp.XXXXXX)"
    chmod 600 "$_tmp"
    grep -v "^$_key=" "$SECRETS_FILE" > "$_tmp" 2>/dev/null || true
    printf '%s=%s\n' "$_key" "$_val" >> "$_tmp"
    mv "$_tmp" "$SECRETS_FILE"
    chmod 600 "$SECRETS_FILE"
    echo "generated persistent $_key (stored in $SECRETS_FILE, value not logged)"
  fi
  # L2: the API refuses secrets under 32 bytes (A-L9); catch it
  # here with an actionable message instead of a restart loop
  # whose cause is buried in the api log. Applies to explicit
  # env values and to a hand-shortened .secrets file alike.
  _val_bytes="$(printf '%s' "$_val" | wc -c | tr -d ' ')"
  if [ "$_val_bytes" -lt 32 ]; then
    echo "error: $_key is only $_val_bytes bytes; at least 32 bytes are required. Set a longer $_key, or delete $SECRETS_FILE and restart to regenerate (all sessions are invalidated)." >&2
    exit 1
  fi
  # B-L1: length alone is not entropy -- a repeated-character
  # secret ("aaaa...") passes 32 bytes but is guessable.
  # Require at least 8 distinct characters (generated hex
  # secrets have 16; values are never logged).
  _distinct="$(printf '%s' "$_val" | fold -w1 | sort -u | wc -l | tr -d ' ')"
  # B37-L9: a short pattern repeated to 32+ bytes (12345678 x4)
  # has 8 distinct chars but no entropy; reject exact repeats
  # of any period up to 8.
  _repeated="$(printf '%s' "$_val" | awk '{
    n = length($0)
    for (p = 1; p <= 8 && p < n; p++) {
      if (n % p != 0) continue
      pat = substr($0, 1, p); out = ""
      for (i = 0; i < n / p; i++) out = out pat
      if (out == $0) { print "yes"; exit }
    }
  }')"
  if [ "$_repeated" = "yes" ]; then
    echo "error: $_key is a repeated short pattern, not a random secret; set a random $_key of at least 32 bytes, or delete $SECRETS_FILE and restart to regenerate (all sessions are invalidated)." >&2
    exit 1
  fi
  if [ "$_distinct" -lt 8 ]; then
    echo "error: $_key has too little entropy (only $_distinct distinct characters); set a random $_key of at least 32 bytes, or delete $SECRETS_FILE and restart to regenerate (all sessions are invalidated)." >&2
    exit 1
  fi
  if [ "$_from_env" = "1" ]; then
    # B42-L18: persist an explicitly-set env secret into
    # .secrets. Previously the file kept its old value while
    # env was set, and removing the env var later silently
    # resurrected the stale secret (sessions invalidated
    # with no explanation).
    _file_val=""
    if [ -f "$SECRETS_FILE" ]; then
      _file_val="$(sed -n "s/^$_key=//p" "$SECRETS_FILE" | tail -1 | tr -d '\r')"
    fi
    if [ "$_file_val" != "$_val" ]; then
      (umask 077; touch "$SECRETS_FILE")
      chmod 600 "$SECRETS_FILE"
      _tmp="$(mktemp /app/data/.secrets.tmp.XXXXXX)"
      chmod 600 "$_tmp"
      grep -v "^$_key=" "$SECRETS_FILE" > "$_tmp" 2>/dev/null || true
      printf '%s=%s\n' "$_key" "$_val" >> "$_tmp"
      mv "$_tmp" "$SECRETS_FILE"
      chmod 600 "$SECRETS_FILE"
      echo "synced env $_key into $SECRETS_FILE (value not logged; removing the env var later keeps this secret)"
    fi
  fi
  # 赋值经 export 一次完成（不用 eval，避免值里的特殊字符被二次解析）。
  export "$_key=$_val"
}
ensure_secret PLAY_SECRET
ensure_secret ADMIN_SECRET
# B-L1: the two secrets must differ -- identical values would
# let a play-token leak forge admin sessions.
if [ "$PLAY_SECRET" = "$ADMIN_SECRET" ]; then
  echo "error: PLAY_SECRET and ADMIN_SECRET must not be identical; set two different random secrets, or delete $SECRETS_FILE and restart to regenerate (all sessions are invalidated)." >&2
  exit 1
fi
release_secrets_lock
trap - EXIT TERM INT
case "${MODE:-all}" in
  api) exec /usr/local/bin/iptv-api ;;
  worker) exec /usr/local/bin/iptv-worker ;;
  # B-L11: single-service portal/admin honor LEPTOS_SITE_ADDR
  # (healthcheck reads the same variable; previously the
  # entrypoint hardcoded 8081/8082 while the probe followed
  # the env, so a custom port probed the wrong place).
  # B37-M6: IPTV_PORTAL_ADDR/IPTV_ADMIN_ADDR outrank
  # LEPTOS_SITE_ADDR in the binaries; keep both consistent so
  # the healthcheck (same precedence) probes the real port.
  portal)
    _addr="${IPTV_PORTAL_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8081}}"
    IPTV_PORTAL_ADDR="$_addr" LEPTOS_SITE_ADDR="$_addr" exec /usr/local/bin/iptv-portal
    ;;
  admin)
    _addr="${IPTV_ADMIN_ADDR:-${LEPTOS_SITE_ADDR:-0.0.0.0:8082}}"
    IPTV_ADMIN_ADDR="$_addr" LEPTOS_SITE_ADDR="$_addr" exec /usr/local/bin/iptv-admin
    ;;
  gateway) exec /usr/local/bin/iptv-gateway ;;
  all)
    # B-M12: supervise all five. Previously gateway was exec'd and
    # a dead worker/api/portal/admin left a "healthy" container
    # serving errors, and SIGTERM only reached the gateway.
    # dash has no wait -n, so poll kill -0; any child exit kills
    # the rest and exits with that child's status (compose
    # restart policy then restarts the whole container).
    # B37-M6: pin every internal address explicitly. A user
    # --env-file carrying IPTV_PORTAL_ADDR/IPTV_ADMIN_ADDR
    # (which outrank LEPTOS_SITE_ADDR) or a stray IPTV_API_BASE
    # previously moved portal/admin/API off the ports the
    # gateway and healthcheck use: permanent 502/unhealthy.
    /usr/local/bin/iptv-worker & WORKER_PID=$!
    BIND_ADDR=127.0.0.1:8080 /usr/local/bin/iptv-api & API_PID=$!
    # B44-M14: pin IPTV_API_BASE (and site root) for portal/admin
    # too. A stray IPTV_API_BASE in --env-file left the gateway
    # healthy while every server function called the wrong API.
    IPTV_PORTAL_ADDR=127.0.0.1:18081 LEPTOS_SITE_ADDR=127.0.0.1:18081 IPTV_API_BASE=http://127.0.0.1:8080 LEPTOS_SITE_ROOT=/app/site /usr/local/bin/iptv-portal & PORTAL_PID=$!
    IPTV_ADMIN_ADDR=127.0.0.1:18082 LEPTOS_SITE_ADDR=127.0.0.1:18082 IPTV_API_BASE=http://127.0.0.1:8080 LEPTOS_SITE_ROOT=/app/site /usr/local/bin/iptv-admin & ADMIN_PID=$!
    # B42-M14: pin the gateway bind too. A user --env-file
    # carrying GATEWAY_BIND_ADDR=127.0.0.1:9999 (or colliding
    # with the API on 8080) left the compose-mapped 8081 with
    # no listener while the healthcheck probed 9999 and
    # reported healthy. Single-service MODE=gateway still
    # honors the user's value.
    GATEWAY_BIND_ADDR=0.0.0.0:8081 IPTV_API_BASE=http://127.0.0.1:8080 IPTV_PORTAL_BASE=http://127.0.0.1:18081 IPTV_ADMIN_BASE=http://127.0.0.1:18082 \
      /usr/local/bin/iptv-gateway & GATEWAY_PID=$!
    CHILD_PIDS="$WORKER_PID $API_PID $PORTAL_PID $ADMIN_PID $GATEWAY_PID"
    stop_children() {
      for _pid in $CHILD_PIDS; do kill -TERM "$_pid" 2>/dev/null || true; done
    }
    # L9/B44-M16: TERM, wait up to 70s, then KILL survivors.
    # The gateway drain defaults to 60s (GATEWAY_DRAIN_SECS);
    # the old 10s budget force-killed in-flight requests long
    # before drain finished. Compose stop_grace_period is 75s;
    # plain docker run needs --stop-timeout 75 to match. If you
    # raise GATEWAY_DRAIN_SECS past 60, raise both budgets.
    pid_alive() {
      # A zombie still answers kill -0 until reaped; treat it as dead
      # so a clean shutdown does not burn the full 10s grace period.
      kill -0 "$1" 2>/dev/null || return 1
      if [ -r "/proc/$1/status" ] && grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; then
        return 1
      fi
      return 0
    }
    stop_children_and_wait() {
      stop_children
      _wait_i=0
      while [ "$_wait_i" -lt 70 ]; do
        _alive=0
        for _pid in $CHILD_PIDS; do
          pid_alive "$_pid" && _alive=1
        done
        [ "$_alive" = "0" ] && break
        _wait_i=$((_wait_i + 1))
        sleep 1
      done
      for _pid in $CHILD_PIDS; do
        if pid_alive "$_pid"; then
          echo "child process $_pid ignored SIGTERM for 70s, sending SIGKILL"
          kill -KILL "$_pid" 2>/dev/null || true
        fi
      done
      wait 2>/dev/null || true
    }
    trap 'stop_children_and_wait; exit 143' TERM
    trap 'stop_children_and_wait; exit 130' INT
    while :; do
      for _pid in $CHILD_PIDS; do
        if ! kill -0 "$_pid" 2>/dev/null; then
          _code=0
          wait "$_pid" 2>/dev/null || _code=$?
          echo "child process $_pid exited (status $_code); stopping container"
          stop_children_and_wait
          [ "$_code" = "0" ] && _code=1
          exit "$_code"
        fi
      done
      sleep 1
    done
    ;;
  *) echo "unknown MODE=$MODE (api|worker|portal|admin|gateway|all)"; exit 1 ;;
esac
