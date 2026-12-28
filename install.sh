#!/bin/sh
# Muse-IPTV 一键安装脚本（Linux / macOS）
# 作者: Passwd Word
#
# 用法：
#   curl -fsSL https://raw.githubusercontent.com/judy-gotv/Muse-IPTV/main/install.sh | sh
#   # 或下载后：sh install.sh [选项]
# 选项：
#   --version vX.Y.Z    指定版本（默认查最新 Release）
#   --prefix DIR        安装目录前缀（默认 /usr/local）
#   --port N            对外端口（首次安装时用；已安装时=只改端口并自动重启，不下载）
#   --admin-user NAME   管理员账号（只在首次安装时生效，默认 admin）
#   --admin-pass PASS   管理员密码（只在首次安装时生效；不给则交互式问，留空随机生成）
#   --reinstall         已是最新版也强制重新下载安装
#   --no-service        不装服务，只装二进制并打印手动启动命令
#                       （未做健康检查前不写版本号，手动验证后按提示写）
#   --allow-downgrade   允许降级到旧版本（默认拒绝，DB 迁移不可逆）
#   --existing-db MODE  首装发现旧数据库时：backup=改名备份全新装 /
#                       keep=保留旧库（默认 keep，非交互不静默改名）
#   --skip-attestation  跳过 gh 构建溯源校验（默认 gh 已登录时校验）
#   --uninstall         卸载二进制/site/unit（保留 .env 与数据）
#   --purge             与 --uninstall 同用：连 .env 与数据一并删除
#   -h / --help         显示本帮助
#
# 行为：
#   全新安装：交互式问端口 / 账号 / 密码（明文显示，核对后确认），再下载安装。
#   重跑脚本：已是最新版则直接提示（交互式可改端口）；有新版则在线升级
#     （换二进制、保留 .env 与数据、重启服务）。
#   改端口：sh install.sh --port <新端口>，只改 .env 并自动重启服务生效。
# 对外只暴露网关一个端口（默认 :8081）：门户 /、后台 /admin、API /api/* 与
# /healthz 全走它；API :8080 与门户/后台 :18081/:18082 只绑本机。
set -eu

REPO="judy-gotv/Muse-IPTV"
VERSION="${VERSION:-}"
PREFIX="${PREFIX:-/usr/local}"
REQ_PORT="${PORT:-}"
REQ_ADMIN_USER="${ADMIN_USER:-}"
REQ_ADMIN_PASS="${ADMIN_PASS:-}"
REINSTALL=0
NO_SERVICE=0
ALLOW_DOWNGRADE=0
EXISTING_DB_REQ=""
SKIP_ATTESTATION=0
UNINSTALL=0
PURGE=0
# B-L6: env-provided VERSION/PORT are honoured but no longer silent.
if [ -n "${VERSION:-}" ]; then echo "注意：使用环境变量 VERSION=$VERSION（--version 可覆盖）"; fi
if [ -n "${PORT:-}" ]; then echo "注意：使用环境变量 PORT=$PORT（--port 可覆盖）"; fi

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) REQ_PORT="$2"; shift 2 ;;
    --admin-user) REQ_ADMIN_USER="$2"; shift 2 ;;
    --admin-pass) REQ_ADMIN_PASS="$2"; shift 2 ;;
    --reinstall) REINSTALL=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
    --existing-db) EXISTING_DB_REQ="$2"; shift 2 ;;
    --skip-attestation) SKIP_ATTESTATION=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    -h|--help) sed -n '2,31p' "$0"; exit 0 ;;
    *) echo "未知参数: $1"; exit 1 ;;
  esac
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "缺少命令: $1，请先安装"; exit 1; }; }
need curl; need tar
# macOS 无 sha256sum 时回退 shasum -a 256（need 内部 exit，不能用 || 串）。
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  echo "缺少命令: sha256sum 或 shasum，请先安装"; exit 1
fi

# 端口早校验：别等查完最新版才发现端口非法。
valid_port() { case "$1" in ''|*[!0-9]*) return 1 ;; *) [ "$1" -ge 1 ] && [ "$1" -le 65535 ] ;; esac; }
if [ -n "$REQ_PORT" ]; then valid_port "$REQ_PORT" || { echo "端口无效：$REQ_PORT（须为 1-65535）"; exit 1; }; fi

# B-L6 input validation: version is spliced into URLs/paths, admin
# credentials into .env; reject anything that can break out.
valid_version() {
  case "$1" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) return 1 ;;
  esac
  case "$1" in *[!0-9A-Za-z.-]*) return 1 ;; *) return 0 ;; esac
}
if [ -n "$VERSION" ]; then valid_version "$VERSION" || { echo "版本无效：$VERSION（须形如 vX.Y.Z）"; exit 1; }; fi
case "$EXISTING_DB_REQ" in ''|backup|keep) ;; *) echo "--existing-db 须为 backup 或 keep"; exit 1 ;; esac
case "$PREFIX" in
  /*) ;;
  *) echo "安装目录前缀须为绝对路径：$PREFIX"; exit 1 ;;
esac
case "$PREFIX" in *"
"*) echo "安装目录前缀不能含换行"; exit 1 ;; esac
valid_credential() { # reject newline/CR/# (would inject into .env)
  case "$1" in *"
"*|*"$(printf '\r')"*|'#'*|*' #'*|*'#'*) return 1 ;; *) return 0 ;; esac
}
if [ -n "$REQ_ADMIN_USER" ]; then valid_credential "$REQ_ADMIN_USER" || { echo "管理员账号不能含换行或 #"; exit 1; }; fi
if [ -n "$REQ_ADMIN_PASS" ]; then valid_credential "$REQ_ADMIN_PASS" || { echo "管理员密码不能含换行或 #（会破坏 .env），请换一个密码"; exit 1; }; fi
# B-M9 version compare: ver_lt A B (both vX.Y.Z) -> 0 if A < B.
ver_lt() {
  _a="${1#v}"; _b="${2#v}"
  _a1="${_a%%.*}"; _ar="${_a#*.}"; _a2="${_ar%%.*}"; _a3="${_ar#*.}"; _a3="${_a3%%[!0-9]*}"
  _b1="${_b%%.*}"; _br="${_b#*.}"; _b2="${_br%%.*}"; _b3="${_br#*.}"; _b3="${_b3%%[!0-9]*}"
  case "$_a1$_a2$_a3$_b1$_b2$_b3" in *[!0-9]*) return 1 ;; esac
  if [ "$_a1" -ne "$_b1" ]; then [ "$_a1" -lt "$_b1" ]; return; fi
  if [ "$_a2" -ne "$_b2" ]; then [ "$_a2" -lt "$_b2" ]; return; fi
  [ "${_a3:-0}" -lt "${_b3:-0}" ]
}

# --- 交互式输入（curl | sh 时 stdin 是脚本本身，必须读 /dev/tty） ---
# 注意：[ -r /dev/tty ] 测的是设备节点权限，没控制终端时也返回真；exec 重定向失败
# 在 dash 里是致命错误，所以用外部命令 head 试开（读 0 字节，不消耗输入）。
HAVE_TTY=0
if head -c 0 /dev/tty 2>/dev/null; then HAVE_TTY=1; fi
tty_out() { if [ "$HAVE_TTY" = "1" ]; then printf "%s\n" "$*" > /dev/tty; else printf "%s\n" "$*" >&2; fi; }
ask() { # ask "提示" "默认值" -> $ASK_VAL（无终端时直接取默认值）
  if [ "$HAVE_TTY" = "1" ]; then
    printf "%s [%s]: " "$1" "$2" > /dev/tty
    IFS= read -r ASK_VAL < /dev/tty || ASK_VAL=""
    [ -z "$ASK_VAL" ] && ASK_VAL="$2"
  else
    ASK_VAL="$2"
  fi
  return 0 # 末尾的 [ -z … ] && … 在用户输入非空时返回 1，set -e 会误杀脚本，必须显式返回 0。
}
ask_yes() { # 默认 Yes，返回 0=是 / 1=否（无终端时默认是）
  if [ "$HAVE_TTY" = "1" ]; then
    printf "%s [Y/n]: " "$1" > /dev/tty
    IFS= read -r _yn < /dev/tty || _yn=""
    case "$_yn" in n|N|no|NO) return 1 ;; *) return 0 ;; esac
  else
    return 0
  fi
}
ask_no() { # 默认 No，返回 0=是 / 1=否（无终端时默认否：破坏性
  # 操作如改名生产库，非交互绝不静默执行，B-M1）
  if [ "$HAVE_TTY" = "1" ]; then
    printf "%s [y/N]: " "$1" > /dev/tty
    IFS= read -r _yn < /dev/tty || _yn=""
    case "$_yn" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
  else
    return 1
  fi
}
ask_port() { # ask_port 默认值 -> $PORT（交互式会循环问到合法为止）
  while :; do
    ask "对外端口" "$1"
    if valid_port "$ASK_VAL"; then PORT="$ASK_VAL"; return 0; fi
    tty_out "端口无效：请输入 1-65535 的数字。"
  done
}
rand_hex() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# --- .env 读写 ---
env_val() { # env_val 文件 KEY -> 值（没有则空）
  sed -n "s/^$2=//p" "$1" 2>/dev/null | head -1
}
set_env_key() { # set_env_key 文件 KEY VALUE（没有则追加；可移植写法，不用 sed -i）
  _f="$1"; _k="$2"; _v="$3"
  # B-L5: tmp holds secrets; create 600 before writing (no window).
  (umask 077; : > "$_f.tmp") 2>/dev/null || : > "$_f.tmp"
  chmod 600 "$_f.tmp" 2>/dev/null || true
  grep -v "^$_k=" "$_f" > "$_f.tmp" 2>/dev/null || true
  echo "$_k=$_v" >> "$_f.tmp"
  mv "$_f.tmp" "$_f"
  chmod 600 "$_f"
}
write_version_file() { # B-L16: atomic version write (tmp + mv)
  _vf="$CONF_DIR/version"
  printf '%s\n' "$1" > "$_vf.tmp" 2>/dev/null || sudo sh -c "printf '%s\n' \"$1\" > \"$_vf.tmp\""
  mv "$_vf.tmp" "$_vf" 2>/dev/null || sudo mv "$_vf.tmp" "$_vf"
}

# --- 服务 ---
internal_health_port() { # internal_health_port KEY 默认端口 -> 端口（.env 里
  # IPTV_PORTAL_ADDR/IPTV_ADMIN_ADDR 被改过时读它的端口，否则用默认值）
  _v="$(env_val "$CONF_DIR/.env" "$1" 2>/dev/null)"
  case "$_v" in
    *:*)
      _p="${_v##*:}"
      if valid_port "$_p"; then echo "$_p"; return 0; fi
      ;;
  esac
  echo "$2"
}
check_health() { # check_health [期望版本 vX.Y.Z]：三路健康检查
  #（网关 /healthz + 直连门户/后台 /healthz），重试约 15 秒。
  # B-M8: every request has --max-time 3 (a hung socket must not
  # hang the installer), gateway body must say status ok and, when
  # an expected version is given, report exactly that version (an
  # old process or a foreign service on the port must not pass);
  # portal/admin body must be exactly ok.
  _expect="${1:-}"
  _expect="${_expect#v}"
  _i=0
  while [ "$_i" -lt 15 ]; do
    _body="$(curl -fsS --connect-timeout 2 --max-time 3 "http://127.0.0.1:$PORT/healthz" 2>/dev/null || true)"
    case "$_body" in
      *'"status":"ok"'*)
        if [ -z "$_expect" ] || case "$_body" in *'"version":"'"$_expect"'"'*) true ;; *) false ;; esac; then
          _pp="$(internal_health_port IPTV_PORTAL_ADDR 18081)"
          _ap="$(internal_health_port IPTV_ADMIN_ADDR 18082)"
          _pb="$(curl -fsS --connect-timeout 2 --max-time 3 "http://127.0.0.1:$_pp/healthz" 2>/dev/null || true)"
          _ab="$(curl -fsS --connect-timeout 2 --max-time 3 "http://127.0.0.1:$_ap/healthz" 2>/dev/null || true)"
          if [ "$_pb" = "ok" ] && [ "$_ab" = "ok" ]; then
            echo "健康检查通过：网关 http://127.0.0.1:$PORT/healthz${_expect:+（版本 $_expect）} + 门户 :$_pp + 后台 :$_ap"
            return 0
          fi
        fi
        ;;
    esac
    _i=$((_i + 1)); sleep 1
  done
  echo "健康检查未通过（端口 $PORT${_expect:+，期望版本 $_expect}，门户/后台直连也须通过），请查看：systemctl status muse-iptv-gateway --no-pager"
  return 1
}
restart_services() { # restart_services [期望版本]：重启五个服务并健康检查
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    echo "正在重启服务…"
    systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || { echo "警告：服务重启失败，请查看 systemctl status"; return 1; }
    sleep 2
    check_health "${1:-}"
  else
    echo "未检测到 systemd，请手动重启五个服务生效。"
    return 0
  fi
}
wait_for_binaries_exit() { # 轮询最多 10 秒，确认 5 个二进制进程都不在，返回 0/1
  _w=0
  while [ "$_w" -lt 10 ]; do
    _running=0
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if pgrep -x "$_b" >/dev/null 2>&1 || pidof "$_b" >/dev/null 2>&1; then _running=1; break; fi
    done
    [ "$_running" = "0" ] && return 0
    _w=$((_w + 1)); sleep 1
  done
  return 1
}
abort_upgrade_after_stop_failure() { # B2（v0.1.18）：停服务后进程
  # 10 秒未退出、放弃升级时调用。此时尚未覆盖任何文件，但 5 个
  # 服务已被 stop（部分进程可能还挂着），直接 exit 会留站点停服；
  # 先把 5 个服务 restart 回旧版本（已停的拉起、还挂着的由
  # systemd 按 unit 超时处理），再非零退出。重启也失败时明确
  # 提示手动恢复命令，绝不静默留停服。
  echo "错误：停止服务后 10 秒内仍有二进制进程在运行，放弃升级（未覆盖任何文件）。"
  echo "正在把五个服务重新启动回旧版本，避免站点停服…"
  if systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null; then
    echo "五个服务已恢复运行（旧版本，未升级）。请检查进程未退出的原因：systemctl status muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway --no-pager"
  else
    echo "警告：服务重启失败，站点可能仍处于停服状态，请立即手动执行：systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway"
  fi
  # 已在此重启旧版，解除武装，避免 EXIT trap 再走一遍 rollback。
  ROLLBACK_ARMED=0
  exit 1
}
prune_backups() { # 成功升级 + 健康检查通过后，只保留最近 2 份
  # 含二进制的真备份；空壳备份（只有 env.bak/units，含旧密钥）
  # 只保留最近 1 份、更旧的删除，不无限留存密钥（B-L1）。
  # B-L1: iterate with newline IFS + stat mtime sort so a PREFIX
  # containing spaces works (old `for d in $(ls -dt ...)` split it).
  _list=""
  for _d in "$BIN_DIR".bak-*; do
    [ -d "$_d" ] || continue
    _mt="$(stat -c %Y "$_d" 2>/dev/null || stat -f %m "$_d" 2>/dev/null || echo 0)"
    _list="$_list$_mt $_d
"
  done
  [ -n "$_list" ] || return 0
  _kept=0
  _shell_kept=0
  _sorted="$(printf '%s' "$_list" | sort -rn | sed 's/^[0-9]* //')"
  _old_ifs="$IFS"
  IFS='
'
  for _d in $_sorted; do
    IFS="$_old_ifs"
    [ -d "$_d" ] || continue
    _real=0
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      [ -e "$_d/$_b" ] && _real=1
    done
    if [ "$_real" = "1" ]; then
      _kept=$((_kept + 1))
      if [ "$_kept" -gt 2 ]; then
        echo "清理旧备份：$_d"
        rm -rf "$_d" 2>/dev/null || sudo rm -rf "$_d" 2>/dev/null || echo "警告：无法删除旧备份 $_d，请手动清理"
      fi
    else
      _shell_kept=$((_shell_kept + 1))
      if [ "$_shell_kept" -gt 1 ]; then
        echo "清理旧空壳备份（含旧 .env 密钥）：$_d"
        rm -rf "$_d" 2>/dev/null || sudo rm -rf "$_d" 2>/dev/null || echo "警告：无法删除空壳备份 $_d，请手动清理"
      else
        echo "保留最近一份非完整备份（不计入名额）：$_d"
      fi
    fi
    IFS='
'
  done
  IFS="$_old_ifs"
  return 0
}
install_exit_trap() { # N-B1/N2-B1：停服务起任一步 set -e 失败
  #（或 INT/TERM）且已武装时，自动 rollback_upgrade（有备份还
  # 原旧版、未覆盖只重启旧版、首装失败清理本次文件）；未武装/
  # 成功退出只清理临时目录。回滚范围：5 个二进制
  # + site/ + .env + systemd unit；数据库（DB）不在回滚范围内
  #（新版启动已跑的迁移不还原，旧二进制面对新 schema 的兼容性
  # 由迁移本身保证只增不改）。
  _status="${1:-$?}"
  if [ "${_status:-0}" != "0" ] && [ "${ROLLBACK_ARMED:-0}" = "1" ] && [ "${ROLLBACK_IN_PROGRESS:-0}" != "1" ]; then
    rollback_upgrade "安装在配置/服务阶段失败（退出码 $_status），自动回滚到升级前版本"
  fi
  if [ -n "${TMP:-}" ]; then rm -rf "$TMP"; fi
  if [ -n "${UNIT_TMP:-}" ]; then rm -rf "$UNIT_TMP"; fi
  if [ "${LOCK_HELD:-0}" = "1" ] && [ -n "${LOCK_DIR:-}" ]; then rm -rf "$LOCK_DIR"; fi
  exit "${_status:-0}"
}
rollback_upgrade() { # rollback_upgrade 原因：逐个文件还原备份、清理
  # 临时文件、重启服务、非零退出。
  # N2-B2：回滚进行中忽略 INT/TERM——用户 Ctrl-C 后见脚本还在跑
  # 再按一次是常见动作，二次信号不能把回滚打断成半还原状态。
  trap '' INT TERM
  # v0.1.18（B1/B4）：只还原 5 个二进制 + site/，绝不 `rm -rf $BIN_DIR`
  #（旧实现先删整个目录再 `mv` 恢复，`mv` 失败即系统工具全丢、
  # 无任何二进制可恢复）；逐个 `mv` 回原位，某个失败只记警告并
  # 继续还原其余文件，最后仍非零退出、提示手动从备份恢复。
  echo "错误：$1"
  ROLLBACK_IN_PROGRESS=1
  ROLLBACK_ARMED=0
  echo "回滚范围：5 个二进制 + site/ + .env + systemd unit；数据库（DB）不在回滚范围内（已跑的迁移不还原）。"
  if [ "${BACKUP_OK:-0}" = "1" ] && [ -n "${BACKUP_DIR:-}" ] && [ -d "$BACKUP_DIR" ]; then
    echo "正在还原备份：$BACKUP_DIR -> $BIN_DIR（逐个文件，不删除 $BIN_DIR）…"
    # N3-B5：还原用 cp -a 不消费备份（旧 mv 还原后备份成空壳，
    # 回滚后服务仍起不来时无第二份可恢复）；二进制先拷到 .new
    # 临时名再原子 mv 换入，备份原样保留可反复恢复。
    _restore_failed=0
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BACKUP_DIR/$_b" ]; then
        if [ "${NEED_SUDO:-0}" = "1" ]; then
          { sudo cp -a "$BACKUP_DIR/$_b" "$BIN_DIR/.new-$_b" && sudo mv -f "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b"; } || { echo "警告：还原 $_b 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
        else
          { cp -a "$BACKUP_DIR/$_b" "$BIN_DIR/.new-$_b" && mv -f "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b"; } || { echo "警告：还原 $_b 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
        fi
      fi
    done
    if [ -d "$BACKUP_DIR/site" ]; then
      if [ "${NEED_SUDO:-0}" = "1" ]; then
        sudo rm -rf "$BIN_DIR/.new-site" 2>/dev/null || true
        if sudo cp -a "$BACKUP_DIR/site" "$BIN_DIR/.new-site"; then
          sudo rm -rf "$BIN_DIR/site" 2>/dev/null || true
          sudo mv "$BIN_DIR/.new-site" "$BIN_DIR/site" || { echo "警告：还原 site/ 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
        else
          echo "警告：还原 site/ 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1
        fi
      else
        rm -rf "$BIN_DIR/.new-site" 2>/dev/null || true
        if cp -a "$BACKUP_DIR/site" "$BIN_DIR/.new-site"; then
          rm -rf "$BIN_DIR/site" 2>/dev/null || true
          mv "$BIN_DIR/.new-site" "$BIN_DIR/site" || { echo "警告：还原 site/ 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
        else
          echo "警告：还原 site/ 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1
        fi
      fi
    fi
    # N-B1：还原 .env 与 systemd unit（配置/unit 阶段可能已改写；
    # 备份里没有的 unit 是本次新建的，删掉恢复升级前状态）。
    if [ -f "$BACKUP_DIR/env.bak" ] && [ -n "${CONF_DIR:-}" ]; then
      cp -a "$BACKUP_DIR/env.bak" "$CONF_DIR/.env" 2>/dev/null || sudo cp -a "$BACKUP_DIR/env.bak" "$CONF_DIR/.env" || { echo "警告：还原 .env 失败，请手动从 $BACKUP_DIR/env.bak 恢复"; _restore_failed=1; }
      chmod 600 "$CONF_DIR/.env" 2>/dev/null || sudo chmod 600 "$CONF_DIR/.env" 2>/dev/null || true
    fi
    if [ -d "$BACKUP_DIR/units" ]; then
      _unit_dir="${UNIT_DIR:-/etc/systemd/system}"
      for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
        if [ -f "$BACKUP_DIR/units/$_u.service" ]; then
          cp -a "$BACKUP_DIR/units/$_u.service" "$_unit_dir/$_u.service" 2>/dev/null || sudo cp -a "$BACKUP_DIR/units/$_u.service" "$_unit_dir/$_u.service" || { echo "警告：还原 unit $_u.service 失败"; _restore_failed=1; }
        else
          rm -f "$_unit_dir/$_u.service" 2>/dev/null || sudo rm -f "$_unit_dir/$_u.service" 2>/dev/null || true
        fi
      done
      if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true
      fi
    fi
    # 清理安装中途留下的临时文件/目录（.new-*、.old-site）。
    # B-L1: never delete the only surviving copy: if site/ (or a
    # binary) is missing and .new-* holds the restored copy, keep
    # it and tell the user exactly where it is.
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ ! -e "$BIN_DIR/$_b" ] && [ -e "$BIN_DIR/.new-$_b" ]; then
        echo "警告：$BIN_DIR/$_b 缺失，还原副本保留在 $BIN_DIR/.new-$_b，请手动 mv 回原位。"
      else
        rm -f "$BIN_DIR/.new-$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/.new-$_b" 2>/dev/null || true
      fi
    done
    if [ ! -d "$BIN_DIR/site" ] && [ -d "$BIN_DIR/.new-site" ]; then
      echo "警告：$BIN_DIR/site 缺失，还原副本保留在 $BIN_DIR/.new-site，请手动 mv 回 $BIN_DIR/site。"
    else
      rm -rf "$BIN_DIR/.new-site" 2>/dev/null || sudo rm -rf "$BIN_DIR/.new-site" 2>/dev/null || true
    fi
    rm -rf "$BIN_DIR/.old-site" 2>/dev/null || sudo rm -rf "$BIN_DIR/.old-site" 2>/dev/null || true
    [ "$_restore_failed" = "1" ] && echo "警告：部分文件还原失败，备份残留在 $BACKUP_DIR，请手动核对恢复。"
    echo "已回滚到升级前版本。"
  elif [ "${OVERWRITE_STARTED:-0}" != "1" ]; then
    # N2-B1：停服务/备份阶段失败，尚未覆盖任何文件——无须回滚，
    # 清掉残缺备份、把旧版服务重启回来即可（不称回滚）。
    if [ -n "${BACKUP_DIR:-}" ] && [ -d "$BACKUP_DIR" ]; then
      rm -rf "$BACKUP_DIR" 2>/dev/null || sudo rm -rf "$BACKUP_DIR" 2>/dev/null || true
    fi
    echo "尚未覆盖任何文件，无须回滚。"
  elif [ "${INSTALLED:-0}" = "0" ]; then
    # B12：首次安装失败且无备份——不称回滚（没有旧版本可回），
    # 清理本次装入的文件，让重跑脚本能干净地重新首装（旧实现
    # 什么都不清、还把新版再 restart 一遍，.env 残留使下次重跑
    # 误判升级、管理员参数被忽略，半成品固化）。
    echo "首次安装失败，未回滚（没有旧版本可回滚），正在清理本次安装文件…"
    # N3-B4：无条件 stop/disable/删 unit——unit 已拷入但服务
    # 尚未 enable --now（SERVICES_STARTED 仍 0）时失败，旧逻辑
    # 留悬空 unit 指向已被清理的二进制。
    if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
      systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
      systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
      for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
        rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || sudo rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || true
      done
      systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true
    fi
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      rm -f "$BIN_DIR/$_b" "$BIN_DIR/.new-$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/$_b" "$BIN_DIR/.new-$_b" 2>/dev/null || true
    done
    rm -rf "$BIN_DIR/site" "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" 2>/dev/null || sudo rm -rf "$BIN_DIR/site" "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" 2>/dev/null || true
    rm -f "$CONF_DIR/.env" "$CONF_DIR/.env.tmp" "$CONF_DIR/version" 2>/dev/null || sudo rm -f "$CONF_DIR/.env" "$CONF_DIR/.env.tmp" "$CONF_DIR/version" 2>/dev/null || true
    echo "本次安装的二进制、site/、.env 与 systemd unit 已清理，可直接重跑脚本重新安装。"
    if [ -n "${DB_BACKUP_PATH:-}" ] && [ -f "$DB_BACKUP_PATH" ]; then
      # B-M1: the new failed DB must not squat on iptv.db next to
      # the old WAL/SHM; remove the new trio and restore the old
      # trio as a set, or print the full manual restore commands.
      echo "正在恢复旧数据库（删除本次新建的失败库）…"
      rm -f "$DATA_DIR/iptv.db" "$DATA_DIR/iptv.db-wal" "$DATA_DIR/iptv.db-shm" 2>/dev/null || sudo rm -f "$DATA_DIR/iptv.db" "$DATA_DIR/iptv.db-wal" "$DATA_DIR/iptv.db-shm" 2>/dev/null || true
      _db_restored=1
      mv "$DB_BACKUP_PATH" "$DATA_DIR/iptv.db" 2>/dev/null || sudo mv "$DB_BACKUP_PATH" "$DATA_DIR/iptv.db" 2>/dev/null || _db_restored=0
      for _sfx in -wal -shm; do
        if [ -e "$DB_BACKUP_PATH$_sfx" ]; then
          mv "$DB_BACKUP_PATH$_sfx" "$DATA_DIR/iptv.db$_sfx" 2>/dev/null || sudo mv "$DB_BACKUP_PATH$_sfx" "$DATA_DIR/iptv.db$_sfx" 2>/dev/null || _db_restored=0
        fi
      done
      if [ "$_db_restored" = "1" ]; then
        echo "旧数据库已恢复到 $DATA_DIR/iptv.db。"
      else
        echo "警告：旧数据库自动恢复失败，请停服务后手动执行："
        echo "  rm -f $DATA_DIR/iptv.db $DATA_DIR/iptv.db-wal $DATA_DIR/iptv.db-shm"
        echo "  mv $DB_BACKUP_PATH $DATA_DIR/iptv.db"
        echo "  mv $DB_BACKUP_PATH-wal $DATA_DIR/iptv.db-wal  # 若存在"
        echo "  mv $DB_BACKUP_PATH-shm $DATA_DIR/iptv.db-shm  # 若存在"
      fi
    else
      echo "注意：数据目录 $DATA_DIR 未删除（可能含已建数据库）；如需完全重装请手动删除该目录。"
    fi
    exit 1
  else
    # 已安装但无可用备份且已覆盖（如 BIN_DIR 被删后升级）：
    # 明确说清无法回滚，不给虚假承诺。
    echo "警告：没有可用备份，无法回滚到升级前版本；已装文件保留在 $BIN_DIR，请手动处理后重跑脚本。"
  fi
  if { [ "${SERVICES_STOPPED:-0}" = "1" ] || [ "${SERVICES_STARTED:-0}" = "1" ]; } && [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    echo "正在重启服务…"
    if systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null; then
      # N3-B5：回滚后做健康检查并区分文案——旧版恢复成功与
      # 旧版也起不来是两种完全不同的处境，后者备份仍保留
      # （cp -a 还原不消费）可手动再恢复。
      _rb_port="$(env_val "$CONF_DIR/.env" GATEWAY_BIND_ADDR 2>/dev/null | sed 's/.*://')"
      valid_port "$_rb_port" || _rb_port="${PORT:-8081}"
      PORT="$_rb_port"
      if check_health "${INSTALLED_VERSION:-}"; then
        echo "回滚后健康检查通过，旧版本已恢复运行。"
      else
        echo "警告：回滚后健康检查仍未通过，旧版本也未能正常启动；备份保留在 ${BACKUP_DIR:-（无备份）}，请查看 systemctl status muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway --no-pager 后手动处理。"
      fi
    else
      echo "警告：服务重启失败，请手动执行 systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway"
    fi
  fi
  exit 1
}
ROLLBACK_ARMED=0
ROLLBACK_IN_PROGRESS=0
trap install_exit_trap EXIT
trap 'install_exit_trap 130' INT
trap 'install_exit_trap 143' TERM
show_summary() { # 打印端口/账号与访问地址；密码仅首次安装打印，升级/改端口不回显
  _u="$(env_val "$CONF_DIR/.env" IPTV_ADMIN_USER)"
  echo ""
  echo "==================== Muse-IPTV ===================="
  echo "端口：$PORT"
  echo "管理员账号：${_u:-admin}"
  if [ "${INSTALLED:-1}" = "0" ] && [ "${EXISTING_DB_ACTION:-}" = "keep" ]; then
    echo "管理员密码：以保留的旧数据库为准（本次输入的密码不生效，未打印）"
  elif [ "${INSTALLED:-1}" = "0" ]; then
    _p="$(env_val "$CONF_DIR/.env" IPTV_ADMIN_PASSWORD)"
    echo "管理员密码：${_p:-（见 $CONF_DIR/.env）}"
  fi
  echo "门户：http://127.0.0.1:$PORT（用户名/邮箱 + 密码登录；开启自助注册时可直接注册）"
  echo "后台：http://127.0.0.1:$PORT/admin"
  echo "健康检查：curl http://127.0.0.1:$PORT/healthz"
  echo "配置文件：$CONF_DIR/.env"
  echo "==================================================="
  echo ""
}

# 内部端口迁移：已有 .env/unit 中的 0.0.0.0:<任意端口> 改绑 127.0.0.1:<同端口>。
# 只在已安装检测后调一次（幂等）；临时文件用 mktemp，mv 失败报错退出。
migrate_internal_bindings() {
  [ -f "$CONF_DIR/.env" ] || return 0
  for _k in IPTV_PORTAL_ADDR IPTV_ADMIN_ADDR LEPTOS_SITE_ADDR; do
    _cur="$(env_val "$CONF_DIR/.env" "$_k")"
    case "$_cur" in
      0.0.0.0:*)
        _port="${_cur#0.0.0.0:}"
        set_env_key "$CONF_DIR/.env" "$_k" "127.0.0.1:$_port"
        ;;
    esac
  done
  for _unit in /etc/systemd/system/muse-iptv-portal.service /etc/systemd/system/muse-iptv-admin.service; do
    [ -f "$_unit" ] || continue
    if grep -q 'LEPTOS_SITE_ADDR=0\.0\.0\.0:' "$_unit"; then
      _tmp="$(mktemp)" || { echo "错误：无法创建临时文件，内部端口迁移失败"; return 1; }
      sed -E 's/LEPTOS_SITE_ADDR=0\.0\.0\.0:([0-9]+)/LEPTOS_SITE_ADDR=127.0.0.1:\1/g' "$_unit" > "$_tmp" 2>/dev/null || { echo "错误：读取 $_unit 失败，内部端口迁移失败"; rm -f "$_tmp"; return 1; }
      if [ -w "$_unit" ]; then
        mv "$_tmp" "$_unit" || { echo "错误：无法写入 $_unit，内部端口迁移失败"; rm -f "$_tmp"; return 1; }
      else
        sudo mv "$_tmp" "$_unit" || { echo "错误：无法写入 $_unit（sudo 失败），内部端口迁移失败"; rm -f "$_tmp"; return 1; }
      fi
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true; fi
}

change_port() { # change_port 新端口：改端口 + 同步默认形态
  # PORTAL_BASE_URL + 重启 + 健康检查；失败写回旧值并重启旧端口
  # （B-M10：旧实现先落盘再重启，失败时新端口已生效、服务却在
  # 旧端口或已停，订阅 origin 长期错位）。
  _new_port="$1"
  _old_port="$CURRENT_PORT"
  _old_base="$(env_val "$CONF_DIR/.env" PORTAL_BASE_URL)"
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$_new_port"
  case "$_old_base" in
    http://127.0.0.1:*|http://localhost:*)
      set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$_new_port" ;;
  esac
  PORT="$_new_port"
  echo "端口已改成 $_new_port。"
  if [ "$NO_SERVICE" = "1" ]; then
    echo "已跳过服务操作，请手动重启服务生效。"
    return 0
  fi
  if restart_services "${INSTALLED_VERSION:-}"; then
    return 0
  fi
  echo "警告：新端口健康检查未通过，正在写回旧端口 $_old_port 并重启…"
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$_old_port"
  if [ -n "$_old_base" ]; then
    set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "$_old_base"
  fi
  PORT="$_old_port"
  if restart_services "${INSTALLED_VERSION:-}"; then
    echo "已恢复旧端口 $_old_port，服务正常。"
  else
    echo "警告：旧端口重启也未通过健康检查，请查看 systemctl status muse-iptv-gateway --no-pager"
  fi
  return 1
}

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux) OS_ID="linux" ;;
  Darwin) OS_ID="macos" ;;
  *) echo "不支持的操作系统: $OS"; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH_ID="x86_64" ;;
  aarch64|arm64) ARCH_ID="aarch64" ;;
  armv7l|armv7) ARCH_ID="armv7" ;;
  *) echo "不支持的架构: $ARCH"; exit 1 ;;
esac

# 配置目录（/etc/muse-iptv/.env，不可写时用 ~/.config/muse-iptv/.env）
if [ -w /etc ] || [ -d /etc/muse-iptv ]; then
  CONF_DIR="/etc/muse-iptv"
  DATA_DIR="/var/lib/muse-iptv"
  _ALT_CONF_DIR="$HOME/.config/muse-iptv"
  _ALT_DATA_DIR="$HOME/.local/share/muse-iptv"
else
  CONF_DIR="$HOME/.config/muse-iptv"
  DATA_DIR="$HOME/.local/share/muse-iptv"
  _ALT_CONF_DIR="/etc/muse-iptv"
  _ALT_DATA_DIR="/var/lib/muse-iptv"
fi
# B-L2: switching user (root vs normal) must not misjudge an
# existing install as fresh just because the chosen CONF_DIR
# differs; if only the other candidate has a .env, use that one.
if [ ! -f "$CONF_DIR/.env" ] && [ -f "$_ALT_CONF_DIR/.env" ]; then
  echo "注意：在 $_ALT_CONF_DIR 发现已有安装配置，改用该目录（配置 $CONF_DIR 无 .env）。"
  CONF_DIR="$_ALT_CONF_DIR"
  DATA_DIR="$_ALT_DATA_DIR"
fi

# B-M9: serialize concurrent installs (mkdir is atomic and portable;
# flock is absent on macOS). Stale lock message tells how to clear.
LOCK_DIR="${TMPDIR:-/tmp}/muse-iptv-install.lock.d"
LOCK_HELD=0
if mkdir "$LOCK_DIR" 2>/dev/null; then
  LOCK_HELD=1
  printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
else
  echo "错误：另一个 install.sh 正在运行（锁 $LOCK_DIR）。确认没有安装在跑后，可删除该目录重试：rm -rf $LOCK_DIR"
  exit 1
fi

# --- 已安装检测 ---
INSTALLED=0
INSTALLED_VERSION=""
CURRENT_PORT=8081
if [ -f "$CONF_DIR/.env" ]; then
  INSTALLED=1
  [ -f "$CONF_DIR/version" ] && INSTALLED_VERSION="$(cat "$CONF_DIR/version" 2>/dev/null)"
  _cp="$(env_val "$CONF_DIR/.env" GATEWAY_BIND_ADDR | sed 's/.*://')"
  valid_port "$_cp" && CURRENT_PORT="$_cp"
elif [ -f "$CONF_DIR/version" ] && [ -e "$PREFIX/bin/iptv-gateway" ]; then
  # B-L2: binaries + version exist but .env is gone: that is a
  # damaged install, not a fresh one; silently fresh-installing
  # would mint new secrets over the old database.
  echo "错误：发现已装二进制与版本号（$CONF_DIR/version），但 $CONF_DIR/.env 不存在。"
  echo "请先恢复 .env（备份或旧配置）；确认要全新安装时，先删除 $CONF_DIR/version 再重跑。"
  exit 1
fi

# B-L16: uninstall path (keep .env/data unless --purge).
if [ "$UNINSTALL" = "1" ]; then
  BIN_DIR="$PREFIX/bin"
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
    systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
    for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
      rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || sudo rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || echo "警告：无法删除 unit $_u.service，请手动删除"
    done
    systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true
  fi
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    rm -f "$BIN_DIR/$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/$_b" 2>/dev/null || echo "警告：无法删除 $BIN_DIR/$_b，请手动删除"
  done
  rm -rf "$BIN_DIR/site" 2>/dev/null || sudo rm -rf "$BIN_DIR/site" 2>/dev/null || echo "警告：无法删除 $BIN_DIR/site，请手动删除"
  rm -f "$CONF_DIR/version" 2>/dev/null || sudo rm -f "$CONF_DIR/version" 2>/dev/null || true
  if [ "$PURGE" = "1" ]; then
    if ask_no "确认连配置 $CONF_DIR 与数据 $DATA_DIR 一并删除（不可恢复）？"; then
      rm -rf "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo rm -rf "$CONF_DIR" "$DATA_DIR" || { echo "错误：删除配置/数据失败，请手动删除 $CONF_DIR 与 $DATA_DIR"; exit 1; }
      echo "已卸载 Muse-IPTV（配置与数据已删除）。"
    else
      echo "已取消 purge；二进制/site/unit 已卸载，配置 $CONF_DIR 与数据 $DATA_DIR 保留。"
    fi
  else
    echo "已卸载 Muse-IPTV 二进制/site/unit；配置 $CONF_DIR 与数据 $DATA_DIR 保留（重装可继续用，彻底删除加 --purge）。"
  fi
  exit 0
fi

# v0.1.17：内部端口迁移只在这里调一次（幂等），任何分支之前；各分支不再重复调。
migrate_internal_bindings

# --- 只改端口（已安装 + --port，不下载不升级） ---
if [ "$INSTALLED" = "1" ] && [ -n "$REQ_PORT" ] && [ -z "$VERSION" ] && [ "$REINSTALL" = "0" ]; then
  if [ "$REQ_PORT" = "$CURRENT_PORT" ]; then
    echo "端口已经是 $REQ_PORT，无需修改。"
    exit 0
  fi
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    if [ -f /etc/systemd/system/muse-iptv.service ] && [ ! -f /etc/systemd/system/muse-iptv-gateway.service ]; then
      echo "当前安装是旧版本（没有网关服务），请先重跑脚本升级，再改端口。"
      exit 1
    fi
  fi
  change_port "$REQ_PORT" || exit 1
  show_summary
  exit 0
fi

# --- 确定目标版本 ---
if [ -z "$VERSION" ]; then
  echo "正在查询最新版本…"
  # N3-B10：走 releases/latest 重定向解析 tag，不用未鉴权
  # GitHub API（共享出口限流时 API 报 403 误导为查不到版本）。
  _latest_url="$(curl -fsSL --connect-timeout 10 --max-time 30 --retry 2 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
  VERSION="${_latest_url##*/}"
  case "$VERSION" in
    v[0-9]*) ;;
    *) VERSION="" ;;
  esac
fi
[ -n "$VERSION" ] || { echo "无法获取最新版本，请用 --version 指定"; exit 1; }

# --- 已是最新版 ---
if [ "$INSTALLED" = "1" ] && [ "$VERSION" = "$INSTALLED_VERSION" ] && [ "$REINSTALL" = "0" ]; then
  if [ -n "$REQ_PORT" ]; then
    # --version 与 --port 同时给了：版本相同，只改端口
    if [ "$REQ_PORT" != "$CURRENT_PORT" ]; then
      echo "已是最新版本 $VERSION。"
      change_port "$REQ_PORT" || exit 1
      show_summary
    else
      echo "已是最新版本 $VERSION，端口已经是 $REQ_PORT。"
    fi
    exit 0
  fi
  if [ "$HAVE_TTY" = "1" ]; then
    ask_port "$CURRENT_PORT"
    if [ "$PORT" != "$CURRENT_PORT" ]; then
      echo "已是最新版本 $VERSION。"
      change_port "$PORT" || exit 1
      show_summary
      exit 0
    fi
  fi
  echo "已是最新版本 $VERSION，无需升级。如需改端口：sh install.sh --port <新端口>"
  exit 0
fi

# B-M9: refuse downgrade by default (DB migrations are one-way;
# an old binary on a new schema can corrupt or fail to start).
if [ "$INSTALLED" = "1" ] && [ -n "$INSTALLED_VERSION" ] && [ "$ALLOW_DOWNGRADE" = "0" ]; then
  if valid_version "$INSTALLED_VERSION" && ver_lt "$VERSION" "$INSTALLED_VERSION"; then
    echo "错误：目标版本 $VERSION 低于已装版本 $INSTALLED_VERSION，默认拒绝降级（数据库迁移不可逆）。"
    echo "确认要降级时加 --allow-downgrade，并先备份数据库 $DATA_DIR/iptv.db。"
    exit 1
  fi
fi

# --- 确定本次安装的端口 / 账号 / 密码 ---
if [ "$INSTALLED" = "1" ]; then
  if [ -n "$REQ_ADMIN_USER" ] || [ -n "$REQ_ADMIN_PASS" ]; then
    echo "注意：已有管理员账号，--admin-user / --admin-pass 只在首次安装时生效；要换密码请在后台新建管理员账号。"
  fi
  if [ -n "$REQ_PORT" ]; then
    PORT="$REQ_PORT"
  elif [ "$HAVE_TTY" = "1" ]; then
    ask_port "$CURRENT_PORT"
  else
    PORT="$CURRENT_PORT"
  fi
  echo "升级到 $VERSION（端口 $PORT）"
else
  # N3-B4：首装但数据目录已有数据库（上次首装健康失败清理删
  # .env 留 DB、或手动删 .env 重装）：旧库里已有管理员，本次
  # 新设的密码登不进去。先警告二选一——备份旧库全新安装
  # （默认，含非交互；旧库改名保留可恢复），或保留旧库继续
  # （管理员密码以旧库为准）。
  EXISTING_DB=0
  EXISTING_DB_ACTION=""
  DB_BACKUP_PATH=""
  if [ -f "$DATA_DIR/iptv.db" ]; then
    EXISTING_DB=1
    echo "警告：数据目录 $DATA_DIR 已有数据库 iptv.db（可能是上次安装失败残留），其中已有管理员账号。"
    # B-M1: default is keep (also non-interactive); renaming a
    # production DB requires an explicit yes or --existing-db backup.
    if [ "$EXISTING_DB_REQ" = "backup" ]; then
      EXISTING_DB_ACTION="backup"
    elif [ "$EXISTING_DB_REQ" = "keep" ]; then
      EXISTING_DB_ACTION="keep"
    elif ask_no "备份旧数据库并全新安装（旧库改名保留）？选 n 则保留旧库，管理员密码以旧库为准"; then
      EXISTING_DB_ACTION="backup"
    else
      EXISTING_DB_ACTION="keep"
    fi
    if [ "$EXISTING_DB_ACTION" = "backup" ]; then
      echo "已选择：启动服务前停服并把旧数据库改名备份，再以新密码全新安装。"
    else
      echo "已选择：保留旧数据库。注意管理员账号/密码以旧库为准，下面输入的密码不生效。"
    fi
  fi
  if [ -n "$REQ_PORT" ]; then
    PORT="$REQ_PORT"
  else
    ask_port 8081
  fi
  if [ -n "$REQ_ADMIN_USER" ]; then
    ADMIN_USER="$REQ_ADMIN_USER"
  else
    ask "管理员账号" "admin"
    ADMIN_USER="$ASK_VAL"
  fi
  if [ -n "$REQ_ADMIN_PASS" ]; then
    ADMIN_PASS="$REQ_ADMIN_PASS"
  else
    ask "管理员密码（明文输入，留空随机生成）" ""
    ADMIN_PASS="$ASK_VAL"
    [ -z "$ADMIN_PASS" ] && ADMIN_PASS="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  valid_credential "$ADMIN_USER" || { echo "管理员账号不能含换行或 #"; exit 1; }
  valid_credential "$ADMIN_PASS" || { echo "管理员密码不能含换行或 #（会破坏 .env），请重新运行换一个密码"; exit 1; }
  if [ "$HAVE_TTY" = "1" ]; then
    echo ""
    echo "---------- 安装信息确认（明文显示，请核对） ----------"
    echo "端口：$PORT"
    echo "管理员账号：$ADMIN_USER"
    if [ "${EXISTING_DB_ACTION:-}" = "keep" ]; then
      echo "管理员密码：（保留旧库，以旧库为准，本次输入不生效）"
    else
      echo "管理员密码：$ADMIN_PASS"
    fi
    echo "------------------------------------------------------"
    ask_yes "确认无误，开始安装？" || { echo "已取消，请重新运行脚本。"; exit 0; }
  fi
  echo "安装 Muse-IPTV $VERSION（$OS_ID/$ARCH_ID）"
fi

TMP="$(mktemp -d)"
# EXIT/INT/TERM trap 已在函数区统一安装（install_exit_trap：
# 清理 $TMP + 武装时自动回滚），此处不再覆盖。
FILE="muse-iptv-$VERSION-$OS_ID-$ARCH_ID.tar.gz"
URL="https://github.com/$REPO/releases/download/$VERSION/$FILE"
# N3-B3：先下 SHA256SUMS 查本机包名——部分发布缺本架构包时
# 友好报错并提示 --version，不再 curl 404 原样退出。
echo "下载校验文件 SHA256SUMS…"
# B-L16: bounded downloads with retry (a hung connection must not
# hang the installer forever).
curl -fsSL --connect-timeout 10 --max-time 120 --retry 3 --retry-delay 2 -o "$TMP/SHA256SUMS" "https://github.com/$REPO/releases/download/$VERSION/SHA256SUMS" || { echo "错误：无法下载 $VERSION 的 SHA256SUMS（该版本可能不存在），请用 --version 指定已有版本。"; exit 1; }
# B-L8: exact filename match via awk field compare (grep pattern
# treated dots in the filename as wildcards).
sha_line() { awk -v f="$FILE" '$2 == f || $2 == "*" f { print; exit }' "$TMP/SHA256SUMS"; }
if [ -z "$(sha_line)" ]; then
  echo "错误：$VERSION 未提供 $OS_ID/$ARCH_ID 架构包 $FILE（部分发布缺失该架构）。"
  echo "该版本实际提供的包："
  sed 's/^[^ ]*  */  /' "$TMP/SHA256SUMS"
  echo "请用 --version 指定上一完整版本，或稍后重试（缺包补齐后重跑即可）。"
  exit 1
fi
echo "下载 $URL"
curl -fsSL --connect-timeout 10 --max-time 900 --retry 3 --retry-delay 2 -o "$TMP/$FILE" "$URL"
echo "校验 SHA-256…"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP" && sha_line | sha256sum -c -) || { echo "SHA-256 校验失败"; exit 1; }
else
  (cd "$TMP" && sha_line | shasum -a 256 -c -) || { echo "SHA-256 校验失败"; exit 1; }
fi
# B-M4: SHA256SUMS comes from the same origin as the package, so
# also verify build provenance when gh is present and logged in.
# Failure is fatal (that is the point); absence only prints the
# manual command. --skip-attestation opts out explicitly.
if [ "$SKIP_ATTESTATION" = "1" ]; then
  echo "已按 --skip-attestation 跳过构建溯源校验。"
elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  echo "校验构建溯源（gh attestation verify）…"
  gh attestation verify "$TMP/$FILE" --repo "$REPO" >/dev/null || { echo "错误：构建溯源校验失败，包来源不可信，已中止（未做任何修改）。"; exit 1; }
  echo "构建溯源校验通过。"
else
  echo "提示：未检测到已登录的 gh，跳过构建溯源校验。可手动校验：gh attestation verify <包文件> --repo $REPO"
fi

tar -xzf "$TMP/$FILE" -C "$TMP"
# 包内布局：顶层目录 muse-iptv-<版本>-<os>-<arch>/ 下是
# iptv-api / iptv-worker / iptv-portal / iptv-admin / iptv-gateway + README。
# （旧脚本直接按 $TMP/iptv-api 取，顶层目录在就一定取不到——从未跑通过。）
PKG_DIR="$TMP/muse-iptv-$VERSION-$OS_ID-$ARCH_ID"
[ -d "$PKG_DIR" ] || PKG_DIR="$TMP"
# 老 Release 包没有网关，直接报错，别装出一个缺网关的半套。
for b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
  [ -f "$PKG_DIR/$b" ] || { echo "错误：Release 包 $FILE 里没有 $b（该版本太旧，不含单端口网关），请用更新的版本。"; exit 1; }
done
# N-B7：包内 site 完整性断言（两 js + 两 wasm）——缺失时 hydrate
# 全 404 而健康检查照样绿，旧实现静默跳过装出残缺站。停服务前
# 就查，残缺包直接报错、不动现有安装。
for _f in iptv-portal.js iptv-portal.wasm iptv-admin.js iptv-admin.wasm; do
  [ -f "$PKG_DIR/site/pkg/$_f" ] || { echo "错误：Release 包 $FILE 里缺少前端产物 site/pkg/$_f，包不完整，未做任何修改。"; exit 1; }
done
BIN_DIR="$PREFIX/bin"
SERVICES_STOPPED=0
SERVICES_STARTED=0
BACKUP_DIR=""
BACKUP_OK=0
OVERWRITE_STARTED=0
NEED_SUDO=0
if [ -w "$BIN_DIR" ] || { [ ! -e "$BIN_DIR" ] && [ -w "$PREFIX" ]; }; then
  NEED_SUDO=0
else
  NEED_SUDO=1
fi
# v0.1.11：升级时先停服务再覆盖二进制——直接 cp 运行中的二进制会报
# Text file busy（2026-12-03 实测 5 个全失败）。只停升级路径
# （INSTALLED=1），首次安装不动；--no-service 时不由脚本接管服务，
# 也不停（用户自行管理）；无 systemctl 时不处理。脚本末尾的
# restart_services 会用新二进制把服务拉起来（改端口/升级后调用）。
# v0.1.17：停服务后轮询确认 5 个进程都退出才继续；升级前先把 5 个
# 二进制 + site/ 备份到 $BIN_DIR.bak-<已装版本或时间戳>（v0.1.18：
# 不再备份整个 BIN_DIR），覆盖逐个原子 mv，任一步失败还原备份、
# 重启服务、非零退出。
# N2-B1：停服务前即武装——停服务→备份阶段收到 INT/TERM 或
# set -e 失败时，trap 走 rollback_upgrade：尚未覆盖只重启旧版
# （OVERWRITE_STARTED=0 分支），不再留停服无人重启。首装同理
# 武装，覆盖后失败走首装清理分支（B12）。
ROLLBACK_ARMED=1
if [ "$INSTALLED" = "1" ] && [ "$NO_SERVICE" = "0" ] && [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  echo "升级：先停止五个服务再覆盖二进制…"
  SERVICES_STOPPED=1
  systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || echo "警告：systemctl stop 返回失败，继续确认进程是否已退出"
  if ! wait_for_binaries_exit; then
    # B2：不直接 exit 留停服——先把服务 restart 回旧版本再退出。
    abort_upgrade_after_stop_failure
  fi
  echo "五个服务进程已全部退出。"
fi
if [ "$INSTALLED" = "1" ] && [ -d "$BIN_DIR" ]; then
  _stamp="${INSTALLED_VERSION:-$(date +%Y%m%d%H%M%S)}"
  BACKUP_DIR="$BIN_DIR.bak-$_stamp"
  [ -e "$BACKUP_DIR" ] && BACKUP_DIR="$BIN_DIR.bak-$_stamp-$(date +%Y%m%d%H%M%S)"
  echo "升级：备份旧二进制 $BIN_DIR -> $BACKUP_DIR（只备 5 个二进制 + site/）…"
  # v0.1.18（B1）：只备份 5 个二进制 + site/，不再 `cp -a` 整个
  # $BIN_DIR（宿主 /usr/local/bin 下的无关工具会被一并拷走，
  # 回滚时也有被删的风险）；不存在的文件跳过（上次残缺安装时）。
  if [ "$NEED_SUDO" = "1" ]; then
    sudo mkdir -p "$BACKUP_DIR" || rollback_upgrade "创建备份目录 $BACKUP_DIR 失败"
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BIN_DIR/$_b" ]; then
        sudo cp -a "$BIN_DIR/$_b" "$BACKUP_DIR/" || rollback_upgrade "备份 $_b 到 $BACKUP_DIR 失败"
      fi
    done
    if [ -d "$BIN_DIR/site" ]; then
      sudo cp -a "$BIN_DIR/site" "$BACKUP_DIR/" || rollback_upgrade "备份 site/ 到 $BACKUP_DIR 失败"
    fi
  else
    mkdir -p "$BACKUP_DIR" || rollback_upgrade "创建备份目录 $BACKUP_DIR 失败"
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BIN_DIR/$_b" ]; then
        cp -a "$BIN_DIR/$_b" "$BACKUP_DIR/" || rollback_upgrade "备份 $_b 到 $BACKUP_DIR 失败"
      fi
    done
    if [ -d "$BIN_DIR/site" ]; then
      cp -a "$BIN_DIR/site" "$BACKUP_DIR/" || rollback_upgrade "备份 site/ 到 $BACKUP_DIR 失败"
    fi
  fi
  # N-B1：.env 与 systemd unit 一并备份（配置/unit 阶段失败或
  # 健康检查失败回滚时还原）；DB 不备份、不回滚（见回滚声明）。
  if [ -f "$CONF_DIR/.env" ]; then
    cp -a "$CONF_DIR/.env" "$BACKUP_DIR/env.bak" 2>/dev/null || sudo cp -a "$CONF_DIR/.env" "$BACKUP_DIR/env.bak" || rollback_upgrade "备份 .env 到 $BACKUP_DIR 失败"
  fi
  mkdir -p "$BACKUP_DIR/units" 2>/dev/null || sudo mkdir -p "$BACKUP_DIR/units" || rollback_upgrade "创建 unit 备份目录失败"
  for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
    if [ -f "/etc/systemd/system/$_u.service" ]; then
      cp -a "/etc/systemd/system/$_u.service" "$BACKUP_DIR/units/" 2>/dev/null || sudo cp -a "/etc/systemd/system/$_u.service" "$BACKUP_DIR/units/" || rollback_upgrade "备份 unit $_u.service 失败"
    fi
  done
  BACKUP_OK=1
  echo "备份完成：$BACKUP_DIR"
fi
# 从此处起开始覆盖文件：失败时有备份还原旧版、首装清理本次
# 文件（武装已在停服务前完成，见 N2-B1）。
OVERWRITE_STARTED=1
if [ "$NEED_SUDO" = "1" ]; then
  echo "$BIN_DIR 不可写，改用 sudo 安装（或用 --prefix 指定可写目录）"
  sudo mkdir -p "$BIN_DIR"
  INSTALL_BIN="$BIN_DIR"
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    sudo cp "$PKG_DIR/$_b" "$INSTALL_BIN/.new-$_b" || rollback_upgrade "复制新二进制 $_b 到临时文件失败"
    sudo chmod +x "$INSTALL_BIN/.new-$_b" || rollback_upgrade "设置 $_b 可执行权限失败"
    sudo mv "$INSTALL_BIN/.new-$_b" "$INSTALL_BIN/$_b" || rollback_upgrade "原子替换 $_b 失败"
  done
  if [ -d "$PKG_DIR/site" ]; then
    # N-B7：残留 .new-site/.old-site 先删——否则 cp 生成
    # .new-site/site/pkg、mv 后 site/site/pkg，hydrate 全 404。
    sudo rm -rf "$INSTALL_BIN/.new-site" "$INSTALL_BIN/.old-site" || rollback_upgrade "清理 site 临时目录残留失败"
    sudo cp -r "$PKG_DIR/site" "$INSTALL_BIN/.new-site" || rollback_upgrade "复制新 site/ 到临时目录失败"
    if [ -d "$INSTALL_BIN/site" ]; then
      # v0.1.18（B4）：旧 site/ 不再移进备份目录（会残留 site-replaced，
      # 且备份里已有副本）；改放同目录临时名，替换成功后删除。
      sudo mv "$INSTALL_BIN/site" "$INSTALL_BIN/.old-site" || rollback_upgrade "移走旧 site/ 失败"
    fi
    sudo mv "$INSTALL_BIN/.new-site" "$INSTALL_BIN/site" || rollback_upgrade "原子替换 site/ 失败"
    sudo rm -rf "$INSTALL_BIN/.old-site" 2>/dev/null || echo "警告：无法删除旧 site/ 临时目录 $INSTALL_BIN/.old-site，请手动清理"
  fi
  echo "二进制已装到 $INSTALL_BIN"
  # 配置仍继续（sudo 部分已完成）
  BIN_DIR="$INSTALL_BIN"
  SKIP_CP=1
fi
if [ "${SKIP_CP:-0}" != "1" ]; then
  mkdir -p "$BIN_DIR" || rollback_upgrade "创建 $BIN_DIR 失败"
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    cp "$PKG_DIR/$_b" "$BIN_DIR/.new-$_b" || rollback_upgrade "复制新二进制 $_b 到临时文件失败"
    chmod +x "$BIN_DIR/.new-$_b" || rollback_upgrade "设置 $_b 可执行权限失败"
    mv "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b" || rollback_upgrade "原子替换 $_b 失败"
  done
  # B4：前端 hydrate 产物（包内 site/pkg/*.js）。旧包没有 site/ 时跳过，
  # 门户/后台退回 SSR-only（语言切换等 WASM 交互不可用，见 v0.1.1 教训）。
  if [ -d "$PKG_DIR/site" ]; then
    # N-B7：残留 .new-site/.old-site 先删（同 sudo 分支）。
    rm -rf "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" || rollback_upgrade "清理 site 临时目录残留失败"
    cp -r "$PKG_DIR/site" "$BIN_DIR/.new-site" || rollback_upgrade "复制新 site/ 到临时目录失败"
    if [ -d "$BIN_DIR/site" ]; then
      # v0.1.18（B4）：旧 site/ 不再移进备份目录（会残留 site-replaced，
      # 且备份里已有副本）；改放同目录临时名，替换成功后删除。
      mv "$BIN_DIR/site" "$BIN_DIR/.old-site" || rollback_upgrade "移走旧 site/ 失败"
    fi
    mv "$BIN_DIR/.new-site" "$BIN_DIR/site" || rollback_upgrade "原子替换 site/ 失败"
    rm -rf "$BIN_DIR/.old-site" 2>/dev/null || echo "警告：无法删除旧 site/ 临时目录 $BIN_DIR/.old-site，请手动清理"
  fi
fi

# N-B7：装完断言 site/pkg 两 js + 两 wasm 真在位（残留嵌套、
# 拷贝残缺都在此拦截并回滚/清理，不报假成功）。
for _f in iptv-portal.js iptv-portal.wasm iptv-admin.js iptv-admin.wasm; do
  [ -f "$BIN_DIR/site/pkg/$_f" ] || rollback_upgrade "安装后缺少前端产物 $BIN_DIR/site/pkg/$_f"
done

# 配置
mkdir -p "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo mkdir -p "$CONF_DIR" "$DATA_DIR"
# B-L5: config/data dirs hold secrets and the DB; keep them 700.
chmod 700 "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo chmod 700 "$CONF_DIR" "$DATA_DIR" 2>/dev/null || true
if [ "$INSTALLED" = "0" ]; then
  PLAY_SECRET="$(rand_hex)"
  ADMIN_SECRET="$(rand_hex)"
  # B-L5: create .env.tmp 600 before writing secrets into it.
  (umask 077; : > "$CONF_DIR/.env.tmp") 2>/dev/null || sudo sh -c "umask 077; : > \"$CONF_DIR/.env.tmp\""
  chmod 600 "$CONF_DIR/.env.tmp" 2>/dev/null || sudo chmod 600 "$CONF_DIR/.env.tmp" 2>/dev/null || true
  cat > "$CONF_DIR/.env.tmp" <<EOF
# Muse-IPTV 配置（首次安装生成，请妥善保存）
DATABASE_URL=sqlite://$DATA_DIR/iptv.db
PLAY_SECRET=$PLAY_SECRET
ADMIN_SECRET=$ADMIN_SECRET
PORTAL_BASE_URL=http://127.0.0.1:$PORT
BIND_ADDR=127.0.0.1:8080
GATEWAY_BIND_ADDR=0.0.0.0:$PORT
IPTV_PORTAL_ADDR=127.0.0.1:18081
IPTV_ADMIN_ADDR=127.0.0.1:18082
# B4：前端 hydrate 产物位置（portal/admin 由此找 site/pkg/*.js）。
LEPTOS_SITE_ROOT=$BIN_DIR/site
IPTV_ADMIN_USER=$ADMIN_USER
IPTV_ADMIN_PASSWORD=$ADMIN_PASS
EOF
  mv "$CONF_DIR/.env.tmp" "$CONF_DIR/.env"
  chmod 600 "$CONF_DIR/.env"
else
  # 升级：保留原 .env，只做单端口布局迁移 + 本次改的端口。
  if ! grep -q '^GATEWAY_BIND_ADDR=' "$CONF_DIR/.env"; then
    echo "GATEWAY_BIND_ADDR=0.0.0.0:$PORT" >> "$CONF_DIR/.env"
  else
    set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$PORT"
  fi
  if grep -q '^BIND_ADDR=0.0.0.0:' "$CONF_DIR/.env"; then
    set_env_key "$CONF_DIR/.env" "BIND_ADDR" "127.0.0.1:8080"
  fi
  # B-M10: default-form origin (127.0.0.1/localhost any port)
  # follows the gateway port; a custom domain is left alone.
  _pb="$(env_val "$CONF_DIR/.env" PORTAL_BASE_URL)"
  case "$_pb" in
    http://127.0.0.1:*|http://localhost:*)
      set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$PORT" ;;
  esac
  # B4：升级补前端产物位置（旧 .env 没有这一行时才写，不覆盖已有配置）。
  if ! grep -q '^LEPTOS_SITE_ROOT=' "$CONF_DIR/.env"; then
    echo "LEPTOS_SITE_ROOT=$BIN_DIR/site" >> "$CONF_DIR/.env"
  fi
  echo "配置文件已存在：$CONF_DIR/.env（保留原密钥与管理员密码，已按单端口布局迁移）"
fi

# B-M1: chosen backup: stop services AND wait for processes to
# exit before renaming (renaming under a live SQLite splits the
# WAL), unique backup name (second-granularity names collided),
# wal/shm rename failure aborts instead of warning-and-continue.
if [ "${EXISTING_DB:-0}" = "1" ] && [ "${EXISTING_DB_ACTION:-}" = "backup" ] && [ -f "$DATA_DIR/iptv.db" ]; then
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
    if ! wait_for_binaries_exit; then
      rollback_upgrade "停止服务后进程未退出，放弃改名旧数据库（旧库未动）"
    fi
  fi
  DB_BACKUP_PATH="$DATA_DIR/iptv.db.bak-$(date +%Y%m%d%H%M%S)-$$-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  while [ -e "$DB_BACKUP_PATH" ]; do
    DB_BACKUP_PATH="$DATA_DIR/iptv.db.bak-$(date +%Y%m%d%H%M%S)-$$-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  done
  echo "备份旧数据库：$DATA_DIR/iptv.db -> $DB_BACKUP_PATH"
  echo "如需恢复（停服务后）：rm -f $DATA_DIR/iptv.db $DATA_DIR/iptv.db-wal $DATA_DIR/iptv.db-shm && mv $DB_BACKUP_PATH $DATA_DIR/iptv.db（-wal/-shm 同名后缀一并改回）"
  mv "$DATA_DIR/iptv.db" "$DB_BACKUP_PATH" 2>/dev/null || sudo mv "$DATA_DIR/iptv.db" "$DB_BACKUP_PATH" || rollback_upgrade "备份旧数据库到 $DB_BACKUP_PATH 失败"
  for _sfx in -wal -shm; do
    if [ -e "$DATA_DIR/iptv.db$_sfx" ]; then
      if ! mv "$DATA_DIR/iptv.db$_sfx" "$DB_BACKUP_PATH$_sfx" 2>/dev/null && ! sudo mv "$DATA_DIR/iptv.db$_sfx" "$DB_BACKUP_PATH$_sfx" 2>/dev/null; then
        # Put the main file back so the trio stays consistent.
        mv "$DB_BACKUP_PATH" "$DATA_DIR/iptv.db" 2>/dev/null || sudo mv "$DB_BACKUP_PATH" "$DATA_DIR/iptv.db" 2>/dev/null || true
        DB_BACKUP_PATH=""
        rollback_upgrade "改名旧数据库 $_sfx 失败，已把主库改回原位"
      fi
    fi
  done
elif [ "${EXISTING_DB:-0}" = "1" ] && [ "${EXISTING_DB_ACTION:-}" = "keep" ]; then
  echo "提醒：已保留旧数据库，管理员账号/密码以旧库为准（本次输入的密码不生效）。"
fi

# 服务
# B-L4: internal ports come from .env (user may have changed them),
# not hardcoded 18081/18082 in units/manual commands.
PORTAL_PORT="$(internal_health_port IPTV_PORTAL_ADDR 18081)"
ADMIN_PORT="$(internal_health_port IPTV_ADMIN_ADDR 18082)"
API_PORT="$(internal_health_port BIND_ADDR 8080)"
print_manual_start() {
  echo "  set -a; . $CONF_DIR/.env; set +a"
  echo "  $BIN_DIR/iptv-worker & $BIN_DIR/iptv-api &"
  echo "  LEPTOS_SITE_ADDR=127.0.0.1:$PORTAL_PORT $BIN_DIR/iptv-portal & LEPTOS_SITE_ADDR=127.0.0.1:$ADMIN_PORT $BIN_DIR/iptv-admin &"
  echo "  IPTV_API_BASE=http://127.0.0.1:$API_PORT IPTV_PORTAL_BASE=http://127.0.0.1:$PORTAL_PORT IPTV_ADMIN_BASE=http://127.0.0.1:$ADMIN_PORT $BIN_DIR/iptv-gateway"
  echo "  健康检查：curl http://127.0.0.1:$PORT/healthz（应返回 status ok 且 version 为 ${VERSION#v}）"
  # B-L3: no health check ran, so do not claim the version as
  # installed; the user writes it after manual verification.
  echo "  验证通过后记录版本：echo $VERSION > $CONF_DIR/version"
}
if [ "$NO_SERVICE" = "1" ]; then
  ROLLBACK_ARMED=0
  echo "跳过服务安装（未做健康检查，不写版本号）。手动启动："
  print_manual_start
  show_summary
  echo "二进制已安装：Muse-IPTV $VERSION（待手动启动验证）"
  exit 0
fi

if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  # B-M7: units are written into a private mktemp dir (0700), not
  # predictable /tmp paths a pre-planted symlink could redirect
  # into truncating arbitrary files or injecting unit content.
  UNIT_TMP="$(mktemp -d)"
  chmod 700 "$UNIT_TMP"
  UNIT="/etc/systemd/system/muse-iptv.service"
  cat > "$UNIT_TMP/muse-iptv.service" <<EOF
[Unit]
Description=Muse-IPTV API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile="$CONF_DIR/.env"
ExecStartPre=/bin/sh -c 'mkdir -p "$DATA_DIR"'
ExecStart="$BIN_DIR/iptv-api"
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-worker.service" <<EOF
[Unit]
Description=Muse-IPTV Worker
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile="$CONF_DIR/.env"
ExecStart="$BIN_DIR/iptv-worker"
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-portal.service" <<EOF
[Unit]
Description=Muse-IPTV Portal
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile="$CONF_DIR/.env"
Environment=LEPTOS_SITE_ADDR=127.0.0.1:$PORTAL_PORT
ExecStart="$BIN_DIR/iptv-portal"
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-admin.service" <<EOF
[Unit]
Description=Muse-IPTV Admin
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile="$CONF_DIR/.env"
Environment=LEPTOS_SITE_ADDR=127.0.0.1:$ADMIN_PORT
ExecStart="$BIN_DIR/iptv-admin"
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-gateway.service" <<EOF
[Unit]
Description=Muse-IPTV Gateway (single port)
After=network-online.target muse-iptv.service muse-iptv-portal.service muse-iptv-admin.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile="$CONF_DIR/.env"
Environment=IPTV_API_BASE=http://127.0.0.1:$API_PORT
Environment=IPTV_PORTAL_BASE=http://127.0.0.1:$PORTAL_PORT
Environment=IPTV_ADMIN_BASE=http://127.0.0.1:$ADMIN_PORT
ExecStart="$BIN_DIR/iptv-gateway"
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  if [ -w /etc/systemd/system ]; then
    cp "$UNIT_TMP/muse-iptv.service" "$UNIT"
    cp "$UNIT_TMP/muse-iptv-worker.service" /etc/systemd/system/muse-iptv-worker.service
    cp "$UNIT_TMP/muse-iptv-portal.service" /etc/systemd/system/muse-iptv-portal.service
    cp "$UNIT_TMP/muse-iptv-admin.service" /etc/systemd/system/muse-iptv-admin.service
    cp "$UNIT_TMP/muse-iptv-gateway.service" /etc/systemd/system/muse-iptv-gateway.service
    systemctl daemon-reload
    systemctl enable --now muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || echo "警告：部分服务启动失败，见下面的健康检查。"
  else
    sudo cp "$UNIT_TMP/muse-iptv.service" "$UNIT"
    sudo cp "$UNIT_TMP/muse-iptv-worker.service" /etc/systemd/system/muse-iptv-worker.service
    sudo cp "$UNIT_TMP/muse-iptv-portal.service" /etc/systemd/system/muse-iptv-portal.service
    sudo cp "$UNIT_TMP/muse-iptv-admin.service" /etc/systemd/system/muse-iptv-admin.service
    sudo cp "$UNIT_TMP/muse-iptv-gateway.service" /etc/systemd/system/muse-iptv-gateway.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || echo "警告：部分服务启动失败，见下面的健康检查。"
  fi
  rm -rf "$UNIT_TMP"
  UNIT_TMP=""
  SERVICES_STARTED=1
  sleep 2
  if ! restart_services "$VERSION"; then
    rollback_upgrade "健康检查未通过，未写入版本号 $VERSION，请查看服务日志后重跑脚本"
  fi
  write_version_file "$VERSION"
  ROLLBACK_ARMED=0
  # B-L16: prune failure must not fail a verified install via trap.
  prune_backups || echo "警告：旧备份清理未完成，请手动清理 $BIN_DIR.bak-*"
  echo "管理服务：systemctl status|restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway"
else
  ROLLBACK_ARMED=0
  echo "未检测到 systemd（或为 macOS），未做健康检查、不写版本号，请手动启动："
  print_manual_start
fi
show_summary
if [ "$INSTALLED" = "1" ]; then echo "升级完成：Muse-IPTV $VERSION"; else echo "安装完成：Muse-IPTV $VERSION"; fi
