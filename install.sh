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

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) REQ_PORT="$2"; shift 2 ;;
    --admin-user) REQ_ADMIN_USER="$2"; shift 2 ;;
    --admin-pass) REQ_ADMIN_PASS="$2"; shift 2 ;;
    --reinstall) REINSTALL=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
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
  grep -v "^$_k=" "$_f" > "$_f.tmp" 2>/dev/null || true
  echo "$_k=$_v" >> "$_f.tmp"
  mv "$_f.tmp" "$_f"
  chmod 600 "$_f"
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
check_health() { # $PORT 已定：三路健康检查（网关 /healthz + 直连门户/后台
  # /healthz），重试约 15 秒，三路都通才算通过，返回 0/1
  _i=0
  while [ "$_i" -lt 15 ]; do
    if curl -fsSL "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
      _pp="$(internal_health_port IPTV_PORTAL_ADDR 18081)"
      _ap="$(internal_health_port IPTV_ADMIN_ADDR 18082)"
      if curl -fsSL "http://127.0.0.1:$_pp/healthz" >/dev/null 2>&1 \
        && curl -fsSL "http://127.0.0.1:$_ap/healthz" >/dev/null 2>&1; then
        echo "健康检查通过：网关 http://127.0.0.1:$PORT/healthz + 门户 :$_pp + 后台 :$_ap"
        return 0
      fi
    fi
    _i=$((_i + 1)); sleep 1
  done
  echo "健康检查未通过（端口 $PORT，门户/后台直连也须通过），请查看：systemctl status muse-iptv-gateway --no-pager"
  return 1
}
restart_services() { # 重启全部五个服务并做健康检查（改端口 / 升级后调用）
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    echo "正在重启服务…"
    systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || { echo "警告：服务重启失败，请查看 systemctl status"; return 1; }
    sleep 2
    check_health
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
prune_backups() { # v0.1.18（B5）：成功升级 + 健康检查通过后，只保留
  # 最近 2 份 .bak-* 备份，删除更旧的（每次升级留一份完整副本，
  # 无清理会逐次累积直至磁盘耗尽）。按修改时间倒序，计数超过 2
  # 的删除；无备份或删除失败只警告，不影响已成功的升级。
  # N3-B5：只数含二进制的真备份——旧回滚 mv 消费后剩下的空壳
  # （只有 env.bak/units）不占保留名额、不挤掉真备份（空壳本身
  # 不删，env.bak 可能还有用，留给用户手动清理）。
  _kept=0
  for _d in $(ls -dt "$BIN_DIR".bak-* 2>/dev/null || true); do
    _real=0
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      [ -e "$_d/$_b" ] && _real=1
    done
    if [ "$_real" != "1" ]; then
      echo "跳过非完整备份（不计入保留名额）：$_d"
      continue
    fi
    _kept=$((_kept + 1))
    if [ "$_kept" -gt 2 ]; then
      echo "清理旧备份：$_d"
      rm -rf "$_d" 2>/dev/null || sudo rm -rf "$_d" 2>/dev/null || echo "警告：无法删除旧备份 $_d，请手动清理"
    fi
  done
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
    if [ "${NEED_SUDO:-0}" = "1" ]; then
      sudo rm -rf "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" "$BIN_DIR/.new-iptv-api" "$BIN_DIR/.new-iptv-worker" "$BIN_DIR/.new-iptv-portal" "$BIN_DIR/.new-iptv-admin" "$BIN_DIR/.new-iptv-gateway" 2>/dev/null || true
    else
      rm -rf "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" "$BIN_DIR/.new-iptv-api" "$BIN_DIR/.new-iptv-worker" "$BIN_DIR/.new-iptv-portal" "$BIN_DIR/.new-iptv-admin" "$BIN_DIR/.new-iptv-gateway" 2>/dev/null || true
    fi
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
    echo "注意：数据目录 $DATA_DIR 未删除（可能含已建数据库）；如需完全重装请手动删除该目录。"
    if [ -n "${DB_BACKUP_PATH:-}" ]; then
      echo "注意：旧数据库已备份为 $DB_BACKUP_PATH（如需恢复，停服务后改名回 $DATA_DIR/iptv.db）。"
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
      if check_health; then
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
  if [ "${INSTALLED:-1}" = "0" ]; then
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
else
  CONF_DIR="$HOME/.config/muse-iptv"
  DATA_DIR="$HOME/.local/share/muse-iptv"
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
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$REQ_PORT"
  PORT="$REQ_PORT"
  echo "端口已改成 $REQ_PORT。"
  if [ "$NO_SERVICE" = "1" ]; then
    echo "已跳过服务操作，请手动重启服务生效。"
  else
    restart_services || exit 1
  fi
  show_summary
  exit 0
fi

# --- 确定目标版本 ---
if [ -z "$VERSION" ]; then
  echo "正在查询最新版本…"
  # N3-B10：走 releases/latest 重定向解析 tag，不用未鉴权
  # GitHub API（共享出口限流时 API 报 403 误导为查不到版本）。
  _latest_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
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
      set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$REQ_PORT"
      PORT="$REQ_PORT"
      echo "已是最新版本 $VERSION，端口已改成 $REQ_PORT。"
      [ "$NO_SERVICE" = "1" ] || restart_services || exit 1
      show_summary
    else
      echo "已是最新版本 $VERSION，端口已经是 $REQ_PORT。"
    fi
    exit 0
  fi
  if [ "$HAVE_TTY" = "1" ]; then
    ask_port "$CURRENT_PORT"
    if [ "$PORT" != "$CURRENT_PORT" ]; then
      set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "0.0.0.0:$PORT"
      echo "已是最新版本 $VERSION，端口已改成 $PORT。"
      [ "$NO_SERVICE" = "1" ] || restart_services || exit 1
      show_summary
      exit 0
    fi
  fi
  echo "已是最新版本 $VERSION，无需升级。如需改端口：sh install.sh --port <新端口>"
  exit 0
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
    if ask_yes "备份旧数据库并全新安装（旧库改名保留）？选 n 则保留旧库，管理员密码以旧库为准"; then
      EXISTING_DB_ACTION="backup"
      echo "已选择：启动服务前把旧数据库改名备份，再以新密码全新安装。"
    else
      EXISTING_DB_ACTION="keep"
      echo "已选择：保留旧数据库。注意管理员账号/密码以旧库为准，下面输入的密码可能登不进去。"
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
  if [ "$HAVE_TTY" = "1" ]; then
    echo ""
    echo "---------- 安装信息确认（明文显示，请核对） ----------"
    echo "端口：$PORT"
    echo "管理员账号：$ADMIN_USER"
    echo "管理员密码：$ADMIN_PASS"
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
curl -fsSL -o "$TMP/SHA256SUMS" "https://github.com/$REPO/releases/download/$VERSION/SHA256SUMS" || { echo "错误：无法下载 $VERSION 的 SHA256SUMS（该版本可能不存在），请用 --version 指定已有版本。"; exit 1; }
if ! grep -q " $FILE\$" "$TMP/SHA256SUMS"; then
  echo "错误：$VERSION 未提供 $OS_ID/$ARCH_ID 架构包 $FILE（部分发布缺失该架构）。"
  echo "该版本实际提供的包："
  sed 's/^[^ ]*  */  /' "$TMP/SHA256SUMS"
  echo "请用 --version 指定上一完整版本，或稍后重试（缺包补齐后重跑即可）。"
  exit 1
fi
echo "下载 $URL"
curl -fsSL -o "$TMP/$FILE" "$URL"
echo "校验 SHA-256…"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c -) || { echo "SHA-256 校验失败"; exit 1; }
else
  (cd "$TMP" && grep " $FILE\$" SHA256SUMS | shasum -a 256 -c -) || { echo "SHA-256 校验失败"; exit 1; }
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
for _f in iptv-portal.js iptv-portal_bg.wasm iptv-admin.js iptv-admin_bg.wasm; do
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
for _f in iptv-portal.js iptv-portal_bg.wasm iptv-admin.js iptv-admin_bg.wasm; do
  [ -f "$BIN_DIR/site/pkg/$_f" ] || rollback_upgrade "安装后缺少前端产物 $BIN_DIR/site/pkg/$_f"
done

# 配置
mkdir -p "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo mkdir -p "$CONF_DIR" "$DATA_DIR"
if [ "$INSTALLED" = "0" ]; then
  PLAY_SECRET="$(rand_hex)"
  ADMIN_SECRET="$(rand_hex)"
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
  if grep -q '^PORTAL_BASE_URL=http://127.0.0.1:808' "$CONF_DIR/.env"; then
    set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$PORT"
  fi
  # B4：升级补前端产物位置（旧 .env 没有这一行时才写，不覆盖已有配置）。
  if ! grep -q '^LEPTOS_SITE_ROOT=' "$CONF_DIR/.env"; then
    echo "LEPTOS_SITE_ROOT=$BIN_DIR/site" >> "$CONF_DIR/.env"
  fi
  echo "配置文件已存在：$CONF_DIR/.env（保留原密钥与管理员密码，已按单端口布局迁移）"
fi

# N3-B4：选了备份旧库时，在启动服务前改名（连 -wal/-shm 一起，
# 否则新库会读到旧 WAL）；旧服务可能还开着库，先停再改名。
if [ "${EXISTING_DB:-0}" = "1" ] && [ "${EXISTING_DB_ACTION:-}" = "backup" ] && [ -f "$DATA_DIR/iptv.db" ]; then
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
  fi
  DB_BACKUP_PATH="$DATA_DIR/iptv.db.bak-$(date +%Y%m%d%H%M%S)"
  echo "备份旧数据库：$DATA_DIR/iptv.db -> $DB_BACKUP_PATH"
  mv "$DATA_DIR/iptv.db" "$DB_BACKUP_PATH" 2>/dev/null || sudo mv "$DATA_DIR/iptv.db" "$DB_BACKUP_PATH" || rollback_upgrade "备份旧数据库到 $DB_BACKUP_PATH 失败"
  for _sfx in -wal -shm; do
    if [ -e "$DATA_DIR/iptv.db$_sfx" ]; then
      mv "$DATA_DIR/iptv.db$_sfx" "$DB_BACKUP_PATH$_sfx" 2>/dev/null || sudo mv "$DATA_DIR/iptv.db$_sfx" "$DB_BACKUP_PATH$_sfx" || echo "警告：无法改名 $DATA_DIR/iptv.db$_sfx，请手动处理"
    fi
  done
elif [ "${EXISTING_DB:-0}" = "1" ] && [ "${EXISTING_DB_ACTION:-}" = "keep" ]; then
  echo "提醒：已保留旧数据库，管理员账号/密码以旧库为准（本次输入的密码可能无效）。"
fi

# 服务
if [ "$NO_SERVICE" = "1" ]; then
  echo "$VERSION" > "$CONF_DIR/version"
  ROLLBACK_ARMED=0
  echo "跳过服务安装。手动启动："
  echo "  set -a; . $CONF_DIR/.env; set +a"
  echo "  $BIN_DIR/iptv-worker & $BIN_DIR/iptv-api &"
  echo "  LEPTOS_SITE_ADDR=127.0.0.1:18081 $BIN_DIR/iptv-portal & LEPTOS_SITE_ADDR=127.0.0.1:18082 $BIN_DIR/iptv-admin &"
  echo "  IPTV_PORTAL_BASE=http://127.0.0.1:18081 IPTV_ADMIN_BASE=http://127.0.0.1:18082 $BIN_DIR/iptv-gateway"
  show_summary
  echo "安装完成：Muse-IPTV $VERSION"
  exit 0
fi

if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  UNIT="/etc/systemd/system/muse-iptv.service"
  cat > /tmp/muse-iptv.service <<EOF
[Unit]
Description=Muse-IPTV API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF_DIR/.env
ExecStartPre=/bin/sh -c 'mkdir -p $DATA_DIR'
ExecStart=$BIN_DIR/iptv-api
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > /tmp/muse-iptv-worker.service <<EOF
[Unit]
Description=Muse-IPTV Worker
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF_DIR/.env
ExecStart=$BIN_DIR/iptv-worker
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > /tmp/muse-iptv-portal.service <<EOF
[Unit]
Description=Muse-IPTV Portal
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF_DIR/.env
Environment=LEPTOS_SITE_ADDR=127.0.0.1:18081
ExecStart=$BIN_DIR/iptv-portal
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > /tmp/muse-iptv-admin.service <<EOF
[Unit]
Description=Muse-IPTV Admin
After=network-online.target muse-iptv.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF_DIR/.env
Environment=LEPTOS_SITE_ADDR=127.0.0.1:18082
ExecStart=$BIN_DIR/iptv-admin
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  cat > /tmp/muse-iptv-gateway.service <<EOF
[Unit]
Description=Muse-IPTV Gateway (single port)
After=network-online.target muse-iptv.service muse-iptv-portal.service muse-iptv-admin.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF_DIR/.env
Environment=IPTV_PORTAL_BASE=http://127.0.0.1:18081
Environment=IPTV_ADMIN_BASE=http://127.0.0.1:18082
ExecStart=$BIN_DIR/iptv-gateway
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
  if [ -w /etc/systemd/system ]; then
    cp /tmp/muse-iptv.service "$UNIT"
    cp /tmp/muse-iptv-worker.service /etc/systemd/system/muse-iptv-worker.service
    cp /tmp/muse-iptv-portal.service /etc/systemd/system/muse-iptv-portal.service
    cp /tmp/muse-iptv-admin.service /etc/systemd/system/muse-iptv-admin.service
    cp /tmp/muse-iptv-gateway.service /etc/systemd/system/muse-iptv-gateway.service
    systemctl daemon-reload
    systemctl enable --now muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || echo "警告：部分服务启动失败，见下面的健康检查。"
  else
    sudo cp /tmp/muse-iptv.service "$UNIT"
    sudo cp /tmp/muse-iptv-worker.service /etc/systemd/system/muse-iptv-worker.service
    sudo cp /tmp/muse-iptv-portal.service /etc/systemd/system/muse-iptv-portal.service
    sudo cp /tmp/muse-iptv-admin.service /etc/systemd/system/muse-iptv-admin.service
    sudo cp /tmp/muse-iptv-gateway.service /etc/systemd/system/muse-iptv-gateway.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || echo "警告：部分服务启动失败，见下面的健康检查。"
  fi
  SERVICES_STARTED=1
  # 升级时 running 的还是旧二进制，必须重启才生效；全新安装刚启动的也是新二进制，重启无害。
  sleep 2
  if ! restart_services; then
    # N-B1/B12：健康检查失败是最需要处理的场景（新版起不来/
    # 迁移挂）：升级还原旧版并重启，首装清理本次文件，不写版本号。
    rollback_upgrade "健康检查未通过，未写入版本号 $VERSION，请查看服务日志后重跑脚本"
  fi
  echo "$VERSION" > "$CONF_DIR/version"
  ROLLBACK_ARMED=0
  # v0.1.18（B5）：健康检查通过后清理旧备份，只保留最近 2 份。
  prune_backups
  echo "管理服务：systemctl status|restart muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway"
else
  echo "$VERSION" > "$CONF_DIR/version"
  ROLLBACK_ARMED=0
  echo "未检测到 systemd（或为 macOS），请手动启动："
  echo "  set -a; . $CONF_DIR/.env; set +a"
  echo "  $BIN_DIR/iptv-worker & $BIN_DIR/iptv-api &"
  echo "  LEPTOS_SITE_ADDR=127.0.0.1:18081 $BIN_DIR/iptv-portal & LEPTOS_SITE_ADDR=127.0.0.1:18082 $BIN_DIR/iptv-admin &"
  echo "  IPTV_PORTAL_BASE=http://127.0.0.1:18081 IPTV_ADMIN_BASE=http://127.0.0.1:18082 $BIN_DIR/iptv-gateway"
  echo "健康检查：curl http://127.0.0.1:$PORT/healthz"
fi
show_summary
if [ "$INSTALLED" = "1" ]; then echo "升级完成：Muse-IPTV $VERSION"; else echo "安装完成：Muse-IPTV $VERSION"; fi
