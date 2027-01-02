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
#   --allow-downgrade   允许降级到旧版本（默认拒绝，DB 迁移不可逆；
#                       已装版本未知时也须加此参数确认，见 M3）
#   --existing-db MODE  首装发现旧数据库时：backup=改名备份全新装 /
#                       keep=保留旧库（默认 keep，非交互不静默改名）
#   --skip-attestation  跳过 gh 构建溯源校验（默认 gh 已登录时校验）
#   --skip-db-snapshot  跳过升级前 DB 快照（默认 SQLite 解析不到文件即中止，见 M6）
#   --uninstall         卸载二进制/site/unit（保留 .env 与数据）
#   --purge             必须与 --uninstall 同用：连 .env 与数据一并删除
#                       （单独使用直接报错，不会误当安装/升级跑）
#   --yes               跳过 --uninstall --purge 的交互确认（自动化用；
#                       只影响 purge 确认，不影响其他交互）
#   --lock-wait SECS    另一个 install.sh 在跑时等待秒数（默认 0 立即退出；
#                       也可用环境变量 IPTV_INSTALL_LOCK_WAIT_SECS）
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
SKIP_DB_SNAPSHOT=0
UNINSTALL=0
PURGE=0
ASSUME_YES=0
LOCK_WAIT="${IPTV_INSTALL_LOCK_WAIT_SECS:-0}"
# M3: whether the target version was explicitly requested
# (--version / VERSION env) vs resolved from latest.
VERSION_EXPLICIT=0
[ -n "$VERSION" ] && VERSION_EXPLICIT=1
# B-L6: env-provided VERSION/PORT are honoured but no longer silent.
if [ -n "${VERSION:-}" ]; then echo "注意：使用环境变量 VERSION=$VERSION（--version 可覆盖）"; fi
if [ -n "${PORT:-}" ]; then echo "注意：使用环境变量 PORT=$PORT（--port 可覆盖）"; fi
# B37-L20: every env-adopted input is announced (password value
# itself never printed), so CI residue cannot silently steer.
if [ -n "${PREFIX:-}" ]; then echo "注意：使用环境变量 PREFIX=$PREFIX（--prefix 可覆盖）"; fi
if [ -n "${ADMIN_USER:-}" ]; then echo "注意：使用环境变量 ADMIN_USER=$ADMIN_USER（--admin-user 可覆盖）"; fi
if [ -n "${ADMIN_PASS:-}" ]; then echo "注意：使用环境变量 ADMIN_PASS（值不打印，--admin-pass 可覆盖）"; fi

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || { echo "错误：--version 缺少参数值"; exit 1; }; VERSION="$2"; VERSION_EXPLICIT=1; shift 2 ;;
    --prefix) [ $# -ge 2 ] || { echo "错误：--prefix 缺少参数值"; exit 1; }; PREFIX="$2"; shift 2 ;;
    --port) [ $# -ge 2 ] || { echo "错误：--port 缺少参数值"; exit 1; }; REQ_PORT="$2"; shift 2 ;;
    --admin-user) [ $# -ge 2 ] || { echo "错误：--admin-user 缺少参数值"; exit 1; }; REQ_ADMIN_USER="$2"; shift 2 ;;
    --admin-pass) [ $# -ge 2 ] || { echo "错误：--admin-pass 缺少参数值"; exit 1; }; REQ_ADMIN_PASS="$2"; shift 2 ;;
    --reinstall) REINSTALL=1; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
    --existing-db) [ $# -ge 2 ] || { echo "错误：--existing-db 缺少参数值"; exit 1; }; EXISTING_DB_REQ="$2"; shift 2 ;;
    --skip-attestation) SKIP_ATTESTATION=1; shift ;;
    --skip-db-snapshot) SKIP_DB_SNAPSHOT=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --yes) ASSUME_YES=1; shift ;;
    --lock-wait) [ $# -ge 2 ] || { echo "错误：--lock-wait 缺少参数值"; exit 1; }; LOCK_WAIT="$2"; shift 2 ;;
    -h|--help)
      # B-L9: embedded help text -- `curl | sh -s -- --help`
      # has no script file for sed to read ($0 is "sh").
      cat <<'EOF_HELP'
Muse-IPTV 一键安装脚本（Linux / macOS）
用法：
  curl -fsSL https://raw.githubusercontent.com/judy-gotv/Muse-IPTV/main/install.sh | sh
  # 或下载后：sh install.sh [选项]
选项：
  --version vX.Y.Z    指定版本（默认查最新 Release）
  --prefix DIR        安装目录前缀（默认 /usr/local）
  --port N            对外端口（首次安装时用；已安装时=只改端口并自动重启，不下载）
  --admin-user NAME   管理员账号（只在首次安装时生效，默认 admin）
  --admin-pass PASS   管理员密码（只在首次安装时生效；不给则交互式问，留空随机生成）
  --reinstall         已是最新版也强制重新下载安装
  --no-service        不装服务，只装二进制并打印手动启动命令
                      （未做健康检查前不写版本号，手动验证后按提示写）
  --allow-downgrade   允许降级到旧版本（默认拒绝，DB 迁移不可逆；
                      已装版本未知时也须加此参数确认）
  --existing-db MODE  首装发现旧数据库时：backup=改名备份全新装 /
                      keep=保留旧库（默认 keep，非交互不静默改名）
  --skip-attestation  跳过 gh 构建溯源校验（默认 gh 已登录时校验）
  --skip-db-snapshot  跳过升级前 DB 快照（默认 SQLite 解析不到文件即中止）
  --uninstall         卸载二进制/site/unit（保留 .env 与数据）
  --purge             必须与 --uninstall 同用：连 .env 与数据一并删除
                      （单独使用直接报错，不会误当安装/升级跑）
  --yes               跳过 --uninstall --purge 的交互确认（自动化用）
  --lock-wait SECS    另一个 install.sh 在跑时等待秒数（默认 0 立即退出）
  -h / --help         显示本帮助
行为：
  全新安装：交互式问端口 / 账号 / 密码（明文显示，核对后确认），再下载安装。
  重跑脚本：已是最新版则直接提示（交互式可改端口）；有新版则在线升级
    （换二进制、保留 .env 与数据、重启服务）。
  改端口：sh install.sh --port <新端口>，只改 .env 并自动重启服务生效。
对外只暴露网关一个端口（默认 :8081）：门户 /、后台 /admin、API /api/* 与
/healthz 全走它；API :8080 与门户/后台 :18081/:18082 只绑本机。
EOF_HELP
      exit 0 ;;
    *) echo "未知参数: $1"; exit 1 ;;
  esac
done
# L1: --purge alone used to be silently ignored and the script
# went on to install/upgrade production; refuse instead.
if [ "$PURGE" = "1" ] && [ "$UNINSTALL" != "1" ]; then
  echo "错误：--purge 必须与 --uninstall 同用（单独使用不会删除任何东西，已中止，未做修改）。"
  exit 1
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "缺少命令: $1，请先安装"; exit 1; }; }
need curl; need tar
# macOS 无 sha256sum 时回退 shasum -a 256（need 内部 exit，不能用 || 串）。
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  echo "缺少命令: sha256sum 或 shasum，请先安装"; exit 1
fi

# 端口早校验：别等查完最新版才发现端口非法。
valid_port() {
  # B42-L13: length-cap before numeric compare; an over-long
  # digit string made [ -ge ] error out instead of returning
  # a clean invalid.
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#1}" -le 5 ] || return 1
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}
normalize_port() { # strip leading zeros (0008081 -> 8081) so
  # string comparison with CURRENT_PORT does not churn (B37-L20)
  _np="$1"
  while [ "${#_np}" -gt 1 ]; do case "$_np" in 0*) _np="${_np#0}" ;; *) break ;; esac; done
  printf '%s' "$_np"
}
if [ -n "$REQ_PORT" ]; then valid_port "$REQ_PORT" || { echo "端口无效：$REQ_PORT（须为 1-65535）"; exit 1; }; REQ_PORT="$(normalize_port "$REQ_PORT")"; fi

# B-L6 input validation: version is spliced into URLs/paths, admin
# credentials into .env; reject anything that can break out.
valid_version() {
  # L6: strict vX.Y.Z with optional prerelease suffix; the old
  # glob accepted v1..3 / v1.2. / v1.2.3.4 and went off to
  # download packages that cannot exist.
  printf '%s' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'
}
if [ -n "$VERSION" ]; then valid_version "$VERSION" || { echo "版本无效：$VERSION（须形如 vX.Y.Z）"; exit 1; }; fi
case "$EXISTING_DB_REQ" in ''|backup|keep) ;; *) echo "--existing-db 须为 backup 或 keep"; exit 1 ;; esac
case "$PREFIX" in
  /*) ;;
  *) echo "安装目录前缀须为绝对路径：$PREFIX"; exit 1 ;;
esac
case "$PREFIX" in *"
"*) echo "安装目录前缀不能含换行"; exit 1 ;; esac
# B37-L11: PREFIX is written quoted into .env and spliced into
# unit files; quote/dollar/backtick/backslash would parse
# differently across systemd/dotenvy/sh source.
case "$PREFIX" in *'"'*|*"'"*|*'$'*|*'`'*|*'\'*|*'%'*|*'#'*) echo "install prefix must not contain quotes, $, backtick, backslash, % or #: $PREFIX"; exit 1 ;; esac
# B45-L11: refuse system roots as PREFIX (--prefix / installed
# into /bin, --prefix /usr into /usr/bin, polluting system dirs
# and making purge/backup siblings land in system paths). An
# existing install already living there keeps working (binary
# present); only fresh installs into a system root are refused.
_prefix_norm="$PREFIX"
while [ "${#_prefix_norm}" -gt 1 ]; do case "$_prefix_norm" in */) _prefix_norm="${_prefix_norm%/}" ;; *) break ;; esac; done
case "$_prefix_norm" in
  /|/usr|/etc|/bin|/sbin|/lib|/lib64|/var|/boot|/dev|/proc|/sys|/root|/home|/Users|/System|/Library)
    if [ ! -e "$_prefix_norm/bin/iptv-gateway" ]; then
      echo "错误：--prefix $_prefix_norm 是系统目录，拒绝把二进制装进 $_prefix_norm/bin。请用 /usr/local 或自有目录（如 /opt/muse-iptv）。"
      exit 1
    fi
    ;;
esac
case "/$_prefix_norm/" in */../*) echo "错误：--prefix 不能含 .. 段：$PREFIX"; exit 1 ;; esac
PREFIX="$_prefix_norm"
case "$LOCK_WAIT" in ''|*[!0-9]*) echo "错误：--lock-wait 须为非负整数秒：$LOCK_WAIT"; exit 1 ;; esac
valid_credential() {
  # L4: .env is read by systemd EnvironmentFile, dotenvy and (in
  # the manual-start instructions) sourced by sh -- three parsers.
  # Anything outside a conservative charset (space, #, $, `, quotes,
  # ; | & < > ( ) etc.) parses differently or executes on source,
  # so reject it up front instead of writing a broken .env.
  case "$1" in
    ''|*[!A-Za-z0-9._@%+=:,/-]*) return 1 ;;
    *) return 0 ;;
  esac
}
# B45-M7: align with the API bootstrap validation (username
# lowercase [a-z0-9._-] 3-64, password 8-1024 chars). The old
# charset-only check accepted Admin / 6-char passwords that the
# API then refused, leaving an install nobody could log into.
valid_admin_user() {
  case "$1" in ''|*[!a-z0-9._-]*) return 1 ;; esac
  [ "${#1}" -ge 3 ] && [ "${#1}" -le 64 ]
}
valid_admin_pass() {
  valid_credential "$1" || return 1
  [ "${#1}" -ge 8 ] && [ "${#1}" -le 1024 ]
}
if [ -n "$REQ_ADMIN_USER" ]; then valid_admin_user "$REQ_ADMIN_USER" || { echo "管理员账号须为小写字母数字与 -_. 组成、3-64 位（与 API 引导校验一致，大写/@ 等会被拒绝建号）"; exit 1; }; fi
if [ -n "$REQ_ADMIN_PASS" ]; then valid_admin_pass "$REQ_ADMIN_PASS" || { echo "管理员密码须为 8-1024 位、只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请换一个密码"; exit 1; }; fi
# B-M9 version compare: ver_lt A B (both vX.Y.Z) -> 0 if A < B.
ver_lt() {
  # L6: prerelease of the same triple sorts below the release
  # (v0.1.30-rc1 < v0.1.30); two prereleases compare lexically.
  _a="${1#v}"; _b="${2#v}"
  case "$_a" in
    *-*) _a_pre="${_a#*-}"; _a="${_a%%-*}" ;;
    *) _a_pre="" ;;
  esac
  case "$_b" in
    *-*) _b_pre="${_b#*-}"; _b="${_b%%-*}" ;;
    *) _b_pre="" ;;
  esac
  _a1="${_a%%.*}"; _ar="${_a#*.}"; _a2="${_ar%%.*}"; _a3="${_ar#*.}"
  _b1="${_b%%.*}"; _br="${_b#*.}"; _b2="${_br%%.*}"; _b3="${_br#*.}"
  case "$_a1$_a2$_a3$_b1$_b2$_b3" in *[!0-9]*) return 1 ;; esac
  # B42-L13: compare segments as normalized digit strings
  # (length, then lexical) so a huge segment cannot overflow
  # [ -ne ] and silently read as "not less" (downgrade bypass).
  _num_cmp() { # echoes -1/0/1 for $1 vs $2 (digit strings)
    _x="$1"; _y="$2"
    while [ "${#_x}" -gt 1 ]; do case "$_x" in 0*) _x="${_x#0}" ;; *) break ;; esac; done
    while [ "${#_y}" -gt 1 ]; do case "$_y" in 0*) _y="${_y#0}" ;; *) break ;; esac; done
    if [ "${#_x}" -ne "${#_y}" ]; then
      if [ "${#_x}" -lt "${#_y}" ]; then echo -1; else echo 1; fi
    elif [ "$_x" = "$_y" ]; then echo 0
    elif [ "$(printf '%s\n%s\n' "$_x" "$_y" | sort | head -1)" = "$_x" ]; then echo -1
    else echo 1; fi
  }
  _c="$(_num_cmp "$_a1" "$_b1")"; [ "$_c" != "0" ] && { [ "$_c" = "-1" ]; return; }
  _c="$(_num_cmp "$_a2" "$_b2")"; [ "$_c" != "0" ] && { [ "$_c" = "-1" ]; return; }
  _c="$(_num_cmp "$_a3" "$_b3")"; [ "$_c" != "0" ] && { [ "$_c" = "-1" ]; return; }
  if [ -n "$_a_pre" ] && [ -z "$_b_pre" ]; then return 0; fi
  if [ -z "$_a_pre" ] && [ -n "$_b_pre" ]; then return 1; fi
  if [ -n "$_a_pre" ] && [ "$_a_pre" != "$_b_pre" ]; then
    # B44-L19: compare prerelease segment by segment, splitting
    # alpha/numeric runs so rc10 > rc2 (plain lexical sort said
    # the opposite and could invert a downgrade verdict).
    _pa="$_a_pre"; _pb="$_b_pre"
    while [ -n "$_pa" ] && [ -n "$_pb" ]; do
      case "$_pa" in [0-9]*) _ra="${_pa%%[!0-9]*}" ;; *) _ra="${_pa%%[0-9.-]*}" ;; esac
      case "$_pb" in [0-9]*) _rb="${_pb%%[!0-9]*}" ;; *) _rb="${_pb%%[0-9.-]*}" ;; esac
      [ -n "$_ra" ] || _ra="${_pa%%[!.-]*}"
      [ -n "$_rb" ] || _rb="${_pb%%[!.-]*}"
      if [ "$_ra" != "$_rb" ]; then
        case "$_ra$_rb" in
          *[!0-9]*)
            # numeric run sorts below alpha run (semver rule)
            case "$_ra" in *[!0-9]*) ;; *) return 0 ;; esac
            case "$_rb" in *[!0-9]*) ;; *) return 1 ;; esac
            [ "$(printf '%s\n%s\n' "$_ra" "$_rb" | LC_ALL=C sort | head -1)" = "$_ra" ]
            return ;;
          *)
            _c="$(_num_cmp "$_ra" "$_rb")"; [ "$_c" = "-1" ]; return ;;
        esac
      fi
      _pa="${_pa#"$_ra"}"; _pb="${_pb#"$_rb"}"
      case "$_pa" in [.-]*) _pa="${_pa#?}" ;; esac
      case "$_pb" in [.-]*) _pb="${_pb#?}" ;; esac
    done
    # Shorter prerelease (fewer segments) sorts below longer.
    [ -z "$_pa" ] && [ -n "$_pb" ]
    return
  fi
  return 1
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
    if valid_port "$ASK_VAL"; then PORT="$(normalize_port "$ASK_VAL")"; return 0; fi
    tty_out "端口无效：请输入 1-65535 的数字。"
  done
}
rand_hex() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# --- .env 读写 ---
# B-M2: .env parsing must match how the value will really be
# read (dotenvy / systemd EnvironmentFile / shell source):
# leading whitespace, optional "export " prefix, spaces around
# "=", paired single/double quotes, trailing comment on
# unquoted values. Previously `DATABASE_URL="sqlite:..."` or
# ` export DATABASE_URL=...` was misread as non-SQLite and the
# pre-upgrade DB snapshot was silently skipped. Duplicate keys:
# last line wins (systemd/source semantics); snapshot_db
# hard-fails on duplicate DATABASE_URL instead of guessing.
env_parse() { # env_parse KEY (stdin=.env) -> last value or empty
  awk -v key="$1" '
    {
      line = $0
      sub(/\r$/, "", line)
      # B37-M2: strip a UTF-8 BOM at line start (Windows-edited
      # .env first line), matching ps1 Read-TextLines.
      if (NR == 1) sub(/^\357\273\277/, "", line)
      sub(/^[ \t]+/, "", line)
      if (line ~ /^export[ \t]+/) sub(/^export[ \t]+/, "", line)
      eq = index(line, "=")
      if (eq == 0) next
      k = substr(line, 1, eq - 1)
      gsub(/^[ \t]+|[ \t]+$/, "", k)
      if (k != key) next
      v = substr(line, eq + 1)
      sub(/^[ \t]+/, "", v)
      # B37-M2: quoted value may carry a trailing comment
      # (DATABASE_URL="sqlite:..." # note); previously it fell
      # into the unquoted branch, kept the quotes, and the DB
      # snapshot was silently skipped as "not SQLite".
      # B42-L8: first closing quote wins. The greedy form
      # parsed "a" # "b" as a" # "b; a value containing an
      # embedded quote now falls through unquoted (residual
      # quote is warned/hard-failed by callers) instead of
      # silently merging comment text into the value.
      if (v ~ /^"[^"]*"[ \t]*(#.*)?$/) {
        sub(/^"/, "", v); sub(/"[ \t]*(#.*)?$/, "", v)
      } else if (v ~ /^'"'"'[^'"'"']*'"'"'[ \t]*(#.*)?$/) {
        sub(/^'"'"'/, "", v); sub(/'"'"'[ \t]*(#.*)?$/, "", v)
      } else {
        sub(/[ \t]+#.*$/, "", v)
        sub(/[ \t]+$/, "", v)
      }
      val = v; found = 1
    }
    END { if (found) print val }
  '
}
env_key_count() { # env_key_count 文件 KEY -> 出现次数
  _src=""
  if [ -r "$1" ]; then _src="$(cat "$1" 2>/dev/null)"
  elif [ -f "$1" ] && command -v sudo >/dev/null 2>&1; then _src="$(sudo cat "$1" 2>/dev/null)"
  fi
  printf '%s\n' "$_src" | awk -v key="$2" '
    {
      line = $0
      sub(/\r$/, "", line)
      if (NR == 1) sub(/^\357\273\277/, "", line)
      sub(/^[ \t]+/, "", line)
      if (line ~ /^export[ \t]+/) sub(/^export[ \t]+/, "", line)
      eq = index(line, "=")
      if (eq == 0) next
      k = substr(line, 1, eq - 1)
      gsub(/^[ \t]+|[ \t]+$/, "", k)
      if (k == key) n++
    }
    END { print n + 0 }
  '
}
env_key_variants() { # env_key_variants 文件 KEY -> 大小写不敏感计数
  # B37-L15: a lowercase database_url= line is ignored by
  # dotenvy/systemd but a human editing .env expects it to work;
  # warn when case variants exist next to (or instead of) KEY.
  _src=""
  if [ -r "$1" ]; then _src="$(cat "$1" 2>/dev/null)"
  elif [ -f "$1" ] && command -v sudo >/dev/null 2>&1; then _src="$(sudo cat "$1" 2>/dev/null)"
  fi
  printf '%s\n' "$_src" | awk -v key="$2" '
    {
      line = $0
      sub(/\r$/, "", line)
      if (NR == 1) sub(/^\357\273\277/, "", line)
      sub(/^[ \t]+/, "", line)
      if (line ~ /^export[ \t]+/) sub(/^export[ \t]+/, "", line)
      eq = index(line, "=")
      if (eq == 0) next
      k = substr(line, 1, eq - 1)
      gsub(/^[ \t]+|[ \t]+$/, "", k)
      if (tolower(k) == tolower(key)) n++
    }
    END { print n + 0 }
  '
}
env_val() { # env_val 文件 KEY -> 值（没有则空）
  # M5: a root-owned .env (600) is unreadable to a non-root rerun;
  # read it via sudo instead of silently seeing an empty config.
  if [ -r "$1" ]; then
    env_parse "$2" < "$1" 2>/dev/null
  elif [ -f "$1" ] && command -v sudo >/dev/null 2>&1; then
    sudo cat "$1" 2>/dev/null | env_parse "$2"
  fi
}
set_env_key() { # set_env_key 文件 KEY VALUE（没有则追加；可移植写法，不用 sed -i）
  _f="$1"; _k="$2"; _v="$3"
  # M5: CONF_DIR writes get the same sudo fallback BIN_DIR always
  # had. Build the new content in a private mktemp (600, holds
  # secrets), reading the old file via sudo when it is not
  # readable -- never truncate a config we could not read.
  _tmp="$(mktemp)" || return 1
  chmod 600 "$_tmp" 2>/dev/null || true
  if [ -f "$_f" ]; then
    if [ -r "$_f" ]; then
      _cur="$(cat "$_f")" || { rm -f "$_tmp"; echo "错误：无法读取 $_f" >&2; return 1; }
    elif command -v sudo >/dev/null 2>&1; then
      _cur="$(sudo cat "$_f")" || { rm -f "$_tmp"; echo "错误：无法读取 $_f（sudo 失败）" >&2; return 1; }
    else
      rm -f "$_tmp"
      echo "错误：$_f 不可读且无 sudo，请用 root/sudo 重跑或改用用户目录安装。" >&2
      return 1
    fi
    # B-M2: drop every variant line (leading space / export /
    # spaces around =) so duplicates never accumulate.
    # B37-L11: grep exit 1 = no lines kept (fine); exit >1 is a
    # real error and must not mv a truncated .env over the old.
    _grc=0
    printf '%s\n' "$_cur" | grep -vE "^[[:space:]]*(export[[:space:]]+)?${_k}[[:space:]]*=" > "$_tmp" || _grc=$?
    if [ "$_grc" -gt 1 ]; then
      rm -f "$_tmp"
      echo "错误：过滤 $_f 旧键时 grep 失败（exit $_grc），未修改 .env。" >&2
      return 1
    fi
  fi
  echo "$_k=$_v" >> "$_tmp"
  if mv "$_tmp" "$_f" 2>/dev/null; then
    chmod 600 "$_f" 2>/dev/null || sudo chmod 600 "$_f" 2>/dev/null || true
    return 0
  fi
  # B37-L11: sudo path copies to a temp name then renames, so a
  # crash mid-copy never leaves a truncated .env.
  _stmp="$_f.tmp-$$-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  if [ ! -e "$_stmp" ] && [ ! -L "$_stmp" ] && command -v sudo >/dev/null 2>&1 && sudo install -m 600 "$_tmp" "$_stmp" && sudo mv "$_stmp" "$_f"; then
    rm -f "$_tmp"
    return 0
  fi
  if command -v sudo >/dev/null 2>&1; then sudo rm -f "$_stmp" 2>/dev/null || true; fi
  rm -f "$_tmp"
  echo "错误：无法写入 $_f（权限不足，请用 sudo/root 重跑，或用 --prefix/用户目录安装）。" >&2
  return 1
}
# M4: the install lock lives only in CONF_DIR (see lock section);
# releasing it must verify the pid file still names this process,
# so a lock that was broken and re-acquired by someone else is
# never deleted by the previous holder's exit trap.
release_install_lock() {
  [ "${LOCK_HELD:-0}" = "1" ] && [ -n "${LOCK_DIR:-}" ] || return 0
  _lk_pid="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  if [ -z "$_lk_pid" ] && command -v sudo >/dev/null 2>&1; then
    _lk_pid="$(sudo cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  fi
  if [ "$_lk_pid" = "$$" ]; then
    rm -rf "$LOCK_DIR" 2>/dev/null || sudo rm -rf "$LOCK_DIR" 2>/dev/null || true
  elif [ -n "$_lk_pid" ]; then
    echo "注意：安装锁 $LOCK_DIR 已归 pid $_lk_pid 持有，未删除他人的锁。" >&2
  fi
  LOCK_HELD=0
  return 0
}
# L16: bound gh calls so a hung network cannot hang the installer
# forever (timeout is coreutils; macOS may only have gtimeout, and
# with neither the call runs unbounded as before).
run_with_timeout() { # run_with_timeout 秒 命令...
  _rwt_secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$_rwt_secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$_rwt_secs" "$@"
  elif command -v perl >/dev/null 2>&1; then
    # B37-L24: macOS ships neither timeout nor gtimeout but has
    # perl. B42-L15: fork into its own process group so a
    # timeout kills gh AND its children (alarm+exec only killed
    # gh itself, orphaning helpers), and the parent knows the
    # timeout fired -- a natural exit 142 is no longer
    # misread as a timeout.
    perl -e '
      my $secs = shift @ARGV;
      my $pid = fork();
      if (!defined $pid) { exit 127; }
      if ($pid == 0) { setpgrp(0, 0); exec @ARGV or exit 127; }
      my $timed_out = 0;
      local $SIG{ALRM} = sub { $timed_out = 1; kill "TERM", -$pid; };
      alarm $secs;
      waitpid($pid, 0);
      my $status = $?;
      alarm 0;
      if ($timed_out) {
        # Grace period, then force-kill the group.
        my $deadline = time() + 2;
        while (time() < $deadline && kill(0, -$pid)) { select(undef, undef, undef, 0.1); }
        kill "KILL", -$pid;
        exit 124;
      }
      exit($status >> 8) if ($status & 127) == 0;
      exit(128 + ($status & 127));
    ' "$_rwt_secs" "$@"
    return $?
  else
    # Watchdog fallback: background killer. B42-L15: a marker
    # file records that the watchdog fired, so the caller sees
    # the conventional 124 (cannot-check) instead of 143.
    _rwt_marker="$(mktemp)" || _rwt_marker=""
    [ -n "$_rwt_marker" ] && rm -f "$_rwt_marker"
    "$@" &
    _rwt_pid=$!
    ( sleep "$_rwt_secs"
      if kill -0 "$_rwt_pid" 2>/dev/null; then
        [ -n "$_rwt_marker" ] && touch "$_rwt_marker" 2>/dev/null
        kill -TERM "$_rwt_pid" 2>/dev/null
      fi ) &
    _rwt_watch=$!
    wait "$_rwt_pid" 2>/dev/null
    _rwt_rc=$?
    kill "$_rwt_watch" 2>/dev/null || true
    wait "$_rwt_watch" 2>/dev/null || true
    if [ -n "$_rwt_marker" ] && [ -e "$_rwt_marker" ]; then
      rm -f "$_rwt_marker"
      return 124
    fi
    [ -n "$_rwt_marker" ] && rm -f "$_rwt_marker"
    return "$_rwt_rc"
  fi
}
# M5: classify a failed `gh attestation verify`. Only gh's exact
# known "cannot check" wordings warn-and-continue; bare substrings
# like not found/403/404/eof also appear in real mismatch errors
# and must not downgrade them. Any verification-failure wording
# wins over a cannot-check phrase in the same output.
attestation_cannot_check() { # attestation_cannot_check 输出 -> 0=查不了
  _acc="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$_acc" in
    *"verification failed"*|*"failed to verify"*|*"does not match"*|*mismatch*|*"not trusted"*|*"invalid signature"*|*certificate*|*"policy"*|*"subject not found"*|*"no matching attestation"*)
      return 1 ;;
  esac
  case "$_acc" in
    *"no attestations found"*|*"no attestation found"*|*"unknown command"*|*"unknown flag"*|*"connection refused"*|*"connection reset"*|*"i/o timeout"*|*"tls handshake timeout"*|*"no such host"*|*"server misbehaving"*|*"temporary failure in name resolution"*|*"unexpected eof"*|*"api rate limit exceeded"*|*"rate limit exceeded"*|*"network is unreachable"*|*"dial tcp"*)
      return 0 ;;
  esac
  return 1
}
rand_suffix() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
write_version_file() { # B-L16: atomic version write (tmp + mv)
  _vf="$CONF_DIR/version"
  # B44-L17: unpredictable temp name; refuse a pre-planted link.
  _vtmp="$_vf.tmp-$$-$(rand_suffix)"
  [ ! -e "$_vtmp" ] && [ ! -L "$_vtmp" ] || return 1
  printf '%s\n' "$1" > "$_vtmp" 2>/dev/null || sudo sh -c "printf '%s\n' \"$1\" > \"$_vtmp\""
  mv "$_vtmp" "$_vf" 2>/dev/null || sudo mv "$_vtmp" "$_vf"
}
restore_file_atomic() { # restore_file_atomic SRC DEST MODE
  # B44-M15: rollback restore via same-directory temp + rename,
  # never a direct cp over the live .env/unit (a crash/disk-full
  # mid-copy truncated the very config rollback must preserve).
  _rsrc="$1"; _rdest="$2"; _rmode="${3:-644}"
  _rtmp="$_rdest.restore-$$-$(rand_suffix)"
  if [ -e "$_rtmp" ] || [ -L "$_rtmp" ]; then return 1; fi
  if cp -aL "$_rsrc" "$_rtmp" 2>/dev/null || sudo cp -aL "$_rsrc" "$_rtmp" 2>/dev/null; then
    chmod "$_rmode" "$_rtmp" 2>/dev/null || sudo chmod "$_rmode" "$_rtmp" 2>/dev/null || true
    if mv -f "$_rtmp" "$_rdest" 2>/dev/null || sudo mv -f "$_rtmp" "$_rdest" 2>/dev/null; then
      return 0
    fi
  fi
  rm -f "$_rtmp" 2>/dev/null || sudo rm -f "$_rtmp" 2>/dev/null || true
  return 1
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
bind_host_of() { # bind_host_of 地址 -> 主机部分（无/非法则 0.0.0.0）
  # B42-M7: preserve the user's gateway bind host across
  # upgrade/port-change. Rewriting 127.0.0.1:<port> (reverse
  # proxy hardening) back to 0.0.0.0 silently re-exposed the
  # gateway to the public network.
  _bh="$1"
  case "$_bh" in
    \[\]*\]:*) _bh="${_bh%%\]:*}]" ;;
    *:*) _bh="${_bh%:*}" ;;
    *) echo "0.0.0.0"; return 0 ;;
  esac
  case "$_bh" in
    ''|*[!A-Za-z0-9._:%\[\]-]*) echo "0.0.0.0" ;;
    *) echo "$_bh" ;;
  esac
}
gateway_bind_host() { # current GATEWAY_BIND_ADDR host from .env
  bind_host_of "$(env_val "$CONF_DIR/.env" GATEWAY_BIND_ADDR 2>/dev/null)"
}
probe_host_of() { # probe_host_of 地址 -> 健康探针主机（B45-M8）
  # A service bound to a specific non-loopback address (LAN IP
  # reverse-proxy deployment; bind host is preserved across
  # upgrade) is unreachable on 127.0.0.1 -- probing loopback
  # judged every such upgrade unhealthy and rolled it back.
  # Wildcard binds still probe loopback (healthcheck.sh twin).
  _ph="$(bind_host_of "$1")"
  case "$_ph" in
    ''|0.0.0.0|'[::]'|::) echo "127.0.0.1" ;;
    *) echo "$_ph" ;;
  esac
}
internal_health_host() { # internal_health_host KEY -> 探针主机
  probe_host_of "$(env_val "$CONF_DIR/.env" "$1" 2>/dev/null)"
}
# --- M9: pre-upgrade DB snapshot ---
# Rollback used to restore binaries/site/.env/units but never the
# database: a new version that migrated (or corrupted) the schema
# then failed health left the old binary on a new schema with no
# recoverable copy. Snapshot the SQLite DB into the backup dir
# before overwriting (services already stopped on the upgrade
# path; sqlite3 .backup is also safe online for --no-service),
# restore it on rollback, and let prune_backups age it out with
# the rest of the backup (keeps the newest 2).
DB_SNAPSHOT_DIR=""
DB_SNAPSHOT_DB=""
# M6: resolve the SQLite file the services will actually open.
# Relative paths resolve against DATA_DIR: the systemd units this
# script writes set WorkingDirectory=$DATA_DIR, and an empty
# DATABASE_URL defaults to sqlite://iptv.db in the API/worker.
# Percent-escapes in the URL path are decoded; query parameters
# (?mode=rwc etc.) are stripped. Prints the path, or empty when
# DATABASE_URL is not a file-backed SQLite URL (non-SQLite, or
# :memory:); snapshot_db distinguishes those for its message.
db_url_is_memory() { # db_url_is_memory URL -> 0 if in-memory sqlite
  # B42-L9: precise parse, not substring. A real file whose
  # path contains mode=memory or :memory: (sqlite:///data/
  # mode=memory.db) used to be judged a memory DB and the
  # snapshot silently skipped. Memory iff the path segment
  # (before ?) is exactly :memory:, or the query carries an
  # exact mode=memory parameter.
  _u="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$_u" in
    sqlite://*) _rest="${_u#sqlite://}" ;;
    sqlite:*) _rest="${_u#sqlite:}" ;;
    *) return 1 ;;
  esac
  case "$_rest" in file:*) _rest="${_rest#file:}" ;; esac
  _path="${_rest%%\?*}"
  case "$_path" in
    ':memory:'|'') [ "$_path" = ":memory:" ] && return 0 ;;
  esac
  case "$_rest" in
    *\?*)
      _query="${_rest#*\?}"
      _old_ifs="$IFS"; IFS='&'
      for _param in $_query; do
        IFS="$_old_ifs"
        [ "$_param" = "mode=memory" ] && return 0
        IFS='&'
      done
      IFS="$_old_ifs"
      ;;
  esac
  return 1
}
db_url_kind() { # -> sqlite|memory|other
  _url="$(env_val "$CONF_DIR/.env" DATABASE_URL 2>/dev/null)"
  # B37-L14: scheme is case-insensitive (SQLITE:// used to be
  # judged "other" and the snapshot silently skipped); the
  # file: URI form and mode=memory are recognised too.
  _lower="$(printf '%s' "$_url" | tr '[:upper:]' '[:lower:]')"
  case "$_lower" in
    '') echo sqlite ;;
    sqlite:*)
      if db_url_is_memory "$_url"; then echo memory; else echo sqlite; fi
      ;;
    *) echo other ;;
  esac
}
percent_decode_path() {
  printf '%s' "$1" | awk '
    BEGIN { hex = "0123456789abcdef" }
    {
      out = ""
      i = 1
      while (i <= length($0)) {
        c = substr($0, i, 1)
        if (c == "%" && i + 2 <= length($0)) {
          h = tolower(substr($0, i + 1, 2))
          hi = index(hex, substr(h, 1, 1)); lo = index(hex, substr(h, 2, 1))
          if (hi > 0 && lo > 0) {
            out = out sprintf("%c", (hi - 1) * 16 + (lo - 1))
            i += 3
            continue
          }
        }
        out = out c
        i += 1
      }
      printf "%s", out
    }'
}
normalize_lexical_path() { # resolve . and .. segments lexically
  printf '%s' "$1" | awk -F/ '
    {
      n = 0
      for (i = 1; i <= NF; i++) {
        if ($i == "" || $i == ".") continue
        if ($i == "..") { if (n > 0) n--; continue }
        parts[++n] = $i
      }
      out = ""
      for (i = 1; i <= n; i++) out = out "/" parts[i]
      printf "%s", (out == "" ? "/" : out)
    }'
}
db_path_from_env() { # -> sqlite file path, or empty if not file sqlite
  _url="$(env_val "$CONF_DIR/.env" DATABASE_URL 2>/dev/null)"
  if [ -z "$_url" ]; then
    echo "$DATA_DIR/iptv.db"
    return 0
  fi
  _lower="$(printf '%s' "$_url" | tr '[:upper:]' '[:lower:]')"
  case "$_lower" in
    sqlite://*) _db="$(printf '%s' "$_url" | cut -c10-)" ;;
    sqlite:*) _db="$(printf '%s' "$_url" | cut -c8-)" ;;
    *) echo ""; return 0 ;;
  esac
  # B37-L14: sqlite:file:/abs?mode=rwc URI form.
  case "$(printf '%s' "$_db" | tr '[:upper:]' '[:lower:]')" in
    file:*) _db="$(printf '%s' "$_db" | cut -c6-)" ;;
  esac
  # B42-L9: exact mode=memory query / :memory: path only.
  if db_url_is_memory "$_url"; then echo ""; return 0; fi
  _db="${_db%%\?*}"
  case "$_db" in
    ':memory:'|'') echo ""; return 0 ;;
  esac
  _db="$(percent_decode_path "$_db")"
  case "$_db" in
    /*) ;;
    *) _db="$DATA_DIR/$_db" ;;
  esac
  normalize_lexical_path "$_db"
  echo ""
}
snapshot_db() { # snapshot_db 目标目录 [DB路径]；失败返回 1（调用方中止升级）
  _dest="$1"
  if [ "${SKIP_DB_SNAPSHOT:-0}" = "1" ]; then
    echo "警告：已按 --skip-db-snapshot 跳过升级前 DB 快照；新版迁移后回滚将无法恢复数据库。"
    return 0
  fi
  # B-M2: duplicate DATABASE_URL lines -- dotenvy takes the
  # first, systemd/source take the last; guessing which file
  # to snapshot could snapshot the wrong database. Hard-fail
  # unless the user explicitly skips the snapshot.
  if [ -f "$CONF_DIR/.env" ] && [ "$(env_key_count "$CONF_DIR/.env" DATABASE_URL)" -gt 1 ]; then
    echo "错误：$CONF_DIR/.env 里 DATABASE_URL 出现多次，不同读取方式取行不一致，无法确定要快照哪个数据库，已中止（未覆盖任何文件）。请删到只剩一行后重跑，或加 --skip-db-snapshot 自行备份。" >&2
    return 1
  fi
  # 首装 keep 时 .env 尚不存在，DB 路径由调用方显式传入，
  # 否则 db_path_from_env 为空、快照被误跳过。
  _explicit=0
  if [ -n "${2:-}" ]; then _explicit=1; fi
  # B37-M2/L14: a parsed DATABASE_URL still carrying a leading
  # quote (unpaired/malformed quoting) or a %00 escape must
  # hard-fail, never degrade to "not SQLite, skip snapshot".
  _raw_url="$(env_val "$CONF_DIR/.env" DATABASE_URL 2>/dev/null)"
  case "$_raw_url" in
    '"'*|"'"*)
      echo "错误：$CONF_DIR/.env 的 DATABASE_URL 引号不成对（解析结果仍带引号：$_raw_url），无法确定要快照的数据库，已中止。请修正引号后重跑，或加 --skip-db-snapshot 自行备份。" >&2
      return 1
      ;;
  esac
  case "$(printf '%s' "$_raw_url" | tr '[:upper:]' '[:lower:]')" in
    *'%00'*)
      echo "错误：$CONF_DIR/.env 的 DATABASE_URL 含 %00 转义，路径会被截断，已中止。请修正后重跑，或加 --skip-db-snapshot 自行备份。" >&2
      return 1
      ;;
  esac
  _db="${2:-$(db_path_from_env)}"
  # B37-L14: resolve symlinked intermediate segments + .. via
  # the parent directory's physical path when it exists, so
  # the snapshot copies the file the service actually opens.
  if [ -n "$_db" ]; then
    _db_dir="$(dirname "$_db")"
    if [ -d "$_db_dir" ]; then
      _db_real="$(cd "$_db_dir" 2>/dev/null && pwd -P)" || _db_real=""
      if [ -n "$_db_real" ]; then _db="$_db_real/$(basename "$_db")"; fi
    fi
  fi
  if [ -z "$_db" ]; then
    if [ "$(db_url_kind)" = "memory" ]; then
      echo "注意：DATABASE_URL 是 SQLite 内存库，无文件可快照，跳过 DB 快照。"
    else
      echo "注意：DATABASE_URL 不是 SQLite，未做升级前 DB 快照；请自行备份数据库后再升级/降级。"
    fi
    return 0
  fi
  if [ ! -f "$_db" ]; then
    # M6: a SQLite URL whose resolved file does not exist means
    # the path resolution and the service disagree (relative
    # path, percent-encoding, drive form); upgrading anyway
    # would run the migration with no snapshot to roll back to.
    # Hard-fail; --skip-db-snapshot is the explicit opt-out for
    # a genuinely not-yet-created database.
    echo "错误：DATABASE_URL 解析出的数据库文件 $_db 不存在，无法做升级前 DB 快照，已中止（未覆盖任何文件）。" >&2
    echo "请核对 $CONF_DIR/.env 的 DATABASE_URL（相对路径按数据目录 $DATA_DIR 解析，服务 WorkingDirectory 与之一致）；数据库确实尚未创建时加 --skip-db-snapshot 重跑。" >&2
    return 1
  fi
  # B42-L10: a pre-planted symlink at the (predictable)
  # snapshot path would redirect the DB copy; refuse it, and
  # create without -p so an existing foreign directory is
  # never silently reused. Callers add a random suffix.
  if [ -L "$_dest" ]; then
    echo "错误：DB 快照目录 $_dest 是符号链，拒绝写入，已中止。" >&2
    return 1
  fi
  # B44-M11: never reuse an existing destination directory (the
  # random-suffixed callers should never collide; reuse mixed a
  # stale trio into this snapshot despite the comment).
  if [ -e "$_dest" ]; then
    echo "error: DB snapshot destination $_dest already exists; refusing to reuse it, aborted." >&2
    return 1
  fi
  _dest_existed=0
  # L4: backup/snapshot dirs hold the DB trio; 700 from creation,
  # not umask 755 with only the main file chmod 600.
  (umask 077; mkdir "$_dest") 2>/dev/null || sudo mkdir "$_dest" || return 1
  chmod 700 "$_dest" 2>/dev/null || sudo chmod 700 "$_dest" 2>/dev/null || true
  # L9/L16: clear any stale trio in the destination first, so a
  # leftover -wal from an earlier partial snapshot can never pair
  # with this snapshot's main file on restore.
  rm -f "$_dest/iptv.db" "$_dest/iptv.db-wal" "$_dest/iptv.db-shm" 2>/dev/null || sudo rm -f "$_dest/iptv.db" "$_dest/iptv.db-wal" "$_dest/iptv.db-shm" 2>/dev/null || true
  _snap_fail() {
    # L16: a failed snapshot must not leave a partial DB copy
    # behind for nobody to clean up.
    rm -f "$_dest/iptv.db" "$_dest/iptv.db-wal" "$_dest/iptv.db-shm" 2>/dev/null || sudo rm -f "$_dest/iptv.db" "$_dest/iptv.db-wal" "$_dest/iptv.db-shm" 2>/dev/null || true
    if [ "$_dest_existed" = "0" ]; then
      rmdir "$_dest" 2>/dev/null || sudo rmdir "$_dest" 2>/dev/null || true
    fi
    return 1
  }
  case "$_dest" in
    *"'"*) _use_sqlite3=0 ;;
    *) _use_sqlite3=1 ;;
  esac
  _backup_err=""
  if [ "$_use_sqlite3" = "1" ] && command -v sqlite3 >/dev/null 2>&1 && [ -r "$_db" ]; then
    # .backup writes a consistent copy even if a process still
    # holds the DB (--no-service manual installs).
    # B37-L13: keep the failure reason; the fallback warning
    # must not claim "no sqlite3" when .backup itself failed.
    _backup_err="$(sqlite3 "$_db" ".backup '$_dest/iptv.db'" 2>&1 >/dev/null)" || _use_sqlite3=0
    [ -f "$_dest/iptv.db" ] || _use_sqlite3=0
  else
    _use_sqlite3=0
  fi
  if [ "$_use_sqlite3" != "1" ]; then
    # Trio copy: consistent because the upgrade path stops the
    # services first; warn when that may not hold.
    if [ -n "$_backup_err" ]; then
      echo "警告：sqlite3 .backup 失败（$_backup_err），回落三件套拷贝快照。"
    elif [ "${NO_SERVICE:-0}" = "1" ]; then
      echo "警告：无 sqlite3 命令且为 --no-service，DB 快照为文件三件套拷贝；若旧进程仍在运行，快照可能不一致，请先手动停服。"
    fi
    # B44-M11: a trio copy under a live writer can tear and the
    # torn copy would be trusted as the rollback snapshot.
    # sqlite3 .backup above is consistent online; without it,
    # refuse while processes run instead of warning and copying.
    binaries_running
    _br_rc=$?
    # B45-M10: also refuse when a same-name process from another
    # install path is running -- it may share this DB.
    if [ "$_br_rc" = "1" ]; then
      any_binaries_running
      _br_rc=$?
    fi
    if [ "$_br_rc" != "1" ]; then
      echo "error: Muse-IPTV processes are running (this or another install path, or cannot be confirmed stopped) and no sqlite3 .backup is available; a file-copy snapshot could tear. Stop all Muse-IPTV processes or install sqlite3, then rerun (nothing overwritten yet)." >&2
      _snap_fail; return 1
    fi
    # B37-M5: cp -L dereferences -- cp -a on a symlinked DB
    # (common: DB on a big disk via symlink) snapshots the
    # link itself, pointing at the live migrated database.
    cp -aL "$_db" "$_dest/iptv.db" 2>/dev/null || sudo cp -aL "$_db" "$_dest/iptv.db" || { _snap_fail; return 1; }
    for _sfx in -wal -shm; do
      if [ -e "$_db$_sfx" ]; then
        cp -aL "$_db$_sfx" "$_dest/iptv.db$_sfx" 2>/dev/null || sudo cp -aL "$_db$_sfx" "$_dest/iptv.db$_sfx" || { _snap_fail; return 1; }
      fi
    done
  fi
  if [ -L "$_dest/iptv.db" ]; then
    echo "错误：DB 快照 $_dest/iptv.db 是符号链而非实体文件，快照无效，已中止。" >&2
    _snap_fail; return 1
  fi
  # B37-L13: verify the snapshot actually opens and passes
  # integrity_check before calling it a snapshot.
  if command -v sqlite3 >/dev/null 2>&1 && [ -r "$_dest/iptv.db" ]; then
    _ic="$(sqlite3 "$_dest/iptv.db" 'PRAGMA integrity_check;' 2>/dev/null | head -1)"
    if [ "$_ic" != "ok" ]; then
      echo "错误：DB 快照完整性校验未通过（integrity_check: ${_ic:-无输出}），已中止升级，未覆盖任何文件。" >&2
      _snap_fail; return 1
    fi
  fi
  # L4: wal/shm hold the most recent writes; 600 like the main file.
  for _sfx in "" -wal -shm; do
    if [ -e "$_dest/iptv.db$_sfx" ]; then
      chmod 600 "$_dest/iptv.db$_sfx" 2>/dev/null || sudo chmod 600 "$_dest/iptv.db$_sfx" 2>/dev/null || true
    fi
  done
  DB_SNAPSHOT_DIR="$_dest"
  DB_SNAPSHOT_DB="$_db"
  echo "升级前 DB 快照：$_db -> $_dest/iptv.db"
  return 0
}
restore_db_snapshot() { # 把快照拷回原位（不消费快照，可反复恢复）
  [ -n "${DB_SNAPSHOT_DIR:-}" ] && [ -f "$DB_SNAPSHOT_DIR/iptv.db" ] && [ -n "${DB_SNAPSHOT_DB:-}" ] || return 1
  # B42-M11: resolve a symlinked DB to its real target and
  # write there, preserving the link. The old mv replaced
  # the link itself with a regular file, orphaning the real
  # database on the big disk it pointed at.
  _db_target="$DB_SNAPSHOT_DB"
  _link_hops=0
  while [ -L "$_db_target" ] && [ "$_link_hops" -lt 10 ]; do
    _link_dest="$(readlink "$_db_target")" || break
    case "$_link_dest" in
      /*) _db_target="$_link_dest" ;;
      *) _db_target="$(dirname "$_db_target")/$_link_dest" ;;
    esac
    _link_hops=$((_link_hops + 1))
  done
  # B37-L13/M5: copy to temp names first (cp -L, never restore
  # a symlink), then rename into place; a copy failure midway
  # (disk full) leaves the current DB untouched instead of
  # deleted. Temps sit next to the real target so the rename
  # stays on one filesystem.
  _rt="$_db_target.restore-$$-$(rand_suffix)"
  if [ -e "$_rt" ] || [ -L "$_rt" ] || [ -L "$_rt-wal" ] || [ -L "$_rt-shm" ]; then return 1; fi
  cp -aL "$DB_SNAPSHOT_DIR/iptv.db" "$_rt" 2>/dev/null || sudo cp -aL "$DB_SNAPSHOT_DIR/iptv.db" "$_rt" || { rm -f "$_rt" 2>/dev/null || sudo rm -f "$_rt" 2>/dev/null || true; return 1; }
  for _sfx in -wal -shm; do
    if [ -e "$DB_SNAPSHOT_DIR/iptv.db$_sfx" ]; then
      cp -aL "$DB_SNAPSHOT_DIR/iptv.db$_sfx" "$_rt$_sfx" 2>/dev/null || sudo cp -aL "$DB_SNAPSHOT_DIR/iptv.db$_sfx" "$_rt$_sfx" || { rm -f "$_rt" "$_rt-wal" "$_rt-shm" 2>/dev/null || sudo rm -f "$_rt" "$_rt-wal" "$_rt-shm" 2>/dev/null || true; return 1; }
    fi
  done
  chmod 600 "$_rt" 2>/dev/null || sudo chmod 600 "$_rt" 2>/dev/null || true
  # B42-M11: move the target's wal/shm out of the way BEFORE
  # swapping the main file, so no crash window pairs the
  # restored main DB with the new version's WAL (SQLite
  # would replay it into the restored database). Also clear
  # link-path wal/shm when the DB is a symlink.
  for _sfx in -wal -shm; do
    rm -f "$_db_target$_sfx" 2>/dev/null || sudo rm -f "$_db_target$_sfx" 2>/dev/null || true
    if [ "$_db_target" != "$DB_SNAPSHOT_DB" ]; then
      rm -f "$DB_SNAPSHOT_DB$_sfx" 2>/dev/null || sudo rm -f "$DB_SNAPSHOT_DB$_sfx" 2>/dev/null || true
    fi
  done
  mv -f "$_rt" "$_db_target" 2>/dev/null || sudo mv -f "$_rt" "$_db_target" || return 1
  for _sfx in -wal -shm; do
    if [ -e "$_rt$_sfx" ]; then
      mv -f "$_rt$_sfx" "$_db_target$_sfx" 2>/dev/null || sudo mv -f "$_rt$_sfx" "$_db_target$_sfx" || return 1
    fi
  done
  chmod 600 "$_db_target" 2>/dev/null || sudo chmod 600 "$_db_target" 2>/dev/null || true
  return 0
}
check_health() { # check_health [期望版本 vX.Y.Z]：三路健康检查
  #（网关 /healthz + 直连门户/后台 /healthz）。
  # B-M8: every request has --max-time 3 (a hung socket must not
  # hang the installer), gateway body must say status ok and, when
  # an expected version is given, report exactly that version (an
  # old process or a foreign service on the port must not pass);
  # portal/admin body must be exactly ok.
  # B45-M8: probe hosts follow the configured bind addresses
  # (wildcard -> loopback); --noproxy keeps a LAN-IP probe from
  # being routed through an environment proxy.
  # B45-L9: the window is a wall-clock deadline, not an iteration
  # count (3 curls x 3s + sleep per round stretched 120s to ~20m).
  _expect="${1:-}"
  _expect="${_expect#v}"
  # B44-M18: a large-DB first-boot migration can run well past
  # the old ~15s window; judging it failed triggered rollback,
  # so the migration could never complete. Default budget is
  # now 120s, overridable via IPTV_INSTALL_HEALTH_SECS.
  _health_max="${IPTV_INSTALL_HEALTH_SECS:-120}"
  case "$_health_max" in ''|*[!0-9]*) _health_max=120 ;; esac
  if [ "$_health_max" -lt 15 ]; then _health_max=15; fi
  if [ "$_health_max" -gt 1800 ]; then _health_max=1800; fi
  _gw_host="$(probe_host_of "$(env_val "$CONF_DIR/.env" GATEWAY_BIND_ADDR 2>/dev/null)")"
  _portal_host="$(internal_health_host IPTV_PORTAL_ADDR)"
  _admin_host="$(internal_health_host IPTV_ADMIN_ADDR)"
  _pp="$(internal_health_port IPTV_PORTAL_ADDR 18081)"
  _ap="$(internal_health_port IPTV_ADMIN_ADDR 18082)"
  _deadline=$(( $(date +%s) + _health_max ))
  _next_note=15
  # L3: one instantaneous pass can catch a crash-looping worker
  # in its active moment; require two consecutive full passes.
  _passes=0
  while [ "$(date +%s)" -lt "$_deadline" ]; do
    _full=0
    _remain=$(( _deadline - $(date +%s) ))
    _curl_max=3
    [ "$_remain" -lt 3 ] && _curl_max="$_remain"
    [ "$_curl_max" -lt 1 ] && _curl_max=1
    _body="$(curl -fsS --noproxy '*' --connect-timeout 2 --max-time "$_curl_max" "http://$_gw_host:$PORT/healthz" 2>/dev/null || true)"
    case "$_body" in
      *'"status":"ok"'*)
        if [ -z "$_expect" ] || case "$_body" in *'"version":"'"$_expect"'"'*) true ;; *) false ;; esac; then
          _pb="$(curl -fsS --noproxy '*' --connect-timeout 2 --max-time "$_curl_max" "http://$_portal_host:$_pp/healthz" 2>/dev/null || true)"
          _ab="$(curl -fsS --noproxy '*' --connect-timeout 2 --max-time "$_curl_max" "http://$_admin_host:$_ap/healthz" 2>/dev/null || true)"
          if [ "$_pb" = "ok" ] && [ "$_ab" = "ok" ]; then
            # M10: worker has no HTTP port and was invisible to
            # this check -- a cleanly-exited worker (Restart=
            # on-failure does not revive exit 0) passed install
            # health with all background jobs dead.
            _worker_ok=1
            if [ "${OS_ID:-}" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
              systemctl is-active --quiet muse-iptv-worker 2>/dev/null || _worker_ok=0
            fi
            if [ "$_worker_ok" = "1" ]; then
              _full=1
              _passes=$((_passes + 1))
              if [ "$_passes" -ge 2 ]; then
                echo "健康检查通过：网关 http://$_gw_host:$PORT/healthz${_expect:+（版本 $_expect）} + 门户 $_portal_host:$_pp + 后台 $_admin_host:$_ap + worker 任务运行中（连续两次）"
                return 0
              fi
            else
              _passes=0
            fi
          fi
        fi
        ;;
    esac
    # A pass that reached here without returning either needs its
    # confirming second pass or failed a sub-check (which reset
    # _passes above); gateway-level failure resets here.
    [ "$_full" = "1" ] || _passes=0
    _elapsed=$(( _health_max - (_deadline - $(date +%s)) ))
    if [ "$_elapsed" -ge "$_next_note" ] && [ "$(date +%s)" -lt "$_deadline" ]; then
      _next_note=$((_next_note + 15))
      binaries_running; _br_rc=$?
      if [ "$_br_rc" = "0" ]; then
        echo "health check: still waiting (${_elapsed}s/${_health_max}s); processes are running, DB migration may still be in progress..."
      elif [ "$_br_rc" = "1" ]; then
        echo "health check: still waiting (${_elapsed}s/${_health_max}s); no Muse-IPTV process detected, services may be restarting..."
      else
        echo "health check: still waiting (${_elapsed}s/${_health_max}s)..."
      fi
    fi
    [ "$(date +%s)" -lt "$_deadline" ] && sleep 1
  done
  echo "health check failed after ${_health_max}s (gateway $_gw_host:$PORT${_expect:+, expected version $_expect}; portal/admin direct probes and worker must also pass). If a large DB migration needs longer, rerun with IPTV_INSTALL_HEALTH_SECS=<seconds>. Check: systemctl status muse-iptv-gateway muse-iptv-worker --no-pager"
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
any_binaries_running() { # -> 0 any same-name process, 1 none, 2 cannot tell
  # B45-M10: snapshot trio copies must also refuse when a
  # Muse-IPTV process from ANOTHER install path may be writing
  # the same DB; binaries_running only matches this install.
  # Conservative: any iptv-* process counts (install sqlite3
  # for an online .backup, or stop the other install).
  if [ -d /proc ]; then
    for _exe in /proc/[0-9]*/exe; do
      [ -e "$_exe" ] || continue
      _target="$(readlink "$_exe" 2>/dev/null || true)"
      _target="${_target% (deleted)}"
      case "$_target" in
        */iptv-api|*/iptv-worker|*/iptv-portal|*/iptv-admin|*/iptv-gateway) return 0 ;;
      esac
      if [ -z "$_target" ]; then
        _comm="$(cat "${_exe%/exe}/comm" 2>/dev/null || true)"
        case "$_comm" in
          iptv-api|iptv-worker|iptv-portal|iptv-admin|iptv-gateway) return 0 ;;
        esac
      fi
    done
    return 1
  fi
  if command -v pgrep >/dev/null 2>&1 || command -v pidof >/dev/null 2>&1; then
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if command -v pgrep >/dev/null 2>&1 && pgrep -x "$_b" >/dev/null 2>&1; then return 0; fi
      if command -v pidof >/dev/null 2>&1 && pidof "$_b" >/dev/null 2>&1; then return 0; fi
    done
    return 1
  fi
  return 2
}
binaries_running() { # -> 0 running, 1 not running, 2 cannot tell
  # B42-M10: match THIS install's processes, not any same-name
  # process on the host. Order: systemd MainPID per unit,
  # then /proc exe paths against $BIN_DIR (Linux), then
  # pgrep/pidof by name (macOS). With no tool at all the old
  # code read constant failure as "exited" and restored the
  # DB under a live process; now that is "cannot tell" and
  # callers must not treat it as confirmed exit.
  _br_tool=0
  if [ "${OS_ID:-}" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    _br_tool=1
    for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
      _pid="$(systemctl show -p MainPID --value "$_u" 2>/dev/null || true)"
      case "$_pid" in
        ''|*[!0-9]*|0) ;;
        *)
          if kill -0 "$_pid" 2>/dev/null; then return 0; fi
          ;;
      esac
    done
  fi
  if [ -d /proc ]; then
    _br_tool=1
    for _exe in /proc/[0-9]*/exe; do
      [ -e "$_exe" ] || continue
      _target="$(readlink "$_exe" 2>/dev/null || true)"
      _target="${_target% (deleted)}"
      if [ -n "${BIN_DIR:-}" ]; then
        case "$_target" in
          "$BIN_DIR"/iptv-api|"$BIN_DIR"/iptv-worker|"$BIN_DIR"/iptv-portal|"$BIN_DIR"/iptv-admin|"$BIN_DIR"/iptv-gateway)
            return 0 ;;
        esac
      else
        case "$_target" in
          */iptv-api|*/iptv-worker|*/iptv-portal|*/iptv-admin|*/iptv-gateway)
            return 0 ;;
        esac
      fi
      # exe unreadable (other user's process): fall back to
      # comm for that pid, conservatively.
      if [ -z "$_target" ]; then
        _comm="$(cat "${_exe%/exe}/comm" 2>/dev/null || true)"
        case "$_comm" in
          iptv-api|iptv-worker|iptv-portal|iptv-admin|iptv-gateway) return 0 ;;
        esac
      fi
    done
    return 1
  fi
  if command -v pgrep >/dev/null 2>&1 || command -v pidof >/dev/null 2>&1; then
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if command -v pgrep >/dev/null 2>&1 && pgrep -x "$_b" >/dev/null 2>&1; then return 0; fi
      if command -v pidof >/dev/null 2>&1 && pidof "$_b" >/dev/null 2>&1; then return 0; fi
    done
    return 1
  fi
  [ "$_br_tool" = "1" ] && return 1
  return 2
}
wait_for_binaries_exit() { # wait_for_binaries_exit [秒]：轮询确认
  # 本安装的 5 个二进制进程都不在，返回 0/1（默认 80 秒，
  # 与 unit TimeoutStopSec=75 (gateway drain default 60s + margin, B44-M16)）
  _w=0
  _w_max="${1:-80}"
  while [ "$_w" -lt "$_w_max" ]; do
    binaries_running
    _br_rc=$?
    if [ "$_br_rc" = "1" ]; then return 0; fi
    if [ "$_br_rc" = "2" ]; then
      echo "警告：无 /proc 且缺 pgrep/pidof，无法确认 Muse-IPTV 进程是否退出（不假定已退出）。" >&2
      return 1
    fi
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
  echo "错误：停止服务后 80 秒内仍有二进制进程在运行，放弃升级（未覆盖任何文件）。"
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
  # 含二进制的真备份（含 M9 的 db-snapshot，随备份一并老化）；
  # 空壳备份（只有 env.bak/units，含旧密钥）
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
  # + site/ + .env + systemd unit + 升级前 DB 快照（M9，
  # 非 SQLite 时无快照、DB 不还原，snapshot_db 已明示）。
  _status="${1:-$?}"
  if [ "${_status:-0}" != "0" ] && [ "${ROLLBACK_ARMED:-0}" = "1" ] && [ "${ROLLBACK_IN_PROGRESS:-0}" != "1" ]; then
    rollback_upgrade "安装在配置/服务阶段失败（退出码 $_status），自动回滚到升级前版本"
  fi
  if [ -n "${TMP:-}" ]; then rm -rf "$TMP"; fi
  if [ -n "${UNIT_TMP:-}" ]; then rm -rf "$UNIT_TMP"; fi
  # M4: pid-verified release (never delete a re-acquired lock).
  release_install_lock
  exit "${_status:-0}"
}
stop_services_for_rollback() {
  # M3/B37-M4: restoring binaries/.env/DB under a still-running
  # new version lets it keep writing the restored snapshot.
  # Returns 0 only when exit is confirmed; the caller then
  # restores binaries/.env but must NOT restore the DB under a
  # live process (snapshot kept + manual commands printed).
  # Wait up to 80s: unit TimeoutStopSec=75 (gateway drain
  # default 60s + margin, B44-M16) plus margin.
  if [ "${OS_ID:-}" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    echo "回滚前先停止五个服务，避免新版进程继续写已恢复的文件/数据库…"
    systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || echo "警告：回滚前停止服务失败，继续确认进程是否退出。"
    if wait_for_binaries_exit 80; then
      return 0
    fi
    echo "警告：停止后 80 秒内仍有 Muse-IPTV 进程在运行。"
    return 1
  fi
  # B-L8: non-systemd hosts (macOS, no systemctl, --no-service).
  # B42-M10: path/PID-matched check; "cannot tell" is not exit.
  binaries_running
  _br_rc=$?
  if [ "$_br_rc" = "0" ]; then
    echo "警告：Muse-IPTV 进程仍在运行（无 systemd 停服），请先手动停掉 Muse-IPTV 进程。"
    return 1
  fi
  if [ "$_br_rc" = "2" ]; then
    echo "警告：无法确认 Muse-IPTV 进程是否退出（无 /proc 且缺 pgrep/pidof），不假定已退出。"
    return 1
  fi
  return 0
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
  echo "回滚范围：5 个二进制 + site/ + .env + systemd unit + 升级前 DB 快照（若有）。"
  if [ "${BACKUP_OK:-0}" = "1" ] && [ -n "${BACKUP_DIR:-}" ] && [ -d "$BACKUP_DIR" ]; then
    _stop_confirmed=1
    stop_services_for_rollback || _stop_confirmed=0
    echo "正在还原备份：$BACKUP_DIR -> $BIN_DIR（逐个文件，不删除 $BIN_DIR）…"
    # N3-B5：还原用 cp -a 不消费备份（旧 mv 还原后备份成空壳，
    # 回滚后服务仍起不来时无第二份可恢复）；二进制先拷到 .new
    # 临时名再原子 mv 换入，备份原样保留可反复恢复。
    _restore_failed=0
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BACKUP_DIR/$_b" ]; then
        rm -f "$BIN_DIR/.new-$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/.new-$_b" 2>/dev/null || true
        if [ "${NEED_SUDO:-0}" = "1" ]; then
          { sudo install -m 755 "$BACKUP_DIR/$_b" "$BIN_DIR/.new-$_b" && sudo mv -f "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b"; } || { echo "警告：还原 $_b 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
        else
          { install -m 755 "$BACKUP_DIR/$_b" "$BIN_DIR/.new-$_b" && mv -f "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b"; } || { echo "警告：还原 $_b 失败，请手动从 $BACKUP_DIR 恢复"; _restore_failed=1; }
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
      restore_file_atomic "$BACKUP_DIR/env.bak" "$CONF_DIR/.env" 600 || { echo "警告：还原 .env 失败，请手动从 $BACKUP_DIR/env.bak 恢复"; _restore_failed=1; }
    fi
    if [ -d "$BACKUP_DIR/units" ]; then
      _unit_dir="${UNIT_DIR:-/etc/systemd/system}"
      for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
        if [ -f "$BACKUP_DIR/units/$_u.service" ]; then
          restore_file_atomic "$BACKUP_DIR/units/$_u.service" "$_unit_dir/$_u.service" 644 || { echo "警告：还原 unit $_u.service 失败"; _restore_failed=1; }
        else
          rm -f "$_unit_dir/$_u.service" 2>/dev/null || sudo rm -f "$_unit_dir/$_u.service" 2>/dev/null || true
        fi
      done
      if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true
        # B45-L12: restore recorded enable state (best effort;
        # units deleted above have nothing to enable).
        if [ -f "$BACKUP_DIR/units/enabled.txt" ]; then
          while read -r _eu _estate; do
            [ -f "$_unit_dir/$_eu.service" ] || continue
            case "$_estate" in
              enabled|enabled-runtime) systemctl enable "$_eu" >/dev/null 2>&1 || sudo systemctl enable "$_eu" >/dev/null 2>&1 || true ;;
              *) systemctl disable "$_eu" >/dev/null 2>&1 || sudo systemctl disable "$_eu" >/dev/null 2>&1 || true ;;
            esac
          done < "$BACKUP_DIR/units/enabled.txt"
        fi
      fi
    fi
    # M9: restore the pre-upgrade DB snapshot so the old binary
    # never faces a schema the new version already migrated.
    # Only when overwriting actually started (the new version may
    # have run); the snapshot copy itself is kept in the backup.
    if [ "${OVERWRITE_STARTED:-0}" = "1" ] && [ -n "${DB_SNAPSHOT_DIR:-}" ]; then
      if [ "$_stop_confirmed" != "1" ]; then
        # B37-M4: never restore the DB under a live process.
        echo "警告：进程未确认退出，已跳过 DB 快照自动恢复（快照保留在 $DB_SNAPSHOT_DIR）。请先停掉全部 Muse-IPTV 进程，再手动执行："
        echo "  rm -f $DB_SNAPSHOT_DB $DB_SNAPSHOT_DB-wal $DB_SNAPSHOT_DB-shm"
        echo "  cp -a $DB_SNAPSHOT_DIR/iptv.db $DB_SNAPSHOT_DB（-wal/-shm 同名后缀一并拷回，若有）"
        _restore_failed=1
      else
        echo "正在恢复升级前 DB 快照：$DB_SNAPSHOT_DIR/iptv.db -> $DB_SNAPSHOT_DB（新版运行期间写入的数据随回滚一并撤销，快照副本保留）…"
        if restore_db_snapshot; then
          echo "数据库已恢复到升级前快照。"
        else
          echo "警告：DB 快照自动恢复失败，请停服务后手动执行：cp -a $DB_SNAPSHOT_DIR/iptv.db $DB_SNAPSHOT_DB（-wal/-shm 同名后缀一并拷回，若有）"
          _restore_failed=1
        fi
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
    # L7: files missing from the backup have no old version to
    # restore; say so instead of claiming a clean rollback.
    if [ -n "${BACKUP_MISSING:-}" ]; then
      echo "警告：以下文件升级前就缺失、备份里没有旧版可回，现保留新版或缺失状态（新旧混版），请手动核对：$BACKUP_MISSING"
    fi
    # B44-M15: never claim a clean rollback after a partial
    # restore; the operator must verify against the backup.
    if [ "$_restore_failed" = "1" ] || [ -n "${BACKUP_MISSING:-}" ]; then
      echo "warning: rollback was PARTIAL (some files were not restored); backup kept at $BACKUP_DIR, verify manually before trusting this install."
    else
      echo "已回滚到升级前版本。"
    fi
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
      # M3/B37-M4: wait for exit before touching the DB below;
      # unconfirmed exit skips the DB restore (manual commands).
      _fi_stop_confirmed=1
      wait_for_binaries_exit 80 || { _fi_stop_confirmed=0; echo "警告：停止后仍有 Muse-IPTV 进程在运行。"; }
    else
      _fi_stop_confirmed=1
      # B44-M9: rc 1 = confirmed not running (proceed), only
      # rc 0 (running) / 2 (cannot tell) block DB restore.
      binaries_running
      _br_rc=$?
      if [ "$_br_rc" != "1" ]; then _fi_stop_confirmed=0; fi
    fi
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      rm -f "$BIN_DIR/$_b" "$BIN_DIR/.new-$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/$_b" "$BIN_DIR/.new-$_b" 2>/dev/null || true
    done
    rm -rf "$BIN_DIR/site" "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" 2>/dev/null || sudo rm -rf "$BIN_DIR/site" "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" 2>/dev/null || true
    rm -f "$CONF_DIR/.env" "$CONF_DIR/.env.tmp" "$CONF_DIR/version" 2>/dev/null || sudo rm -f "$CONF_DIR/.env" "$CONF_DIR/.env.tmp" "$CONF_DIR/version" 2>/dev/null || true
    echo "本次安装的二进制、site/、.env 与 systemd unit 已清理，可直接重跑脚本重新安装。"
    if [ "${_fi_stop_confirmed:-1}" != "1" ] && { [ -n "${DB_BACKUP_PATH:-}" ] || [ -n "${DB_SNAPSHOT_DIR:-}" ]; }; then
      echo "警告：进程未确认退出，已跳过数据库自动恢复，避免活进程继续写入。旧库备份/快照保留：${DB_BACKUP_PATH:-$DB_SNAPSHOT_DIR}，请停掉全部 Muse-IPTV 进程后手动恢复到 $DATA_DIR/iptv.db（-wal/-shm 同名后缀一并恢复）。"
    elif [ -n "${DB_BACKUP_PATH:-}" ] && [ -f "$DB_BACKUP_PATH" ]; then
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
    elif [ -n "${DB_SNAPSHOT_DIR:-}" ] && [ -f "$DB_SNAPSHOT_DIR/iptv.db" ]; then
      # M9: first install over a kept old DB that the new version
      # may already have migrated before failing.
      echo "正在恢复安装前 DB 快照：$DB_SNAPSHOT_DIR/iptv.db -> $DB_SNAPSHOT_DB…"
      if restore_db_snapshot; then
        echo "旧数据库已恢复到安装前状态（快照副本保留在 $DB_SNAPSHOT_DIR）。"
      else
        echo "警告：DB 快照自动恢复失败，请停服务后手动执行：cp -a $DB_SNAPSHOT_DIR/iptv.db $DB_SNAPSHOT_DB（-wal/-shm 同名后缀一并拷回，若有）"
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
  # B42-M8: BIND_ADDR joins the loop; host changes to
  # loopback, the user's custom internal port is preserved.
  for _k in BIND_ADDR IPTV_PORTAL_ADDR IPTV_ADMIN_ADDR LEPTOS_SITE_ADDR; do
    _cur="$(env_val "$CONF_DIR/.env" "$_k")"
    case "$_cur" in
      0.0.0.0:*)
        _port="${_cur#0.0.0.0:}"
        set_env_key "$CONF_DIR/.env" "$_k" "127.0.0.1:$_port" || { echo "错误：内部端口迁移写 .env 失败（$_k），已中止，未做其他修改。"; return 1; }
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
        chmod 644 "$_unit" 2>/dev/null || true
      else
        sudo mv "$_tmp" "$_unit" || { echo "错误：无法写入 $_unit（sudo 失败），内部端口迁移失败"; rm -f "$_tmp"; return 1; }
        # L16: mktemp is user-owned 600; a unit in
        # /etc/systemd/system must end up root-owned 644, not
        # retain the invoking user's owner/mode.
        sudo chown root:root "$_unit" 2>/dev/null || sudo chown 0:0 "$_unit" 2>/dev/null || true
        sudo chmod 644 "$_unit" 2>/dev/null || true
      fi
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true; fi
}

change_port() { # change_port 新端口：改端口 + 同步默认形态
  # PORTAL_BASE_URL + 重启 + 健康检查；失败写回旧值并重启旧端口
  # （B-M10：旧实现先落盘再重启，失败时新端口已生效、服务却在
  # 旧端口或已停，订阅 origin 长期错位）。
  # L5: callers use `change_port ... || exit 1`, which disables
  # set -e for the whole function body; every step's status is
  # therefore checked explicitly instead of relying on set -e.
  _new_port="$1"
  _old_port="$CURRENT_PORT"
  _bind_host="$(gateway_bind_host)"
  _old_base="$(env_val "$CONF_DIR/.env" PORTAL_BASE_URL)"
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "$_bind_host:$_new_port" || { echo "错误：写入新端口到 .env 失败，未改端口。"; return 1; }
  case "$_old_base" in
    http://127.0.0.1:*|http://localhost:*|'')
      # B37-L21: a missing PORTAL_BASE_URL used to stay missing,
      # so subscription origin fell back to the app default
      # 8081 while the gateway moved; write the default form.
      set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$_new_port" || { echo "警告：写入 PORTAL_BASE_URL 失败，订阅 origin 仍指向旧端口，请手动改 $CONF_DIR/.env。"; } ;;
  esac
  PORT="$_new_port"
  echo "端口已改成 $_new_port。"
  if [ "$NO_SERVICE" = "1" ]; then
    echo "已跳过服务操作，请手动重启服务生效。"
    return 0
  fi
  if [ "$OS_ID" != "linux" ] || ! command -v systemctl >/dev/null 2>&1; then
    # B37-L21: config is written but nothing restarted the
    # services; say plainly it has NOT taken effect yet and
    # fail, instead of reporting a completed port change.
    echo "警告：未检测到 systemd，新端口已写入 .env 但尚未生效（服务仍在旧端口 $_old_port 运行），请手动重启五个服务后新端口 $_new_port 才生效。"
    return 1
  fi
  if restart_services "${INSTALLED_VERSION:-}"; then
    return 0
  fi
  echo "警告：新端口健康检查未通过，正在写回旧端口 $_old_port 并重启…"
  _wb_failed=0
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "$_bind_host:$_old_port" || _wb_failed=1
  if [ -n "$_old_base" ]; then
    set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "$_old_base" || _wb_failed=1
  else
    set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$_old_port" || _wb_failed=1
  fi
  if [ "$_wb_failed" = "1" ]; then
    echo "错误：写回旧端口失败，.env 可能仍指向新端口 $_new_port。请手动把 $CONF_DIR/.env 的 GATEWAY_BIND_ADDR 改回 $_bind_host:$_old_port 后重启五个服务。"
    return 1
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

# B42-L22: environment prechecks with friendly errors instead
# of set -u crashes / post-install health failures.
if [ -z "${HOME:-}" ]; then
  HOME="$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)"
  if [ -z "$HOME" ]; then
    echo "错误：HOME 未设置且无法从 passwd 推导（cron/env -i 场景？），请设置 HOME 后重跑。"
    exit 1
  fi
  export HOME
  echo "注意：HOME 未设置，已按当前用户推导为 $HOME。"
fi
if [ "$OS_ID" = "linux" ]; then
  if [ -f /etc/alpine-release ] || { command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; }; then
    echo "错误：检测到 musl libc（Alpine 等）；Release 包为 glibc 构建，无法在此运行。请改用 Docker 镜像部署，或在 glibc 发行版上安装。"
    exit 1
  fi
  _glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }')"
  case "$_glibc" in
    [0-9]*.[0-9]*)
      _glibc_major="${_glibc%%.*}"; _glibc_minor="${_glibc#*.}"; _glibc_minor="${_glibc_minor%%.*}"
      case "$_glibc_major$_glibc_minor" in *[!0-9]*) ;;
        *)
          if [ "$_glibc_major" -lt 2 ] || { [ "$_glibc_major" = "2" ] && [ "$_glibc_minor" -lt 35 ]; }; then
            echo "错误：glibc $_glibc 低于包要求的 2.35，二进制无法运行。请升级系统或改用 Docker 镜像部署。"
            exit 1
          fi
          ;;
      esac
      ;;
  esac
fi
if [ "$OS_ID" = "macos" ] && [ "$ARCH_ID" = "x86_64" ]; then
  # B42-L22: under Rosetta uname reports x86_64 on Apple
  # Silicon; install the native arm64 package instead.
  if [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
    echo "注意：检测到 Rosetta 转译（Apple Silicon），改装原生 arm64 包。"
    ARCH_ID="aarch64"
  fi
fi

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
# B37-L23: prune_backups sorts a newline-joined list; PREFIX
# newline is rejected at entry, HOME-derived paths were not.
case "$CONF_DIR$DATA_DIR" in *"
"*) echo "错误：配置/数据目录路径含换行（HOME 异常？），已中止。"; exit 1 ;; esac
case "$CONF_DIR$DATA_DIR" in *'"'*|*"'"*|*'$'*|*'`'*|*'\'*|*'%'*|*'#'*) echo "error: config/data path contains quote, $, backtick, backslash, % or # (HOME-derived?); .env/unit parsing would diverge, aborted."; exit 1 ;; esac

# B-M9/M4: serialize concurrent installs (mkdir is atomic and
# portable; flock is absent on macOS). The lock lives ONLY in
# CONF_DIR: the old /tmp fallback was a predictable path any
# local user could pre-plant with a live pid to DoS non-root
# installs, and a root install (lock in CONF_DIR) and a non-root
# rerun (lock in /tmp) never serialized against each other.
# When CONF_DIR is root-owned, the lock is created via sudo
# (the M5 sudo rerun path); without sudo we refuse up front
# instead of falling back. A leftover lock whose pid is dead
# (or pid-less and >60s old) is broken via atomic rename after
# verifying the moved lock is the stale one we inspected.
LOCK_DIR="$CONF_DIR/.install.lock.d"
LOCK_HELD=0
mkdir -p "$CONF_DIR" 2>/dev/null || true
if [ ! -d "$CONF_DIR" ]; then
  if command -v sudo >/dev/null 2>&1; then
    sudo mkdir -p "$CONF_DIR" || { echo "错误：无法创建配置目录 $CONF_DIR，请用 root/sudo 重跑。"; exit 1; }
  else
    echo "错误：无法创建配置目录 $CONF_DIR 且无 sudo，请用 root 重跑或改用用户目录安装。"
    exit 1
  fi
fi
lock_try_mkdir() {
  mkdir "$LOCK_DIR" 2>/dev/null && return 0
  # Permission failure (root-owned CONF_DIR) vs already-exists:
  # only escalate when the lock is actually absent.
  if [ ! -e "$LOCK_DIR" ] && command -v sudo >/dev/null 2>&1; then
    sudo mkdir "$LOCK_DIR" 2>/dev/null && return 0
  fi
  return 1
}
lock_read_pid() {
  _lp="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  if [ -z "$_lp" ] && command -v sudo >/dev/null 2>&1; then
    _lp="$(sudo cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  fi
  printf '%s' "$_lp"
}
lock_read_meta() {
  _lm="$(cat "$LOCK_DIR/meta" 2>/dev/null || true)"
  if [ -z "$_lm" ] && command -v sudo >/dev/null 2>&1; then
    _lm="$(sudo cat "$LOCK_DIR/meta" 2>/dev/null || true)"
  fi
  printf '%s' "$_lm"
}
proc_start_stamp() { # proc_start_stamp pid -> start time + comm
  # B37-L23: pid alone is reusable; lstart+comm identifies the
  # actual holder process instance.
  ps -o lstart=,comm= -p "$1" 2>/dev/null | sed 's/^ *//;s/ *$//'
}
_lock_attempt=0
_lock_deadline=$(( $(date +%s) + LOCK_WAIT ))
while ! lock_try_mkdir; do
  if [ ! -e "$LOCK_DIR" ]; then
    echo "错误：无法在 $CONF_DIR 创建安装锁（权限不足且 sudo 不可用）。请用 root/sudo 重跑，或改用用户目录安装；不再回退到 /tmp 锁（与 root 安装互不串行且可被预置占用）。"
    exit 1
  fi
  _lock_pid="$(lock_read_pid)"
  _lock_stale=0
  case "$_lock_pid" in
    ''|*[!0-9]*)
      _lock_mtime="$(stat -c %Y "$LOCK_DIR" 2>/dev/null || stat -f %m "$LOCK_DIR" 2>/dev/null || echo 0)"
      if [ "$_lock_mtime" != "0" ] && [ $(($(date +%s) - _lock_mtime)) -gt 60 ]; then
        _lock_stale=1
      fi
      ;;
    *)
      if ! ps -p "$_lock_pid" >/dev/null 2>&1; then
        _lock_stale=1
      else
        # B37-L23: pid alive but a different process instance
        # (start stamp mismatch) = recycled pid, lock is stale.
        _lock_meta="$(lock_read_meta)"
        if [ -n "$_lock_meta" ]; then
          _now_stamp="$(proc_start_stamp "$_lock_pid")"
          if [ -n "$_now_stamp" ] && [ "$_now_stamp" != "$_lock_meta" ]; then
            _lock_stale=1
          fi
        fi
      fi
      ;;
  esac
  _lock_attempt=$((_lock_attempt + 1))
  if [ "$_lock_stale" = "1" ] && [ "$_lock_attempt" -le 2 ]; then
    _stale_aside="$LOCK_DIR.stale.$$"
    if mv "$LOCK_DIR" "$_stale_aside" 2>/dev/null || sudo mv "$LOCK_DIR" "$_stale_aside" 2>/dev/null; then
      _moved_pid="$(cat "$_stale_aside/pid" 2>/dev/null || sudo cat "$_stale_aside/pid" 2>/dev/null || true)"
      _moved_stale=1
      if [ -z "$_lock_pid" ]; then
        _moved_mtime="$(stat -c %Y "$_stale_aside" 2>/dev/null || stat -f %m "$_stale_aside" 2>/dev/null || echo 0)"
        if [ "$_moved_mtime" = "0" ] || [ $(($(date +%s) - _moved_mtime)) -le 60 ]; then
          _moved_stale=0
        fi
      fi
      if [ "$_moved_pid" = "$_lock_pid" ] && [ "$_moved_stale" = "1" ]; then
        echo "注意：发现残留安装锁（pid ${_lock_pid:-未知} 已不在运行），已自动清理。"
        rm -rf "$_stale_aside" 2>/dev/null || sudo rm -rf "$_stale_aside" 2>/dev/null || true
        continue
      fi
      # We moved a different (live) holder's lock: put it back.
      if [ ! -e "$LOCK_DIR" ] && { mv "$_stale_aside" "$LOCK_DIR" 2>/dev/null || sudo mv "$_stale_aside" "$LOCK_DIR" 2>/dev/null; }; then
        echo "错误：另一个 install.sh 正在运行（锁 $LOCK_DIR，pid ${_moved_pid:-未知}）。请等它完成后再重试。"
      else
        echo "错误：安装锁状态异常（$LOCK_DIR 与 $_stale_aside 并存），请确认没有安装在跑后手动清理这两处再重试。"
      fi
      exit 1
    fi
  fi
  # B45-L17: optional wait for automation (--lock-wait SECS);
  # stale-lock handling above still runs on every retry.
  if [ "$(date +%s)" -lt "$_lock_deadline" ]; then
    if [ "$_lock_attempt" = "1" ]; then
      echo "另一个 install.sh 正在运行（pid ${_lock_pid:-未知}），等待其完成（--lock-wait ${LOCK_WAIT}s）…"
    fi
    sleep 2
    continue
  fi
  echo "错误：另一个 install.sh 正在运行（锁 $LOCK_DIR，pid ${_lock_pid:-未知}）。等它完成后再重试，或加 --lock-wait <秒> 自动等待；确认没有安装在跑后，可删除该目录重试：rm -rf $LOCK_DIR（root 锁需 sudo）"
  exit 1
done
LOCK_HELD=1
_lock_stamp="$(proc_start_stamp "$$")"
if [ -n "$_lock_stamp" ]; then
  printf '%s\n' "$_lock_stamp" > "$LOCK_DIR/meta" 2>/dev/null || printf '%s\n' "$_lock_stamp" | sudo tee "$LOCK_DIR/meta" >/dev/null 2>&1 || true
fi
printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || printf '%s\n' "$$" | sudo tee "$LOCK_DIR/pid" >/dev/null 2>&1 || {
  echo "错误：无法写入安装锁 pid 文件 $LOCK_DIR/pid，已中止。"
  rm -rf "$LOCK_DIR" 2>/dev/null || sudo rm -rf "$LOCK_DIR" 2>/dev/null || true
  LOCK_HELD=0
  exit 1
}

# --- 已安装检测 ---
INSTALLED=0
INSTALLED_VERSION=""
CURRENT_PORT=8081
if [ -f "$CONF_DIR/.env" ]; then
  INSTALLED=1
  [ -f "$CONF_DIR/version" ] && INSTALLED_VERSION="$(cat "$CONF_DIR/version" 2>/dev/null)"
  _cp="$(env_val "$CONF_DIR/.env" GATEWAY_BIND_ADDR | sed 's/.*://')"
  if valid_port "$_cp"; then CURRENT_PORT="$(normalize_port "$_cp")"; fi
  # B37-L15: duplicate / case-variant keys make readers
  # disagree (dotenvy first-line vs systemd/source last-line;
  # lowercase keys ignored by both). Warn once, up front.
  for _k in DATABASE_URL GATEWAY_BIND_ADDR PORTAL_BASE_URL BIND_ADDR IPTV_PORTAL_ADDR IPTV_ADMIN_ADDR LEPTOS_SITE_ROOT; do
    _exact="$(env_key_count "$CONF_DIR/.env" "$_k")"
    _variants="$(env_key_variants "$CONF_DIR/.env" "$_k")"
    if [ "$_exact" -gt 1 ]; then
      echo "警告：$CONF_DIR/.env 里 $_k 出现 $_exact 次，不同读取方式取行不一致，请删到只剩一行。"
    fi
    if [ "$_variants" -gt "$_exact" ]; then
      echo "警告：$CONF_DIR/.env 里有 $_k 的大小写变体行（共 $_variants 行），变体行不会被服务读取，请改成全大写 $_k 或删除。"
    fi
    # B42-L8: a parsed value still carrying a quote means
    # malformed/embedded quoting; readers disagree on it.
    case "$(env_val "$CONF_DIR/.env" "$_k")" in
      '"'*) echo "警告：$CONF_DIR/.env 里 $_k 的值带残留引号（引号不成对或值内嵌引号），不同读取方式解析不一致，请修正。" ;;
    esac
  done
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
  # B44-L20: unit/backup deletion failures count toward the
  # exit code; automation must not read exit 0 as purge done
  # while secret-bearing backups remain.
  _uninstall_failed=0
  if [ "$OS_ID" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl stop muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
    systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl disable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || true
    for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
      rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || sudo rm -f "/etc/systemd/system/$_u.service" 2>/dev/null || { echo "warning: cannot delete unit $_u.service, delete it manually"; _uninstall_failed=1; }
      [ -e "/etc/systemd/system/$_u.service" ] && _uninstall_failed=1
    done
    systemctl daemon-reload 2>/dev/null || sudo systemctl daemon-reload 2>/dev/null || true
  fi
  # B37-L18: confirm processes actually exited before deleting
  # binaries/data; a manually started process surviving purge
  # would recreate the DB or write into deleted directories.
  if ! wait_for_binaries_exit 80; then
    if [ "$PURGE" = "1" ]; then
      echo "错误：仍有 Muse-IPTV 进程在运行，已中止 purge（配置与数据未删除）。请先停掉全部 Muse-IPTV 进程再重跑 --uninstall --purge。"
      exit 1
    fi
    echo "警告：仍有 Muse-IPTV 进程在运行（可能是手动启动的），继续卸载二进制；请手动停掉该进程。"
  fi
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    rm -f "$BIN_DIR/$_b" 2>/dev/null || sudo rm -f "$BIN_DIR/$_b" 2>/dev/null || echo "警告：无法删除 $BIN_DIR/$_b，请手动删除"
  done
  rm -rf "$BIN_DIR/site" 2>/dev/null || sudo rm -rf "$BIN_DIR/site" 2>/dev/null || echo "警告：无法删除 $BIN_DIR/site，请手动删除"
  rm -f "$CONF_DIR/version" 2>/dev/null || sudo rm -f "$CONF_DIR/version" 2>/dev/null || true
  # L2: upgrade backups ($BIN_DIR.bak-*) hold env.bak with the
  # full secret set and now a DB snapshot; purge must remove
  # them too, and a plain uninstall must say they remain.
  # B-L9: iterate the glob directly; a space-joined list
  # splits apart when PREFIX contains spaces.
  _has_backups=0
  for _d in "$BIN_DIR".bak-*; do
    [ -d "$_d" ] && _has_backups=1
  done
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    [ -e "$BIN_DIR/$_b" ] && _uninstall_failed=1
  done
  [ -e "$BIN_DIR/site" ] && _uninstall_failed=1
  [ -e "$CONF_DIR/version" ] && _uninstall_failed=1
  if [ "$PURGE" = "1" ]; then
    if [ "$ASSUME_YES" = "1" ] || ask_no "确认连配置 $CONF_DIR 与数据 $DATA_DIR 一并删除（不可恢复）？"; then
      rm -rf "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo rm -rf "$CONF_DIR" "$DATA_DIR" || { echo "错误：删除配置/数据失败，请手动删除 $CONF_DIR 与 $DATA_DIR"; exit 1; }
      for _d in "$BIN_DIR".bak-*; do
        [ -d "$_d" ] || continue
        rm -rf "$_d" 2>/dev/null || sudo rm -rf "$_d" 2>/dev/null || { echo "warning: cannot delete old backup $_d (holds old secrets and DB snapshot), delete it manually"; _uninstall_failed=1; }
        [ -e "$_d" ] && _uninstall_failed=1
      done
      if [ -e "$CONF_DIR" ] || [ -e "$DATA_DIR" ]; then _uninstall_failed=1; fi
      if [ "$_uninstall_failed" = "0" ]; then
        echo "已卸载 Muse-IPTV（配置、数据与旧备份已删除）。"
      else
        echo "warning: purge incomplete; see warnings above."
      fi
    else
      # L10: purge was requested but not confirmed (incl.
      # non-interactive default No): exit nonzero so automation
      # cannot mistake this for a completed purge.
      echo "已取消 purge；二进制/site/unit 已卸载，配置 $CONF_DIR 与数据 $DATA_DIR 保留。"
      if [ "$_has_backups" = "1" ]; then
        echo "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）："
        for _d in "$BIN_DIR".bak-*; do [ -d "$_d" ] && echo "  $_d"; done
      fi
      exit 1
    fi
  else
    echo "已卸载 Muse-IPTV 二进制/site/unit；配置 $CONF_DIR 与数据 $DATA_DIR 保留（重装可继续用，彻底删除加 --uninstall --purge）。"
    if [ "$_has_backups" = "1" ]; then
      echo "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）："
      for _d in "$BIN_DIR".bak-*; do [ -d "$_d" ] && echo "  $_d"; done
    fi
  fi
  if [ "$_uninstall_failed" = "1" ]; then
    echo "错误：卸载后仍有残留（二进制/site/版本文件或配置/数据目录未删干净，多为进程占用或权限不足），请手动检查 $BIN_DIR 与 $CONF_DIR。"
    exit 1
  fi
  exit 0
fi

# M5: a non-root rerun against a root-owned install now writes
# config via sudo (set_env_key); without sudo it cannot proceed
# at all -- say so before touching anything instead of dying
# mid-migration with a half-written .env.
if [ "$INSTALLED" = "1" ] && [ ! -w "$CONF_DIR/.env" ]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "注意：$CONF_DIR/.env 当前用户不可写，配置写入将经 sudo 完成（可能要求输入密码）。"
  else
    echo "错误：$CONF_DIR/.env 当前用户不可写且无 sudo。请用 root/sudo 重跑，或改用用户目录重新安装。"
    exit 1
  fi
fi
# L5: internal-binding migration rewrites .env/units, so it runs
# only once an action is actually decided (port change or
# install/upgrade below) -- a downgrade refusal or an
# already-latest exit must not modify the existing install.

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
  migrate_internal_bindings || exit 1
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
  # B44-L24: version equality alone does not prove the payload
  # is intact; a deleted/corrupt binary used to report
  # "already latest" and never self-repair.
  _missing=""
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    [ -x "$PREFIX/bin/$_b" ] || _missing="$_missing $_b"
    # B45-L11: existence+exec bit let a replaced/truncated binary
    # report "already latest". Spot-check size and ELF/Mach-O
    # magic (binaries have no --version flag to query).
    if [ -x "$PREFIX/bin/$_b" ]; then
      _sz="$(stat -c %s "$PREFIX/bin/$_b" 2>/dev/null || stat -f %z "$PREFIX/bin/$_b" 2>/dev/null || echo 0)"
      _magic="$(head -c 4 "$PREFIX/bin/$_b" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
      case "$_magic" in
        7f454c46|feedface|feedfacf|cefaedfe|cffaedfe|cafebabe|bebafeca) ;;
        *) _missing="$_missing $_b(bad-magic)" ;;
      esac
      case "$_sz" in ''|*[!0-9]*) _sz=0 ;; esac
      [ "$_sz" -ge 1048576 ] || _missing="$_missing $_b(truncated?)"
    fi
  done
  for _f in iptv-portal.js iptv-portal.wasm iptv-admin.js iptv-admin.wasm; do
    [ -f "$PREFIX/bin/site/pkg/$_f" ] || _missing="$_missing site/pkg/$_f"
  done
  if [ -n "$_missing" ]; then
    echo "error: version file says $VERSION but payload is incomplete under $PREFIX/bin (missing:$_missing). Rerun with --reinstall to repair. Note: multiple --prefix installs share one config dir ($CONF_DIR) and are not supported; if this install lives under a different prefix, rerun with that --prefix."
    exit 1
  fi
  if [ -n "$REQ_PORT" ]; then
    # --version 与 --port 同时给了：版本相同，只改端口
    if [ "$REQ_PORT" != "$CURRENT_PORT" ]; then
      echo "已是最新版本 $VERSION。"
      migrate_internal_bindings || exit 1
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
      migrate_internal_bindings || exit 1
      change_port "$PORT" || exit 1
      show_summary
      exit 0
    fi
  fi
  echo "已是最新版本 $VERSION，无需升级。如需改端口：sh install.sh --port <新端口>"
  # B42-M4: this verdict follows releases/latest; if a newer
  # release published without the latest mark (degraded
  # publish), it is invisible here -- say so.
  if [ "$VERSION_EXPLICIT" != "1" ]; then
    echo "注意：版本判断跟随 GitHub releases/latest；若刚发布的新版未挂 latest，此处仍会显示旧版为最新，可用 --version <新版> 指定安装。"
  fi
  exit 0
fi

# B-M9: refuse downgrade by default (DB migrations are one-way;
# an old binary on a new schema can corrupt or fail to start).
# M3: an installed system whose version file is missing/invalid
# (--no-service or macOS manual install never wrote one, or it
# was deleted/corrupted) used to skip this check entirely, so
# --version <old> silently downgraded over a migrated schema.
# Unknown installed version now refuses when a version was
# explicitly requested, or when binaries are actually present
# (auto-latest could still be older than the unknown install);
# a bare .env with no binaries (post-uninstall reinstall of the
# latest) is still allowed. --allow-downgrade acknowledges.
if [ "$INSTALLED" = "1" ] && [ "$ALLOW_DOWNGRADE" = "0" ]; then
  if [ -z "$INSTALLED_VERSION" ] || ! valid_version "$INSTALLED_VERSION"; then
    if [ "$VERSION_EXPLICIT" = "1" ] || [ -e "$PREFIX/bin/iptv-gateway" ]; then
      echo "错误：已装版本未知（$CONF_DIR/version 缺失或无效），无法判断 $VERSION 是否为降级，默认拒绝安装（数据库迁移不可逆）。"
      echo "手动验证过当前版本时先记录它：echo vX.Y.Z > $CONF_DIR/version 再重跑；确认要装 $VERSION 时加 --allow-downgrade（升级前会自动做 DB 快照）。"
      exit 1
    fi
  elif ver_lt "$VERSION" "$INSTALLED_VERSION"; then
    echo "错误：目标版本 $VERSION 低于已装版本 $INSTALLED_VERSION，默认拒绝降级（数据库迁移不可逆）。"
    echo "确认要降级时加 --allow-downgrade（升级前会自动做 DB 快照，见备份目录 db-snapshot）。"
    exit 1
  fi
fi

# B45-L20: an allowed downgrade does NOT auto-restore the DB
# snapshot (new-version data would be lost); a passing health
# check does not prove the old binary is schema-compatible.
# Say so explicitly before proceeding.
if [ "$INSTALLED" = "1" ] && [ "$ALLOW_DOWNGRADE" = "1" ] && [ -n "$INSTALLED_VERSION" ] && valid_version "$INSTALLED_VERSION" && ver_lt "$VERSION" "$INSTALLED_VERSION"; then
  echo "警告：这是降级（$INSTALLED_VERSION -> $VERSION）。升级前 DB 快照会留在备份目录 db-snapshot 里，但降级成功后不会自动恢复（保留新版期间写入的数据）；健康检查通过也不证明旧版与新 schema 完全兼容。若运行异常，请停服后手动把快照 iptv.db（及 -wal/-shm）拷回数据库路径。"
fi

# L5: install/upgrade is decided (downgrade check passed);
# now the internal-binding migration may rewrite .env/units.
migrate_internal_bindings || exit 1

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
  valid_admin_user "$ADMIN_USER" || { echo "管理员账号须为小写字母数字与 -_. 组成、3-64 位（与 API 引导校验一致，大写/@ 等会被拒绝建号）"; exit 1; }
  valid_admin_pass "$ADMIN_PASS" || { echo "管理员密码须为 8-1024 位、只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请重新运行换一个密码"; exit 1; }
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

# B45-L11: disk-space precheck (download + extract + backup +
# snapshot needs several package volumes; running out mid-copy
# relied on rollback). Unknown df output only warns.
_disk_need_kb=307200
for _disk_dir in "$PREFIX" "${TMPDIR:-/tmp}"; do
  _disk_probe="$_disk_dir"
  while [ ! -d "$_disk_probe" ] && [ "$_disk_probe" != "/" ]; do _disk_probe="$(dirname "$_disk_probe")"; done
  _avail_kb="$(df -Pk "$_disk_probe" 2>/dev/null | awk 'NR==2 {print $4}')"
  case "$_avail_kb" in
    ''|*[!0-9]*) echo "警告：无法确认 $_disk_probe 所在文件系统剩余空间，继续安装（建议至少预留 300MB）。" ;;
    *) if [ "$_avail_kb" -lt "$_disk_need_kb" ]; then
         echo "错误：$_disk_probe 所在文件系统剩余空间不足（$((_avail_kb / 1024))MB < 300MB），下载/解包/备份/快照可能中途失败，已中止（未做修改）。请清理磁盘后重跑。"
         exit 1
       fi ;;
  esac
done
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
elif command -v gh >/dev/null 2>&1 && run_with_timeout 30 gh auth status >/dev/null 2>&1; then
  if ! run_with_timeout 30 gh attestation --help >/dev/null 2>&1; then
    # M4: old gh without the attestation subcommand is a tooling
    # gap, not evidence of tampering.
    echo "警告：本机 gh 版本不支持 attestation 子命令，跳过构建溯源校验（SHA-256 已校验）。升级 gh 后可手动校验：gh attestation verify <包文件> --repo $REPO"
  else
    echo "校验构建溯源（gh attestation verify）…"
    _att_out="$(run_with_timeout 120 gh attestation verify "$TMP/$FILE" --repo "$REPO" 2>&1)" && _att_rc=0 || _att_rc=$?
    if [ "$_att_rc" = "0" ]; then
      echo "构建溯源校验通过。"
    else
      # M5: only gh's exact known cannot-check wordings warn
      # and continue (attestation_cannot_check); anything else
      # non-zero -- including mismatch errors that merely
      # contain not found/403/404/eof -- is a hard failure.
      # B-L4: a verify timeout (rc 124 from timeout/gtimeout,
      # empty output) is cannot-check, same as install.ps1 --
      # not evidence of tampering.
      if [ "$_att_rc" = "124" ] || attestation_cannot_check "$_att_out"; then
        echo "警告：无法完成构建溯源校验（该包可能没有构建溯源证明 attestation，或当前离线/gh 受限），仅凭 SHA-256 校验继续安装。gh 输出：$_att_out"
        echo "如需严格校验，请联网并升级 gh 后手动运行：gh attestation verify <包文件> --repo $REPO"
      else
        echo "错误：构建溯源校验不通过，包来源不可信，已中止（未做任何修改）。gh 输出：$_att_out"
        echo "确认包来自官方 Release 且要跳过此校验时，加 --skip-attestation 重跑。"
        exit 1
      fi
    fi
  fi
else
  echo "提示：未检测到已登录的 gh，跳过构建溯源校验。可手动校验：gh attestation verify <包文件> --repo $REPO"
fi

# B37-L19: validate archive members before extracting --
# absolute paths, .. components and link members could write
# outside $TMP if a package were ever malicious (SHA256SUMS is
# same-origin; attestation is optional when gh is absent).
_tar_list="$(tar -tzf "$TMP/$FILE" 2>/dev/null)" || { echo "错误：无法列出包内容 $FILE，包可能损坏。"; exit 1; }
_tar_bad=0
printf '%s\n' "$_tar_list" | while IFS= read -r _m; do
  case "$_m" in
    /*|../*|*/../*|*/..|..)
      echo "错误：包内成员路径不安全：$_m，已中止，未做任何修改。" >&2
      exit 1
      ;;
  esac
done || _tar_bad=1
[ "$_tar_bad" = "0" ] || exit 1
if tar -tvzf "$TMP/$FILE" 2>/dev/null | grep -q '^[lh]'; then
  echo "错误：包内含符号链/硬链接成员，已中止，未做任何修改。"
  exit 1
fi
# B42-L14: member-type whitelist -- only regular files and
# directories; device/fifo/socket members and setuid/setgid
# bits must not land in $TMP (root extraction would create
# device nodes / setuid files).
if tar -tvzf "$TMP/$FILE" 2>/dev/null | grep -qE '^[^d-]'; then
  echo "错误：包内含非常规成员（设备/fifo/socket 等），已中止，未做任何修改。"
  exit 1
fi
if tar -tvzf "$TMP/$FILE" 2>/dev/null | grep -qE '^-..[sS]|^-.....[sS]'; then
  echo "错误：包内含 setuid/setgid 文件，已中止，未做任何修改。"
  exit 1
fi
# Strip archived permissions/owner on extraction where tar
# supports it (binaries get chmod +x at install time anyway).
tar --no-same-permissions --no-same-owner -xzf "$TMP/$FILE" -C "$TMP" 2>/dev/null || tar -xzf "$TMP/$FILE" -C "$TMP"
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
# B37-L12: the backup dir is a BIN_DIR sibling under PREFIX;
# BIN_DIR writable but PREFIX not used to fail at backup mkdir
# mid-upgrade. Both must be writable for the no-sudo path.
if { [ -w "$BIN_DIR" ] || { [ ! -e "$BIN_DIR" ] && [ -w "$PREFIX" ]; }; } && [ -w "$PREFIX" ]; then
  NEED_SUDO=0
else
  NEED_SUDO=1
fi
if [ "$NEED_SUDO" = "1" ] && ! command -v sudo >/dev/null 2>&1; then
  echo "错误：$BIN_DIR 或 $PREFIX 当前用户不可写且无 sudo。请用 root 重跑，或用 --prefix 指定可写目录。"
  exit 1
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
# B-L8: backup + DB snapshot run whenever an install exists,
# even if BIN_DIR itself is missing (partially deleted install):
# binaries record as BACKUP_MISSING, .env/units/DB snapshot
# still happen. Previously the whole block was skipped.
if [ "$INSTALLED" = "1" ]; then
  # B42-L11: stamp comes from the version file; only a valid
  # version shape may enter a path, anything else (含 / 等)
  # falls back to a timestamp.
  _stamp="${INSTALLED_VERSION:-}"
  if ! valid_version "$_stamp"; then _stamp="$(date +%Y%m%d%H%M%S)"; fi
  # B37-M8: random suffix + mkdir without -p, retry on
  # collision, never reuse a leftover/pre-planted directory
  # (stale files would mix into this backup; a pre-planted
  # symlink would redirect env.bak/DB snapshot writes).
  BACKUP_DIR=""
  _bak_try=0
  while [ "$_bak_try" -lt 10 ]; do
    _candidate="$BIN_DIR.bak-$_stamp-$(date +%Y%m%d%H%M%S)-$$-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    if [ -e "$_candidate" ] || [ -L "$_candidate" ]; then
      _bak_try=$((_bak_try + 1)); continue
    fi
    if [ "$NEED_SUDO" = "1" ]; then
      if sudo mkdir "$_candidate" 2>/dev/null; then BACKUP_DIR="$_candidate"; break; fi
    else
      if (umask 077; mkdir "$_candidate") 2>/dev/null; then BACKUP_DIR="$_candidate"; break; fi
    fi
    _bak_try=$((_bak_try + 1))
  done
  [ -n "$BACKUP_DIR" ] && [ ! -L "$BACKUP_DIR" ] || rollback_upgrade "创建备份目录失败（$BIN_DIR.bak-* 无法新建，已中止，未覆盖任何文件）"
  BACKUP_MISSING=""
  echo "升级：备份旧二进制 $BIN_DIR -> $BACKUP_DIR（只备 5 个二进制 + site/）…"
  # v0.1.18（B1）：只备份 5 个二进制 + site/，不再 `cp -a` 整个
  # $BIN_DIR（宿主 /usr/local/bin 下的无关工具会被一并拷走，
  # 回滚时也有被删的风险）；不存在的文件跳过（上次残缺安装时）。
  if [ "$NEED_SUDO" = "1" ]; then
    # L4: backup holds env.bak secrets + DB snapshot; 700.
    sudo chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BIN_DIR/$_b" ]; then
        sudo cp -aL "$BIN_DIR/$_b" "$BACKUP_DIR/" || rollback_upgrade "备份 $_b 到 $BACKUP_DIR 失败"
      else
        BACKUP_MISSING="$BACKUP_MISSING $_b"
      fi
    done
    if [ -d "$BIN_DIR/site" ]; then
      sudo cp -a "$BIN_DIR/site" "$BACKUP_DIR/" || rollback_upgrade "备份 site/ 到 $BACKUP_DIR 失败"
    else
      BACKUP_MISSING="$BACKUP_MISSING site/"
    fi
  else
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
      if [ -e "$BIN_DIR/$_b" ]; then
        cp -aL "$BIN_DIR/$_b" "$BACKUP_DIR/" || rollback_upgrade "备份 $_b 到 $BACKUP_DIR 失败"
      else
        BACKUP_MISSING="$BACKUP_MISSING $_b"
      fi
    done
    if [ -d "$BIN_DIR/site" ]; then
      cp -a "$BIN_DIR/site" "$BACKUP_DIR/" || rollback_upgrade "备份 site/ 到 $BACKUP_DIR 失败"
    else
      BACKUP_MISSING="$BACKUP_MISSING site/"
    fi
  fi
  if [ -n "$BACKUP_MISSING" ]; then
    echo "警告：旧安装缺少以下文件，备份里没有旧版（回滚时这些文件将保留新版或缺失）：$BACKUP_MISSING"
  fi
  # N-B1：.env 与 systemd unit 一并备份（配置/unit 阶段失败或
  # 健康检查失败回滚时还原）；DB 快照见下（M9）。
  if [ -f "$CONF_DIR/.env" ]; then
    cp -aL "$CONF_DIR/.env" "$BACKUP_DIR/env.bak" 2>/dev/null || sudo cp -aL "$CONF_DIR/.env" "$BACKUP_DIR/env.bak" || rollback_upgrade "备份 .env 到 $BACKUP_DIR 失败"
    chmod 600 "$BACKUP_DIR/env.bak" 2>/dev/null || sudo chmod 600 "$BACKUP_DIR/env.bak" 2>/dev/null || true
  else
    BACKUP_MISSING="$BACKUP_MISSING .env"
  fi
  (umask 077; mkdir -p "$BACKUP_DIR/units") 2>/dev/null || sudo mkdir -p "$BACKUP_DIR/units" || rollback_upgrade "创建 unit 备份目录失败"
  chmod 700 "$BACKUP_DIR/units" 2>/dev/null || sudo chmod 700 "$BACKUP_DIR/units" 2>/dev/null || true
  for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
    if [ -f "/etc/systemd/system/$_u.service" ]; then
      cp -a "/etc/systemd/system/$_u.service" "$BACKUP_DIR/units/" 2>/dev/null || sudo cp -a "/etc/systemd/system/$_u.service" "$BACKUP_DIR/units/" || rollback_upgrade "备份 unit $_u.service 失败"
    fi
  done
  # B45-L12: record enable state too -- restoring unit files
  # alone left a previously-disabled service enabled (or the
  # reverse) after rollback.
  if command -v systemctl >/dev/null 2>&1; then
    : > "$BACKUP_DIR/units/enabled.txt" 2>/dev/null || sudo sh -c ": > '$BACKUP_DIR/units/enabled.txt'" 2>/dev/null || true
    for _u in muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; do
      _en="$(systemctl is-enabled "$_u" 2>/dev/null || echo disabled)"
      printf '%s %s\n' "$_u" "$_en" >> "$BACKUP_DIR/units/enabled.txt" 2>/dev/null || printf '%s %s\n' "$_u" "$_en" | sudo tee -a "$BACKUP_DIR/units/enabled.txt" >/dev/null 2>&1 || true
    done
  fi
  # M9: DB snapshot before any overwrite (services stopped
  # above on the systemd path); failure aborts the upgrade with
  # the old version restarted, never upgrades unsnapshotted.
  snapshot_db "$BACKUP_DIR/db-snapshot" || rollback_upgrade "升级前 DB 快照失败，放弃升级（未覆盖任何文件）"
  BACKUP_OK=1
  echo "备份完成：$BACKUP_DIR"
elif [ "$INSTALLED" = "0" ] && [ "${EXISTING_DB_ACTION:-}" = "keep" ] && [ -f "$DATA_DIR/iptv.db" ]; then
  # M9: first install over a kept old DB -- the new version may
  # migrate it before health fails; snapshot so the first-install
  # cleanup can put it back. Removed after verified success.
  snapshot_db "$DATA_DIR/.pre-install-db-snapshot-$(date +%Y%m%d%H%M%S)-$$-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')" "$DATA_DIR/iptv.db" || rollback_upgrade "安装前 DB 快照失败，放弃安装（未覆盖任何文件）"
fi
# 从此处起开始覆盖文件：失败时有备份还原旧版、首装清理本次
# 文件（武装已在停服务前完成，见 N2-B1）。
OVERWRITE_STARTED=1
if [ "$NEED_SUDO" = "1" ]; then
  echo "$BIN_DIR 不可写，改用 sudo 安装（或用 --prefix 指定可写目录）"
  sudo mkdir -p "$BIN_DIR"
  INSTALL_BIN="$BIN_DIR"
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    sudo rm -f "$INSTALL_BIN/.new-$_b" 2>/dev/null || true
    sudo install -m 755 "$PKG_DIR/$_b" "$INSTALL_BIN/.new-$_b" || rollback_upgrade "复制新二进制 $_b 到临时文件失败"
    sudo chmod +x "$INSTALL_BIN/.new-$_b" || rollback_upgrade "设置 $_b 可执行权限失败"
    sudo mv "$INSTALL_BIN/.new-$_b" "$INSTALL_BIN/$_b" || rollback_upgrade "原子替换 $_b 失败"
  done
  if [ -d "$PKG_DIR/site" ]; then
    # N-B7：残留 .new-site/.old-site 先删——否则 cp 生成
    # .new-site/site/pkg、mv 后 site/site/pkg，hydrate 全 404。
    sudo rm -rf "$INSTALL_BIN/.new-site" "$INSTALL_BIN/.old-site" || rollback_upgrade "清理 site 临时目录残留失败"
    sudo cp -R "$PKG_DIR/site" "$INSTALL_BIN/.new-site" || rollback_upgrade "复制新 site/ 到临时目录失败"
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
    rm -f "$BIN_DIR/.new-$_b" 2>/dev/null || true
    install -m 755 "$PKG_DIR/$_b" "$BIN_DIR/.new-$_b" || rollback_upgrade "复制新二进制 $_b 到临时文件失败"
    chmod +x "$BIN_DIR/.new-$_b" || rollback_upgrade "设置 $_b 可执行权限失败"
    mv "$BIN_DIR/.new-$_b" "$BIN_DIR/$_b" || rollback_upgrade "原子替换 $_b 失败"
  done
  # B4：前端 hydrate 产物（包内 site/pkg/*.js）。旧包没有 site/ 时跳过，
  # 门户/后台退回 SSR-only（语言切换等 WASM 交互不可用，见 v0.1.1 教训）。
  if [ -d "$PKG_DIR/site" ]; then
    # N-B7：残留 .new-site/.old-site 先删（同 sudo 分支）。
    rm -rf "$BIN_DIR/.new-site" "$BIN_DIR/.old-site" || rollback_upgrade "清理 site 临时目录残留失败"
    cp -R "$PKG_DIR/site" "$BIN_DIR/.new-site" || rollback_upgrade "复制新 site/ 到临时目录失败"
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
# B37-L19: assert the installed binaries match this host's
# format/architecture -- with --no-service or no systemd a
# wrong-arch package previously reported success.
if command -v file >/dev/null 2>&1; then
  for _b in iptv-api iptv-worker iptv-portal iptv-admin iptv-gateway; do
    _ft="$(file -b "$BIN_DIR/$_b" 2>/dev/null)"
    case "$OS_ID/$ARCH_ID" in
      linux/x86_64) _want="ELF.*x86-64" ;;
      linux/aarch64) _want="ELF.*aarch64" ;;
      linux/armv7) _want="ELF.*ARM" ;;
      macos/x86_64) _want="Mach-O.*x86_64" ;;
      macos/aarch64) _want="Mach-O.*arm64" ;;
      *) _want="" ;;
    esac
    if [ -n "$_want" ] && ! printf '%s' "$_ft" | grep -Eq "$_want"; then
      rollback_upgrade "二进制 $_b 架构不符（file: $_ft，期望 $OS_ID/$ARCH_ID），包可能下错架构"
    fi
  done
else
  echo "注意：无 file 命令，跳过二进制架构断言。"
fi

# 配置
mkdir -p "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo mkdir -p "$CONF_DIR" "$DATA_DIR"
# B-L5: config/data dirs hold secrets and the DB; keep them 700.
chmod 700 "$CONF_DIR" "$DATA_DIR" 2>/dev/null || sudo chmod 700 "$CONF_DIR" "$DATA_DIR" 2>/dev/null || true
if [ "$INSTALLED" = "0" ]; then
  PLAY_SECRET="$(rand_hex)"
  ADMIN_SECRET="$(rand_hex)"
  # B-L5/M5: build .env in a private mktemp (600 before secrets
  # are written) and move it in, via sudo when CONF_DIR is
  # root-owned -- writing $CONF_DIR/.env.tmp directly died on
  # permissions for a non-root first install into an existing
  # root-owned config dir.
  _env_tmp="$(mktemp)" || rollback_upgrade "无法创建临时文件写 .env"
  chmod 600 "$_env_tmp" 2>/dev/null || true
  cat > "$_env_tmp" <<EOF
# Muse-IPTV 配置（首次安装生成，请妥善保存）
DATABASE_URL="sqlite://$DATA_DIR/iptv.db"
PLAY_SECRET=$PLAY_SECRET
ADMIN_SECRET=$ADMIN_SECRET
PORTAL_BASE_URL=http://127.0.0.1:$PORT
BIND_ADDR=127.0.0.1:8080
GATEWAY_BIND_ADDR=0.0.0.0:$PORT
IPTV_PORTAL_ADDR=127.0.0.1:18081
IPTV_ADMIN_ADDR=127.0.0.1:18082
# B4：前端 hydrate 产物位置（portal/admin 由此找 site/pkg/*.js）。
LEPTOS_SITE_ROOT="$BIN_DIR/site"
IPTV_ADMIN_USER=$ADMIN_USER
IPTV_ADMIN_PASSWORD=$ADMIN_PASS
EOF
  if mv "$_env_tmp" "$CONF_DIR/.env" 2>/dev/null; then
    chmod 600 "$CONF_DIR/.env" 2>/dev/null || sudo chmod 600 "$CONF_DIR/.env" 2>/dev/null || true
  elif restore_file_atomic "$_env_tmp" "$CONF_DIR/.env" 600; then
    rm -f "$_env_tmp"
  else
    rm -f "$_env_tmp"
    rollback_upgrade "无法写入 $CONF_DIR/.env（权限不足，请用 sudo/root 重跑）"
  fi
else
  # 升级：保留原 .env，只做单端口布局迁移 + 本次改的端口。
  # M5: appends go through set_env_key too (sudo fallback);
  # a bare >> died on a root-owned .env for non-root reruns.
  # B42-M7: keep the existing bind host (127.0.0.1 reverse-
  # proxy setups must not be silently re-exposed on upgrade).
  _gw_host="$(gateway_bind_host)"
  set_env_key "$CONF_DIR/.env" "GATEWAY_BIND_ADDR" "$_gw_host:$PORT" || rollback_upgrade "写入 GATEWAY_BIND_ADDR 到 .env 失败"
  _bind_cur="$(env_val "$CONF_DIR/.env" BIND_ADDR)"
  case "$_bind_cur" in
    0.0.0.0:*)
      # B42-M8: loopback host, preserved custom port.
      set_env_key "$CONF_DIR/.env" "BIND_ADDR" "127.0.0.1:${_bind_cur#0.0.0.0:}" || rollback_upgrade "写入 BIND_ADDR 到 .env 失败" ;;
  esac
  # B-M10: default-form origin (127.0.0.1/localhost any port)
  # follows the gateway port; a custom domain is left alone.
  _pb="$(env_val "$CONF_DIR/.env" PORTAL_BASE_URL)"
  case "$_pb" in
    http://127.0.0.1:*|http://localhost:*|'')
      # B37-L21: fill a missing PORTAL_BASE_URL with the
      # default form so subscription origin tracks the port.
      set_env_key "$CONF_DIR/.env" "PORTAL_BASE_URL" "http://127.0.0.1:$PORT" || rollback_upgrade "写入 PORTAL_BASE_URL 到 .env 失败" ;;
  esac
  # B4：升级补前端产物位置（旧 .env 没有这一行时才写，不覆盖已有配置）。
  if [ -z "$(env_val "$CONF_DIR/.env" LEPTOS_SITE_ROOT)" ]; then
    set_env_key "$CONF_DIR/.env" "LEPTOS_SITE_ROOT" "\"$BIN_DIR/site\"" || rollback_upgrade "写入 LEPTOS_SITE_ROOT 到 .env 失败"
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
  echo "  set -a; . \"$CONF_DIR/.env\"; set +a"
  echo "  \"$BIN_DIR/iptv-worker\" & \"$BIN_DIR/iptv-api\" &"
  echo "  LEPTOS_SITE_ADDR=127.0.0.1:$PORTAL_PORT \"$BIN_DIR/iptv-portal\" & LEPTOS_SITE_ADDR=127.0.0.1:$ADMIN_PORT \"$BIN_DIR/iptv-admin\" &"
  echo "  IPTV_API_BASE=http://127.0.0.1:$API_PORT IPTV_PORTAL_BASE=http://127.0.0.1:$PORTAL_PORT IPTV_ADMIN_BASE=http://127.0.0.1:$ADMIN_PORT \"$BIN_DIR/iptv-gateway\""
  echo "  健康检查：curl http://127.0.0.1:$PORT/healthz（应返回 status ok 且 version 为 ${VERSION#v}）"
  # B-L3: no health check ran, so do not claim the version as
  # installed; the user writes it after manual verification.
  echo "  验证通过后记录版本：echo $VERSION > $CONF_DIR/version"
  if [ -n "${DB_SNAPSHOT_DIR:-}" ]; then
    echo "  安装/升级前 DB 快照在 $DB_SNAPSHOT_DIR/iptv.db，验证通过后可删除该目录。"
  fi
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
  # L8/M10: Restart=always (a clean exit 0 previously stayed
  # dead), StartLimitIntervalSec=0 (a crash loop previously hit
  # systemd's default start limit and stayed dead permanently),
  # basic hardening. No User=/DynamicUser: existing data dirs
  # are root-owned and switching user would break the DB.
  # ProtectSystem=full keeps /var and $HOME writable; skip it
  # only if the data dir lives under /usr or /etc.
  case "$DATA_DIR" in
    # B42-M9: TimeoutStopSec=75 makes the stop budget
    # explicit; installer exit confirmation waits 80s.
    /usr/*|/etc/*) UNIT_HARDENING="NoNewPrivileges=true
PrivateTmp=true
LimitNOFILE=65536
TimeoutStopSec=75" ;;
    *) UNIT_HARDENING="NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
LimitNOFILE=65536
TimeoutStopSec=75" ;;
  esac
  # M6: WorkingDirectory=$DATA_DIR in every unit, so a relative
  # DATABASE_URL resolves where snapshot_db looks (DATA_DIR),
  # not systemd's default /.
  # B44-L18: systemd expands % specifiers even inside quotes;
  # escape any % in spliced paths as %% (paths with % are also
  # rejected up front; this covers HOME-derived dirs).
  UNIT_BIN_DIR="$(printf '%s' "$BIN_DIR" | sed 's/%/%%/g')"
  UNIT_CONF_DIR="$(printf '%s' "$CONF_DIR" | sed 's/%/%%/g')"
  UNIT_DATA_DIR="$(printf '%s' "$DATA_DIR" | sed 's/%/%%/g')"
  UNIT="/etc/systemd/system/muse-iptv.service"
  cat > "$UNIT_TMP/muse-iptv.service" <<EOF
[Unit]
Description=Muse-IPTV API
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile="$UNIT_CONF_DIR/.env"
WorkingDirectory="$UNIT_DATA_DIR"
ExecStartPre=/bin/sh -c 'mkdir -p "$UNIT_DATA_DIR"'
ExecStart="$UNIT_BIN_DIR/iptv-api"
Restart=always
RestartSec=5
$UNIT_HARDENING
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-worker.service" <<EOF
[Unit]
Description=Muse-IPTV Worker
After=network-online.target muse-iptv.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile="$UNIT_CONF_DIR/.env"
WorkingDirectory="$UNIT_DATA_DIR"
ExecStart="$UNIT_BIN_DIR/iptv-worker"
Restart=always
RestartSec=5
$UNIT_HARDENING
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-portal.service" <<EOF
[Unit]
Description=Muse-IPTV Portal
After=network-online.target muse-iptv.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile="$UNIT_CONF_DIR/.env"
WorkingDirectory="$UNIT_DATA_DIR"
Environment=LEPTOS_SITE_ADDR=127.0.0.1:$PORTAL_PORT
ExecStart="$UNIT_BIN_DIR/iptv-portal"
Restart=always
RestartSec=5
$UNIT_HARDENING
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-admin.service" <<EOF
[Unit]
Description=Muse-IPTV Admin
After=network-online.target muse-iptv.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile="$UNIT_CONF_DIR/.env"
WorkingDirectory="$UNIT_DATA_DIR"
Environment=LEPTOS_SITE_ADDR=127.0.0.1:$ADMIN_PORT
ExecStart="$UNIT_BIN_DIR/iptv-admin"
Restart=always
RestartSec=5
$UNIT_HARDENING
[Install]
WantedBy=multi-user.target
EOF
  cat > "$UNIT_TMP/muse-iptv-gateway.service" <<EOF
[Unit]
Description=Muse-IPTV Gateway (single port)
After=network-online.target muse-iptv.service muse-iptv-portal.service muse-iptv-admin.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile="$UNIT_CONF_DIR/.env"
WorkingDirectory="$UNIT_DATA_DIR"
Environment=IPTV_API_BASE=http://127.0.0.1:$API_PORT
Environment=IPTV_PORTAL_BASE=http://127.0.0.1:$PORTAL_PORT
Environment=IPTV_ADMIN_BASE=http://127.0.0.1:$ADMIN_PORT
ExecStart="$UNIT_BIN_DIR/iptv-gateway"
Restart=always
RestartSec=5
$UNIT_HARDENING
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
    # L8: enable only; restart_services below is the single
    # start (enable --now + restart started everything twice and
    # could interrupt the first-boot migration).
    systemctl enable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || ENABLE_FAILED=1
  else
    sudo cp "$UNIT_TMP/muse-iptv.service" "$UNIT"
    sudo cp "$UNIT_TMP/muse-iptv-worker.service" /etc/systemd/system/muse-iptv-worker.service
    sudo cp "$UNIT_TMP/muse-iptv-portal.service" /etc/systemd/system/muse-iptv-portal.service
    sudo cp "$UNIT_TMP/muse-iptv-admin.service" /etc/systemd/system/muse-iptv-admin.service
    sudo cp "$UNIT_TMP/muse-iptv-gateway.service" /etc/systemd/system/muse-iptv-gateway.service
    sudo systemctl daemon-reload
    sudo systemctl enable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway || ENABLE_FAILED=1
  fi
  rm -rf "$UNIT_TMP"
  UNIT_TMP=""
  # L6: enable failure used to warn and still report success;
  # the services then never autostart after reboot. Retry once,
  # then treat as install failure (rollback) instead.
  if [ "${ENABLE_FAILED:-0}" = "1" ]; then
    echo "警告：systemctl enable 失败，重试一次…"
    if systemctl enable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway 2>/dev/null || sudo systemctl enable muse-iptv muse-iptv-worker muse-iptv-portal muse-iptv-admin muse-iptv-gateway; then
      ENABLE_FAILED=0
    else
      rollback_upgrade "systemctl enable 五个服务失败（重启后不会自启），已回滚；请检查 systemctl status 后重跑脚本"
    fi
  fi
  SERVICES_STARTED=1
  if ! restart_services "$VERSION"; then
    rollback_upgrade "健康检查未通过，未写入版本号 $VERSION，请查看服务日志后重跑脚本"
  fi
  # L6: health already passed; a version-file write failure
  # must not roll back the verified new version + DB snapshot.
  ROLLBACK_ARMED=0
  write_version_file "$VERSION" || echo "警告：版本号写入 $CONF_DIR/version 失败，服务已健康运行 $VERSION；请手动记录：echo $VERSION > $CONF_DIR/version（否则下次重跑会按版本未知拒绝）"
  if [ "$INSTALLED" = "0" ] && [ -n "${DB_SNAPSHOT_DIR:-}" ]; then
    rm -rf "$DB_SNAPSHOT_DIR" 2>/dev/null || sudo rm -rf "$DB_SNAPSHOT_DIR" 2>/dev/null || echo "注意：安装前 DB 快照保留在 $DB_SNAPSHOT_DIR，确认无误后可删除。"
    DB_SNAPSHOT_DIR=""
  fi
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
