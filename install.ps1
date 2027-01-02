# Muse-IPTV 一键安装脚本（Windows）
# 作者: Passwd Word
# 用法（管理员 PowerShell）：
#   irm https://raw.githubusercontent.com/judy-gotv/Muse-IPTV/main/install.ps1 | iex
#   # 或：powershell -ExecutionPolicy Bypass -File install.ps1 -Version vX.Y.Z
# 参数：
#   -Version vX.Y.Z      指定版本（默认查最新 Release）
#   -InstallDir DIR      安装目录（默认 %ProgramFiles%\Muse-IPTV；
#                        检测到旧版 %LOCALAPPDATA% 安装时沿用旧目录）
#   -Port N              对外端口（首次安装时用；已安装时=只改端口并自动重启，不下载）
#   -AdminUser NAME      管理员账号（只在首次安装时生效，默认 admin）
#   -AdminPassword PASS  管理员密码（只在首次安装时生效；不给则交互式问，留空随机生成）
#   -Reinstall           已是最新版也强制重新下载安装
#   -NoService           不装计划任务，只装二进制并打印手动启动命令
#                        （未做健康检查前不写版本号，手动验证后按提示写）
#   -AllowDowngrade      允许降级到旧版本（默认拒绝，DB 迁移不可逆；
#                        已装版本未知时也须加此参数确认）
#   -ExistingDb MODE     首装发现旧数据库时：backup=改名备份全新装 /
#                        keep=保留旧库（默认 keep，非交互不静默改名）
#   -SkipAttestation     跳过 gh 构建溯源校验（默认 gh 已登录时校验）
#   -SkipDbSnapshot      跳过升级前 DB 快照（默认 SQLite 解析不到文件即中止）
#   -Uninstall           卸载二进制/site/计划任务（保留 .env 与数据）
#   -Purge               必须与 -Uninstall 同用：连 .env 与数据一并删除
#                        （单独使用直接报错，不会误当安装/升级跑）
#   -Yes                 跳过 -Uninstall -Purge 的交互确认（自动化用）
#   -LockWaitSec N       另一个 install.ps1 在跑时等待秒数（默认 0 立即退出）
#
# 行为：
#   全新安装：交互式问端口 / 账号 / 密码（明文显示，核对后确认），再下载安装。
#   重跑脚本：已是最新版则直接提示（交互式可改端口）；有新版则在线升级
#     （换二进制、保留 .env 与数据、重启计划任务）。
#   改端口：install.ps1 -Port <新端口>，只改 .env 并自动重启任务生效。
# 对外只暴露网关一个端口（默认 :8081）：门户 /、后台 /admin、API /api/* 与
# /healthz 全走它；API :8080 与门户/后台 :18081/:18082 只绑本机。
param(
  [string]$Version = "",
  [string]$InstallDir = "",
  [string]$Port = "",
  [string]$AdminUser = "",
  [string]$AdminPassword = "",
  [switch]$Reinstall,
  [switch]$NoService,
  [switch]$AllowDowngrade,
  [ValidateSet("", "backup", "keep")][string]$ExistingDb = "",
  [switch]$SkipAttestation,
  [switch]$SkipDbSnapshot,
  [switch]$Uninstall,
  [switch]$Purge,
  [switch]$Yes,
  [int]$LockWaitSec = 0
)
$ErrorActionPreference = "Stop"
# B-L7: PS 5.1 defaults may negotiate TLS 1.0; GitHub requires 1.2+.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$script:DbKeep = $false
$script:PathAdded = $false
$script:FirewallRuleCreated = $false
$script:DbBackupPath = ""
$script:VersionExplicit = [bool]$Version
# L1: -Purge alone used to be silently ignored and the script
# went on to install/upgrade production; refuse instead.
if ($Purge -and -not $Uninstall) {
  throw "错误：-Purge 必须与 -Uninstall 同用（单独使用不会删除任何东西，已中止，未做修改）。"
}
# M8: scheduled tasks run as SYSTEM, so the default install dir
# must not be writable by a standard-token user (the old
# %LOCALAPPDATA% default let the user swap the exe/.env and get
# SYSTEM execution at next boot, bypassing UAC). New installs go
# to %ProgramFiles%; an existing legacy install keeps its dir
# (data continuity) and gets its ACL tightened instead
# (Protect-InstallDirAcl, applied whenever tasks are registered).
if (-not $InstallDir) {
  $pf = $env:ProgramW6432
  if (-not $pf) { $pf = $env:ProgramFiles }
  $programFilesDir = Join-Path $pf "Muse-IPTV"
  $legacyDir = Join-Path $env:LOCALAPPDATA "Muse-IPTV"
  if ((Test-Path (Join-Path $programFilesDir ".env")) -and (Test-Path (Join-Path $legacyDir ".env"))) {
    Write-Host "警告：%ProgramFiles% 与旧目录 $legacyDir 都有安装配置，本次使用 %ProgramFiles% 下的；旧目录未动，如需清理请手动确认后删除。"
    $InstallDir = $programFilesDir
  } elseif (Test-Path (Join-Path $programFilesDir ".env")) {
    $InstallDir = $programFilesDir
  } elseif ((Test-Path (Join-Path $legacyDir ".env")) -or
            ((Test-Path (Join-Path $legacyDir "iptv-gateway.exe")) -and
             -not (Test-Path (Join-Path $programFilesDir "iptv-gateway.exe")))) {
    $InstallDir = $legacyDir
    Write-Host "注意：检测到旧版安装目录 $legacyDir，沿用该目录（计划任务注册前会收紧其 ACL，普通用户将不能再改写其中的 exe/.env）。"
  } else {
    $InstallDir = $programFilesDir
  }
}

# B44-M13: refuse a dangerous -InstallDir before anything writes
# there or rewrites its ACL. Protect-InstallDirAcl on C:\ or
# C:\Windows would re-own a system directory; a relative path
# would land wherever the caller's cwd happens to be.
# B45-M9: also refuse UNC paths (SYSTEM tasks executing from a
# network share), shallow depth-1 dirs (C:\foo, C:\Users), and
# junction/symlink paths whose resolved target is protected --
# GetFullPath alone does not resolve reparse points, so the old
# guard judged the link path, not the target. An existing
# install (strong markers) at a shallow path keeps working.
function Resolve-ReparsePath($Path) {
  $current = $Path
  for ($hop = 0; $hop -lt 8; $hop++) {
    $root = [System.IO.Path]::GetPathRoot($current)
    $parts = @($current.Substring($root.Length).Trim('\') -split '\\' | Where-Object { $_ })
    $walk = $root.TrimEnd('\')
    $changed = $false
    for ($i = 0; $i -lt $parts.Count; $i++) {
      $walk = "$walk\$($parts[$i])"
      $item = Get-Item $walk -Force -ErrorAction SilentlyContinue
      if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        $target = @($item.Target)[0]
        if (-not $target) { return $current }
        if (-not [System.IO.Path]::IsPathRooted($target)) {
          $target = [System.IO.Path]::GetFullPath((Join-Path (Split-Path $walk -Parent) $target))
        }
        $rest = @($parts[($i + 1)..($parts.Count - 1)]) | Where-Object { $_ }
        $current = $target.TrimEnd('\')
        if ($rest.Count -gt 0) { $current = $current + '\' + ($rest -join '\') }
        $changed = $true
        break
      }
    }
    if (-not $changed) { return $current }
  }
  return $current
}
function Test-StrongInstallMarkers($Dir) {
  # B45-M9: at least two of .env / version.txt / gateway exe,
  # plus content that looks like Muse-IPTV (a stray .env in a
  # project directory no longer qualifies).
  $score = 0
  if (Test-Path (Join-Path $Dir ".env")) { $score++ }
  if (Test-Path (Join-Path $Dir "version.txt")) { $score++ }
  if (Test-Path (Join-Path $Dir "iptv-gateway.exe")) { $score++ }
  if ($score -lt 2) { return $false }
  $verFile = Join-Path $Dir "version.txt"
  if (Test-Path $verFile) {
    $v = (Get-Content $verFile -TotalCount 1 -Encoding UTF8 -ErrorAction SilentlyContinue)
    if ($v -and $v.Trim() -match '^v\d+\.\d+\.\d+') { return $true }
  }
  $envFile = Join-Path $Dir ".env"
  if (Test-Path $envFile) {
    $raw = Get-Content $envFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($raw -and $raw -match '(?m)^\s*(IPTV_ADMIN_USER|GATEWAY_BIND_ADDR|DATABASE_URL)\s*=') { return $true }
  }
  return $false
}
if (-not $Uninstall) {
  if ($InstallDir -match '%') {
    throw "InstallDir must not contain % (unexpanded environment variable?): $InstallDir"
  }
  if ($InstallDir -match '^\\\\') {
    throw "InstallDir must not be a UNC/network path (scheduled tasks run as SYSTEM from local disk only): $InstallDir"
  }
  if (-not [System.IO.Path]::IsPathRooted($InstallDir) -or $InstallDir -match '^[A-Za-z]:[^\\]') {
    throw "InstallDir must be an absolute path (for example C:\\Program Files\\Muse-IPTV): $InstallDir"
  }
  $fullInstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
  # Judge the resolved target, not a junction pointing at it.
  $resolvedInstallDir = Resolve-ReparsePath $fullInstallDir
  if ($resolvedInstallDir -match '^\\\\') {
    throw "InstallDir resolves through a junction to a UNC/network path, refusing: $InstallDir -> $resolvedInstallDir"
  }
  foreach ($candidate in @($fullInstallDir, $resolvedInstallDir)) {
    $installRoot = [System.IO.Path]::GetPathRoot($candidate).TrimEnd('\')
    $belowRoot = @($candidate.Substring($installRoot.Length).Trim('\') -split '\\' | Where-Object { $_ })
    if ($belowRoot.Count -lt 1) {
      throw "InstallDir must not be a drive root: $InstallDir"
    }
    if ($belowRoot.Count -lt 2 -and -not (Test-StrongInstallMarkers $candidate)) {
      throw "InstallDir is too shallow (depth 1 under the drive root, e.g. C:\\foo or C:\\Users); use a dedicated subdirectory such as C:\\Program Files\\Muse-IPTV: $InstallDir"
    }
    $protectedExact = @(
      $installRoot, $env:USERPROFILE, $env:ProgramFiles,
      ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, $env:APPDATA,
      $env:SystemRoot, $env:ProgramData, $env:PUBLIC,
      (Join-Path $installRoot "Users")
    ) | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\') }
    if ($protectedExact -contains $candidate) {
      throw "InstallDir is a system/profile directory, refusing to install into it: $InstallDir"
    }
    if ($env:SystemRoot) {
      $sysRootFull = [System.IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
      if ($candidate.StartsWith($sysRootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "InstallDir is inside the Windows directory, refusing: $InstallDir"
      }
    }
  }
  if ($resolvedInstallDir -ine $fullInstallDir) {
    Write-Host "注意：InstallDir 经 junction/符号链解析为 $resolvedInstallDir，按解析后路径判定与安装。"
    $fullInstallDir = $resolvedInstallDir
  }
  $InstallDir = $fullInstallDir
}

# 计划任务以 SYSTEM 身份开机自启，注册需要管理员权限；用法本就要求管理员 PowerShell。
$__isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $__isAdmin) { throw "请用管理员身份运行 PowerShell 再执行本脚本（右键 PowerShell → 以管理员身份运行）。" }
# B-M9: serialize concurrent installs with a named mutex (released
# by the OS if this process dies, so no stale-lock cleanup needed).
# B45-L17: mutex name carries an InstallDir hash (a fixed name
# could be pre-created by a local user to block every install;
# different install dirs no longer block each other), and
# -LockWaitSec waits instead of failing immediately.
$mutexKey = ([System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')).ToLowerInvariant()
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $mutexHash = (-join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($mutexKey)) | ForEach-Object { "{0:x2}" -f $_ })).Substring(0, 16) }
finally { $sha.Dispose() }
$script:InstallMutex = New-Object System.Threading.Mutex($false, "Global\MuseIPTVInstall-$mutexHash")
try {
  $waitMs = [Math]::Max(0, $LockWaitSec) * 1000
  if (-not $script:InstallMutex.WaitOne($waitMs)) { throw "另一个 install.ps1 正在运行（同一安装目录 $InstallDir），请等它完成后再重试，或加 -LockWaitSec <秒> 自动等待。" }
} catch [System.Threading.AbandonedMutexException] {
  # Previous holder died; mutex ownership transferred to us.
}
# L11: release the mutex on every exit path. Under irm|iex the
# PowerShell process stays alive after the script, so an
# unreleased mutex blocks the next run in another runspace/tab
# with a bogus "already running". The trap covers throw paths;
# explicit exits call Release-InstallMutex first.
$script:MutexHeld = $true
function Release-InstallMutex {
  if ($script:MutexHeld -and $script:InstallMutex) {
    try { $script:InstallMutex.ReleaseMutex() } catch { }
    try { $script:InstallMutex.Dispose() } catch { }
    $script:MutexHeld = $false
  }
}
# B-L6: everything below runs in try/finally so every throw
# path releases the mutex (several throws previously skipped
# Release-InstallMutex; under irm|iex the host stays alive and
# the next run saw a bogus "already running"). Explicit
# releases before exit stay (exit does not run finally);
# Release-InstallMutex is idempotent via $script:MutexHeld.
try {
$Repo = "judy-gotv/Muse-IPTV"
$TaskNames = @("Muse-IPTV API", "Muse-IPTV Worker", "Muse-IPTV Portal", "Muse-IPTV Admin", "Muse-IPTV Gateway")

function Write-Utf8NoBom($File, $Lines) {
  # B-L7: PS 5.1 Out-File -Encoding utf8 writes a BOM, which can
  # corrupt the first .env key for the Rust dotenv parser and
  # mangle non-ASCII on ANSI reads; always write UTF-8 no BOM.
  # L8: write a temp file in the same directory and move it over
  # the target, so a power loss / kill mid-write cannot leave a
  # truncated .env with every secret gone (install.sh mktemp+mv).
  $enc = New-Object System.Text.UTF8Encoding($false)
  $dir = Split-Path -Parent $File
  if (-not $dir) { $dir = "." }
  $tmp = Join-Path $dir (".tmp-" + [guid]::NewGuid().ToString("N"))
  try {
    # B37-M1: create the temp file EMPTY and restrict its ACL
    # BEFORE any secret is written. The old order wrote the
    # full .env into a Users-RX-inheriting temp file and only
    # copied the target ACL afterwards (and on first install,
    # with no target yet, never did): a local user could read
    # every secret in that window, or persistently after a
    # kill/power loss before Protect-InstallDirAcl ran.
    New-Item -ItemType File -Path $tmp | Out-Null
    # B44-M12: always restrict the temp file; copying the target
    # ACL propagated a previously loosened .env ACL onto the
    # secret-bearing temp file. The moved-in file keeps the
    # restricted ACL; Protect-InstallDirAcl re-applies the
    # intended per-file ACL afterwards.
    Set-RestrictedAcl $tmp $false
    [System.IO.File]::WriteAllLines($tmp, [string[]]$Lines, $enc)
    Move-Item $tmp $File -Force
  } catch {
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    throw
  }
}
function Read-TextLines($File) {
  # L8: decode by content, not assumption: UTF-8 BOM, strict
  # UTF-8, then the system ANSI codepage (a legacy .env with
  # ANSI Chinese comments used to be mangled by -Encoding UTF8).
  $bytes = [System.IO.File]::ReadAllBytes($File)
  if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
    $text = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
  } else {
    try {
      $strict = New-Object System.Text.UTF8Encoding($false, $true)
      $text = $strict.GetString($bytes)
    } catch {
      $text = [System.Text.Encoding]::Default.GetString($bytes)
    }
  }
  $lines = @($text -split "\r?\n")
  if ($lines.Count -gt 1 -and $lines[-1] -eq "") {
    $lines = @($lines[0..($lines.Count - 2)])
  } elseif ($lines.Count -eq 1 -and $lines[0] -eq "") {
    $lines = @()
  }
  return $lines
}
# B-M2: .env parsing matches how the value will really be read
# (dotenvy / shell source): leading whitespace, optional
# "export " prefix, spaces around "=", paired quotes, trailing
# comment on unquoted values. A quoted or export-prefixed
# DATABASE_URL used to be misread as non-SQLite and the
# pre-upgrade DB snapshot was silently skipped. Duplicate keys:
# last line wins; Snapshot-Db hard-fails on duplicate
# DATABASE_URL instead of guessing which file to snapshot.
function ConvertFrom-EnvLine($Line, $Key) {
  $s = $Line -replace '^\s+', ''
  # B37-L15: export prefix and key match are case-sensitive,
  # aligned with install.sh/dotenvy (database_url= must not be
  # read as DATABASE_URL here while the service ignores it).
  $s = $s -creplace '^export\s+', ''
  $eq = $s.IndexOf('=')
  if ($eq -lt 0) { return $null }
  $k = $s.Substring(0, $eq).Trim()
  if ($k -cne $Key) { return $null }
  $v = $s.Substring($eq + 1) -replace '^\s+', ''
  # B37-M2: quoted value may carry a trailing comment; the old
  # regex kept the quotes and the DB snapshot was silently
  # skipped as "not SQLite".
  # B42-L8: first closing quote wins (greedy form merged
  # trailing comment text into the value).
  if ($v -match '^"([^"]*)"\s*(#.*)?$') { return $Matches[1] }
  if ($v -match "^'([^']*)'\s*(#.*)?$") { return $Matches[1] }
  $v = $v -replace '\s+#.*$', ''
  return $v.TrimEnd()
}
function Get-EnvValue($File, $Key) {
  if (-not (Test-Path $File)) { return "" }
  $val = ""
  foreach ($line in @(Read-TextLines $File)) {
    $parsed = ConvertFrom-EnvLine $line $Key
    if ($null -ne $parsed) { $val = $parsed }
  }
  return $val
}
function Get-EnvKeyVariants($File, $Key) {
  # B42-L8: case-insensitive count, aligned with install.sh
  # env_key_variants; lowercase variants are ignored by the
  # service but a human editing .env expects them to work.
  if (-not (Test-Path $File)) { return 0 }
  $n = 0
  foreach ($line in @(Read-TextLines $File)) {
    $s = $line -replace '^\s+', ''
    $s = $s -creplace '^export\s+', ''
    $eq = $s.IndexOf('=')
    if ($eq -lt 0) { continue }
    $k = $s.Substring(0, $eq).Trim()
    if ($k -ieq $Key) { $n++ }
  }
  return $n
}
function Get-EnvKeyCount($File, $Key) {
  if (-not (Test-Path $File)) { return 0 }
  $n = 0
  foreach ($line in @(Read-TextLines $File)) {
    if ($null -ne (ConvertFrom-EnvLine $line $Key)) { $n++ }
  }
  return $n
}
function Set-EnvValue($File, $Key, $Value) {
  $lines = @()
  if (Test-Path $File) {
    # Drop every variant line so duplicates never accumulate.
    $lines = @(Read-TextLines $File | Where-Object { $_ -cnotmatch "^\s*(export\s+)?$Key\s*=" })
  }
  $lines += "$Key=$Value"
  Write-Utf8NoBom $File $lines
}
function Test-ValidVersion($V) {
  # L6: strict vX.Y.Z with optional prerelease suffix (aligned
  # with install.sh valid_version).
  return ($V -match '^v\d+\.\d+\.\d+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$')
}
function Test-ValidCredential($V) {
  # L4: .env is parsed by dotenvy and may be sourced by sh in
  # manual-start flows; space/#/$/quotes/shell metacharacters
  # parse differently or execute, so only a conservative
  # charset is accepted (aligned with install.sh).
  return ($V -match '^[A-Za-z0-9._@%+=:,/-]+$')
}
function Test-ValidAdminUser($V) {
  # B45-M7: align with the API bootstrap validation (lowercase
  # [a-z0-9._-] 3-64); Admin/@-forms were accepted here and
  # then refused at first boot, leaving no login.
  return ($V -cmatch '^[a-z0-9._-]{3,64}$')
}
function Test-ValidAdminPassword($V) {
  # B45-M7: API requires 8-1024 chars on top of the charset.
  return ((Test-ValidCredential $V) -and $V.Length -ge 8 -and $V.Length -le 1024)
}
function Split-Version($V) {
  $s = $V -replace '^v', ''
  $pre = ""
  if ($s.Contains('-')) {
    $idx = $s.IndexOf('-')
    $pre = $s.Substring($idx + 1)
    $s = $s.Substring(0, $idx)
  }
  $nums = @($s -split '\.')
  # B42-L13: keep segments as normalized digit strings; an
  # over-long segment used to throw on [int] cast instead of
  # comparing (downgrade check crashed).
  $norm = @($nums | ForEach-Object {
    $t = $_ -replace '^0+(?=\d)', ''
    if (-not $t) { $t = "0" }
    $t
  })
  return @{ Nums = $norm; Pre = $pre }
}
function Test-VersionLess($A, $B) {
  # L6: prerelease of the same triple sorts below the release.
  $a = Split-Version $A
  $b = Split-Version $B
  for ($i = 0; $i -lt 3; $i++) {
    $x = [string]$a.Nums[$i]; $y = [string]$b.Nums[$i]
    if ($x.Length -ne $y.Length) { return ($x.Length -lt $y.Length) }
    if ($x -ne $y) { return ($x -lt $y) }
  }
  if ($a.Pre -and -not $b.Pre) { return $true }
  if (-not $a.Pre -and $b.Pre) { return $false }
  if ($a.Pre -and $b.Pre) {
    # B44-L19: alpha/numeric run compare so rc10 > rc2.
    $ta = @([regex]::Matches($a.Pre, '\d+|[^\d.-]+|[.-]') | ForEach-Object { $_.Value })
    $tb = @([regex]::Matches($b.Pre, '\d+|[^\d.-]+|[.-]') | ForEach-Object { $_.Value })
    $n = [Math]::Min($ta.Count, $tb.Count)
    for ($i = 0; $i -lt $n; $i++) {
      $x = [string]$ta[$i]; $y = [string]$tb[$i]
      if ($x -eq $y) { continue }
      $xNum = $x -match '^\d+$'; $yNum = $y -match '^\d+$'
      if ($xNum -and $yNum) {
        $xn = $x.TrimStart('0'); if (-not $xn) { $xn = "0" }
        $yn = $y.TrimStart('0'); if (-not $yn) { $yn = "0" }
        if ($xn.Length -ne $yn.Length) { return ($xn.Length -lt $yn.Length) }
        return ($xn -lt $yn)
      }
      if ($xNum) { return $true }
      if ($yNum) { return $false }
      return ([string]::Compare($x, $y, $false) -lt 0)
    }
    return ($ta.Count -lt $tb.Count)
  }
  return $false
}
function Get-RandomHex($Bytes) {
  # M7: Get-Random is a PRNG explicitly not suited to passwords
  # or keys; use the OS CSPRNG (same entropy as install.sh
  # /dev/urandom).
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $buf = New-Object byte[] $Bytes
    $rng.GetBytes($buf)
  } finally {
    $rng.Dispose()
  }
  return (-join ($buf | ForEach-Object { "{0:x2}" -f $_ }))
}
function Read-YesNoDefaultNo($Prompt) {
  # Destructive choices default to No, also when non-interactive.
  try {
    $v = Read-Host "$Prompt [y/N]"
    return ($v -match '^(y|Y|yes|YES)$')
  } catch {
    return $false
  }
}
function Test-InstallProcessesRunning {
  # B42-M10: match THIS install's executables by path, not
  # any same-name process on the host (another install or a
  # container's process used to block stop confirmation
  # forever). A process whose path cannot be read counts as
  # running, conservatively.
  $names = @("iptv-api", "iptv-worker", "iptv-portal", "iptv-admin", "iptv-gateway")
  foreach ($name in $names) {
    foreach ($proc in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
      $path = $null
      try { $path = $proc.Path } catch { $path = $null }
      if (-not $path) { return $true }
      $expected = Join-Path $InstallDir "$name.exe"
      if ($path -ieq $expected) { return $true }
    }
  }
  return $false
}
function Test-AnyMuseProcessesRunning {
  # B45-M10: snapshot trio copies must refuse when a same-name
  # process from ANOTHER install path may share the DB;
  # Test-InstallProcessesRunning only matches this InstallDir.
  foreach ($name in @("iptv-api", "iptv-worker", "iptv-portal", "iptv-admin", "iptv-gateway")) {
    if (Get-Process -Name $name -ErrorAction SilentlyContinue) { return $true }
  }
  return $false
}
function Wait-ProcessesExit($TimeoutSec = 75) {
  # B-M11: poll until the five binaries really exited (a fixed
  # sleep let the old process pass the health check / lock files).
  for ($i = 0; $i -lt $TimeoutSec; $i++) {
    if (-not (Test-InstallProcessesRunning)) { return $true }
    Start-Sleep -Seconds 1
  }
  return $false
}
function Stop-TasksAndWait {
  foreach ($t in $TaskNames) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
  }
  # B44-M16: gateway drain defaults to 60s; the stop budget
  # must exceed it or in-flight requests are force-killed.
  if (-not (Wait-ProcessesExit 75)) {
    throw "Muse-IPTV processes still running 75s after stopping tasks; aborted (nothing overwritten). Check Task Manager and rerun."
  }
}
function Invoke-DownloadRetry($Uri, $OutFile) {
  # B-L16: bounded download with retry.
  for ($i = 1; $i -le 3; $i++) {
    try {
      Invoke-WebRequest -Uri $Uri -OutFile $OutFile -TimeoutSec 600 -UseBasicParsing
      return
    } catch {
      if ($i -eq 3) { throw }
      Start-Sleep -Seconds 2
    }
  }
}
function Invoke-GhWithTimeout($Arguments, $TimeoutSec, $OutLog = "") {
  # L16: gh auth/attestation had no timeout; a hung network
  # hung the installer forever. Returns the exit code, or -1
  # on timeout (output, if any, is in $OutLog).
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = "gh"
  $psi.Arguments = $Arguments
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $proc = [System.Diagnostics.Process]::Start($psi)
  $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
  $stderrTask = $proc.StandardError.ReadToEndAsync()
  if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
    try { $proc.Kill() } catch { }
    if ($OutLog) {
      Write-Utf8NoBom $OutLog @("gh timed out after $TimeoutSec seconds: gh $Arguments")
    }
    return -1
  }
  if ($OutLog) {
    $combined = $stdoutTask.Result + $stderrTask.Result
    Write-Utf8NoBom $OutLog @($combined -split "\r?\n")
  }
  return $proc.ExitCode
}
function Test-AttestationCannotCheck($Output) {
  # M5: only gh's exact known cannot-check wordings warn and
  # continue; bare not found/403/404/eof also appear in real
  # mismatch errors. Verification-failure wording wins.
  if ($Output -match '(?i)verification failed|failed to verify|does not match|mismatch|not trusted|invalid signature|certificate|policy|subject not found|no matching attestation') {
    return $false
  }
  return ($Output -match '(?i)no attestations found|no attestation found|unknown command|unknown flag|connection refused|connection reset|i/o timeout|tls handshake timeout|no such host|server misbehaving|temporary failure in name resolution|unexpected eof|api rate limit exceeded|rate limit exceeded|network is unreachable|dial tcp|gh timed out')
}
function Update-FirewallRule($Port) {
  # B-L7: gateway port needs an inbound rule or LAN clients cannot
  # reach it; replace any previous Muse-IPTV rule for old ports.
  # B44-L22: a loopback-bound gateway (reverse-proxy hardening)
  # must not keep an inbound allow rule; remove and skip.
  try {
    Get-NetFirewallRule -DisplayName "Muse-IPTV Gateway*" -ErrorAction SilentlyContinue |
      Remove-NetFirewallRule -ErrorAction SilentlyContinue
    $bindHost = Get-GatewayBindHost
    if ($bindHost -in @("127.0.0.1", "::1", "[::1]", "localhost")) {
      Write-Host "Gateway binds loopback only ($bindHost); no inbound firewall rule created."
      return
    }
    New-NetFirewallRule -DisplayName "Muse-IPTV Gateway $Port" -Direction Inbound `
      -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
    $script:FirewallRuleCreated = $true
  } catch {
    Write-Host "warning: firewall rule creation failed (port $Port); LAN access may not work, allow it manually."
  }
}
function Write-VersionFile($V) {
  # B-L16: atomic version write (tmp + move).
  $tmpFile = "$VersionFile.tmp-" + [guid]::NewGuid().ToString("N")
  Write-Utf8NoBom $tmpFile @($V)
  Move-Item $tmpFile $VersionFile -Force
}
function Test-ValidPort($P) {
  # B42-L13: length-cap before numeric cast; over-long digit
  # strings threw instead of returning false.
  if ($P -notmatch '^[0-9]+$') { return $false }
  if ($P.Length -gt 5) { return $false }
  $n = [int]$P
  return ($n -ge 1 -and $n -le 65535)
}
function Get-BindHost($Addr) {
  # B42-M7: preserve the user's gateway bind host across
  # upgrade/port-change (127.0.0.1 reverse-proxy hardening
  # must not silently revert to 0.0.0.0).
  if (-not $Addr) { return "0.0.0.0" }
  $hostPart = $null
  if ($Addr -match '^(\[[^\]]+\]):[0-9]+$') { $hostPart = $Matches[1] }
  elseif ($Addr -match '^(.+):[0-9]+$') { $hostPart = $Matches[1] }
  if (-not $hostPart -or $hostPart -notmatch '^[A-Za-z0-9._:%\[\]-]+$') {
    return "0.0.0.0"
  }
  return $hostPart
}
function Get-GatewayBindHost {
  return Get-BindHost (Get-EnvValue $EnvFile "GATEWAY_BIND_ADDR")
}
function Read-WithDefault($Prompt, $Default) {
  # 非交互环境下 Read-Host 会抛错，直接取默认值。
  try {
    $v = Read-Host "$Prompt [$Default]"
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim()
  } catch {
    return $Default
  }
}
function Read-Port($Default) {
  while ($true) {
    $v = Read-WithDefault "对外端口" $Default
    # B37-L20: normalize leading zeros (0008081 -> 8081).
    if (Test-ValidPort $v) { return [string][int]$v }
    Write-Host "端口无效：请输入 1-65535 的数字。"
  }
}
function Show-Summary($Port) {
  $u = Get-EnvValue $EnvFile "IPTV_ADMIN_USER"
  Write-Host ""
  Write-Host "==================== Muse-IPTV ===================="
  Write-Host "端口：$Port"
  Write-Host "管理员账号：$u"
  # 密码仅首次安装打印；升级/改端口不回显；保留旧库时本次
  # 输入的密码不生效，绝不打印误导（B-M1/B-M2）。
  if (-not $installed -and $script:DbKeep) {
    Write-Host "管理员密码：以保留的旧数据库为准（本次输入的密码不生效，未打印）"
  } elseif (-not $installed) {
    $p = Get-EnvValue $EnvFile "IPTV_ADMIN_PASSWORD"
    Write-Host "管理员密码：$p"
  }
  Write-Host "门户：http://127.0.0.1:$Port（用户名/邮箱 + 密码登录；开启自助注册时可直接注册）"
  Write-Host "后台：http://127.0.0.1:$Port/admin"
  Write-Host "健康检查：curl http://127.0.0.1:$Port/healthz"
  Write-Host "配置文件：$EnvFile"
  if (-not $NoService) {
    # L3: scheduled-task RestartCount only revives failures;
    # a worker that later exits 0 stays stopped (install.sh
    # units use Restart=always, Windows tasks cannot).
    Write-Host "注意：计划任务只在进程失败（非零退出）时自动重启；worker 若日后正常退出（exit 0）不会被自动拉起，需手动启动 Muse-IPTV Worker 任务。"
  }
  Write-Host "==================================================="
  Write-Host ""
}
function Get-InternalPort($Key, $Default) {
  # .env 里 IPTV_PORTAL_ADDR/IPTV_ADMIN_ADDR 被改过时读它的端口，否则用默认值。
  $v = Get-EnvValue $EnvFile $Key
  if ($v -match ':([0-9]+)$' -and (Test-ValidPort $Matches[1])) { return $Matches[1] }
  return $Default
}
function Get-ProbeHost($Key) {
  # B45-M8: probe the configured bind host (wildcard -> loopback).
  # A gateway/portal/admin bound to a specific LAN IP is
  # unreachable on 127.0.0.1; probing loopback judged every
  # such upgrade unhealthy and rolled it back.
  $hostPart = Get-BindHost (Get-EnvValue $EnvFile $Key)
  if ($hostPart -in @("", "0.0.0.0", "[::]", "::")) { return "127.0.0.1" }
  return $hostPart
}
function Test-Health($Port, $ExpectedVersion = "") {
  # B-M8: three routes, 3s per request, gateway body must report
  # status ok and (when given) exactly the expected version, so an
  # old process or foreign service cannot pass; portal/admin "ok".
  # B45-M8: probe hosts follow bind addresses (wildcard ->
  # loopback). B45-L9: wall-clock deadline, not iteration count
  # (3 requests x 3s + sleep stretched 120s to ~20 minutes).
  $portalPort = Get-InternalPort "IPTV_PORTAL_ADDR" "18081"
  $adminPort = Get-InternalPort "IPTV_ADMIN_ADDR" "18082"
  $gwHost = Get-ProbeHost "GATEWAY_BIND_ADDR"
  $portalHost = Get-ProbeHost "IPTV_PORTAL_ADDR"
  $adminHost = Get-ProbeHost "IPTV_ADMIN_ADDR"
  $expect = $ExpectedVersion -replace '^v', ''
  # L3: require two consecutive full passes; one instantaneous
  # pass can catch a crash-looping worker in its active moment.
  $passes = 0
  # B44-M18: large-DB migration can exceed the old ~15s window;
  # failing it triggered rollback so migration never finished.
  $healthMax = 120
  if ($env:IPTV_INSTALL_HEALTH_SECS -match '^\d+$') {
    $healthMax = [Math]::Max(15, [Math]::Min(1800, [int]$env:IPTV_INSTALL_HEALTH_SECS))
  }
  $deadline = (Get-Date).AddSeconds($healthMax)
  $nextNote = 15
  # A LAN-IP probe must not route through a system proxy.
  $savedProxy = [System.Net.WebRequest]::DefaultWebProxy
  [System.Net.WebRequest]::DefaultWebProxy = $null
  try {
    while ((Get-Date) -lt $deadline) {
      try {
        $gw = Invoke-RestMethod "http://${gwHost}:$Port/healthz" -TimeoutSec 3
        if ($gw.status -ne "ok") { throw "gateway status $($gw.status)" }
        if ($expect -and $gw.version -ne $expect) { throw "gateway version $($gw.version) != $expect" }
        $pb = (Invoke-WebRequest "http://${portalHost}:$portalPort/healthz" -TimeoutSec 3 -UseBasicParsing).Content.Trim()
        $ab = (Invoke-WebRequest "http://${adminHost}:$adminPort/healthz" -TimeoutSec 3 -UseBasicParsing).Content.Trim()
        if ($pb -ne "ok" -or $ab -ne "ok") { throw "portal/admin health not ok" }
        # M10: worker has no HTTP port and was invisible here; a
        # cleanly-exited worker passed install health with all
        # background jobs dead. Require its task/process alive
        # (skipped for -NoService manual installs).
        if (-not $NoService) {
          $workerTask = Get-ScheduledTask -TaskName "Muse-IPTV Worker" -ErrorAction SilentlyContinue
          if ($null -ne $workerTask -and $workerTask.State -ne "Running") {
            throw "worker task state $($workerTask.State)"
          }
          if (-not (Get-Process -Name "iptv-worker" -ErrorAction SilentlyContinue)) {
            throw "worker process not running"
          }
        }
        $passes += 1
        if ($passes -ge 2) {
          Write-Host "健康检查通过：网关 ${gwHost}:$Port$(if ($expect) { "（版本 $expect）" }) + 门户 ${portalHost}:$portalPort + 后台 ${adminHost}:$adminPort + worker 运行中（连续两次）"
          return $true
        }
      } catch {
        $passes = 0
      }
      $elapsed = [int]($healthMax - ($deadline - (Get-Date)).TotalSeconds)
      if ($elapsed -ge $nextNote -and (Get-Date) -lt $deadline) {
        $nextNote += 15
        if (Test-InstallProcessesRunning) {
          Write-Host "health check: still waiting (${elapsed}s/${healthMax}s); processes running, DB migration may still be in progress..."
        } else {
          Write-Host "health check: still waiting (${elapsed}s/${healthMax}s); no Muse-IPTV process detected..."
        }
      }
      if ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    }
  } finally {
    [System.Net.WebRequest]::DefaultWebProxy = $savedProxy
  }
  Write-Host "health check failed after ${healthMax}s (gateway ${gwHost}:$Port$(if ($expect) { ", expected version $expect" }); portal/admin direct probes and worker must also pass). For a longer migration rerun with IPTV_INSTALL_HEALTH_SECS set. Check scheduled tasks Muse-IPTV Gateway / Muse-IPTV Worker."
  return $false
}
function Restart-Tasks {
  Stop-TasksAndWait
  foreach ($t in $TaskNames) {
    Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
  }
  Start-Sleep -Seconds 2
}
function Set-PortWithRollback($NewPort) {
  # B-M10: write new port + sync default-form PORTAL_BASE_URL,
  # restart and health-check; on failure write the old values
  # back and restart on the old port instead of leaving .env
  # pointing at a dead port.
  # L3: a throw from Restart-Tasks (Stop-TasksAndWait timing
  # out) used to skip the write-back entirely, leaving .env on
  # the new port with every task stopped. Any failure in the
  # restart/health phase now falls through to the write-back,
  # and the write-back/restart itself is guarded so its own
  # failure reports the exact manual recovery instead of
  # masking the state.
  $oldPort = $currentPort
  $bindHost = Get-GatewayBindHost
  $oldBase = Get-EnvValue $EnvFile "PORTAL_BASE_URL"
  Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "${bindHost}:$NewPort"
  # B37-L21: fill a missing PORTAL_BASE_URL with the default
  # form; subscription origin must track the gateway port.
  if (-not $oldBase -or $oldBase -match '^http://(127\.0\.0\.1|localhost):\d+$') {
    Set-EnvValue $EnvFile "PORTAL_BASE_URL" "http://127.0.0.1:$NewPort"
  }
  Write-Host "端口已改成 $NewPort。"
  if ($NoService) {
    Write-Host "已跳过服务操作，请手动重启任务生效。"
    return
  }
  $changeError = $null
  try {
    Restart-Tasks
    if (Test-Health $NewPort $installedVersion) {
      Update-FirewallRule $NewPort
      return
    }
    $changeError = "新端口健康检查未通过"
  } catch {
    $changeError = $_.Exception.Message
  }
  Write-Host "警告：改端口失败（$changeError），正在写回旧端口 $oldPort 并重启…"
  try {
    Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "${bindHost}:$oldPort"
    if ($oldBase) { Set-EnvValue $EnvFile "PORTAL_BASE_URL" $oldBase }
    else { Set-EnvValue $EnvFile "PORTAL_BASE_URL" "http://127.0.0.1:$oldPort" }
  } catch {
    throw "改端口失败且写回旧端口失败，.env 可能仍指向 $NewPort。请手动把 $EnvFile 的 GATEWAY_BIND_ADDR 改回 ${bindHost}:$oldPort 后重启五个 Muse-IPTV 计划任务。原始错误：$changeError"
  }
  try {
    Restart-Tasks
  } catch {
    throw "已写回旧端口 $oldPort，但重启任务失败，服务可能处于停止状态。请手动启动五个 Muse-IPTV 计划任务。原始错误：$changeError"
  }
  if (Test-Health $oldPort $installedVersion) {
    Update-FirewallRule $oldPort
    throw "改端口失败（$changeError），已恢复旧端口 $oldPort 且服务正常。"
  }
  throw "改端口失败（$changeError），旧端口 $oldPort 重启也未通过健康检查，请检查计划任务 Muse-IPTV Gateway。"
}
# --- M1/M9: upgrade backup, DB snapshot, rollback ---
# The upgrade path used to stop the tasks and overwrite the five
# exe/site in place with no copy of the old version anywhere: any
# mid-copy failure (locked file, full disk) or a health failure
# after migration left a half-new install with no way back, and
# first-install cleanup only ran on the health-check path. Now
# the main install segment runs in try/catch (see below): an
# upgrade first backs up exe+site+.env into $InstallDir\.bak-*,
# snapshots the DB after stopping the tasks, and any failure
# restores the backup and restarts the old version; a first
# install failure on any path runs Invoke-FirstInstallCleanup.
$script:BackupDir = ""
$script:BackupComplete = $false
$script:DbSnapshotDir = ""
$script:DbSnapshotDb = ""
$script:OverwriteStarted = $false
$script:TasksStopped = $false
$script:BackupMissing = @()
function Test-DbUrlMemory($Url) {
  # B42-L9: precise parse, not substring; a real file whose
  # path contains mode=memory or :memory: used to be judged
  # a memory DB and the snapshot silently skipped.
  if (-not $Url) { return $false }
  $u = $Url.ToLowerInvariant()
  if ($u.StartsWith("sqlite://")) { $rest = $u.Substring(9) }
  elseif ($u.StartsWith("sqlite:")) { $rest = $u.Substring(7) }
  else { return $false }
  if ($rest.StartsWith("file:")) { $rest = $rest.Substring(5) }
  $path = ($rest -split '\?')[0]
  if ($path -eq ":memory:") { return $true }
  $q = $rest.IndexOf('?')
  if ($q -ge 0) {
    foreach ($param in ($rest.Substring($q + 1) -split '&')) {
      if ($param -eq "mode=memory") { return $true }
    }
  }
  return $false
}
function Get-DbPath {
  # M6: resolve the file the tasks will actually open. Their
  # WorkingDirectory is $InstallDir, so relative paths resolve
  # there (not data\), with . and .. honoured lexically --
  # the old TrimStart('.', '\\') silently turned ..\db and
  # .hidden.db into same-named files under data\. Drive forms
  # sqlite:///C:/... and percent-escapes are decoded; an empty
  # DATABASE_URL defaults to sqlite://iptv.db in the API.
  # Returns "" only for non-SQLite or :memory: URLs.
  $url = Get-EnvValue $EnvFile "DATABASE_URL"
  if (-not $url) { return (Join-Path $InstallDir "iptv.db") }
  # -like is case-insensitive: SQLITE:// is recognised too
  # (B37-L14; it used to be judged non-SQLite on the sh side).
  if ($url -like "sqlite://*") { $db = $url.Substring(9) }
  elseif ($url -like "sqlite:*") { $db = $url.Substring(7) }
  else { return "" }
  if ($db -like "file:*") { $db = $db.Substring(5) }
  if (Test-DbUrlMemory $url) { return "" }
  $db = ($db -split '\?')[0]
  if (-not $db -or $db -eq ":memory:") { return "" }
  $db = [System.Uri]::UnescapeDataString($db).Replace('/', '\')
  if ($db -match '^\\[A-Za-z]:\\') { $db = $db.Substring(1) }
  if (-not [System.IO.Path]::IsPathRooted($db)) {
    $db = Join-Path $InstallDir $db
  }
  return [System.IO.Path]::GetFullPath($db)
}
function Get-DbUrlKind {
  $url = Get-EnvValue $EnvFile "DATABASE_URL"
  if (-not $url) { return "sqlite" }
  if ($url -like "sqlite:*") {
    if (Test-DbUrlMemory $url) { return "memory" }
    return "sqlite"
  }
  return "other"
}
function Backup-UpgradeInstall {
  # B42-L11: stamp comes from version.txt; only a valid
  # version shape may enter a path (a "..\" stamp used to
  # place the backup outside InstallDir and ACL/copy there).
  # The name always carries a random suffix and is created
  # without -Force, so a pre-planted junction is never reused.
  $stamp = $installedVersion
  if (-not $stamp -or -not (Test-ValidVersion $stamp)) {
    $stamp = Get-Date -Format "yyyyMMddHHmmss"
  }
  $dir = $null
  for ($try = 0; $try -lt 10; $try++) {
    $candidate = Join-Path $InstallDir ".bak-$stamp-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    if (Test-Path $candidate) { continue }
    try {
      New-Item -ItemType Directory -Path $candidate -ErrorAction Stop | Out-Null
      $dir = $candidate
      break
    } catch { continue }
  }
  if (-not $dir) { throw "创建备份目录失败（$InstallDir\.bak-* 无法新建），已中止，未覆盖任何文件。" }
  $dirItem = Get-Item $dir -Force
  if ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "备份目录 $dir 是 junction/符号链，拒绝写入，已中止。"
  }
  # B37-L16: restrict the backup dir BEFORE copying env.bak
  # into it; a mid-copy failure previously left plaintext
  # secrets under the inherited Users-RX ACL.
  Set-RestrictedAcl $dir $false
  # L7: record what the old install was missing; rollback must
  # not claim a clean restore for files with no old version.
  $script:BackupMissing = @()
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    $src = Join-Path $InstallDir $b
    if (Test-Path $src) { Copy-Item $src (Join-Path $dir $b) -Force }
    else { $script:BackupMissing += $b }
  }
  $siteSrc = Join-Path $InstallDir "site"
  if (Test-Path $siteSrc) { Copy-Item $siteSrc $dir -Recurse -Force }
  else { $script:BackupMissing += "site" }
  if (Test-Path $EnvFile) { Copy-Item $EnvFile (Join-Path $dir "env.bak") -Force }
  else { $script:BackupMissing += ".env" }
  # B44-L22: back up scheduled-task definitions too; Register
  # -Force on upgrade used to discard operator customizations
  # with no way back on rollback.
  $tasksDir = Join-Path $dir "tasks"
  New-Item -ItemType Directory -Path $tasksDir | Out-Null
  foreach ($t in $TaskNames) {
    $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
    if ($task) {
      $xml = Export-ScheduledTask -TaskName $t
      Write-Utf8NoBom (Join-Path $tasksDir "$t.xml") @($xml)
    } else {
      Write-Utf8NoBom (Join-Path $tasksDir "$t.absent") @("absent")
    }
  }
  $script:BackupDir = $dir
  $script:BackupComplete = $true
  if ($script:BackupMissing.Count -gt 0) {
    Write-Host "警告：旧安装缺少以下文件，备份里没有旧版（回滚时这些文件将保留新版或缺失）：$($script:BackupMissing -join ', ')"
  }
  Write-Host "升级备份：旧 exe + site + .env 已备份到 $dir"
  # L4: tighten immediately; the backup holds env.bak secrets
  # and (next) the DB snapshot, and a failure after this point
  # must not leave it under the inherited ACL.
  Protect-InstallDirAcl
}
function Snapshot-Db($DestDir, $DbPathOverride = "") {
  # M9: trio copy with the tasks stopped (upgrade path), so the
  # copy is consistent; non-SQLite databases are the operator's
  # own backup responsibility and are called out, not silently
  # skipped.
  # First-install-keep passes the path explicitly: .env does
  # not exist yet at snapshot time, so Get-DbPath would see no
  # DATABASE_URL and skip the snapshot entirely.
  if ($SkipDbSnapshot) {
    Write-Host "警告：已按 -SkipDbSnapshot 跳过升级前 DB 快照；新版迁移后回滚将无法恢复数据库。"
    return
  }
  # B-M2: duplicate DATABASE_URL lines -- dotenvy takes the
  # first, shell source takes the last; guessing could
  # snapshot the wrong database. Hard-fail (ASCII output).
  if ((Test-Path $EnvFile) -and (Get-EnvKeyCount $EnvFile "DATABASE_URL") -gt 1) {
    throw "DATABASE_URL appears more than once in $EnvFile; cannot tell which database to snapshot. Remove the duplicate lines and rerun, or pass -SkipDbSnapshot after backing up manually."
  }
  # B37-M2/L14: residual leading quote (malformed quoting) or
  # %00 must hard-fail, never degrade to "not SQLite, skip".
  $rawUrl = Get-EnvValue $EnvFile "DATABASE_URL"
  if ($rawUrl.StartsWith('"') -or $rawUrl.StartsWith("'")) {
    throw "DATABASE_URL in $EnvFile has unpaired quotes (parsed value still quoted); fix the quoting and rerun, or pass -SkipDbSnapshot after backing up manually."
  }
  if ($rawUrl -match '(?i)%00') {
    throw "DATABASE_URL in $EnvFile contains a %00 escape; fix it and rerun, or pass -SkipDbSnapshot after backing up manually."
  }
  $db = $DbPathOverride
  if (-not $db) { $db = Get-DbPath }
  if (-not $db) {
    if ((Get-DbUrlKind) -eq "memory") {
      Write-Host "注意：DATABASE_URL 是 SQLite 内存库，无文件可快照，跳过 DB 快照。"
    } else {
      Write-Host "注意：DATABASE_URL 不是 SQLite，未做升级前 DB 快照；请自行备份数据库后再升级/降级。"
    }
    return
  }
  if (-not (Test-Path $db)) {
    # M6: a SQLite URL whose resolved file does not exist means
    # resolution and the service disagree; upgrading anyway
    # would migrate with no snapshot to roll back to. Hard-fail;
    # -SkipDbSnapshot is the explicit opt-out.
    throw "DATABASE_URL 解析出的数据库文件 $db 不存在，无法做升级前 DB 快照，已中止（未覆盖任何文件）。请核对 $EnvFile 的 DATABASE_URL（相对路径按安装目录 $InstallDir 解析，计划任务 WorkingDirectory 与之一致）；数据库确实尚未创建时加 -SkipDbSnapshot 重跑。"
  }
  # B44-M11: never reuse an existing destination (random-suffix
  # callers should never collide; reuse mixed a stale trio in),
  # and never write through a junction/symlink.
  if (Test-Path $DestDir) {
    throw "DB snapshot destination $DestDir already exists; refusing to reuse it, aborted."
  }
  $sqlite3 = Get-Command sqlite3 -ErrorAction SilentlyContinue
  $snapFile = Join-Path $DestDir "iptv.db"
  $usedSqliteBackup = $false
  try {
    New-Item -ItemType Directory -Path $DestDir | Out-Null
    Set-RestrictedAcl $DestDir $false
    if ($sqlite3) {
      # Consistent online snapshot (install.sh .backup twin):
      # VACUUM INTO writes a clean copy even while a process
      # holds the DB (-NoService / first-install keep).
      $escaped = $snapFile.Replace("'", "''")
      & $sqlite3.Source $db "VACUUM INTO '$escaped';" 2>$null | Out-Null
      if ($LASTEXITCODE -eq 0 -and (Test-Path $snapFile)) {
        $usedSqliteBackup = $true
      } else {
        Remove-Item $snapFile -Force -ErrorAction SilentlyContinue
        Write-Host "warning: sqlite3 VACUUM INTO failed; falling back to file trio copy."
      }
    }
    if (-not $usedSqliteBackup) {
      # A trio copy under a live writer can tear, and the torn
      # copy would be trusted as the rollback snapshot: refuse.
      # B45-M10: any same-name process counts, not just this
      # InstallDir -- another install may share this DB.
      if (Test-AnyMuseProcessesRunning) {
        throw "Muse-IPTV processes are running (this or another install path) and no sqlite3 online backup is available; a file-copy snapshot could tear. Stop all Muse-IPTV processes/tasks or install sqlite3, then rerun (nothing overwritten yet)."
      }
      Copy-Item $db $snapFile -Force
      foreach ($sfx in @("-wal", "-shm")) {
        if (Test-Path "$db$sfx") { Copy-Item "$db$sfx" (Join-Path $DestDir "iptv.db$sfx") -Force }
      }
    }
    # Verify integrity when sqlite3 is available; a failed
    # check cleans the partial snapshot up (B44-M11) instead of
    # leaving a torn trio for prune/manual restore to misuse.
    if ($sqlite3) {
      $ic = & $sqlite3.Source $snapFile "PRAGMA integrity_check;" 2>$null | Select-Object -First 1
      if ($ic -ne "ok") {
        throw "DB snapshot integrity_check failed ($ic); aborted, nothing overwritten."
      }
    }
  } catch {
    foreach ($sfx in @("", "-wal", "-shm")) {
      Remove-Item (Join-Path $DestDir "iptv.db$sfx") -Force -ErrorAction SilentlyContinue
    }
    Remove-TreeNoReparse $DestDir
    throw
  }
  $script:DbSnapshotDir = $DestDir
  $script:DbSnapshotDb = $db
  Write-Host "升级前 DB 快照：$db -> $(Join-Path $DestDir 'iptv.db')"
  # L4: the snapshot trio is secret-bearing; tighten now (the
  # destination is under .bak-* or data\, both restricted, and
  # this also covers a destination created before Protect ran).
  Protect-InstallDirAcl
}
function Restore-DbSnapshot {
  if (-not $script:DbSnapshotDir -or -not $script:DbSnapshotDb) { return $false }
  $snap = Join-Path $script:DbSnapshotDir "iptv.db"
  if (-not (Test-Path $snap)) { return $false }
  $db = $script:DbSnapshotDb
  # B42-M11: resolve a symlinked DB to its real target and
  # write there, preserving the link (Move-Item over the
  # link path replaced the link itself, orphaning the real
  # database it pointed at).
  $target = $db
  for ($hop = 0; $hop -lt 10; $hop++) {
    $item = Get-Item $target -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { break }
    $linkTarget = $item.Target
    if ($linkTarget -is [array]) { $linkTarget = $linkTarget[0] }
    if (-not $linkTarget) { break }
    if ([System.IO.Path]::IsPathRooted($linkTarget)) { $target = $linkTarget }
    else { $target = Join-Path (Split-Path -Parent $target) $linkTarget }
    $target = [System.IO.Path]::GetFullPath($target)
  }
  # B37-L13: copy to temp names first, then move into place; a
  # copy failure midway leaves the current DB untouched.
  $tmpDb = "$target.restore-" + [guid]::NewGuid().ToString("N")
  Remove-Item $tmpDb, "$tmpDb-wal", "$tmpDb-shm" -Force -ErrorAction SilentlyContinue
  Copy-Item $snap $tmpDb -Force
  foreach ($sfx in @("-wal", "-shm")) {
    if (Test-Path "$snap$sfx") { Copy-Item "$snap$sfx" "$tmpDb$sfx" -Force }
  }
  # B42-M11: remove target wal/shm BEFORE swapping the main
  # file, so no crash window pairs the restored main DB with
  # the new version's WAL. Link-path wal/shm cleared too.
  foreach ($sfx in @("-wal", "-shm")) {
    Remove-Item "$target$sfx" -Force -ErrorAction SilentlyContinue
    if ($target -ne $db) {
      Remove-Item "$db$sfx" -Force -ErrorAction SilentlyContinue
    }
  }
  Move-Item $tmpDb $target -Force
  foreach ($sfx in @("-wal", "-shm")) {
    if (Test-Path "$tmpDb$sfx") { Move-Item "$tmpDb$sfx" "$target$sfx" -Force }
  }
  return $true
}
function Restore-UpgradeBackup {
  # Best-effort restore; every step is guarded so one failure
  # does not mask the rest or the original install error.
  # B44-M15: track partial failure and restore via temp+move;
  # direct Copy-Item over live exe/.env could truncate them.
  $restoreFailed = $false
  Write-Host "正在还原升级前备份 $($script:BackupDir) 并重启旧版本…"
  # B37-M4: only restore the DB when exit is confirmed; a live
  # process would keep writing the restored snapshot.
  # B42-M13: -NoService never stops existing tasks, not even
  # on rollback (it used to stop them and then not restart,
  # leaving the site down). DB restore then requires the
  # processes to already be stopped by the operator.
  $stopConfirmed = $true
  if ($NoService) {
    $stopConfirmed = -not (Test-InstallProcessesRunning)
    if (-not $stopConfirmed) {
      Write-Host "警告：-NoService 回滚不停止已有任务/进程；进程仍在运行时 DB 快照不会自动恢复。"
    }
  } else {
    try { Stop-TasksAndWait } catch { $stopConfirmed = $false; Write-Host "警告：回滚前停任务失败：$($_.Exception.Message)" }
  }
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    $src = Join-Path $script:BackupDir $b
    if (Test-Path $src) {
      $tmpExe = Join-Path $InstallDir (".new-$b-" + [guid]::NewGuid().ToString("N"))
      try {
        Copy-Item $src $tmpExe -Force
        Move-Item $tmpExe (Join-Path $InstallDir $b) -Force
      } catch {
        $restoreFailed = $true
        Remove-Item $tmpExe -Force -ErrorAction SilentlyContinue
        Write-Host "warning: restore of $b failed; restore manually from $($script:BackupDir)."
      }
    }
  }
  $siteBak = Join-Path $script:BackupDir "site"
  if (Test-Path $siteBak) {
    $tmpSite = Join-Path $InstallDir (".new-site-" + [guid]::NewGuid().ToString("N"))
    try {
      Copy-Item $siteBak $tmpSite -Recurse -Force
      $siteDst = Join-Path $InstallDir "site"
      if (Test-Path $siteDst) { Remove-TreeNoReparse $siteDst }
      Move-Item $tmpSite $siteDst -Force
    } catch {
      $restoreFailed = $true
      Remove-TreeNoReparse $tmpSite
      Write-Host "warning: restore of site failed; restore manually from $($script:BackupDir)."
    }
  }
  $envBak = Join-Path $script:BackupDir "env.bak"
  if (Test-Path $envBak) {
    $tmpEnv = Join-Path $InstallDir (".env.restore-" + [guid]::NewGuid().ToString("N"))
    try {
      Copy-Item $envBak $tmpEnv -Force
      Set-RestrictedAcl $tmpEnv $false
      Move-Item $tmpEnv $EnvFile -Force
    } catch {
      $restoreFailed = $true
      Remove-Item $tmpEnv -Force -ErrorAction SilentlyContinue
      Write-Host "warning: restore of .env failed; restore manually from $envBak."
    }
  }
  # B44-L22: restore backed-up task definitions (absent marker
  # means the task did not exist before the upgrade).
  $tasksBak = Join-Path $script:BackupDir "tasks"
  if (-not $NoService -and (Test-Path $tasksBak)) {
    foreach ($t in $TaskNames) {
      $xmlFile = Join-Path $tasksBak "$t.xml"
      $absentFile = Join-Path $tasksBak "$t.absent"
      try {
        if (Test-Path $xmlFile) {
          $xml = [System.IO.File]::ReadAllText($xmlFile)
          Register-ScheduledTask -TaskName $t -Xml $xml -Force | Out-Null
        } elseif (Test-Path $absentFile) {
          Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        }
      } catch {
        $restoreFailed = $true
        Write-Host "warning: restore of scheduled task $t failed: $($_.Exception.Message)"
      }
    }
  }
  if ($script:OverwriteStarted -and $script:DbSnapshotDir -and -not $stopConfirmed) {
    $restoreFailed = $true
    Write-Host "警告：进程未确认退出，已跳过 DB 快照自动恢复（快照保留在 $($script:DbSnapshotDir)）。请先停掉全部 Muse-IPTV 进程，再手动把快照 iptv.db（及 -wal/-shm）拷回 $($script:DbSnapshotDb)。"
  } elseif ($script:OverwriteStarted -and $script:DbSnapshotDir) {
    Write-Host "正在恢复升级前 DB 快照（新版运行期间写入的数据随回滚一并撤销，快照副本保留）…"
    try {
      if (Restore-DbSnapshot) { Write-Host "数据库已恢复到升级前快照。" }
      else { $restoreFailed = $true; Write-Host "警告：DB 快照不存在或恢复失败，请手动从 $($script:DbSnapshotDir) 恢复。" }
    } catch { $restoreFailed = $true; Write-Host "警告：DB 快照恢复失败：$($_.Exception.Message)，请手动从 $($script:DbSnapshotDir) 恢复。" }
  }
  if ($script:BackupMissing.Count -gt 0) {
    Write-Host "警告：以下文件升级前就缺失、备份里没有旧版可回，现保留新版或缺失状态（新旧混版），请手动核对：$($script:BackupMissing -join ', ')"
  }
  if ($restoreFailed -or $script:BackupMissing.Count -gt 0) {
    Write-Host "warning: rollback was PARTIAL (some files/tasks were not restored); backup kept at $($script:BackupDir), verify manually before trusting this install."
  }
  if ($NoService) {
    Write-Host "已还原旧版本文件（-NoService，未重启任务，请手动启动验证）。"
    return
  }
  try {
    Restart-Tasks
    if (Test-Health $currentPort $installedVersion) {
      Write-Host "回滚后健康检查通过，旧版本已恢复运行。"
    } else {
      Write-Host "警告：回滚后健康检查仍未通过，备份保留在 $($script:BackupDir)，请检查计划任务后手动处理。"
    }
  } catch {
    Write-Host "警告：回滚后重启任务失败：$($_.Exception.Message)，请手动启动五个 Muse-IPTV 计划任务。"
  }
}
function Prune-Backups {
  # Keep the newest 2 upgrade backups (each holds env.bak
  # secrets + a DB snapshot; do not accumulate them forever).
  try {
    $dirs = @(Get-ChildItem -Path $InstallDir -Directory -Filter ".bak-*" -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending)
    if ($dirs.Count -gt 2) {
      foreach ($d in $dirs[2..($dirs.Count - 1)]) {
        Write-Host "清理旧备份：$($d.FullName)"
        # B44-L21: never Remove-Item -Recurse a possible junction.
        Remove-TreeNoReparse $d.FullName
        if (Test-Path $d.FullName) { Write-Host "warning: could not delete old backup $($d.FullName); delete it manually." }
      }
    }
  } catch {
    Write-Host "警告：旧备份清理未完成，请手动清理 $InstallDir\.bak-*"
  }
}
function Set-RestrictedAcl($Path, $AllowUsersRx, $UsersNoInherit = $false) {
  # M1: build a brand-new ACL instead of icacls /grant:r, which
  # left the legacy owner (a standard user holding WRITE_DAC
  # could take the directory back) and every other explicit ACE
  # in place. Owner becomes Administrators; the only ACEs are
  # SYSTEM + Administrators full, plus Users read/execute when
  # $AllowUsersRx. Inheritance from the parent is cut.
  $adminSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
  $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
  $usersSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
  # B-L5: never follow a reparse point target -- Set-Acl
  # through a junction/symlink would rewrite ACLs outside
  # the install dir. Fail closed.
  $targetItem = Get-Item $Path -Force
  if ($targetItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing to set ACL through reparse point $Path; remove the junction/symlink and rerun."
  }
  $isDir = $targetItem.PSIsContainer
  if ($isDir) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
  } else {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
  }
  $acl.SetOwner($adminSid)
  $acl.SetAccessRuleProtection($true, $false)
  $propagate = [System.Security.AccessControl.PropagationFlags]::None
  $allow = [System.Security.AccessControl.AccessControlType]::Allow
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, "FullControl", $inherit, $propagate, $allow)))
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, "FullControl", $inherit, $propagate, $allow)))
  if ($AllowUsersRx) {
    # B44-M12: for the install root, Users RX must not inherit:
    # files SYSTEM creates there later (custom DB path, wal/shm)
    # would otherwise be readable by every local user. Known
    # payload gets its own explicit RX from Protect.
    $usersInherit = $inherit
    if ($UsersNoInherit) { $usersInherit = [System.Security.AccessControl.InheritanceFlags]::None }
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($usersSid, "ReadAndExecute", $usersInherit, $propagate, $allow)))
  }
  Set-Acl -Path $Path -AclObject $acl
  # Read back and assert: owner is Administrators and no other
  # principal holds any access (Users only RX when allowed).
  $check = Get-Acl -Path $Path
  $ownerSid = $check.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($ownerSid -ne "S-1-5-32-544") {
    throw "收紧 $Path ACL 后回读 owner 不是 Administrators（$ownerSid），已中止，未注册 SYSTEM 计划任务。"
  }
  foreach ($rule in $check.Access) {
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($sid -eq "S-1-5-18" -or $sid -eq "S-1-5-32-544") { continue }
    if ($AllowUsersRx -and $sid -eq "S-1-5-32-545" -and $rule.AccessControlType -eq "Allow") {
      # B-L5: DeleteSubdirectoriesAndFiles is a separate bit
      # not covered by Write/Delete; AppendData likewise.
      $writeBits = [System.Security.AccessControl.FileSystemRights]"Write, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership"
      if (($rule.FileSystemRights -band $writeBits) -eq 0) { continue }
    }
    throw "收紧 $Path ACL 后回读仍有其他主体可访问（$sid $($rule.FileSystemRights)），已中止，未注册 SYSTEM 计划任务。"
  }
}
function Get-ChildItemsNoReparse($Root) {
  # Manual walk that never descends into junctions/symlinks:
  # Set-Acl through a reparse point would rewrite ACLs outside
  # the install dir.
  $result = @()
  $stack = @($Root)
  while ($stack.Count -gt 0) {
    $dir = $stack[-1]
    if ($stack.Count -eq 1) { $stack = @() } else { $stack = @($stack[0..($stack.Count - 2)]) }
    foreach ($item in @(Get-ChildItem -Path $dir -Force -ErrorAction SilentlyContinue)) {
      # B-L5: reparse children are included (not descended
      # into) so Set-RestrictedAcl fails closed on them
      # instead of silently leaving a junction in place.
      $result += $item
      if ($item.PSIsContainer -and -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        $stack += $item.FullName
      }
    }
  }
  return $result
}
function Protect-InstallDirAcl {
  # M8/M1/M2: tasks run as SYSTEM, so a standard-token user must
  # not write anything SYSTEM will execute or read as config,
  # and secrets must not be readable by every local user even
  # under -NoService. Install dir (recursive, so legacy explicit
  # ACEs on children are replaced too): SYSTEM + Administrators
  # full, Users read/execute only. .env, data and .bak-*
  # (secrets + DB snapshots): SYSTEM + Administrators only.
  # Fails closed: if the ACL cannot be set, do not proceed.
  if (-not (Test-Path $InstallDir)) { return }
  Set-RestrictedAcl $InstallDir $true $true
  # Known payload only: a custom -InstallDir may contain
  # unrelated files whose ACLs are not ours to rewrite. Legacy
  # explicit ACEs on the exe/site are the SYSTEM-execution
  # threat; data/.bak-* are handled as restricted below.
  foreach ($name in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe",
                      "iptv-admin.exe", "iptv-gateway.exe", "version.txt",
                      "README.md", ".env.example")) {
    $known = Join-Path $InstallDir $name
    if (Test-Path $known) { Set-RestrictedAcl $known $true }
  }
  $siteDir = Join-Path $InstallDir "site"
  if (Test-Path $siteDir) {
    Set-RestrictedAcl $siteDir $true
    foreach ($item in @(Get-ChildItemsNoReparse $siteDir)) {
      Set-RestrictedAcl $item.FullName $true
    }
  }
  $restricted = @()
  if (Test-Path $EnvFile) { $restricted += $EnvFile }
  # B44-M12: the resolved DB trio (custom DATABASE_URL may put
  # it in the install root) is secret-bearing; restrict it and
  # any root-level db trio files explicitly.
  try {
    $dbPathForAcl = Get-DbPath
    if ($dbPathForAcl) {
      foreach ($sfx in @("", "-wal", "-shm")) {
        if (Test-Path "$dbPathForAcl$sfx") { $restricted += "$dbPathForAcl$sfx" }
      }
    }
  } catch { }
  $restricted += @(Get-ChildItem -Path $InstallDir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '\.db(-wal|-shm)?$' } |
    ForEach-Object { $_.FullName })
  $dataDir = Join-Path $InstallDir "data"
  if (Test-Path $dataDir) { $restricted += $dataDir }
  $restricted += @(Get-ChildItem -Path $InstallDir -Directory -Filter ".bak-*" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
  foreach ($target in @($restricted | Select-Object -Unique)) {
    $targetItem = Get-Item $target -Force -ErrorAction SilentlyContinue
    if (-not $targetItem) { continue }
    if ($targetItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      Write-Host "warning: $target is a junction/symlink; its ACL was not tightened. Check the link target permissions manually."
      continue
    }
    Set-RestrictedAcl $target $false
    if ((Get-Item $target).PSIsContainer) {
      foreach ($item in @(Get-ChildItemsNoReparse $target)) {
        Set-RestrictedAcl $item.FullName $false
      }
    }
  }
}
function Remove-TreeNoReparse($Path) {
  # B42-L21: recursive delete that never follows junctions/
  # symlinks into their targets (Remove-Item -Recurse in
  # PS 5.1 deletes junction target contents). Links are
  # removed as links; real directories recurse.
  if (-not (Test-Path $Path)) { return }
  $item = Get-Item $Path -Force
  if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    Remove-Item $Path -Force -ErrorAction SilentlyContinue
    return
  }
  if ($item.PSIsContainer) {
    foreach ($child in @(Get-ChildItem -Path $Path -Force -ErrorAction SilentlyContinue)) {
      Remove-TreeNoReparse $child.FullName
    }
    Remove-Item $Path -Force -ErrorAction SilentlyContinue
  } else {
    Remove-Item $Path -Force -ErrorAction SilentlyContinue
  }
}
function Invoke-FirstInstallCleanup {
  # B-M2: a failed first install must not solidify as "installed"
  # on rerun; remove tasks/binaries/site/.env/version and restore
  # a backed-up old DB trio as a set.
  Write-Host "首次安装失败，正在清理本次安装文件（可直接重跑重新安装）…"
  # B42-M13: a failed -NoService install must not stop or
  # unregister pre-existing tasks it never managed.
  if ($NoService) {
    Write-Host "注意：-NoService 清理不停止/注销已有计划任务。"
  } else {
    foreach ($t in $TaskNames) {
      Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
      Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
  }
  $fiStopConfirmed = Wait-ProcessesExit 75
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    Remove-Item (Join-Path $InstallDir $b) -Force -ErrorAction SilentlyContinue
  }
  Remove-TreeNoReparse (Join-Path $InstallDir "site")
  Remove-Item $EnvFile -Force -ErrorAction SilentlyContinue
  Remove-Item $VersionFile -Force -ErrorAction SilentlyContinue
  # B45-L12: undo this run's PATH/firewall additions too --
  # cleanup used to leave both pointing at a deleted install.
  if ($script:PathAdded) {
    $curPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($curPath) {
      $keptPath = @($curPath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ine $InstallDir.TrimEnd('\') })
      [Environment]::SetEnvironmentVariable("Path", ($keptPath -join ';'), "User")
      Write-Host "已移除本次加入用户 PATH 的 $InstallDir 条目。"
    }
    $script:PathAdded = $false
  }
  if ($script:FirewallRuleCreated) {
    Get-NetFirewallRule -DisplayName "Muse-IPTV Gateway*" -ErrorAction SilentlyContinue |
      Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Host "已移除本次创建的防火墙规则。"
    $script:FirewallRuleCreated = $false
  }
  if (-not $fiStopConfirmed -and ($script:DbBackupPath -or $script:DbSnapshotDir)) {
    # B37-M4: never restore the DB under a live process.
    Write-Host "警告：进程未确认退出，已跳过数据库自动恢复。旧库备份/快照保留：$($script:DbBackupPath)$($script:DbSnapshotDir)，请停掉全部 Muse-IPTV 进程后手动恢复到 $(Join-Path $InstallDir 'data\iptv.db')。"
  } elseif ($script:DbBackupPath -and (Test-Path $script:DbBackupPath)) {
    $db = Join-Path $InstallDir "data\iptv.db"
    Remove-Item $db, "$db-wal", "$db-shm" -Force -ErrorAction SilentlyContinue
    try {
      Move-Item $script:DbBackupPath $db -Force
      foreach ($sfx in @("-wal", "-shm")) {
        if (Test-Path "$($script:DbBackupPath)$sfx") {
          Move-Item "$($script:DbBackupPath)$sfx" "$db$sfx" -Force
        }
      }
      Write-Host "旧数据库已恢复到 $db。"
    } catch {
      Write-Host "警告：旧数据库自动恢复失败，请手动执行：Remove-Item $db,$db-wal,$db-shm -Force; Move-Item $($script:DbBackupPath) $db（-wal/-shm 同名后缀一并改回）"
    }
  } elseif ($script:DbSnapshotDir -and (Test-Path (Join-Path $script:DbSnapshotDir "iptv.db"))) {
    # M9: first install over a kept old DB the new version may
    # already have migrated before failing.
    try {
      if (Restore-DbSnapshot) {
        Write-Host "旧数据库已恢复到安装前状态（快照副本保留在 $($script:DbSnapshotDir)）。"
      } else {
        Write-Host "警告：DB 快照恢复失败，请手动从 $($script:DbSnapshotDir) 恢复。"
      }
    } catch {
      Write-Host "警告：DB 快照恢复失败：$($_.Exception.Message)，请手动从 $($script:DbSnapshotDir) 恢复。"
    }
  } else {
    Write-Host "注意：数据目录 $(Join-Path $InstallDir 'data') 未删除（可能含已建数据库）。"
  }
}

$EnvFile = Join-Path $InstallDir ".env"
$VersionFile = Join-Path $InstallDir "version.txt"

# --- 已安装检测 ---
$installed = Test-Path $EnvFile
$installedVersion = ""
$currentPort = "8081"
if ($installed) {
  if (Test-Path $VersionFile) { $installedVersion = (Get-Content $VersionFile -TotalCount 1 -Encoding UTF8).Trim() }
  $gw = Get-EnvValue $EnvFile "GATEWAY_BIND_ADDR"
  if ($gw -match ':([0-9]+)$' -and (Test-ValidPort $Matches[1])) { $currentPort = [string][int]$Matches[1] }
  # B42-L8: duplicate / case-variant keys make readers
  # disagree (dotenvy first-line vs last-line readers;
  # lowercase keys ignored by the service). Warn up front,
  # aligned with install.sh.
  foreach ($k in @("DATABASE_URL", "GATEWAY_BIND_ADDR", "PORTAL_BASE_URL", "BIND_ADDR", "IPTV_PORTAL_ADDR", "IPTV_ADMIN_ADDR", "LEPTOS_SITE_ROOT")) {
    $exact = Get-EnvKeyCount $EnvFile $k
    $variants = Get-EnvKeyVariants $EnvFile $k
    if ($exact -gt 1) {
      Write-Host "警告：$EnvFile 里 $k 出现 $exact 次，不同读取方式取行不一致，请删到只剩一行。"
    }
    if ($variants -gt $exact) {
      Write-Host "警告：$EnvFile 里有 $k 的大小写变体行（共 $variants 行），变体行不会被服务读取，请改成全大写 $k 或删除。"
    }
    if ((Get-EnvValue $EnvFile $k).StartsWith('"')) {
      Write-Host "警告：$EnvFile 里 $k 的值带残留引号（引号不成对或值内嵌引号），不同读取方式解析不一致，请修正。"
    }
  }
}

# B-L2: binaries + version without .env is a damaged install, not
# a fresh one (fresh install would mint new secrets over old DB).
if (-not $installed -and (Test-Path $VersionFile) -and (Test-Path (Join-Path $InstallDir "iptv-gateway.exe"))) {
  Release-InstallMutex; throw "发现已装二进制与版本号，但 $EnvFile 不存在。请先恢复 .env；确认要全新安装时，先删除 $VersionFile 再重跑。"
}
# 输入早校验（B-L6）：版本拼进 URL/路径，账号密码拼进 .env。
if ($Port -and -not (Test-ValidPort $Port)) { throw "端口无效：$Port（须为 1-65535）" }
if ($Port) { $Port = [string][int]$Port }
if ($Version -and -not (Test-ValidVersion $Version)) { throw "版本无效：$Version（须形如 vX.Y.Z）" }
if ($AdminUser -and -not (Test-ValidAdminUser $AdminUser)) { Release-InstallMutex; throw "管理员账号须为小写字母数字与 -_. 组成、3-64 位（与 API 引导校验一致，大写/@ 等会被拒绝建号）" }
if ($AdminPassword -and -not (Test-ValidAdminPassword $AdminPassword)) { throw "管理员密码须为 8-1024 位、只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请换一个密码" }
if ($InstallDir -match "[\r\n]") { throw "安装目录不能含换行" }
# B42-L12: InstallDir is spliced into .env (DATABASE_URL
# unquoted, LEPTOS_SITE_ROOT quoted) and the user PATH;
# $/#/"//backtick/semicolon parse differently across
# dotenvy/PATH and break the install (install.sh PREFIX
# already rejects these).
if ($InstallDir -match '["$`#;]') {
  throw "安装目录不能含引号、美元符、反引号、井号或分号（会破坏 .env/PATH 解析）：$InstallDir"
}

# B-L16: uninstall (keep .env/data unless -Purge).
if ($Uninstall) {
  # L10: purge deletes the whole InstallDir; refuse unless it
  # actually looks like a Muse-IPTV install (marker captured
  # before anything is removed) and is not a root/home/system
  # directory a mistyped -InstallDir could point at.
  # B45-M9: strong markers only (>=2 of .env/version.txt/exe
  # plus Muse-IPTV-looking content); any directory with a stray
  # .env used to qualify for whole-tree deletion.
  $hasMarker = Test-StrongInstallMarkers $InstallDir
  if ($Purge) {
    if ($InstallDir -match '^\\\\') {
      Release-InstallMutex; throw "拒绝 purge：$InstallDir 是 UNC/网络路径，未删除任何东西。"
    }
    $fullDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    $resolvedDir = Resolve-ReparsePath $fullDir
    $protectedDirs = @(
      [System.IO.Path]::GetPathRoot($fullDir).TrimEnd('\'),
      $env:USERPROFILE, $env:ProgramFiles, ${env:ProgramFiles(x86)},
      $env:LOCALAPPDATA, $env:APPDATA, $env:SystemRoot, $env:ProgramData,
      $env:PUBLIC, (Join-Path ([System.IO.Path]::GetPathRoot($fullDir).TrimEnd('\')) "Users")
    ) | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\') }
    $inWindows = $false
    if ($env:SystemRoot) {
      $sysRootFull = [System.IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
      $inWindows = $resolvedDir.StartsWith($sysRootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)
    }
    if (-not $hasMarker -or $protectedDirs -contains $fullDir -or $protectedDirs -contains $resolvedDir -or $inWindows) {
      Release-InstallMutex; throw "拒绝 purge：$InstallDir 不是 Muse-IPTV 安装目录（强标记不足：需 .env/version.txt/iptv-gateway.exe 至少两项且内容像 Muse-IPTV；或为系统/主目录），未删除任何东西。"
    }
    Write-Host "purge 将删除整个目录（含配置、数据与旧备份）：$fullDir"
  }
  foreach ($t in $TaskNames) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
  }
  $processesExited = Wait-ProcessesExit 75
  # B37-L18: purge under a live (manually started) process
  # would let it recreate the DB in the deleted directory.
  if (-not $processesExited -and $Purge) {
    Release-InstallMutex
    throw "仍有 Muse-IPTV 进程在运行，已中止 purge（配置与数据未删除）。请先停掉全部 Muse-IPTV 进程再重跑 -Uninstall -Purge。"
  }
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe", "README.md", ".env.example")) {
    Remove-Item (Join-Path $InstallDir $b) -Force -ErrorAction SilentlyContinue
  }
  Remove-TreeNoReparse (Join-Path $InstallDir "site")
  Remove-Item $VersionFile -Force -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName "Muse-IPTV Gateway*" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
  # L11: remove the exact InstallDir entry from the user PATH
  # (the substring check on install could also false-positive).
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($userPath) {
    $kept = @($userPath -split ';' | Where-Object {
      $_ -and $_.TrimEnd('\') -ine $InstallDir.TrimEnd('\')
    })
    if ($kept.Count -ne @($userPath -split ';' | Where-Object { $_ }).Count) {
      # B42-L21: say exactly whose PATH is being edited (the
      # current user's; an admin installing for another user
      # should check that user's PATH manually).
      Write-Host "注意：从当前用户（$env:USERNAME）的用户 PATH 中移除 $InstallDir 条目。"
    }
    [Environment]::SetEnvironmentVariable("Path", ($kept -join ';'), "User")
  }
  # L2: .bak-* upgrade backups hold env.bak secrets + DB
  # snapshots. Purge removes the whole dir including them;
  # a plain uninstall must say they remain on disk.
  $backupDirs = @(Get-ChildItem -Path $InstallDir -Directory -Filter ".bak-*" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
  $residual = @()
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    if (Test-Path (Join-Path $InstallDir $b)) { $residual += $b }
  }
  if (Test-Path (Join-Path $InstallDir "site")) { $residual += "site" }
  if (Test-Path $VersionFile) { $residual += "version.txt" }
  if ($Purge) {
    if ($Yes -or (Read-YesNoDefaultNo "确认连配置与数据 $InstallDir 一并删除（不可恢复）？")) {
      # B42-L21: refuse to purge through a reparse point and
      # delete without following child junctions.
      $dirItem = Get-Item $InstallDir -Force -ErrorAction SilentlyContinue
      if ($dirItem -and ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Release-InstallMutex; throw "拒绝 purge：$InstallDir 是 junction/符号链，请先手动确认其指向再删除，未删除任何东西。"
      }
      Remove-TreeNoReparse $InstallDir
      if (Test-Path $InstallDir) { $residual += $InstallDir }
      Write-Host "已卸载 Muse-IPTV（配置、数据与旧备份已删除）。"
    } else {
      # L10: purge requested but not confirmed (incl.
      # non-interactive default No) exits nonzero.
      Write-Host "已取消 purge；二进制/site/计划任务已卸载，配置与数据保留在 $InstallDir。"
      if ($backupDirs.Count -gt 0) { Write-Host "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）：$($backupDirs -join ', ')" }
      Release-InstallMutex
      Release-InstallMutex
    exit 1
    }
  } else {
    Write-Host "已卸载 Muse-IPTV 二进制/site/计划任务；配置与数据保留在 $InstallDir（彻底删除加 -Uninstall -Purge）。"
    if ($backupDirs.Count -gt 0) { Write-Host "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）：$($backupDirs -join ', ')" }
  }
  if (-not $processesExited -or $residual.Count -gt 0) {
    Release-InstallMutex; throw "卸载后仍有残留（进程未退出：$(-not $processesExited)；残留：$($residual -join ', ')），多为文件被占用，请关闭占用进程后手动删除或重跑卸载。"
  }
  Release-InstallMutex
  Release-InstallMutex
  exit 0
}

# M2: an existing install gets its ACL tightened on EVERY rerun
# path -- change-port and already-latest used to exit before
# Protect-InstallDirAcl ever ran, leaving a legacy SYSTEM task
# executing from a user-writable directory, and -NoService
# skipped it entirely (secrets world-readable). Uninstall above
# is exempt (it removes the tasks/binaries).
if ($installed) { Protect-InstallDirAcl }

# --- 只改端口（已安装 + -Port，不下载不升级） ---
if ($installed -and $Port -and -not $Version -and -not $Reinstall) {
  if ($Port -eq $currentPort) {
    Write-Host "端口已经是 $Port，无需修改。"
    Release-InstallMutex
    Release-InstallMutex
  exit 0
  }
  $gwTask = Get-ScheduledTask -TaskName "Muse-IPTV Gateway" -ErrorAction SilentlyContinue
  $apiTask = Get-ScheduledTask -TaskName "Muse-IPTV API" -ErrorAction SilentlyContinue
  if ($null -ne $apiTask -and $null -eq $gwTask) {
    Write-Host "当前安装是旧版本（没有网关任务），请先重跑脚本升级，再改端口。"
    Release-InstallMutex
    exit 1
  }
  Set-PortWithRollback $Port
  Show-Summary $Port
  Release-InstallMutex
  exit 0
}

# --- 确定目标版本 ---
if (-not $Version) {
  Write-Host "正在查询最新版本…"
  # N3-B10：走 releases/latest 重定向解析 tag，不用未鉴权
  # GitHub API（限流时 403 误导为查不到版本）。HttpWebRequest
  # 关自动重定向读 Location，PS 5.1 / PS 7 都可用。
  try {
    $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "muse-iptv-install"
    $resp = $req.GetResponse()
    $loc = $resp.Headers["Location"]
    $resp.Close()
    if ($loc -match '/tag/(v[0-9][^/]*)$') { $Version = $Matches[1] }
  } catch {
    $Version = ""
  }
}
if (-not $Version) { throw "无法获取最新版本，请用 -Version 指定" }
if (-not (Test-ValidVersion $Version)) { throw "版本无效：$Version（须形如 vX.Y.Z）" }

# --- 已是最新版 ---
if ($installed -and $Version -eq $installedVersion -and -not $Reinstall) {
  # B44-L24: version equality does not prove payload integrity.
  $missingPayload = @()
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    $exePath = Join-Path $InstallDir $b
    if (-not (Test-Path $exePath)) { $missingPayload += $b; continue }
    # B45-L11: existence alone let a replaced/truncated exe
    # report "already latest"; spot-check MZ magic and size
    # (binaries have no --version flag to query).
    $exeItem = Get-Item $exePath -ErrorAction SilentlyContinue
    $magicOk = $false
    try {
      $fs = [System.IO.File]::OpenRead($exePath)
      try { $magicOk = ($fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A) } finally { $fs.Dispose() }
    } catch { $magicOk = $false }
    if (-not $magicOk) { $missingPayload += "$b(bad-magic)" }
    elseif ($exeItem -and $exeItem.Length -lt 1048576) { $missingPayload += "$b(truncated?)" }
  }
  foreach ($f in @("iptv-portal.js", "iptv-portal.wasm", "iptv-admin.js", "iptv-admin.wasm")) {
    if (-not (Test-Path (Join-Path $InstallDir "site\pkg\$f"))) { $missingPayload += "site\pkg\$f" }
  }
  if ($missingPayload.Count -gt 0) {
    Release-InstallMutex
    throw "version file says $Version but payload under $InstallDir is incomplete (missing: $($missingPayload -join ', ')). Rerun with -Reinstall to repair."
  }
  if ($Port) {
    if ($Port -ne $currentPort) {
      Write-Host "已是最新版本 $Version。"
      Set-PortWithRollback $Port
      Show-Summary $Port
    } else {
      Write-Host "已是最新版本 $Version，端口已经是 $Port。"
    }
    Release-InstallMutex
    Release-InstallMutex
  exit 0
  }
  $newPort = Read-Port $currentPort
  if ($newPort -ne $currentPort) {
    Write-Host "已是最新版本 $Version。"
    Set-PortWithRollback $newPort
    Show-Summary $newPort
    Release-InstallMutex
    Release-InstallMutex
  exit 0
  }
  Write-Host "已是最新版本 $Version，无需升级。如需改端口：install.ps1 -Port <新端口>"
  if (-not $script:VersionExplicit) {
    Write-Host "注意：版本判断跟随 GitHub releases/latest；若刚发布的新版未挂 latest，此处仍会显示旧版为最新，可用 -Version <新版> 指定安装。"
  }
  Release-InstallMutex
  exit 0
}

# B-M9: refuse downgrade by default (DB migrations are one-way).
# M3: a missing/invalid version file (-NoService manual install
# never wrote one, or it was deleted/corrupted) used to skip
# this check entirely. Unknown installed version now refuses
# when a version was explicitly requested, or when binaries are
# actually present; a bare .env with no binaries (post-uninstall
# reinstall of the latest) is still allowed.
if ($installed -and -not $AllowDowngrade) {
  if (-not $installedVersion -or -not (Test-ValidVersion $installedVersion)) {
    if ($script:VersionExplicit -or (Test-Path (Join-Path $InstallDir "iptv-gateway.exe"))) {
      Release-InstallMutex; throw "已装版本未知（$VersionFile 缺失或无效），无法判断 $Version 是否为降级，默认拒绝安装（数据库迁移不可逆）。手动验证过当前版本时先记录它：Set-Content $VersionFile vX.Y.Z 再重跑；确认要装 $Version 时加 -AllowDowngrade（升级前会自动做 DB 快照）。"
    }
  } elseif (Test-VersionLess $Version $installedVersion) {
    Release-InstallMutex; throw "目标版本 $Version 低于已装版本 $installedVersion，默认拒绝降级（数据库迁移不可逆）。确认要降级时加 -AllowDowngrade（升级前会自动做 DB 快照，见 .bak-* 备份目录）。"
  }
}

# B45-L20: allowed downgrade does not auto-restore the DB
# snapshot; health pass does not prove schema compatibility.
if ($installed -and $AllowDowngrade -and $installedVersion -and (Test-ValidVersion $installedVersion) -and (Test-VersionLess $Version $installedVersion)) {
  Write-Host "警告：这是降级（$installedVersion -> $Version）。升级前 DB 快照会留在 .bak-* 备份目录里，但降级成功后不会自动恢复（保留新版期间写入的数据）；健康检查通过也不证明旧版与新 schema 完全兼容。若运行异常，请停任务后手动把快照 iptv.db（及 -wal/-shm）拷回数据库路径。"
}

# --- 确定本次安装的端口 / 账号 / 密码 ---
if ($installed) {
  if ($AdminUser -or $AdminPassword) {
    Write-Host "注意：已有管理员账号，-AdminUser / -AdminPassword 只在首次安装时生效；要换密码请在后台新建管理员账号。"
  }
  if ($Port) { $Port = $Port }
  else { $Port = Read-Port $currentPort }
  Write-Host "升级到 $Version（端口 $Port）"
} else {
  # B-M2/B-M1: existing DB on a fresh install (deleted .env or a
  # failed first install): default keep, renaming needs explicit
  # yes or -ExistingDb backup; keep means the new password in
  # .env will not log in (old DB admin wins) and is not printed.
  $existingDbPath = Join-Path $InstallDir "data\iptv.db"
  $script:ExistingDbAction = ""
  if (Test-Path $existingDbPath) {
    Write-Host "警告：数据目录已有数据库 $existingDbPath，其中已有管理员账号。"
    if ($ExistingDb -eq "backup") { $script:ExistingDbAction = "backup" }
    elseif ($ExistingDb -eq "keep") { $script:ExistingDbAction = "keep" }
    elseif (Read-YesNoDefaultNo "备份旧数据库并全新安装（旧库改名保留）？选 n 则保留旧库，管理员密码以旧库为准") {
      $script:ExistingDbAction = "backup"
    } else {
      $script:ExistingDbAction = "keep"
    }
    if ($script:ExistingDbAction -eq "keep") {
      $script:DbKeep = $true
      Write-Host "已选择：保留旧数据库。管理员账号/密码以旧库为准，下面输入的密码不生效。"
    } else {
      Write-Host "已选择：启动服务前停任务并把旧数据库改名备份，再以新密码全新安装。"
    }
  }
  if ($Port) { $Port = $Port } else { $Port = Read-Port "8081" }
  if ($AdminUser) { $adminUserFinal = $AdminUser }
  else { $adminUserFinal = Read-WithDefault "管理员账号" "admin" }
  if ($AdminPassword) { $adminPassFinal = $AdminPassword }
  else {
    $adminPassFinal = Read-WithDefault "管理员密码（明文输入，留空随机生成）" ""
    if ([string]::IsNullOrWhiteSpace($adminPassFinal)) {
      $adminPassFinal = Get-RandomHex 12
    }
  }
  Write-Host ""
  Write-Host "---------- 安装信息确认（明文显示，请核对） ----------"
  if (-not (Test-ValidAdminUser $adminUserFinal)) { Release-InstallMutex; throw "管理员账号须为小写字母数字与 -_. 组成、3-64 位（与 API 引导校验一致，大写/@ 等会被拒绝建号）" }
  if (-not (Test-ValidAdminPassword $adminPassFinal)) { Release-InstallMutex; throw "管理员密码须为 8-1024 位、只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请重新运行换一个密码" }
  Write-Host "端口：$Port"
  Write-Host "管理员账号：$adminUserFinal"
  if ($script:DbKeep) {
    Write-Host "管理员密码：（保留旧库，以旧库为准，本次输入不生效）"
  } else {
    Write-Host "管理员密码：$adminPassFinal"
  }
  Write-Host "------------------------------------------------------"
  $yn = Read-WithDefault "确认无误，开始安装？[Y/n]" "Y"
  if ($yn -match '^[nN]') { Write-Host "已取消，请重新运行脚本。"; Release-InstallMutex; exit 0 }
  Write-Host "安装 Muse-IPTV $Version（windows/x86_64）"
}

# B45-L11: disk-space precheck (download + extract + backup +
# snapshot); unknown free space only warns.
try {
  $driveRoot = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($InstallDir))
  $drive = New-Object System.IO.DriveInfo($driveRoot)
  if ($drive.IsReady -and $drive.AvailableFreeSpace -lt 300MB) {
    Release-InstallMutex
    throw "安装目录所在磁盘剩余空间不足（$([Math]::Round($drive.AvailableFreeSpace / 1MB))MB < 300MB），下载/解包/备份/快照可能中途失败，已中止（未做修改）。请清理磁盘后重跑。"
  }
} catch {
  if ($_.Exception.Message -match '剩余空间不足') { throw }
  Write-Host "警告：无法确认安装目录所在磁盘剩余空间，继续安装（建议至少预留 300MB）。"
}
$File = "muse-iptv-$Version-windows-x86_64.zip"
$Url = "https://github.com/$Repo/releases/download/$Version/$File"
# B-M7: random temp dir (predictable $env:TEMP\muse-iptv-install
# could be pre-planted/symlinked by another local user).
$Tmp = Join-Path $env:TEMP ("muse-iptv-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
# 先下 SHA256SUMS 查本机包名——部分发布缺 windows 包时友好报错。
try {
  Invoke-DownloadRetry "https://github.com/$Repo/releases/download/$Version/SHA256SUMS" (Join-Path $Tmp "SHA256SUMS")
} catch {
  Release-InstallMutex; throw "无法下载 $Version 的 SHA256SUMS（该版本可能不存在），请用 -Version 指定已有版本。"
}
# B-L8: exact filename field match (substring match could return
# multiple lines and break .Line.Split()).
$shaLines = @(Get-Content (Join-Path $Tmp "SHA256SUMS") -Encoding UTF8)
$__shaMatch = $shaLines | Where-Object { (($_ -split '\s+')[-1]).TrimStart('*') -eq $File } | Select-Object -First 1
if (-not $__shaMatch) {
  $avail = ($shaLines | ForEach-Object { (($_ -split '\s+')[-1]).TrimStart('*') }) -join ", "
  Release-InstallMutex; throw "$Version 未提供 windows/x86_64 包 $File（部分发布缺失该架构）。该版本实际提供的包：$avail。请用 -Version 指定上一完整版本，或稍后重试（缺包补齐后重跑即可）。"
}
Invoke-DownloadRetry $Url (Join-Path $Tmp $File)
$expected = ($__shaMatch -split '\s+')[0].ToLower()
$actual = (Get-FileHash -Algorithm SHA256 (Join-Path $Tmp $File)).Hash.ToLower()
if ($expected -ne $actual) { throw "SHA-256 校验失败：期望 $expected，实际 $actual" }
Write-Host "SHA-256 校验通过"
# B-M4: verify build provenance when gh is present and logged in;
# failure is fatal, absence only prints the manual command.
if ($SkipAttestation) {
  Write-Host "已按 -SkipAttestation 跳过构建溯源校验。"
} elseif (Get-Command gh -ErrorAction SilentlyContinue) {
  if ((Invoke-GhWithTimeout "auth status" 30) -eq 0) {
    if ((Invoke-GhWithTimeout "attestation --help" 30) -ne 0) {
      # M4: old gh without the attestation subcommand is a
      # tooling gap, not evidence of tampering.
      Write-Host "警告：本机 gh 版本不支持 attestation 子命令，跳过构建溯源校验（SHA-256 已校验）。升级 gh 后可手动校验：gh attestation verify <包文件> --repo $Repo"
    } else {
      Write-Host "校验构建溯源（gh attestation verify）…"
      $attLog = Join-Path $Tmp "attestation.log"
      $pkgPath = Join-Path $Tmp $File
      $attRc = Invoke-GhWithTimeout "attestation verify `"$pkgPath`" --repo $Repo" 120 $attLog
      if ($attRc -eq 0) {
        Write-Host "构建溯源校验通过。"
      } else {
        # M5: only exact cannot-check wordings warn and continue
        # on SHA-256 alone; anything else non-zero is fatal.
        $attOut = ""
        if (Test-Path $attLog) { $attOut = (Get-Content $attLog -Raw -Encoding UTF8) }
        if (Test-AttestationCannotCheck $attOut) {
          Write-Host "警告：无法完成构建溯源校验（该包可能没有构建溯源证明 attestation，或当前离线/gh 受限），仅凭 SHA-256 校验继续安装。gh 输出：$attOut"
          Write-Host "如需严格校验，请联网并升级 gh 后手动运行：gh attestation verify <包文件> --repo $Repo"
        } else {
          Release-InstallMutex; throw "构建溯源校验不通过，包来源不可信，已中止（未做任何修改）。gh 输出：$attOut 确认包来自官方 Release 且要跳过此校验时，加 -SkipAttestation 重跑。"
        }
      }
    }
  } else {
    Write-Host "提示：gh 未登录，跳过构建溯源校验。可手动校验：gh attestation verify <包文件> --repo $Repo"
  }
} else {
  Write-Host "提示：未检测到 gh，跳过构建溯源校验。可手动校验：gh attestation verify <包文件> --repo $Repo"
}
# B-M13: extract to the temp dir and assert 5 exe + site four
# files BEFORE stopping tasks or overwriting the live directory
# (old code extracted over the install and checked after, so a
# missing exe was masked by the old one and site was unchecked).
# B37-L19: validate zip members before extracting -- absolute
# paths, .. components and symlink entries could write outside
# $Tmp if a package were ever malicious.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $Tmp $File))
try {
  foreach ($entry in $zip.Entries) {
    $name = $entry.FullName.Replace('\', '/')
    if ($name.StartsWith('/') -or $name -match '(^|/)\.\.(/|$)' -or $name -match '^[A-Za-z]:') {
      Release-InstallMutex; throw "包内成员路径不安全：$($entry.FullName)，已中止，未做任何修改。"
    }
    $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
    if ($unixMode -eq 0xA000) {
      Release-InstallMutex; throw "包内含符号链成员：$($entry.FullName)，已中止，未做任何修改。"
    }
    # B42-L14: member-type whitelist -- regular file (0x8000),
    # directory (0x4000) or no unix mode (Windows-made zip);
    # device/fifo/socket members and setuid/setgid bits are
    # refused.
    if ($unixMode -ne 0 -and $unixMode -ne 0x8000 -and $unixMode -ne 0x4000) {
      Release-InstallMutex; throw "包内含非常规成员（设备/fifo/socket 等）：$($entry.FullName)，已中止，未做任何修改。"
    }
    $unixPerms = ($entry.ExternalAttributes -shr 16) -band 0xFFF
    if ($unixPerms -band 0xC00) {
      Release-InstallMutex; throw "包内含 setuid/setgid 文件：$($entry.FullName)，已中止，未做任何修改。"
    }
  }
} finally {
  $zip.Dispose()
}
$ExtractDir = Join-Path $Tmp "pkg"
Expand-Archive -Path (Join-Path $Tmp $File) -DestinationPath $ExtractDir -Force
$PkgDir = Join-Path $ExtractDir "muse-iptv-$Version-windows-x86_64"
if (-not (Test-Path $PkgDir)) { $PkgDir = $ExtractDir }
foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
  if (-not (Test-Path (Join-Path $PkgDir $b))) {
    Release-InstallMutex; throw "错误：Release 包 $File 里没有 $b（该版本太旧，不含单端口网关），未做任何修改，请用更新的版本。"
  }
}
foreach ($f in @("iptv-portal.js", "iptv-portal.wasm", "iptv-admin.js", "iptv-admin.wasm")) {
  if (-not (Test-Path (Join-Path $PkgDir "site\pkg\$f"))) {
    Release-InstallMutex; throw "错误：Release 包 $File 里缺少前端产物 site\pkg\$f，包不完整，未做任何修改。"
  }
}
# M1: the whole overwrite/config/task segment runs in
# try/catch. Upgrade: back up first, stop tasks, snapshot the
# DB, then overwrite; any failure restores the backup and
# restarts the old version. First install: any failure (not
# just health) runs the cleanup so a half-install cannot
# solidify as "installed" on rerun.
try {
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "data") | Out-Null
# M8/M2: tighten ACL before any SYSTEM task can run from here
# (again before Register-ScheduledTask, once .env exists).
# -NoService tightens too: .env/data must not stay readable by
# every local user just because no task is registered.
Protect-InstallDirAcl
if ($NoService) {
  $existingTasks = @($TaskNames | Where-Object { Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue })
  if ($existingTasks.Count -gt 0) {
    Write-Host "警告：检测到已有 Muse-IPTV 计划任务（$($existingTasks -join ', ')）；-NoService 不会停止、删除或重启它们（与 install.sh --no-service 一致），它们仍会以 SYSTEM 运行本目录的程序（ACL 已收紧）。升级覆盖运行中的 exe 可能因文件占用失败；如需停服升级请不要加 -NoService，如需移除任务请先 -Uninstall。"
  }
}
# B42-M13: stop tasks BEFORE backup/snapshot (backup failure
# then means "nothing overwritten, restart old tasks", not a
# full restore), and -NoService never stops them at all.
if ($installed) {
  if (-not $NoService) {
    Stop-TasksAndWait
    $script:TasksStopped = $true
  }
  Backup-UpgradeInstall
  if ($NoService -and (Test-InstallProcessesRunning)) {
    Write-Host "警告：-NoService 且 Muse-IPTV 进程仍在运行，DB 快照为三件套拷贝、可能不一致；建议先手动停服，或加 -SkipDbSnapshot 自行备份。"
  }
  Snapshot-Db (Join-Path $script:BackupDir "db-snapshot")
} elseif ($script:ExistingDbAction -eq "keep" -and (Test-Path (Join-Path $InstallDir "data\iptv.db"))) {
  if (Test-InstallProcessesRunning) {
    Write-Host "警告：检测到 Muse-IPTV 进程仍在运行，保留旧库的安装前快照为三件套拷贝、可能不一致；建议先手动停服后重跑。"
  }
  Snapshot-Db (Join-Path $InstallDir "data\.pre-install-db-snapshot-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0,8))") (Join-Path $InstallDir "data\iptv.db")
}
$script:OverwriteStarted = $true
# B37-L17: copy to .new- temp names then Move into place
# (aligned with install.sh); a locked exe then fails with the
# temp copy intact and the old exe untouched.
foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
  $newExe = Join-Path $InstallDir ".new-$b"
  Remove-TreeNoReparse $newExe
  Copy-Item (Join-Path $PkgDir $b) $newExe -Force
  try {
    Move-Item $newExe (Join-Path $InstallDir $b) -Force
  } catch {
    throw "替换 $b 失败（可能被手动启动的进程占用，请先停掉 Muse-IPTV 进程）：$($_.Exception.Message)"
  }
}
foreach ($doc in @("README.md", ".env.example")) {
  if (Test-Path (Join-Path $PkgDir $doc)) {
    Copy-Item (Join-Path $PkgDir $doc) (Join-Path $InstallDir $doc) -Force
  }
}
# Replace site as a whole (copying into an existing site\ would
# nest site\site and hydrate would 404).
$siteDst = Join-Path $InstallDir "site"
$newSite = Join-Path $InstallDir ".new-site"
$oldSite = Join-Path $InstallDir ".old-site"
# B44-L21: junction-safe deletes for the site swap dirs.
Remove-TreeNoReparse $newSite
Remove-TreeNoReparse $oldSite
Copy-Item (Join-Path $PkgDir "site") $newSite -Recurse -Force
if (Test-Path $siteDst) { Move-Item $siteDst $oldSite -Force }
Move-Item $newSite $siteDst -Force
Remove-TreeNoReparse $oldSite
foreach ($f in @("iptv-portal.js", "iptv-portal.wasm", "iptv-admin.js", "iptv-admin.wasm")) {
  if (-not (Test-Path (Join-Path $InstallDir "site\pkg\$f"))) {
    throw "错误：安装后缺少前端产物 site\pkg\$f。"
  }
}
# B37-L19: assert PE machine type is x86_64 (0x8664); with
# -NoService a wrong-arch package previously reported success.
foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
  $bytes = [System.IO.File]::ReadAllBytes((Join-Path $InstallDir $b))
  $machine = $null
  if ($bytes.Length -gt 0x40 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A) {
    $peOff = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOff -gt 0 -and $peOff + 6 -lt $bytes.Length) {
      $machine = [System.BitConverter]::ToUInt16($bytes, $peOff + 4)
    }
  }
  if ($machine -ne 0x8664) {
    throw "二进制 $b 不是 x86_64 PE（machine=$machine），包可能下错架构，已中止。"
  }
}
# 配置（不存在才生成，密钥只打印一次）
if (-not (Test-Path $EnvFile)) {
  $play = Get-RandomHex 32
  $adminSecret = Get-RandomHex 32
  $envText = @"
DATABASE_URL=sqlite://$($InstallDir.Replace('\','/'))/data/iptv.db
PLAY_SECRET=$play
ADMIN_SECRET=$adminSecret
# 对外只暴露网关一个端口（默认 :8081）：门户 /、后台 /admin、
# API /api/* 与 /healthz 全走它；API :8080 与门户/后台 :18081/:18082 只绑本机。
PORTAL_BASE_URL=http://127.0.0.1:$Port
BIND_ADDR=127.0.0.1:8080
GATEWAY_BIND_ADDR=0.0.0.0:$Port
IPTV_PORTAL_ADDR=127.0.0.1:18081
IPTV_ADMIN_ADDR=127.0.0.1:18082
IPTV_PORTAL_BASE=http://127.0.0.1:18081
IPTV_ADMIN_BASE=http://127.0.0.1:18082
# B4：前端 hydrate 产物位置（portal/admin 由此找 site/pkg/*.js）。
LEPTOS_SITE_ROOT="$InstallDir\site"
IPTV_ADMIN_USER=$adminUserFinal
IPTV_ADMIN_PASSWORD=$adminPassFinal
"@
  Write-Utf8NoBom $EnvFile ($envText -split "`r?`n")
  # B37-M1: restrict right away; do not wait for the PATH/task
  # segment (a kill in between left .env Users-RX readable).
  Protect-InstallDirAcl
} else {
  # 升级：保留原 .env，只做单端口布局迁移 + 本次改的端口。
  # B42-M7: keep the existing gateway bind host.
  $gwHost = Get-GatewayBindHost
  Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "${gwHost}:$Port"
  # B42-M8: internal bindings move to loopback preserving the
  # user's custom port; missing keys are filled from the
  # actual sibling ports, not hardcoded defaults that would
  # desync the gateway bases from the services.
  foreach ($pair in @(@("BIND_ADDR", "8080"), @("IPTV_PORTAL_ADDR", "18081"), @("IPTV_ADMIN_ADDR", "18082"))) {
    $cur = Get-EnvValue $EnvFile $pair[0]
    if ($cur -like "0.0.0.0:*") {
      $curPort = $cur.Substring(8)
      if (-not (Test-ValidPort $curPort)) { $curPort = $pair[1] }
      Set-EnvValue $EnvFile $pair[0] "127.0.0.1:$curPort"
    }
  }
  $portalPortNow = Get-InternalPort "IPTV_PORTAL_ADDR" "18081"
  $leptosCur = Get-EnvValue $EnvFile "LEPTOS_SITE_ADDR"
  if ($leptosCur -like "0.0.0.0:*") {
    $leptosPort = $leptosCur.Substring(8)
    if (-not (Test-ValidPort $leptosPort)) { $leptosPort = $portalPortNow }
    Set-EnvValue $EnvFile "LEPTOS_SITE_ADDR" "127.0.0.1:$leptosPort"
  }
  $pb = Get-EnvValue $EnvFile "PORTAL_BASE_URL"
  # B-M10: default-form origin follows the port; custom domain kept.
  if (-not $pb -or $pb -match '^http://(127\.0\.0\.1|localhost):\d+$') { Set-EnvValue $EnvFile "PORTAL_BASE_URL" "http://127.0.0.1:$Port" }
  if (-not (Get-EnvValue $EnvFile "IPTV_PORTAL_ADDR")) {
    $fillPort = "18081"
    if ($leptosCur -match ':([0-9]+)$' -and (Test-ValidPort $Matches[1])) { $fillPort = $Matches[1] }
    Set-EnvValue $EnvFile "IPTV_PORTAL_ADDR" "127.0.0.1:$fillPort"
  }
  if (-not (Get-EnvValue $EnvFile "IPTV_ADMIN_ADDR")) { Set-EnvValue $EnvFile "IPTV_ADMIN_ADDR" "127.0.0.1:18082" }
  $apiPortNow = Get-InternalPort "BIND_ADDR" "8080"
  $portalPortNow = Get-InternalPort "IPTV_PORTAL_ADDR" "18081"
  $adminPortNow = Get-InternalPort "IPTV_ADMIN_ADDR" "18082"
  if (-not (Get-EnvValue $EnvFile "IPTV_API_BASE")) { Set-EnvValue $EnvFile "IPTV_API_BASE" "http://127.0.0.1:$apiPortNow" }
  if (-not (Get-EnvValue $EnvFile "IPTV_PORTAL_BASE")) { Set-EnvValue $EnvFile "IPTV_PORTAL_BASE" "http://127.0.0.1:$portalPortNow" }
  if (-not (Get-EnvValue $EnvFile "IPTV_ADMIN_BASE")) { Set-EnvValue $EnvFile "IPTV_ADMIN_BASE" "http://127.0.0.1:$adminPortNow" }
  # B4：升级补前端产物位置（旧 .env 没有这一行时才写）。
  if (-not (Get-EnvValue $EnvFile "LEPTOS_SITE_ROOT")) { Set-EnvValue $EnvFile "LEPTOS_SITE_ROOT" "`"$InstallDir\site`"" }
  Write-Host "配置文件已存在：$EnvFile（保留原密钥与管理员密码，已按单端口布局迁移）"
}
# B-M2/B-M1: back up the old DB trio before starting services:
# stop tasks and wait for exit first (no WAL split), unique name,
# wal/shm failure puts the main file back and aborts.
if (-not $installed -and $script:ExistingDbAction -eq "backup") {
  $dbPath = Join-Path $InstallDir "data\iptv.db"
  if (Test-Path $dbPath) {
    # B42-M13: -NoService does not stop existing tasks; the
    # operator must stop processes before the DB rename.
    if ($NoService) {
      if (Test-InstallProcessesRunning) {
        throw "-NoService 且 Muse-IPTV 进程仍在运行，放弃改名旧数据库（旧库未动）。请先手动停掉进程后重跑。"
      }
    } else {
      foreach ($t in $TaskNames) {
        Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
      }
      # B45-L10: 75s like every other stop budget (gateway
      # drain alone defaults to 60s).
      if (-not (Wait-ProcessesExit 75)) {
        throw "停止任务后进程未退出，放弃改名旧数据库（旧库未动）。"
      }
    }
    $stamp = Get-Date -Format "yyyyMMddHHmmss"
    $script:DbBackupPath = "$dbPath.bak-$stamp-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    Write-Host "备份旧数据库：$dbPath -> $($script:DbBackupPath)"
    Write-Host "如需恢复（停任务后）：Remove-Item $dbPath,$dbPath-wal,$dbPath-shm -Force; Move-Item $($script:DbBackupPath) $dbPath（-wal/-shm 同名后缀一并改回）"
    Move-Item $dbPath $script:DbBackupPath -Force
    foreach ($sfx in @("-wal", "-shm")) {
      if (Test-Path "$dbPath$sfx") {
        try {
          Move-Item "$dbPath$sfx" "$($script:DbBackupPath)$sfx" -Force
        } catch {
          Move-Item $script:DbBackupPath $dbPath -Force -ErrorAction SilentlyContinue
          $script:DbBackupPath = ""
          throw "改名旧数据库 $sfx 失败，已把主库改回原位。"
        }
      }
    }
  }
} elseif (-not $installed -and $script:ExistingDbAction -eq "keep") {
  Write-Host "提醒：已保留旧数据库，管理员账号/密码以旧库为准（本次输入的密码不生效）。"
}
# PATH（用户级）
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathEntries = @()
if ($userPath) { $pathEntries = @($userPath -split ';' | Where-Object { $_ }) }
if (-not ($pathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
  [Environment]::SetEnvironmentVariable("Path", (($pathEntries + $InstallDir) -join ';'), "User")
  $script:PathAdded = $true
  Write-Host "已把 $InstallDir 加入用户 PATH（新开终端生效）"
}
# M2: second tighten once .env exists, -NoService included.
Protect-InstallDirAcl
if (-not $NoService) {
  $api = Join-Path $InstallDir "iptv-api.exe"
  $worker = Join-Path $InstallDir "iptv-worker.exe"
  $portal = Join-Path $InstallDir "iptv-portal.exe"
  $admin = Join-Path $InstallDir "iptv-admin.exe"
  $gateway = Join-Path $InstallDir "iptv-gateway.exe"
  $actionApi = New-ScheduledTaskAction -Execute $api -WorkingDirectory $InstallDir
  $actionWorker = New-ScheduledTaskAction -Execute $worker -WorkingDirectory $InstallDir
  $actionPortal = New-ScheduledTaskAction -Execute $portal -WorkingDirectory $InstallDir
  $actionAdmin = New-ScheduledTaskAction -Execute $admin -WorkingDirectory $InstallDir
  $actionGateway = New-ScheduledTaskAction -Execute $gateway -WorkingDirectory $InstallDir
  # AtStartup + SYSTEM: real boot autostart without user logon.
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
  # B-M11: explicit Settings. Without them the default execution
  # time limit (72h) kills long-running services with no restart.
  # ExecutionTimeLimit 0 = unlimited; restart on failure.
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName "Muse-IPTV API" -Action $actionApi -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  Register-ScheduledTask -TaskName "Muse-IPTV Worker" -Action $actionWorker -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  Register-ScheduledTask -TaskName "Muse-IPTV Portal" -Action $actionPortal -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  Register-ScheduledTask -TaskName "Muse-IPTV Admin" -Action $actionAdmin -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  Register-ScheduledTask -TaskName "Muse-IPTV Gateway" -Action $actionGateway -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
  foreach ($t in $TaskNames) {
    Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
  }
  Start-Sleep -Seconds 2
  if (-not (Test-Health $Port $Version)) {
    # M1: handled by the catch below -- first install cleans
    # up, upgrade restores the backup + DB snapshot and
    # restarts the old version. Version file is not written.
    throw "健康检查未通过，未写入版本号 $Version，请检查计划任务后重跑脚本。"
  }
  # Health already passed; a version-file write failure must
  # not roll back the verified install (install.sh L6 twin).
  try { Write-VersionFile $Version }
  catch { Write-Host "警告：版本号写入 $VersionFile 失败，服务已健康运行 $Version；请手动记录：Set-Content $VersionFile $Version（否则下次重跑会按版本未知拒绝）。" }
  Update-FirewallRule $Port
} else {
  # B-L3: no health check ran, do not claim the version.
  Write-Host "跳过服务安装（未做健康检查，不写版本号）。手动启动（在 $InstallDir 下依次运行）："
  Write-Host "  iptv-worker.exe / iptv-api.exe / iptv-portal.exe / iptv-admin.exe / iptv-gateway.exe"
  Write-Host "  健康检查：Invoke-RestMethod http://127.0.0.1:$Port/healthz（status ok 且 version 为 $($Version -replace '^v','')）"
  Write-Host "  验证通过后记录版本：Set-Content $VersionFile $Version"
}
if ($NoService) {
  # B44-M10: no health check ran, so keep every rollback
  # material (aligned with install.sh --no-service): do not
  # prune backups or delete the pre-install DB snapshot until
  # the operator has started and verified the new version.
  Write-Host "note: -NoService install was not health-checked; upgrade backups under $InstallDir\.bak-* and any DB snapshot are kept. After manual verification you may delete old backups/snapshot yourself."
  if ($script:DbSnapshotDir) {
    Write-Host "note: pre-install DB snapshot kept at $($script:DbSnapshotDir); delete it after verification."
  }
} elseif ($installed) {
  Prune-Backups
} elseif ($script:DbSnapshotDir) {
  Remove-TreeNoReparse $script:DbSnapshotDir
  $script:DbSnapshotDir = ""
}
} catch {
  $installError = $_
  if (-not $installed) {
    try { Invoke-FirstInstallCleanup }
    catch { Write-Host "警告：首次安装清理未完成：$($_.Exception.Message)，请手动检查 $InstallDir。" }
  } elseif ($script:OverwriteStarted -and $script:BackupComplete) {
    Restore-UpgradeBackup
  } elseif ($script:OverwriteStarted) {
    Write-Host "警告：没有完整的升级前备份，无法自动回滚；已装文件保留在 $InstallDir，请手动处理后重跑脚本。"
  } elseif ($installed -and -not $NoService) {
    # B42-M13: failure before any overwrite (stop/backup/
    # snapshot stage): nothing to restore, just restart the
    # old tasks that were stopped.
    Write-Host "尚未覆盖任何文件，无须回滚；正在把五个计划任务重新启动回旧版本…"
    try {
      Restart-Tasks
      Write-Host "五个计划任务已恢复运行（旧版本，未升级）。"
    } catch {
      Write-Host "警告：重启计划任务失败，站点可能仍处于停服状态，请手动启动五个 Muse-IPTV 计划任务。"
    }
  } elseif ($installed) {
    Write-Host "尚未覆盖任何文件，无须回滚（-NoService 未停止已有任务）。"
  }
  Remove-TreeNoReparse $Tmp
  Release-InstallMutex
  throw $installError
}
Show-Summary $Port
if ($installed) { Write-Host "升级完成：Muse-IPTV $Version" } else { Write-Host "安装完成：Muse-IPTV $Version" }
Remove-TreeNoReparse $Tmp
Release-InstallMutex
} finally {
  Release-InstallMutex
}
