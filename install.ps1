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
#   -Uninstall           卸载二进制/site/计划任务（保留 .env 与数据）
#   -Purge               必须与 -Uninstall 同用：连 .env 与数据一并删除
#                        （单独使用直接报错，不会误当安装/升级跑）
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
  [switch]$Uninstall,
  [switch]$Purge
)
$ErrorActionPreference = "Stop"
# B-L7: PS 5.1 defaults may negotiate TLS 1.0; GitHub requires 1.2+.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$script:DbKeep = $false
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

# 计划任务以 SYSTEM 身份开机自启，注册需要管理员权限；用法本就要求管理员 PowerShell。
$__isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $__isAdmin) { throw "请用管理员身份运行 PowerShell 再执行本脚本（右键 PowerShell → 以管理员身份运行）。" }
# B-M9: serialize concurrent installs with a named mutex (released
# by the OS if this process dies, so no stale-lock cleanup needed).
$script:InstallMutex = New-Object System.Threading.Mutex($false, "Global\MuseIPTVInstall")
try {
  if (-not $script:InstallMutex.WaitOne(0)) { throw "另一个 install.ps1 正在运行，请等它完成后再重试。" }
} catch [System.Threading.AbandonedMutexException] {
  # Previous holder died; mutex ownership transferred to us.
}
$Repo = "judy-gotv/Muse-IPTV"
$TaskNames = @("Muse-IPTV API", "Muse-IPTV Worker", "Muse-IPTV Portal", "Muse-IPTV Admin", "Muse-IPTV Gateway")

function Write-Utf8NoBom($File, $Lines) {
  # B-L7: PS 5.1 Out-File -Encoding utf8 writes a BOM, which can
  # corrupt the first .env key for the Rust dotenv parser and
  # mangle non-ASCII on ANSI reads; always write UTF-8 no BOM.
  $enc = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllLines($File, [string[]]$Lines, $enc)
}
function Get-EnvValue($File, $Key) {
  if (-not (Test-Path $File)) { return "" }
  $line = Select-String -Path $File -Pattern "^$Key=" -Encoding UTF8 | Select-Object -First 1
  if ($null -eq $line) { return "" }
  return $line.Line.Substring($Key.Length + 1)
}
function Set-EnvValue($File, $Key, $Value) {
  $lines = @()
  if (Test-Path $File) { $lines = @(Get-Content $File -Encoding UTF8 | Where-Object { $_ -notmatch "^$Key=" }) }
  $lines += "$Key=$Value"
  Write-Utf8NoBom $File $lines
}
function Test-ValidVersion($V) {
  # L6: strict vX.Y.Z with optional prerelease suffix (aligned
  # with install.sh valid_version).
  return ($V -match '^v\d+\.\d+\.\d+([.-][0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$')
}
function Test-ValidCredential($V) {
  # L4: .env is parsed by dotenvy and may be sourced by sh in
  # manual-start flows; space/#/$/quotes/shell metacharacters
  # parse differently or execute, so only a conservative
  # charset is accepted (aligned with install.sh).
  return ($V -match '^[A-Za-z0-9._@%+=:,/-]+$')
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
  if ($nums.Count -gt 3) {
    $pre = ($nums[3..($nums.Count - 1)] -join '.')
    $nums = $nums[0..2]
  }
  return @{ Nums = @($nums | ForEach-Object { [int]$_ }); Pre = $pre }
}
function Test-VersionLess($A, $B) {
  # L6: prerelease of the same triple sorts below the release.
  $a = Split-Version $A
  $b = Split-Version $B
  for ($i = 0; $i -lt 3; $i++) {
    if ($a.Nums[$i] -ne $b.Nums[$i]) { return ($a.Nums[$i] -lt $b.Nums[$i]) }
  }
  if ($a.Pre -and -not $b.Pre) { return $true }
  if (-not $a.Pre -and $b.Pre) { return $false }
  if ($a.Pre -and $b.Pre) { return ($a.Pre -lt $b.Pre) }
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
function Wait-ProcessesExit($TimeoutSec = 30) {
  # B-M11: poll until the five binaries really exited (a fixed
  # sleep let the old process pass the health check / lock files).
  $names = @("iptv-api", "iptv-worker", "iptv-portal", "iptv-admin", "iptv-gateway")
  for ($i = 0; $i -lt $TimeoutSec; $i++) {
    $running = @($names | Where-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue })
    if ($running.Count -eq 0) { return $true }
    Start-Sleep -Seconds 1
  }
  return $false
}
function Stop-TasksAndWait {
  foreach ($t in $TaskNames) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
  }
  if (-not (Wait-ProcessesExit 30)) {
    throw "停止计划任务后 30 秒内仍有 Muse-IPTV 进程在运行，已中止（未覆盖文件）。请检查任务管理器后重试。"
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
function Update-FirewallRule($Port) {
  # B-L7: gateway port needs an inbound rule or LAN clients cannot
  # reach it; replace any previous Muse-IPTV rule for old ports.
  try {
    Get-NetFirewallRule -DisplayName "Muse-IPTV Gateway*" -ErrorAction SilentlyContinue |
      Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName "Muse-IPTV Gateway $Port" -Direction Inbound `
      -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
  } catch {
    Write-Host "警告：创建防火墙规则失败（端口 $Port），局域网访问可能不通，请手动放行。"
  }
}
function Write-VersionFile($V) {
  # B-L16: atomic version write (tmp + move).
  $tmpFile = "$VersionFile.tmp"
  Write-Utf8NoBom $tmpFile @($V)
  Move-Item $tmpFile $VersionFile -Force
}
function Test-ValidPort($P) {
  if ($P -notmatch '^[0-9]+$') { return $false }
  $n = [int]$P
  return ($n -ge 1 -and $n -le 65535)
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
    if (Test-ValidPort $v) { return $v }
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
  Write-Host "==================================================="
  Write-Host ""
}
function Get-InternalPort($Key, $Default) {
  # .env 里 IPTV_PORTAL_ADDR/IPTV_ADMIN_ADDR 被改过时读它的端口，否则用默认值。
  $v = Get-EnvValue $EnvFile $Key
  if ($v -match ':([0-9]+)$' -and (Test-ValidPort $Matches[1])) { return $Matches[1] }
  return $Default
}
function Test-Health($Port, $ExpectedVersion = "") {
  # B-M8: three routes, 3s per request, gateway body must report
  # status ok and (when given) exactly the expected version, so an
  # old process or foreign service cannot pass; portal/admin "ok".
  $portalPort = Get-InternalPort "IPTV_PORTAL_ADDR" "18081"
  $adminPort = Get-InternalPort "IPTV_ADMIN_ADDR" "18082"
  $expect = $ExpectedVersion -replace '^v', ''
  for ($i = 0; $i -lt 15; $i++) {
    try {
      $gw = Invoke-RestMethod "http://127.0.0.1:$Port/healthz" -TimeoutSec 3
      if ($gw.status -ne "ok") { throw "gateway status $($gw.status)" }
      if ($expect -and $gw.version -ne $expect) { throw "gateway version $($gw.version) != $expect" }
      $pb = (Invoke-WebRequest "http://127.0.0.1:$portalPort/healthz" -TimeoutSec 3 -UseBasicParsing).Content.Trim()
      $ab = (Invoke-WebRequest "http://127.0.0.1:$adminPort/healthz" -TimeoutSec 3 -UseBasicParsing).Content.Trim()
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
      Write-Host "健康检查通过：网关 :$Port$(if ($expect) { "（版本 $expect）" }) + 门户 :$portalPort + 后台 :$adminPort + worker 运行中"
      return $true
    } catch {
      Start-Sleep -Seconds 1
    }
  }
  Write-Host "健康检查未通过（端口 $Port$(if ($expect) { "，期望版本 $expect" })，门户/后台直连与 worker 也须通过），请检查计划任务 Muse-IPTV Gateway / Muse-IPTV Worker"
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
  $oldBase = Get-EnvValue $EnvFile "PORTAL_BASE_URL"
  Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "0.0.0.0:$NewPort"
  if ($oldBase -match '^http://(127\.0\.0\.1|localhost):\d+$') {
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
    Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "0.0.0.0:$oldPort"
    if ($oldBase) { Set-EnvValue $EnvFile "PORTAL_BASE_URL" $oldBase }
  } catch {
    throw "改端口失败且写回旧端口失败，.env 可能仍指向 $NewPort。请手动把 $EnvFile 的 GATEWAY_BIND_ADDR 改回 0.0.0.0:$oldPort 后重启五个 Muse-IPTV 计划任务。原始错误：$changeError"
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
function Get-DbPath {
  $url = Get-EnvValue $EnvFile "DATABASE_URL"
  if ($url -like "sqlite://*") { $db = $url.Substring(9) }
  elseif ($url -like "sqlite:*") { $db = $url.Substring(7) }
  else { return "" }
  $db = ($db -split '\?')[0].Replace('/', '\')
  if (-not [System.IO.Path]::IsPathRooted($db)) {
    $db = Join-Path (Join-Path $InstallDir "data") $db.TrimStart('.', '\')
  }
  return $db
}
function Backup-UpgradeInstall {
  $stamp = $installedVersion
  if (-not $stamp) { $stamp = Get-Date -Format "yyyyMMddHHmmss" }
  $dir = Join-Path $InstallDir ".bak-$stamp"
  if (Test-Path $dir) {
    $dir = "$dir-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0,8))"
  }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    $src = Join-Path $InstallDir $b
    if (Test-Path $src) { Copy-Item $src (Join-Path $dir $b) -Force }
  }
  $siteSrc = Join-Path $InstallDir "site"
  if (Test-Path $siteSrc) { Copy-Item $siteSrc $dir -Recurse -Force }
  if (Test-Path $EnvFile) { Copy-Item $EnvFile (Join-Path $dir "env.bak") -Force }
  $script:BackupDir = $dir
  $script:BackupComplete = $true
  Write-Host "升级备份：旧 exe + site + .env 已备份到 $dir"
}
function Snapshot-Db($DestDir, $DbPathOverride = "") {
  # M9: trio copy with the tasks stopped (upgrade path), so the
  # copy is consistent; non-SQLite databases are the operator's
  # own backup responsibility and are called out, not silently
  # skipped.
  # First-install-keep passes the path explicitly: .env does
  # not exist yet at snapshot time, so Get-DbPath would see no
  # DATABASE_URL and skip the snapshot entirely.
  $db = $DbPathOverride
  if (-not $db) { $db = Get-DbPath }
  if (-not $db) {
    Write-Host "注意：DATABASE_URL 不是 SQLite，未做升级前 DB 快照；请自行备份数据库后再升级/降级。"
    return
  }
  if (-not (Test-Path $db)) {
    Write-Host "注意：数据库文件 $db 不存在，跳过 DB 快照。"
    return
  }
  New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
  Copy-Item $db (Join-Path $DestDir "iptv.db") -Force
  foreach ($sfx in @("-wal", "-shm")) {
    if (Test-Path "$db$sfx") { Copy-Item "$db$sfx" (Join-Path $DestDir "iptv.db$sfx") -Force }
  }
  $script:DbSnapshotDir = $DestDir
  $script:DbSnapshotDb = $db
  Write-Host "升级前 DB 快照：$db -> $(Join-Path $DestDir 'iptv.db')"
}
function Restore-DbSnapshot {
  if (-not $script:DbSnapshotDir -or -not $script:DbSnapshotDb) { return $false }
  $snap = Join-Path $script:DbSnapshotDir "iptv.db"
  if (-not (Test-Path $snap)) { return $false }
  $db = $script:DbSnapshotDb
  Remove-Item $db, "$db-wal", "$db-shm" -Force -ErrorAction SilentlyContinue
  Copy-Item $snap $db -Force
  foreach ($sfx in @("-wal", "-shm")) {
    if (Test-Path "$snap$sfx") { Copy-Item "$snap$sfx" "$db$sfx" -Force }
  }
  return $true
}
function Restore-UpgradeBackup {
  # Best-effort restore; every step is guarded so one failure
  # does not mask the rest or the original install error.
  Write-Host "正在还原升级前备份 $($script:BackupDir) 并重启旧版本…"
  try { Stop-TasksAndWait } catch { Write-Host "警告：回滚前停任务失败：$($_.Exception.Message)" }
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    $src = Join-Path $script:BackupDir $b
    if (Test-Path $src) {
      try { Copy-Item $src (Join-Path $InstallDir $b) -Force }
      catch { Write-Host "警告：还原 $b 失败，请手动从 $($script:BackupDir) 恢复。" }
    }
  }
  $siteBak = Join-Path $script:BackupDir "site"
  if (Test-Path $siteBak) {
    try {
      $siteDst = Join-Path $InstallDir "site"
      if (Test-Path $siteDst) { Remove-Item $siteDst -Recurse -Force }
      Copy-Item $siteBak $InstallDir -Recurse -Force
    } catch { Write-Host "警告：还原 site 失败，请手动从 $($script:BackupDir) 恢复。" }
  }
  $envBak = Join-Path $script:BackupDir "env.bak"
  if (Test-Path $envBak) {
    try { Copy-Item $envBak $EnvFile -Force }
    catch { Write-Host "警告：还原 .env 失败，请手动从 $envBak 恢复。" }
  }
  if ($script:OverwriteStarted -and $script:DbSnapshotDir) {
    Write-Host "正在恢复升级前 DB 快照（新版运行期间写入的数据随回滚一并撤销，快照副本保留）…"
    try {
      if (Restore-DbSnapshot) { Write-Host "数据库已恢复到升级前快照。" }
      else { Write-Host "警告：DB 快照不存在或恢复失败，请手动从 $($script:DbSnapshotDir) 恢复。" }
    } catch { Write-Host "警告：DB 快照恢复失败：$($_.Exception.Message)，请手动从 $($script:DbSnapshotDir) 恢复。" }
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
        Remove-Item $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
      }
    }
  } catch {
    Write-Host "警告：旧备份清理未完成，请手动清理 $InstallDir\.bak-*"
  }
}
function Protect-InstallDirAcl {
  # M8: tasks run as SYSTEM, so a standard-token user must not
  # be able to write anything SYSTEM will execute or read as
  # config. Install dir: SYSTEM + Administrators full, Users
  # read/execute only. .env, data and .bak-* (secrets + DB
  # snapshots): SYSTEM + Administrators only, no Users at all.
  # SIDs, not localized group names. Fails closed: if the ACL
  # cannot be set, do not register SYSTEM tasks over a
  # user-writable directory.
  $full = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
  & icacls $InstallDir /inheritance:r /grant:r $full[0] $full[1] "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "收紧安装目录 ACL 失败（$InstallDir），已中止，未注册 SYSTEM 计划任务。" }
  $restricted = @()
  if (Test-Path $EnvFile) { $restricted += $EnvFile }
  $dataDir = Join-Path $InstallDir "data"
  if (Test-Path $dataDir) { $restricted += $dataDir }
  $restricted += @(Get-ChildItem -Path $InstallDir -Directory -Filter ".bak-*" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
  foreach ($target in $restricted) {
    & icacls $target /inheritance:r /grant:r $full[0] $full[1] /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "收紧 $target ACL 失败，已中止，未注册 SYSTEM 计划任务。" }
  }
}
function Invoke-FirstInstallCleanup {
  # B-M2: a failed first install must not solidify as "installed"
  # on rerun; remove tasks/binaries/site/.env/version and restore
  # a backed-up old DB trio as a set.
  Write-Host "首次安装失败，正在清理本次安装文件（可直接重跑重新安装）…"
  foreach ($t in $TaskNames) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
  }
  [void](Wait-ProcessesExit 15)
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
    Remove-Item (Join-Path $InstallDir $b) -Force -ErrorAction SilentlyContinue
  }
  Remove-Item (Join-Path $InstallDir "site") -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item $EnvFile -Force -ErrorAction SilentlyContinue
  Remove-Item $VersionFile -Force -ErrorAction SilentlyContinue
  if ($script:DbBackupPath -and (Test-Path $script:DbBackupPath)) {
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
  if ($gw -match ':([0-9]+)$' -and (Test-ValidPort $Matches[1])) { $currentPort = $Matches[1] }
}

# B-L2: binaries + version without .env is a damaged install, not
# a fresh one (fresh install would mint new secrets over old DB).
if (-not $installed -and (Test-Path $VersionFile) -and (Test-Path (Join-Path $InstallDir "iptv-gateway.exe"))) {
  throw "发现已装二进制与版本号，但 $EnvFile 不存在。请先恢复 .env；确认要全新安装时，先删除 $VersionFile 再重跑。"
}
# 输入早校验（B-L6）：版本拼进 URL/路径，账号密码拼进 .env。
if ($Port -and -not (Test-ValidPort $Port)) { throw "端口无效：$Port（须为 1-65535）" }
if ($Version -and -not (Test-ValidVersion $Version)) { throw "版本无效：$Version（须形如 vX.Y.Z）" }
if ($AdminUser -and -not (Test-ValidCredential $AdminUser)) { throw "管理员账号只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env）" }
if ($AdminPassword -and -not (Test-ValidCredential $AdminPassword)) { throw "管理员密码只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请换一个密码" }
if ($InstallDir -match "[\r\n]") { throw "安装目录不能含换行" }

# B-L16: uninstall (keep .env/data unless -Purge).
if ($Uninstall) {
  foreach ($t in $TaskNames) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
  }
  [void](Wait-ProcessesExit 15)
  foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe", "README.md", ".env.example")) {
    Remove-Item (Join-Path $InstallDir $b) -Force -ErrorAction SilentlyContinue
  }
  Remove-Item (Join-Path $InstallDir "site") -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item $VersionFile -Force -ErrorAction SilentlyContinue
  Get-NetFirewallRule -DisplayName "Muse-IPTV Gateway*" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
  # L2: .bak-* upgrade backups hold env.bak secrets + DB
  # snapshots. Purge removes the whole dir including them;
  # a plain uninstall must say they remain on disk.
  $backupDirs = @(Get-ChildItem -Path $InstallDir -Directory -Filter ".bak-*" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
  if ($Purge) {
    if (Read-YesNoDefaultNo "确认连配置与数据 $InstallDir 一并删除（不可恢复）？") {
      Remove-Item $InstallDir -Recurse -Force
      Write-Host "已卸载 Muse-IPTV（配置、数据与旧备份已删除）。"
    } else {
      Write-Host "已取消 purge；二进制/site/计划任务已卸载，配置与数据保留在 $InstallDir。"
      if ($backupDirs.Count -gt 0) { Write-Host "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）：$($backupDirs -join ', ')" }
    }
  } else {
    Write-Host "已卸载 Muse-IPTV 二进制/site/计划任务；配置与数据保留在 $InstallDir（彻底删除加 -Uninstall -Purge）。"
    if ($backupDirs.Count -gt 0) { Write-Host "注意：旧备份仍在磁盘（含旧 .env 密钥与 DB 快照）：$($backupDirs -join ', ')" }
  }
  exit 0
}

# --- 只改端口（已安装 + -Port，不下载不升级） ---
if ($installed -and $Port -and -not $Version -and -not $Reinstall) {
  if ($Port -eq $currentPort) {
    Write-Host "端口已经是 $Port，无需修改。"
    exit 0
  }
  $gwTask = Get-ScheduledTask -TaskName "Muse-IPTV Gateway" -ErrorAction SilentlyContinue
  $apiTask = Get-ScheduledTask -TaskName "Muse-IPTV API" -ErrorAction SilentlyContinue
  if ($null -ne $apiTask -and $null -eq $gwTask) {
    Write-Host "当前安装是旧版本（没有网关任务），请先重跑脚本升级，再改端口。"
    exit 1
  }
  Set-PortWithRollback $Port
  Show-Summary $Port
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
  if ($Port) {
    if ($Port -ne $currentPort) {
      Write-Host "已是最新版本 $Version。"
      Set-PortWithRollback $Port
      Show-Summary $Port
    } else {
      Write-Host "已是最新版本 $Version，端口已经是 $Port。"
    }
    exit 0
  }
  $newPort = Read-Port $currentPort
  if ($newPort -ne $currentPort) {
    Write-Host "已是最新版本 $Version。"
    Set-PortWithRollback $newPort
    Show-Summary $newPort
    exit 0
  }
  Write-Host "已是最新版本 $Version，无需升级。如需改端口：install.ps1 -Port <新端口>"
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
      throw "已装版本未知（$VersionFile 缺失或无效），无法判断 $Version 是否为降级，默认拒绝安装（数据库迁移不可逆）。手动验证过当前版本时先记录它：Set-Content $VersionFile vX.Y.Z 再重跑；确认要装 $Version 时加 -AllowDowngrade（升级前会自动做 DB 快照）。"
    }
  } elseif (Test-VersionLess $Version $installedVersion) {
    throw "目标版本 $Version 低于已装版本 $installedVersion，默认拒绝降级（数据库迁移不可逆）。确认要降级时加 -AllowDowngrade（升级前会自动做 DB 快照，见 .bak-* 备份目录）。"
  }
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
  if (-not (Test-ValidCredential $adminUserFinal)) { throw "管理员账号只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env）" }
  if (-not (Test-ValidCredential $adminPassFinal)) { throw "管理员密码只能含字母数字与 -_.@%+=:,/（空格与 shell 元字符会破坏 .env），请重新运行换一个密码" }
  Write-Host "端口：$Port"
  Write-Host "管理员账号：$adminUserFinal"
  if ($script:DbKeep) {
    Write-Host "管理员密码：（保留旧库，以旧库为准，本次输入不生效）"
  } else {
    Write-Host "管理员密码：$adminPassFinal"
  }
  Write-Host "------------------------------------------------------"
  $yn = Read-WithDefault "确认无误，开始安装？[Y/n]" "Y"
  if ($yn -match '^[nN]') { Write-Host "已取消，请重新运行脚本。"; exit 0 }
  Write-Host "安装 Muse-IPTV $Version（windows/x86_64）"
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
  throw "无法下载 $Version 的 SHA256SUMS（该版本可能不存在），请用 -Version 指定已有版本。"
}
# B-L8: exact filename field match (substring match could return
# multiple lines and break .Line.Split()).
$shaLines = @(Get-Content (Join-Path $Tmp "SHA256SUMS") -Encoding UTF8)
$__shaMatch = $shaLines | Where-Object { ($_ -split '\s+')[-1] -eq $File } | Select-Object -First 1
if (-not $__shaMatch) {
  $avail = ($shaLines | ForEach-Object { ($_ -split '\s+')[-1] }) -join ", "
  throw "$Version 未提供 windows/x86_64 包 $File（部分发布缺失该架构）。该版本实际提供的包：$avail。请用 -Version 指定上一完整版本，或稍后重试（缺包补齐后重跑即可）。"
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
  cmd /c "gh auth status >nul 2>&1"
  if ($LASTEXITCODE -eq 0) {
    cmd /c "gh attestation --help >nul 2>&1"
    if ($LASTEXITCODE -ne 0) {
      # M4: old gh without the attestation subcommand is a
      # tooling gap, not evidence of tampering.
      Write-Host "警告：本机 gh 版本不支持 attestation 子命令，跳过构建溯源校验（SHA-256 已校验）。升级 gh 后可手动校验：gh attestation verify <包文件> --repo $Repo"
    } else {
      Write-Host "校验构建溯源（gh attestation verify）…"
      $attLog = Join-Path $Tmp "attestation.log"
      cmd /c "gh attestation verify `"$(Join-Path $Tmp $File)`" --repo $Repo > `"$attLog`" 2>&1"
      if ($LASTEXITCODE -eq 0) {
        Write-Host "构建溯源校验通过。"
      } else {
        # M4: "no attestation / cannot check" (pre-attestation
        # releases, offline, rate-limited) warns and continues
        # on the SHA-256 check; only an actual verification
        # mismatch is fatal. Both name the explicit opt-out.
        $attOut = ""
        if (Test-Path $attLog) { $attOut = (Get-Content $attLog -Raw -Encoding UTF8) }
        if ($attOut -match '(?i)no attestation|not found|unknown command|unknown flag|connection|timeout|timed out|dial|dns|network|rate limit|403|404|eof') {
          Write-Host "警告：无法完成构建溯源校验（该版本可能没有 attestation，或当前离线/gh 受限），已按 SHA-256 校验继续。gh 输出：$attOut"
          Write-Host "如需严格校验，请联网并升级 gh 后手动运行：gh attestation verify <包文件> --repo $Repo"
        } else {
          throw "构建溯源校验不通过，包来源不可信，已中止（未做任何修改）。gh 输出：$attOut 确认包来自官方 Release 且要跳过此校验时，加 -SkipAttestation 重跑。"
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
$ExtractDir = Join-Path $Tmp "pkg"
Expand-Archive -Path (Join-Path $Tmp $File) -DestinationPath $ExtractDir -Force
$PkgDir = Join-Path $ExtractDir "muse-iptv-$Version-windows-x86_64"
if (-not (Test-Path $PkgDir)) { $PkgDir = $ExtractDir }
foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
  if (-not (Test-Path (Join-Path $PkgDir $b))) {
    throw "错误：Release 包 $File 里没有 $b（该版本太旧，不含单端口网关），未做任何修改，请用更新的版本。"
  }
}
foreach ($f in @("iptv-portal.js", "iptv-portal.wasm", "iptv-admin.js", "iptv-admin.wasm")) {
  if (-not (Test-Path (Join-Path $PkgDir "site\pkg\$f"))) {
    throw "错误：Release 包 $File 里缺少前端产物 site\pkg\$f，包不完整，未做任何修改。"
  }
}
# M1: the whole overwrite/config/task segment runs in
# try/catch. Upgrade: back up first, stop tasks, snapshot the
# DB, then overwrite; any failure restores the backup and
# restarts the old version. First install: any failure (not
# just health) runs the cleanup so a half-install cannot
# solidify as "installed" on rerun.
try {
if ($installed) { Backup-UpgradeInstall }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "data") | Out-Null
# M8: tighten ACL before any SYSTEM task can run from here
# (again before Register-ScheduledTask, once .env exists).
if (-not $NoService) { Protect-InstallDirAcl }
# 升级时先停任务并等进程退出，否则运行中的 exe 占着文件。
if ($installed) {
  Stop-TasksAndWait
  Snapshot-Db (Join-Path $script:BackupDir "db-snapshot")
} elseif ($script:ExistingDbAction -eq "keep" -and (Test-Path (Join-Path $InstallDir "data\iptv.db"))) {
  Snapshot-Db (Join-Path $InstallDir "data\.pre-install-db-snapshot-$(Get-Date -Format 'yyyyMMddHHmmss')") (Join-Path $InstallDir "data\iptv.db")
}
$script:OverwriteStarted = $true
foreach ($b in @("iptv-api.exe", "iptv-worker.exe", "iptv-portal.exe", "iptv-admin.exe", "iptv-gateway.exe")) {
  Copy-Item (Join-Path $PkgDir $b) (Join-Path $InstallDir $b) -Force
}
foreach ($doc in @("README.md", ".env.example")) {
  if (Test-Path (Join-Path $PkgDir $doc)) {
    Copy-Item (Join-Path $PkgDir $doc) (Join-Path $InstallDir $doc) -Force
  }
}
# Replace site as a whole (copying into an existing site\ would
# nest site\site and hydrate would 404).
$siteDst = Join-Path $InstallDir "site"
if (Test-Path $siteDst) { Remove-Item $siteDst -Recurse -Force }
Copy-Item (Join-Path $PkgDir "site") $InstallDir -Recurse -Force
foreach ($f in @("iptv-portal.js", "iptv-portal.wasm", "iptv-admin.js", "iptv-admin.wasm")) {
  if (-not (Test-Path (Join-Path $InstallDir "site\pkg\$f"))) {
    throw "错误：安装后缺少前端产物 site\pkg\$f。"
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
LEPTOS_SITE_ROOT=$InstallDir\site
IPTV_ADMIN_USER=$adminUserFinal
IPTV_ADMIN_PASSWORD=$adminPassFinal
"@
  Write-Utf8NoBom $EnvFile ($envText -split "`r?`n")
} else {
  # 升级：保留原 .env，只做单端口布局迁移 + 本次改的端口。
  Set-EnvValue $EnvFile "GATEWAY_BIND_ADDR" "0.0.0.0:$Port"
  $bind = Get-EnvValue $EnvFile "BIND_ADDR"
  if ($bind -like "0.0.0.0:*") { Set-EnvValue $EnvFile "BIND_ADDR" "127.0.0.1:8080" }
  $pb = Get-EnvValue $EnvFile "PORTAL_BASE_URL"
  # B-M10: default-form origin follows the port; custom domain kept.
  if ($pb -match '^http://(127\.0\.0\.1|localhost):\d+$') { Set-EnvValue $EnvFile "PORTAL_BASE_URL" "http://127.0.0.1:$Port" }
  if ((Get-EnvValue $EnvFile "IPTV_PORTAL_ADDR") -like "0.0.0.0:*") { Set-EnvValue $EnvFile "IPTV_PORTAL_ADDR" "127.0.0.1:18081" }
  if ((Get-EnvValue $EnvFile "IPTV_ADMIN_ADDR") -like "0.0.0.0:*") { Set-EnvValue $EnvFile "IPTV_ADMIN_ADDR" "127.0.0.1:18082" }
  if ((Get-EnvValue $EnvFile "LEPTOS_SITE_ADDR") -like "0.0.0.0:*") { Set-EnvValue $EnvFile "LEPTOS_SITE_ADDR" "127.0.0.1:18081" }
  if (-not (Get-EnvValue $EnvFile "IPTV_PORTAL_ADDR")) { Set-EnvValue $EnvFile "IPTV_PORTAL_ADDR" "127.0.0.1:18081" }
  if (-not (Get-EnvValue $EnvFile "IPTV_ADMIN_ADDR")) { Set-EnvValue $EnvFile "IPTV_ADMIN_ADDR" "127.0.0.1:18082" }
  if (-not (Get-EnvValue $EnvFile "IPTV_PORTAL_BASE")) { Set-EnvValue $EnvFile "IPTV_PORTAL_BASE" "http://127.0.0.1:18081" }
  if (-not (Get-EnvValue $EnvFile "IPTV_ADMIN_BASE")) { Set-EnvValue $EnvFile "IPTV_ADMIN_BASE" "http://127.0.0.1:18082" }
  # B4：升级补前端产物位置（旧 .env 没有这一行时才写）。
  if (-not (Get-EnvValue $EnvFile "LEPTOS_SITE_ROOT")) { Set-EnvValue $EnvFile "LEPTOS_SITE_ROOT" "$InstallDir\site" }
  Write-Host "配置文件已存在：$EnvFile（保留原密钥与管理员密码，已按单端口布局迁移）"
}
# B-M2/B-M1: back up the old DB trio before starting services:
# stop tasks and wait for exit first (no WAL split), unique name,
# wal/shm failure puts the main file back and aborts.
if (-not $installed -and $script:ExistingDbAction -eq "backup") {
  $dbPath = Join-Path $InstallDir "data\iptv.db"
  if (Test-Path $dbPath) {
    foreach ($t in $TaskNames) {
      Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    }
    if (-not (Wait-ProcessesExit 30)) {
      throw "停止任务后进程未退出，放弃改名旧数据库（旧库未动）。"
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
if ($userPath -notlike "*$InstallDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
  Write-Host "已把 $InstallDir 加入用户 PATH（新开终端生效）"
}
if (-not $NoService) {
  Protect-InstallDirAcl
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
  Write-VersionFile $Version
  Update-FirewallRule $Port
} else {
  # B-L3: no health check ran, do not claim the version.
  Write-Host "跳过服务安装（未做健康检查，不写版本号）。手动启动（在 $InstallDir 下依次运行）："
  Write-Host "  iptv-worker.exe / iptv-api.exe / iptv-portal.exe / iptv-admin.exe / iptv-gateway.exe"
  Write-Host "  健康检查：Invoke-RestMethod http://127.0.0.1:$Port/healthz（status ok 且 version 为 $($Version -replace '^v','')）"
  Write-Host "  验证通过后记录版本：Set-Content $VersionFile $Version"
}
if ($installed) {
  Prune-Backups
} elseif ($script:DbSnapshotDir) {
  Remove-Item $script:DbSnapshotDir -Recurse -Force -ErrorAction SilentlyContinue
  $script:DbSnapshotDir = ""
}
} catch {
  $installError = $_
  if (-not $installed) {
    try { Invoke-FirstInstallCleanup }
    catch { Write-Host "警告：首次安装清理未完成：$($_.Exception.Message)，请手动检查 $InstallDir。" }
  } elseif ($script:BackupComplete) {
    Restore-UpgradeBackup
  } elseif ($script:OverwriteStarted) {
    Write-Host "警告：没有完整的升级前备份，无法自动回滚；已装文件保留在 $InstallDir，请手动处理后重跑脚本。"
  }
  Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
  throw $installError
}
Show-Summary $Port
if ($installed) { Write-Host "升级完成：Muse-IPTV $Version" } else { Write-Host "安装完成：Muse-IPTV $Version" }
Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
