<#
.SYNOPSIS
  Airtight kill switch for Windows (Windows Defender Firewall)

.DESCRIPTION
  Adds Block rules on every physical network card whose destination is
  everything except the LAN, first-hop proxy nodes and bootstrap DNS.
  In Windows Firewall a Block rule beats any Allow rule, so other programs'
  allow rules cannot get around it. The TUN (Wintun) is not a physical card,
  so it is unaffected: if the proxy dies, the TUN goes with it and nothing gets out.
  Firewall rules persist across reboots, so the time before the proxy starts is covered.

  Messages are in English by default and in Chinese when the Windows display
  language is Chinese or $env:AIRTIGHT_LANG = 'zh'.

.EXAMPLE
  # Run in an administrator PowerShell
  .\airtight.ps1 Detect                      # find the running core, its config and the TUN
  .\airtight.ps1 Doctor                      # check this PC for system-level leak paths
  .\airtight.ps1 Up -Config auto             # read the config from the running core (recommended)
  .\airtight.ps1 Up -Config "C:\path\profile.yaml" [-NodesFile nodes.txt] [-NoLan] [-AllowLanDns] [-NoCoreDirect]
  .\airtight.ps1 Nodes -Config auto          # preview the first-hop addresses to allow
  # Bootstrap DNS is read from the config (dns.default-nameserver / proxy-server-nameserver); -Bootstrap overrides it
  .\airtight.ps1 Pause -Seconds 120          # allow direct traffic (Wi-Fi sign-in), restore when done or on Ctrl-C
  .\airtight.ps1 Refresh | Status | Down
  .\airtight.ps1 Guard [-Loop]               # put back rules that were removed or changed, and cover a new card, from the
                                             # saved rule set only (no new DNS, no new addresses); never turns the switch on
  .\airtight.ps1 InstallGuard                # run Guard -Loop as SYSTEM from startup (copy in %ProgramFiles%\Airtight)
  .\airtight.ps1 InstallHelper -User NAME    # off by default: let one standard user start fixed commands (Up, UpNoCoreDirect,
                                             # Down, Pause, Refresh, Status) as SYSTEM tasks under \Airtight\, nobody else
  .\airtight.ps1 UninstallGuard | UninstallHelper
  # Down turns the switch off but leaves the guard and the helper installed; UninstallGuard / UninstallHelper remove them.
  # The guard's last result is in %ProgramData%\Airtight\guard.json, a helper command's output in helper-<Name>.txt.

.NOTES
  中文说明（以管理员身份运行 PowerShell）：
  Detect / Doctor                 识别运行中的内核、配置与 TUN / 检查系统级泄漏途径
  Up -Config auto                 启用（推荐从运行中的内核读取配置）；Refresh 按上次参数重建；Status 查看；Down 关闭
  Pause -Seconds 120              临时放行直连（Wi-Fi 认证），到时或 Ctrl-C 自动恢复
  Guard [-Loop]                   守护：规则被删除或改动、或出现新网卡时，只按已保存的规则集恢复（不重新解析 DNS、
                                  不新增放行地址，只会恢复或收紧）；kill switch 关闭时什么也不做，绝不自行开启
  InstallGuard / UninstallGuard   安装 / 卸载开机以 SYSTEM 运行的 Guard -Loop 计划任务（脚本副本在 %ProgramFiles%\Airtight）
  InstallHelper -User 用户名       默认关闭：只允许这一个普通用户启动固定命令（Up、UpNoCoreDirect、Down、Pause、Refresh、
                                  Status），以 SYSTEM 计划任务运行，不接受调用者参数，不开网络端口；UninstallHelper 卸载
  Down 只关闭 kill switch，守护和助手仍保持安装；用 UninstallGuard / UninstallHelper 卸载它们。
  守护的最近结果在 %ProgramData%\Airtight\guard.json，助手命令的输出在 helper-<名称>.txt。
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('Up', 'Refresh', 'Down', 'Status', 'Detect', 'Doctor', 'Nodes', 'Pause',
               'Guard', 'InstallGuard', 'UninstallGuard', 'InstallHelper', 'UninstallHelper')]
  [string]$Action = 'Status',
  [string[]]$Config = @(),
  [string]$NodesFile,
  [switch]$NoLan,
  [switch]$AllowLanDns,
  [switch]$NoCoreDirect,
  [int]$Seconds = 120,
  [switch]$Loop,
  [string]$User,
  [string[]]$Bootstrap = @('223.5.5.5', '223.6.6.6', '1.12.12.12', '120.53.53.53', '119.29.29.29')
)

$ErrorActionPreference = 'Stop'

# Language: English by default, Chinese for a Chinese Windows display language or AIRTIGHT_LANG=zh
$script:Zh = $(if ($env:AIRTIGHT_LANG) { $env:AIRTIGHT_LANG } else { (Get-UICulture).Name }) -like 'zh*'
function L([string]$En, [string]$Cn) { if ($script:Zh) { $Cn } else { $En } }
$script:BootstrapBound = $PSBoundParameters.ContainsKey('Bootstrap')
# Security descriptor for "everyone except LocalSystem": a Block rule with it does not apply to SYSTEM processes
$SkipSystemSddl = 'D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)'
$Group    = 'Airtight'
$StateDir = Join-Path $env:ProgramData 'Airtight'
$ArgsFile = Join-Path $StateDir 'windows.args.json'
$ActiveFile = Join-Path $StateDir 'active'
# What the guard trusts lives in a folder only SYSTEM and Administrators can open
$PrivDir    = Join-Path $StateDir 'private'
$PausedFile = Join-Path $PrivDir 'paused'        # end of a Pause, so the guard leaves the disabled rules alone until then
$RulesFile  = Join-Path $PrivDir 'rules.json'    # the rule set last applied, which the guard puts back
$FpFile     = Join-Path $PrivDir 'rules.fp'      # SHA-256 of that rule set as Windows reports it
$LockFile   = Join-Path $PrivDir 'rules.lock'    # one command at a time changes the rules
$GuardFile  = Join-Path $StateDir 'guard.json'
$HelperFile = Join-Path $StateDir 'helper.json'
$InstallDir      = Join-Path $env:ProgramFiles 'Airtight'
$InstalledScript = Join-Path $InstallDir 'airtight.ps1'
$TaskFolderName  = 'Airtight'
$TaskPath        = '\Airtight\'
$PsExe     = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$CmdExe    = Join-Path $env:SystemRoot 'System32\cmd.exe'
$AdminSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'      # tasks and folders: SYSTEM and Administrators only
$SelfPath  = $PSCommandPath
# The helper's fixed commands: a task takes no arguments from whoever starts it
$HelperTasks = [ordered]@{
  Up             = 'Up -Config auto'
  UpNoCoreDirect = 'Up -Config auto -NoCoreDirect'
  Down           = 'Down'
  Pause          = 'Pause -Seconds 120'
  Refresh        = 'Refresh'
  Status         = 'Status'
}

$Lan4    = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255/32')
$LanDns4 = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
$CoreRe  = '^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore)(\.exe)?$'
$TunRe   = 'Wintun|Meta|Mihomo|Clash|sing-box|FlClash'

# ------------------------------------------------------------------ node parsing
# Parse the proxies list, telling first hops from landings (nodes with dialer-proxy)
# Landings are reached only through the chain and never allowed direct: a config mistake would show the landing provider your real IP
function Get-Servers([string[]]$Files, [ValidateSet('First', 'Landing')][string]$Mode = 'First') {
  $serverRe = '[\s{,]server:\s*["'']?([^"'',}\s]+)'
  foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) { throw (L "Cannot read config: $f" "无法读取配置：$f") }
    $items = New-Object System.Collections.Generic.List[string]
    $inList = $false; $indent = -1; $cur = $null
    foreach ($line in Get-Content -LiteralPath $f -Encoding UTF8) {
      if ($line -match '^[^\s#-]') {
        if ($cur) { $items.Add($cur); $cur = $null }
        $inList = $line -match '^proxies:\s*$'; $indent = -1; continue
      }
      if (-not $inList) { continue }
      if ($line -match '^( *- )') {
        $len = $Matches[1].Length
        if ($indent -lt 0) { $indent = $len }
        if ($len -eq $indent) { if ($cur) { $items.Add($cur) }; $cur = " $line"; continue }
      }
      if ($null -ne $cur) { $cur += " $line" }
    }
    if ($cur) { $items.Add($cur) }
    foreach ($it in $items) {
      $isLanding = $it -match 'dialer-proxy:\s*[^\s,}]'
      if (($Mode -eq 'Landing') -ne $isLanding) { continue }
      if ($it -match $serverRe) { $Matches[1] }
    }
  }
}

function Resolve-Node([string]$HostName) {
  $ip = $null
  if ([System.Net.IPAddress]::TryParse(($HostName -split '/')[0], [ref]$ip)) { return $HostName }
  try {
    Resolve-DnsName -Name $HostName -Type A -DnsOnly -ErrorAction Stop |
      Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }
  } catch { Write-Warning (L "Cannot resolve: $HostName" "解析失败：$HostName") }
}

function ConvertTo-UInt32([string]$Ip) {
  $b = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
  [array]::Reverse($b)
  return [uint64][BitConverter]::ToUInt32($b, 0)
}

function ConvertFrom-UInt32([uint64]$N) {
  $b = [BitConverter]::GetBytes([uint32]$N)
  [array]::Reverse($b)
  return ([System.Net.IPAddress]::new($b)).ToString()
}

# CIDR or a single IPv4 → [start, end]
function Get-Range([string]$Cidr) {
  $parts = $Cidr -split '/'
  $base  = ConvertTo-UInt32 $parts[0]
  $len   = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
  $size  = [uint64][math]::Pow(2, 32 - $len)
  $start = $base - ($base % $size)
  return , @($start, ($start + $size - 1))
}

# Every range in 0.0.0.0–255.255.255.255 outside the allowed addresses
function Get-BlockRanges([string[]]$Allowed) {
  # Keep ranges as objects so PowerShell doesn't unroll a one-element array
  $ranges = @(foreach ($a in $Allowed) {
      $r = Get-Range $a
      [pscustomobject]@{ S = [uint64]$r[0]; E = [uint64]$r[1] }
    }) | Sort-Object S
  $out = New-Object System.Collections.Generic.List[string]
  [uint64]$cursor = 0
  foreach ($r in @($ranges)) {
    if ($r.S -gt $cursor) { $out.Add("$(ConvertFrom-UInt32 $cursor)-$(ConvertFrom-UInt32 ($r.S - 1))") }
    if ($r.E + 1 -gt $cursor) { $cursor = $r.E + 1 }
  }
  if ($cursor -le 4294967295) { $out.Add("$(ConvertFrom-UInt32 $cursor)-255.255.255.255") }
  return $out.ToArray()
}

function Get-PhysicalAliases {
  # A firewall rule can only name a card that has an IP interface: a disabled card, or one unbound from
  # TCP/IP, makes New-NetFirewallRule fail with "The specified interface was not found". Such a card
  # carries no traffic, so leave it out and say so; Refresh picks it up once it is turned on.
  $ip = @(Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object InterfaceAlias)
  Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -notmatch "$TunRe|TAP|WireGuard" } |
    ForEach-Object {
      if ($ip -contains $_.Name) { $_.Name }
      else { Write-Warning (L "Network card $($_.Name) is off or has no IP, so it is left out; run Refresh after turning it on" "网卡 $($_.Name) 已停用或没有 IP，暂不纳入；启用后请执行 Refresh") }
    }
}

# ------------------------------------------------------------------ client detection
# Read -d / -f from the running core's command line, whatever the client is
# Parse -d (working dir) and -f (config file) from the core's command line; quoted paths and spaces are supported
function Split-CoreCommandLine([string]$CommandLine) {
  $dir = $null; $file = $null
  if ($CommandLine -match '\s-d\s+(?:"([^"]+)"|(\S+))') { $dir = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
  if ($CommandLine -match '\s-f\s+(?:"([^"]+)"|(\S+))') { $file = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
  if ($file -and -not [System.IO.Path]::IsPathRooted($file) -and $dir) { $file = Join-Path $dir $file }
  if (-not $file -and $dir -and (Test-Path -LiteralPath (Join-Path $dir 'config.yaml'))) { $file = Join-Path $dir 'config.yaml' }
  [pscustomobject]@{ Dir = $dir; File = $file }
}

function Get-CoreProcesses {
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match $CoreRe } |
    ForEach-Object {
      $a = Split-CoreCommandLine ([string]$_.CommandLine)
      $owner = $null
      try { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop; $owner = $o.User } catch { }
      [pscustomobject]@{ Pid = $_.ProcessId; Name = $_.Name; Dir = $a.Dir; File = $a.File; Owner = $owner }
    }
}

function Get-KnownDirs {
  @(
    (Join-Path $env:APPDATA 'io.github.clash-verge-rev.clash-verge-rev'),
    (Join-Path $env:APPDATA 'mihomo-party'),
    (Join-Path $env:APPDATA 'clash-party'),
    (Join-Path $env:APPDATA 'com.follow\clash'),
    (Join-Path $env:USERPROFILE '.config\mihomo'),
    (Join-Path $env:USERPROFILE '.config\clash')
  )
}

function Get-YamlWithProxies([string]$Dir) {
  Get-ChildItem -LiteralPath $Dir -Recurse -Depth 3 -Filter *.yaml -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -lt 20MB } |
    Where-Object { Select-String -LiteralPath $_.FullName -Pattern '^proxies:' -List -Quiet } |
    ForEach-Object { $_.FullName }
}

function Get-AutoConfigs {
  $found = @()
  foreach ($p in @(Get-CoreProcesses)) {
    if ($p.File -and (Test-Path -LiteralPath $p.File)) { $found += $p.File }
    if ($p.Dir -and (Test-Path -LiteralPath $p.Dir)) { $found += Get-YamlWithProxies $p.Dir }
  }
  if (-not $found) {
    foreach ($d in Get-KnownDirs) { if (Test-Path -LiteralPath $d) { $found += Get-YamlWithProxies $d } }
  }
  $found | Sort-Object -Unique
}

function Expand-Config([string[]]$Paths) {
  $out = @()
  foreach ($c in $Paths) {
    if ($c -eq 'auto') {
      $auto = @(Get-AutoConfigs)
      if (-not $auto) { throw (L 'No config found automatically: start your proxy client first, or pass -Config FILE' '未自动识别到配置：请先启动代理客户端，或用 -Config 指定文件') }
      Write-Host (L "airtight: found $($auto.Count) config file(s)" "airtight: 自动识别到 $($auto.Count) 个配置文件")
      $out += $auto
    } else { $out += $c }
  }
  $out
}

# Return the first-hop IPv4 addresses to allow
# Bootstrap DNS from the config: IPv4 addresses under dns.default-nameserver and dns.proxy-server-nameserver
function Get-BootstrapServers([string[]]$Files) {
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($f in $Files) {
    $inDns = $false; $key = $false
    foreach ($line in Get-Content -LiteralPath $f) {
      if ($line -match '^[^\s#]') { $inDns = $line -match '^dns:\s*$'; $key = $false; continue }
      if (-not $inDns) { continue }
      if ($line -match '^  [A-Za-z-]+:') { $key = $line -match '^  (default-nameserver|proxy-server-nameserver):' }
      if ($key) { foreach ($m in [regex]::Matches($line, '\d+\.\d+\.\d+\.\d+')) { $out.Add($m.Value) } }
    }
  }
  @($out | Sort-Object -Unique)
}

function Get-FirstHopNodes {
  $script:LandAddrs = @()
  $files = @(Expand-Config $Config)
  $script:ConfigFiles = $files
  $hosts = @()
  if ($files.Count) { $hosts += Get-Servers $files 'First' }
  if ($NodesFile)   { $hosts += Get-Content $NodesFile | Where-Object { $_ -and $_ -notmatch '^\s*#' } }
  $hosts = $hosts | ForEach-Object { $_.Trim() } | Sort-Object -Unique
  if (-not $hosts) { throw (L 'Give at least -Config (auto works) or -NodesFile' '至少提供 -Config（可用 auto）或 -NodesFile') }
  $nodes = @($hosts | ForEach-Object { Resolve-Node $_ } | Where-Object { $_ -notmatch ':' } | Sort-Object -Unique)

  # Chain proxies: landing addresses stay out of the allowlist
  if ($files.Count) {
    $landHosts = @(Get-Servers $files 'Landing' | Sort-Object -Unique)
    if ($landHosts) {
      foreach ($h in $landHosts) {
        $tmp = $null
        if (-not [System.Net.IPAddress]::TryParse($h, [ref]$tmp)) { Write-Warning (L "Landing node $h is a domain, so resolving it goes through local DNS (use an IP instead)" "落地节点 $h 使用域名，解析会经过本地 DNS（建议改写为 IP）") }
      }
      $land = @($landHosts | ForEach-Object { Resolve-Node $_ } | Sort-Object -Unique)
      $overlap = @($nodes | Where-Object { $land -contains $_ })
      if ($overlap) { Write-Warning (L "These addresses are both a first hop and a landing, so they are treated as landings (not allowed): $($overlap -join ', ')" "以下地址同时是第一跳与落地，已按落地处理（不放行）：$($overlap -join ', ')") }
      $nodes = @($nodes | Where-Object { $land -notcontains $_ })
      $script:LandAddrs = @($land | Where-Object { $_ -notmatch ':' })
      Write-Host (L "airtight: found $($land.Count) landing address(es) (chain proxy): only first hops are allowed, landings never go direct" "airtight: 识别到 $($land.Count) 个落地地址（链式代理）：只放行第一跳，落地不允许直连")
    }
  }
  $nodes
}

# ------------------------------------------------------------------ state, rule sets, locks
# Run a native program without Windows PowerShell 5.1 turning its stderr into a terminating error
function Invoke-Native([string]$FilePath, [string[]]$ArgumentList) {
  $ErrorActionPreference = 'Continue'
  $text = & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" }
  [pscustomobject]@{ Code = $LASTEXITCODE; Text = (@($text) -join ' ') }
}

# Owner Administrators; SYSTEM and Administrators full control, Users read and execute (-UsersRead) or nothing;
# nothing inherited, and the files inside follow
function Set-AdminOnlyDir([string]$Path, [switch]$UsersRead) {
  $null = Invoke-Native 'icacls.exe' @($Path, '/setowner', '*S-1-5-32-544', '/Q')
  $null = Invoke-Native 'icacls.exe' @($Path, '/reset', '/Q')     # drops explicit entries anyone else added
  $grant = @('*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
  if ($UsersRead) { $grant += '*S-1-5-32-545:(OI)(CI)RX' }
  $r = Invoke-Native 'icacls.exe' (@($Path, '/inheritance:r', '/grant:r') + $grant + '/Q')
  if ($r.Code -ne 0) { throw (L "Cannot set the permissions of ${Path}: $($r.Text)" "无法设置 $Path 的权限：$($r.Text)") }
  if (Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue) {
    $null = Invoke-Native 'icacls.exe' @((Join-Path $Path '*'), '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')
    $null = Invoke-Native 'icacls.exe' @((Join-Path $Path '*'), '/reset', '/T', '/C', '/Q')
  }
}

function Test-AdminOnlyDir([string]$Path) {
  try {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    return ($acl.AreAccessRulesProtected -and ($owner -eq 'S-1-5-32-544' -or $owner -eq 'S-1-5-18'))
  } catch { return $false }
}

function Test-TrustedOwner([string]$Path) {
  try {
    $o = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    return ($o -eq 'S-1-5-18' -or $o -eq 'S-1-5-32-544' -or $o -eq [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
  } catch { return $false }
}

# %ProgramData% lets every user create files in a new folder. The guard runs as SYSTEM and trusts what is in
# this one, so it is closed to writes by anyone but SYSTEM and Administrators (everyone may still read it), and
# what the guard acts on is kept in private\, which nobody else can even open.
function Protect-StateDir {
  if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Force -Path $StateDir | Out-Null }
  if (-not (Test-AdminOnlyDir $StateDir)) {
    try { Set-AdminOnlyDir $StateDir -UsersRead } catch { Write-Warning $_.Exception.Message }
  }
  if (-not (Test-Path -LiteralPath $PrivDir)) { New-Item -ItemType Directory -Force -Path $PrivDir | Out-Null }
  if (-not (Test-AdminOnlyDir $PrivDir)) {
    # a pause marker someone else left while the folder was open would keep the guard quiet
    if ((Test-Path -LiteralPath $PausedFile) -and -not (Test-TrustedOwner $PausedFile)) { Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue }
    try { Set-AdminOnlyDir $PrivDir } catch { Write-Warning $_.Exception.Message }
  }
}

# Write a file in one step (temp file, then a rename over the old one), UTF-8 without a BOM
function Write-AtomicFile([string]$Path, [string]$Text) {
  $dir = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  $tmp = "$Path.$PID.tmp"
  [System.IO.File]::WriteAllText($tmp, $Text, [System.Text.UTF8Encoding]::new($false))
  $attempt = 0
  while ($true) {
    try { Move-Item -LiteralPath $tmp -Destination $Path -Force; return }
    catch {
      # a reader may hold the old file open for a moment
      if (++$attempt -ge 20) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; throw }
      Start-Sleep -Milliseconds 100
    }
  }
}

# One command at a time changes the rules (Up, Refresh, Down, Pause, the guard). The lock is an open file, so
# it goes away with the process that held it, even one that was killed.
function Enter-RuleLock([int]$TimeoutSeconds = 60) {
  Protect-StateDir
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  while ($true) {
    try {
      return [System.IO.File]::Open($LockFile, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    } catch {
      if ($sw.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw (L 'Another Airtight command is changing the rules; try again in a moment' '另一个 Airtight 命令正在修改规则，请稍后再试') }
      Start-Sleep -Milliseconds 200
    }
  }
}

function New-RuleSpec([string]$DisplayName, [string[]]$RemoteAddress, [string]$Protocol, [string[]]$RemotePort, [string]$LocalUser, [bool]$Bound) {
  [pscustomobject]@{
    DisplayName   = $DisplayName
    RemoteAddress = @($RemoteAddress | Where-Object { $_ })
    Protocol      = $Protocol
    RemotePort    = @($RemotePort | Where-Object { $_ })
    LocalUser     = $LocalUser
    Bound         = $Bound         # true: on the physical cards only
  }
}

# Create a rule set next to the old one, then remove the old one by name: there is never a moment with no rules.
# Every rule is an outbound Block rule, whatever the spec says, so a saved set can only ever block.
function New-AirtightRules([object[]]$Rules, [string[]]$Aliases) {
  $old = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | ForEach-Object Name)
  foreach ($r in $Rules) {
    $p = @{ DisplayName = [string]$r.DisplayName; Group = $Group; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any' }
    if ($r.Bound) { $p.InterfaceAlias = $Aliases }
    $addr = @($r.RemoteAddress | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($addr.Count) { $p.RemoteAddress = $addr }
    if ($r.Protocol) { $p.Protocol = [string]$r.Protocol }
    $ports = @($r.RemotePort | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($ports.Count) { $p.RemotePort = $ports }
    if ($r.LocalUser) { $p.LocalUser = [string]$r.LocalUser }
    New-NetFirewallRule @p | Out-Null
  }
  foreach ($n in $old) { Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }
}

function Join-Sorted($Items) {
  [string[]]$a = @($Items | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
  [System.Array]::Sort($a, [System.StringComparer]::Ordinal)
  $a -join ','
}

# The rule set as Windows reports it: a SHA-256 over every rule's name and filters (but not which cards a rule
# names, only whether it is bound to cards), and for each bound rule the cards it covers.
# Ordinal sorting, so Windows PowerShell 5.1 (the guard) and PowerShell 7 agree.
function Get-RuleState {
  $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
  $lines = New-Object System.Collections.Generic.List[string]
  $bound = New-Object System.Collections.Generic.List[object]
  foreach ($r in $rules) {
    $a = $r | Get-NetFirewallAddressFilter
    $pf = $r | Get-NetFirewallPortFilter
    $i = $r | Get-NetFirewallInterfaceFilter
    $sf = $r | Get-NetFirewallSecurityFilter
    $cards = @($i.InterfaceAlias | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $isBound = $cards.Count -gt 0 -and -not ($cards.Count -eq 1 -and $cards[0] -eq 'Any')
    $where = if ($isBound) { 'cards' } else { 'any' }
    $lines.Add(([string]$r.DisplayName, [string]$r.Direction, [string]$r.Action, [string]$r.Enabled, [string]$r.Profile,
        (Join-Sorted $a.RemoteAddress), [string]$pf.Protocol, (Join-Sorted $pf.RemotePort), [string]$sf.LocalUser, $where) -join '|')
    if ($isBound) { $bound.Add([pscustomobject]@{ Name = [string]$r.DisplayName; Cards = $cards }) }
  }
  [string[]]$sorted = $lines.ToArray()
  [System.Array]::Sort($sorted, [System.StringComparer]::Ordinal)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($sorted -join "`n")))
  [pscustomobject]@{
    Count       = $rules.Count
    Fingerprint = (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
    Bound       = $bound.ToArray()
  }
}

# ------------------------------------------------------------------ commands
function Invoke-Up {
  $nodes = @(Get-FirstHopNodes)
  if (-not $nodes) { throw (L 'No IPv4 first-hop node address resolved; refusing to turn on (the proxy itself would be blocked)' '没有解析到任何 IPv4 第一跳节点地址，拒绝启用（否则代理也会被挡住）') }

  # Use the config's bootstrap DNS unless -Bootstrap was given
  if (-not $script:BootstrapBound -and $script:ConfigFiles.Count) {
    $boot = @(Get-BootstrapServers $script:ConfigFiles)
    if ($boot) {
      $script:Bootstrap = $boot; $Bootstrap = $boot
      Write-Host (L "airtight: bootstrap DNS from the config: $($boot -join ', ')" "airtight: 使用配置中的引导 DNS：$($boot -join ', ')")
    }
  }
  $allowed = @($nodes) + $Bootstrap
  if (-not $NoLan) { $allowed += $Lan4 }
  $block4 = Get-BlockRanges $allowed

  $aliases = @(Get-PhysicalAliases)
  if (-not $aliases) { throw (L 'No physical network card found' '未找到物理网卡') }

  # The rule set, kept in rules.json so the guard can put back exactly this set without resolving anything.
  # The proxy core's own connections (to nodes, and DIRECT rules such as your own country's sites) leave on the
  # physical card too. A core running as SYSTEM (client service mode) is skipped by the egress rule, so those keep
  # working; every other process is still blocked. -NoCoreDirect blocks SYSTEM as well.
  $spec = New-Object System.Collections.Generic.List[object]
  $egressUser = if ($NoCoreDirect) { '' } else { $SkipSystemSddl }
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block non-TUN egress (IPv4)' -RemoteAddress $block4 -LocalUser $egressUser -Bound $true))
  # Landings are only ever reached through the front, so nothing, not even the core, may connect to them directly
  if ($script:LandAddrs) {
    $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block direct to landing nodes' -RemoteAddress $script:LandAddrs -Bound $true))
  }
  # IPv6: nodes are almost always IPv4, so block all global unicast IPv6 on physical cards
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block IPv6 on physical cards' -RemoteAddress @('2000::/3') -Bound $true))
  # Stop queries that skip the TUN and go to the router or LAN DNS (Windows smart multi-homed resolution does this)
  if (-not $NoLan -and -not $AllowLanDns) {
    foreach ($proto in 'UDP', 'TCP') {
      $spec.Add((New-RuleSpec -DisplayName "Airtight · Block LAN DNS ($proto)" -RemoteAddress $LanDns4 -Protocol $proto -RemotePort @('53', '853') -Bound $true))
    }
  }
  # DoT (853): keep the system and browsers from getting around the TUN's DNS hijack (on every interface)
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block DoT 853' -Protocol 'TCP' -RemotePort @('853') -Bound $false))

  $lock = Enter-RuleLock 60
  try {
    Write-AtomicFile $RulesFile (ConvertTo-Json -InputObject ([pscustomobject]@{ Version = 1; Rules = $spec.ToArray() }) -Depth 6)
    # Refresh replaces the rules without a gap: the new set is created next to the old one, then the old one is
    # removed by name. Removing first would leave a moment with no rules at all, when traffic leaks around the TUN.
    New-AirtightRules $spec.ToArray() $aliases
    try { Write-AtomicFile $FpFile (Get-RuleState).Fingerprint }
    catch {
      Remove-Item -LiteralPath $FpFile -Force -ErrorAction SilentlyContinue
      Write-Warning (L "Could not record the rule set for the guard ($($_.Exception.Message)); run Refresh" "无法为守护记录规则集（$($_.Exception.Message)），请执行 Refresh")
    }
    @{ Config = $Config; NodesFile = $NodesFile; NoLan = [bool]$NoLan; AllowLanDns = [bool]$AllowLanDns; NoCoreDirect = [bool]$NoCoreDirect } |
      ConvertTo-Json | Set-Content $ArgsFile
    Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue
    # read by the desktop app to show on/off without administrator rights
    (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') | Set-Content $ActiveFile
  } finally { $lock.Dispose() }

  $off = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
  if ($off) { Write-Warning (L "Windows Firewall is off for these profiles, so the rules have no effect: $($off.Name -join ', ')" "防火墙在以下配置文件中被禁用，规则不会生效：$($off.Name -join ', ')") }

  Write-Host (L "airtight: on · cards [$($aliases -join ', ')] · $($nodes.Count) first-hop addresses allowed · LAN DNS $(if ($AllowLanDns) { 'allowed' } else { 'blocked' })" "airtight: 已启用 · 网卡 [$($aliases -join ', ')] · 放行 $($nodes.Count) 个第一跳地址 · 局域网 DNS $(if ($AllowLanDns) { '放行' } else { '封锁' })")
  Write-Host (L 'airtight: the rules persist across reboots. Run Refresh after adding a network card (USB tethering, a dock) or when your provider changes node IPs.' 'airtight: 规则持久化，重启后仍然有效。新增网卡（USB 共享、扩展坞）或机场换 IP 后请执行 Refresh。')
}

function Invoke-Detect {
  Write-Host ('== ' + (L 'Running core' '运行中的内核'))
  $procs = @(Get-CoreProcesses)
  if ($procs) {
    foreach ($p in $procs) { Write-Host "  $($p.Name) (pid $($p.Pid), $(L 'runs as' '运行身份') $($p.Owner))`n    $(L 'Working dir: ' '工作目录：')$($p.Dir)`n    $(L 'Config file: ' '配置文件：')$($p.File)" }
  } else { Write-Host ('  ' + (L 'None found (supported: Clash Verge Rev / Clash Party / FlClash / plain mihomo)' '未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo）')) }
  Write-Host ('== ' + (L 'TUN adapter' 'TUN 网卡'))
  $tun = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match $TunRe -or $_.Name -match $TunRe })
  if ($tun) { $tun | ForEach-Object { Write-Host "  $($_.Name) · $($_.InterfaceDescription) · $($_.Status)" } }
  else { Write-Host ('  ' + (L 'None found (install service mode in your client and turn on TUN)' '未发现（请在客户端中安装服务模式并开启 TUN）')) }
  Write-Host ('== ' + (L 'Physical network cards (where the rules apply)' '物理网卡（规则作用对象）'))
  Get-PhysicalAliases | ForEach-Object { Write-Host "  $_" }
  Write-Host ('== ' + (L 'Configs that -Config auto will use' '可用于 -Config auto 的配置'))
  Get-AutoConfigs | ForEach-Object { Write-Host "  $_" }
  Write-Host ('== ' + (L 'Suggested command' '建议命令'))
  Write-Host '  .\airtight.ps1 Up -Config auto'
}

function Invoke-Doctor {
  $script:ok = 0; $script:warn = 0
  function Pass($m) { Write-Host "  [OK]   $m"; $script:ok++ }
  function Warn($m) { Write-Host "  [WARN] $m" -ForegroundColor Yellow; $script:warn++ }
  Write-Host ('== ' + (L 'Windows leak check' 'Windows 防泄漏体检'))

  $off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
  if ($off) { Warn (L "Windows Firewall is off for $($off.Name -join ', '): the kill switch rules have no effect" "防火墙在 $($off.Name -join ', ') 配置文件中被禁用：kill switch 规则不会生效") } else { Pass (L 'Windows Firewall is on for every profile' '防火墙已在所有配置文件中启用') }
  if (Get-CoreProcesses) { Pass (L 'Proxy core is running' '代理内核正在运行') } else { Warn (L 'No proxy core process found' '未发现代理内核进程') }
  if (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match $TunRe -and $_.Status -eq 'Up' }) {
    Pass (L 'TUN adapter is up' 'TUN 网卡已启用') } else { Warn (L 'No active TUN adapter: programs that ignore the system proxy go direct (install service mode in the client and turn on TUN)' '没有活动的 TUN 网卡：不认系统代理的程序会直连（客户端需安装服务模式并开启 TUN）') }
  if (Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue) { Pass (L 'Kill switch is on' 'kill switch 已启用') } else { Warn (L 'Kill switch is off' 'kill switch 未启用') }

  $v6 = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue |
          Where-Object { $_.Enabled -and (Get-PhysicalAliases) -contains $_.Name })
  if ($v6) { Warn (L "IPv6 is on for physical cards ($($v6.Name -join ', ')): before the kill switch is on it may go direct (with it on, it is blocked)" "物理网卡启用了 IPv6（$($v6.Name -join ', ')）：kill switch 启用前可能直连（启用后会被拦截）") } else { Pass (L 'IPv6 is off on physical cards' '物理网卡未启用 IPv6') }

  try {
    $teredo = (Get-NetTeredoConfiguration -ErrorAction Stop).Type
    if ($teredo -ne 'Disabled') { Warn (L "Teredo is $($teredo): it can open an IPv6 path around the proxy (fix: netsh interface teredo set state disabled)" "Teredo 隧道为 $($teredo)：可能形成绕过代理的 IPv6 通道（建议：netsh interface teredo set state disabled）") } else { Pass (L 'Teredo is disabled' 'Teredo 已禁用') }
  } catch { }

  $smart = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
  if ($smart.DisableSmartNameResolution -eq 1) { Pass (L 'Smart multi-homed name resolution is off' '已禁用智能多宿主名称解析') }
  else { Warn (L 'Smart multi-homed name resolution is on: Windows asks the DNS of every network card at once (Airtight blocks DNS to the LAN; you can also turn it off in Group Policy)' '智能多宿主名称解析未禁用：Windows 会同时向所有网卡的 DNS 发查询（Airtight 已封锁发往局域网的 DNS；也可在组策略中关闭）') }

  if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    $wslcfg = Join-Path $env:USERPROFILE '.wslconfig'
    if ((Test-Path $wslcfg) -and (Select-String -Path $wslcfg -Pattern '^\s*networkingMode\s*=\s*mirrored' -Quiet)) {
      Pass (L 'WSL uses mirrored networking (covered by Windows Firewall and the TUN)' 'WSL 使用 mirrored 网络模式（受 Windows 防火墙与 TUN 管辖）')
    } else {
      Warn (L 'WSL uses the default NAT networking: its traffic is forwarded by Hyper-V NAT and may skip outbound firewall rules. Set networkingMode=mirrored in .wslconfig' 'WSL 使用默认 NAT 网络：WSL 流量经 Hyper-V NAT 转发，可能不受防火墙出站规则约束。建议在 .wslconfig 中设置 networkingMode=mirrored')
    }
  }
  if (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'vEthernet' }) {
    Warn (L 'A Hyper-V virtual switch exists: VMs and containers using NAT may skip these rules, so use a proxy or Airtight inside them too' '存在 Hyper-V 虚拟交换机：虚拟机/容器走 NAT 时可能绕过本机规则，请在虚拟机内也使用代理或 Airtight')
  }
  $nonSystem = @(Get-CoreProcesses | Where-Object { $_.Owner -and $_.Owner -ne 'SYSTEM' })
  if ($nonSystem) {
    Warn (L "The proxy core runs as $($nonSystem[0].Owner), not SYSTEM: while the kill switch is on, its direct connections (DIRECT rules, such as your own country's sites) are blocked. Turn on the client's service mode so the core runs as SYSTEM" "代理内核以 $($nonSystem[0].Owner) 身份运行，而不是 SYSTEM：kill switch 开启时，它的直连（DIRECT 规则，例如本国网站）会被拦截。请在客户端中开启服务模式，让内核以 SYSTEM 运行")
  } elseif (Get-CoreProcesses) {
    Pass (L 'The proxy core runs as SYSTEM, so its direct connections keep working with the kill switch on' '代理内核以 SYSTEM 运行，kill switch 开启时直连仍可用')
  }
  Write-Host ('== ' + (L "Result: $script:ok OK, $script:warn to look at" "结果：$script:ok 项正常，$script:warn 项需要注意"))
}

function Invoke-Pause {
  $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  if (-not $rules) { throw (L 'The kill switch is off; nothing to pause' 'kill switch 未启用，无需暂停') }
  # The marker tells the guard to leave the disabled rules alone; it ends a little after the pause, so a pause
  # whose window was closed (or whose process was killed) is undone by the guard
  $lock = Enter-RuleLock 60
  try {
    Write-AtomicFile $PausedFile ([datetime]::UtcNow.AddSeconds($Seconds + 30).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture))
    Disable-NetFirewallRule -Group $Group
  } finally { $lock.Dispose() }
  Write-Host (L "airtight: direct traffic allowed for $Seconds seconds: finish the Wi-Fi sign-in. Protection returns when time runs out or on Ctrl-C." "airtight: 已临时放行 $Seconds 秒：请完成 Wi-Fi 认证。到时或按 Ctrl-C 自动恢复。")
  try { Start-Sleep -Seconds $Seconds }
  finally {
    $lock = $null
    try { $lock = Enter-RuleLock 30 } catch { }
    try {
      Enable-NetFirewallRule -Group $Group
      Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue
    } finally { if ($lock) { $lock.Dispose() } }
    Write-Host (L 'airtight: protection restored' 'airtight: 已恢复防护')
  }
}

function Invoke-Down {
  # The marker goes first: a guard that looks after this point sees the switch off and leaves the network alone
  $lock = $null
  if (Test-Path -LiteralPath $StateDir) {
    try { $lock = Enter-RuleLock 15 } catch { Write-Warning $_.Exception.Message }
  }
  try {
    Remove-Item -LiteralPath $ActiveFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  } finally { if ($lock) { $lock.Dispose() } }
  Write-Host (L 'airtight: off. Your network is back to normal' 'airtight: 已关闭，网络恢复正常')
  if ((Test-AirtightTask 'Guard') -or (Test-HelperInstalled)) {
    Write-Host (L 'airtight: the guard and the helper stay installed (the guard never turns the switch on by itself); UninstallGuard / UninstallHelper remove them' 'airtight: 守护与助手仍保持安装（守护不会自行开启 kill switch）；用 UninstallGuard / UninstallHelper 卸载')
  }
}

# ------------------------------------------------------------------ guard
function Write-GuardStatus([bool]$Ok, [string]$Act, [string]$Detail) {
  $st = [pscustomobject][ordered]@{
    time   = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    ok     = $Ok
    action = $Act
    detail = $Detail
  }
  Write-AtomicFile $GuardFile (ConvertTo-Json -InputObject $st -Compress)
  $st
}

# The end of a pause still running, or $null
function Get-PausedUntil {
  if (-not (Test-Path -LiteralPath $PausedFile)) { return $null }
  try {
    $t = [datetime]::Parse((Get-Content -LiteralPath $PausedFile -Raw -Encoding UTF8).Trim(), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    if ($t -gt [datetime]::UtcNow) { return $t }
  } catch { }
  Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue
  return $null
}

# What is wrong with the rules now, compared with the set last applied (one line per problem; none if all is well)
function Get-RuleProblems([string]$Want) {
  $st = Get-RuleState
  if ($st.Count -eq 0) { return 'rules missing' }
  if ($st.Fingerprint -ne $Want) { "rule set differs from the one applied ($($st.Count) rules now)" }
  foreach ($card in @(Get-PhysicalAliases 3>$null)) {
    $uncovered = @($st.Bound | Where-Object { $_.Cards -notcontains $card })
    if ($uncovered.Count -or -not @($st.Bound).Count) { "card '$card' not covered" }
  }
}

# One pass. With the switch off it does nothing. With it on, it puts back the saved rule set if the rules were
# removed or changed or a card is not covered: from rules.json only, so no new DNS lookup and no new allowed address.
function Invoke-GuardPass {
  $lock = $null
  try {
    $lock = Enter-RuleLock 20
    if (-not (Test-Path -LiteralPath $ActiveFile)) { return (Write-GuardStatus $true 'none' 'off') }
    $until = Get-PausedUntil
    if ($until) { return (Write-GuardStatus $true 'none' ('paused until ' + $until.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture))) }
    if (-not (Test-Path -LiteralPath $RulesFile) -or -not (Test-Path -LiteralPath $FpFile)) {
      return (Write-GuardStatus $false 'failed' 'no saved rule set: run Refresh once')
    }
    $want = (Get-Content -LiteralPath $FpFile -Raw -Encoding UTF8).Trim()
    $found = @(Get-RuleProblems $want)
    if (-not $found.Count) { return (Write-GuardStatus $true 'none' 'intact') }
    $cards = @(Get-PhysicalAliases 3>$null)
    if (-not $cards.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + '; no physical card to bind the rules to')) }
    # UTF-8 said out loud: Windows PowerShell 5.1 would read a file without a BOM as ANSI and mangle the rule names
    $saved = Get-Content -LiteralPath $RulesFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $set = @($saved.Rules)
    if (-not $set.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + '; the saved rule set is empty')) }
    New-AirtightRules $set $cards
    $left = @(Get-RuleProblems $want)
    if ($left.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + ' -> still: ' + ($left -join '; '))) }
    return (Write-GuardStatus $true 'rearmed' ($found -join '; '))
  } catch {
    return (Write-GuardStatus $false 'failed' ('error: ' + $_.Exception.Message))
  } finally {
    if ($lock) { $lock.Dispose() }
  }
}

# What changes when the rules or the cards change, cheap enough to read every 5 s
function Get-GuardTick {
  $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
  $on = @($rules | Where-Object { [string]$_.Enabled -eq 'True' }).Count
  $cards = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" } | Sort-Object)
  $ip = @(Get-PhysicalAliases 3>$null)
  '{0}|{1}|{2}|{3}|{4}|{5}' -f (Test-Path -LiteralPath $ActiveFile), (Test-Path -LiteralPath $PausedFile), $rules.Count, $on, ($cards -join ','), ($ip -join ',')
}

function Invoke-GuardLoop {
  $last = $null
  $full = [System.Diagnostics.Stopwatch]::StartNew()
  while ($true) {
    try {
      $tick = Get-GuardTick
      if ($tick -ne $last -or $full.Elapsed.TotalSeconds -ge 30) {
        $null = Invoke-GuardPass
        $full.Restart()
        $last = Get-GuardTick    # after the pass, so its own rearm does not count as a change
      }
    } catch {
      # never exit on one error: record it and look again at the next tick
      try { $null = Write-GuardStatus $false 'failed' ('error: ' + $_.Exception.Message) } catch { }
      $last = $null
    }
    Start-Sleep -Seconds 5
  }
}

# ------------------------------------------------------------------ installed copy and scheduled tasks
function Install-ScriptCopy {
  if (-not $SelfPath -or -not (Test-Path -LiteralPath $SelfPath)) { throw (L 'Cannot find this script on disk to install it' '找不到本脚本文件，无法安装') }
  if (-not (Test-Path -LiteralPath $InstallDir)) { New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null }
  Set-AdminOnlyDir $InstallDir
  $src = [System.IO.Path]::GetFullPath($SelfPath)
  if ($src -ne [System.IO.Path]::GetFullPath($InstalledScript)) { Copy-Item -LiteralPath $src -Destination $InstalledScript -Force }
  $null = Invoke-Native 'icacls.exe' @($InstalledScript, '/setowner', '*S-1-5-32-544', '/Q')
  $null = Invoke-Native 'icacls.exe' @($InstalledScript, '/reset', '/Q')
  $want = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
  $got = (Get-FileHash -LiteralPath $InstalledScript -Algorithm SHA256).Hash
  if ($want -ne $got) {
    Remove-Item -LiteralPath $InstalledScript -Force -ErrorAction SilentlyContinue
    throw (L "The copy in $InstallDir does not match this script (SHA-256)" "$InstallDir 中的副本与本脚本不一致（SHA-256）")
  }
  Write-Host (L "airtight: installed $InstalledScript (SHA-256 $got)" "airtight: 已安装 $InstalledScript（SHA-256 $got）")
}

function Remove-ScriptCopy {
  Remove-Item -LiteralPath $InstalledScript -Force -ErrorAction SilentlyContinue
  if ((Test-Path -LiteralPath $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)) {
    Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
  }
}

function Get-TaskService {
  $svc = New-Object -ComObject 'Schedule.Service'
  $svc.Connect()
  $svc
}

function Get-AirtightTaskFolder($Service) {
  try { return $Service.GetFolder('\' + $TaskFolderName) } catch { return $null }
}

# The folder's own security: SYSTEM and Administrators, and read for the helper's user so that they can find its tasks
function Get-TaskFolderSddl {
  $sddl = $AdminSddl
  if (Test-Path -LiteralPath $HelperFile) {
    try {
      $h = Get-Content -LiteralPath $HelperFile -Raw -Encoding UTF8 | ConvertFrom-Json
      if ([string]$h.sid -match '^S-1-5-21-[0-9-]+$') { $sddl += "(A;;FRFX;;;$($h.sid))" }
    } catch { }
  }
  $sddl
}

function Set-TaskFolderSecurity {
  $svc = Get-TaskService
  $f = Get-AirtightTaskFolder $svc
  if (-not $f) { $f = $svc.GetFolder('\').CreateFolder($TaskFolderName, (Get-TaskFolderSddl)) }
  $f.SetSecurityDescriptor((Get-TaskFolderSddl), 0)
}

function Test-AirtightTask([string]$Name) {
  try {
    $f = Get-AirtightTaskFolder (Get-TaskService)
    if (-not $f) { return $false }
    $null = $f.GetTask($Name)
    return $true
  } catch { return $false }
}

function Test-HelperInstalled {
  foreach ($n in @($HelperTasks.Keys)) { if (Test-AirtightTask $n) { return $true } }
  return $false
}

# A task under \Airtight\ that runs as SYSTEM, registered with its own security descriptor (Register-ScheduledTask
# cannot set one). -Boot: starts at startup, no time limit, restarted when it fails.
function Register-AirtightTask([string]$Name, [string]$Exe, [string]$Arguments, [string]$Sddl, [bool]$Boot) {
  Set-TaskFolderSecurity
  $svc = Get-TaskService
  $folder = Get-AirtightTaskFolder $svc
  $def = $svc.NewTask(0)
  $def.RegistrationInfo.Author = 'Airtight'
  $def.RegistrationInfo.Description = "Airtight kill switch: $Name"
  $def.Principal.UserId = 'S-1-5-18'
  $def.Principal.LogonType = 5            # TASK_LOGON_SERVICE_ACCOUNT
  $def.Principal.RunLevel = 1             # TASK_RUNLEVEL_HIGHEST
  $set = $def.Settings
  $set.Enabled = $true
  $set.StartWhenAvailable = $true
  $set.DisallowStartIfOnBatteries = $false
  $set.StopIfGoingOnBatteries = $false
  $set.IdleSettings.StopOnIdleEnd = $false
  $set.MultipleInstances = 2              # TASK_INSTANCES_IGNORE_NEW
  if ($Boot) {
    $set.ExecutionTimeLimit = 'PT0S'      # no limit
    $set.RestartInterval = 'PT1M'
    $set.RestartCount = 999
    $null = $def.Triggers.Create(8)       # TASK_TRIGGER_BOOT
  } else {
    $set.ExecutionTimeLimit = 'PT10M'
  }
  $act = $def.Actions.Create(0)           # TASK_ACTION_EXEC
  $act.Path = $Exe
  $act.Arguments = $Arguments
  $system = ([System.Security.Principal.SecurityIdentifier]'S-1-5-18').Translate([System.Security.Principal.NTAccount]).Value
  # 6 = TASK_CREATE_OR_UPDATE
  $null = $folder.RegisterTaskDefinition($Name, $def, 6, $system, $null, 5, $Sddl)
}

function Remove-AirtightTask([string]$Name) {
  $f = Get-AirtightTaskFolder (Get-TaskService)
  if (-not $f) { return }
  $t = $null
  try { $t = $f.GetTask($Name) } catch { return }
  try { $t.Stop(0) } catch { }
  $f.DeleteTask($Name, 0)
}

function Remove-AirtightTaskFolderIfEmpty {
  $svc = Get-TaskService
  $f = Get-AirtightTaskFolder $svc
  if ($f -and $f.GetTasks(1).Count -eq 0 -and $f.GetFolders(0).Count -eq 0) { $svc.GetFolder('\').DeleteFolder($TaskFolderName, 0) }
}

function Stop-GuardProcesses {
  for ($i = 0; $i -lt 40; $i++) {
    $p = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
           Where-Object { [string]$_.CommandLine -match 'airtight\.ps1"?\s+Guard\s+-Loop' })
    if (-not $p.Count) { return }
    if ($i -ge 20) { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
    Start-Sleep -Milliseconds 250
  }
}

function Invoke-InstallGuard {
  Protect-StateDir
  Install-ScriptCopy
  Remove-AirtightTask 'Guard'             # a running loop of an older copy stops here
  Stop-GuardProcesses
  $argLine = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" Guard -Loop' -f $InstalledScript
  Register-AirtightTask 'Guard' $PsExe $argLine $AdminSddl $true
  Start-ScheduledTask -TaskPath $TaskPath -TaskName 'Guard'
  Write-Host (L "airtight: guard installed and running (task ${TaskPath}Guard, SYSTEM, from startup). It only re-arms the rules while the switch is on; its last result is in $GuardFile" "airtight: 守护已安装并运行（计划任务 ${TaskPath}Guard，SYSTEM，开机启动）。只在 kill switch 开启时恢复规则；最近结果见 $GuardFile")
}

function Invoke-UninstallGuard {
  Remove-AirtightTask 'Guard'
  Stop-GuardProcesses
  Remove-Item -LiteralPath $GuardFile -Force -ErrorAction SilentlyContinue
  if (-not (Test-HelperInstalled)) { Remove-ScriptCopy; Remove-AirtightTaskFolderIfEmpty }
  Write-Host (L 'airtight: guard removed (the kill switch itself is unchanged)' 'airtight: 守护已卸载（kill switch 本身不变）')
}

# ------------------------------------------------------------------ helper (off by default)
# One SYSTEM task per fixed command. Only Administrators, SYSTEM and the one named user may start them; a start
# takes no arguments, and the helper opens no port and reads nothing from whoever starts it.
function Invoke-InstallHelper {
  if (-not $User) { throw (L 'Name the user who may start the helper: InstallHelper -User NAME' '请指定可以使用助手的用户：InstallHelper -User 用户名') }
  $sid = $null
  try { $sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
  catch { throw (L "Unknown user: $User" "找不到用户：$User") }
  if ($sid -notmatch '^S-1-5-21-[0-9-]+$') { throw (L "$User is not a user account (SID $sid)" "$User 不是用户账户（SID $sid）") }
  Protect-StateDir
  Install-ScriptCopy
  Write-AtomicFile $HelperFile (ConvertTo-Json -InputObject ([pscustomobject][ordered]@{ user = $User; sid = $sid }) -Compress)
  $sddl = $AdminSddl + "(A;;FRFX;;;$sid)"   # read and execute: the user can start a task, not change it
  foreach ($e in $HelperTasks.GetEnumerator()) {
    $out = Join-Path $StateDir "helper-$($e.Key).txt"
    # the output file exists from the start, readable by that user only (a run overwrites it and keeps this)
    if (-not (Test-Path -LiteralPath $out)) { [System.IO.File]::WriteAllText($out, '') }
    $r = Invoke-Native 'icacls.exe' @($out, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', "*${sid}:R", '/Q')
    if ($r.Code -ne 0) { throw (L "Cannot set the permissions of ${out}: $($r.Text)" "无法设置 $out 的权限：$($r.Text)") }
    # cmd only redirects the output into the file; everything on this line is fixed at install time
    $argLine = '/c ""{0}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{1}" {2} > "{3}" 2>&1"' -f $PsExe, $InstalledScript, $e.Value, $out
    Register-AirtightTask $e.Key $CmdExe $argLine $sddl $false
  }
  Write-Host (L "airtight: helper installed for $User ($sid): tasks ${TaskPath}{$(@($HelperTasks.Keys) -join ',')}; output in $StateDir\helper-<Name>.txt. Example: schtasks /run /tn ${TaskPath}Status" "airtight: 助手已为 $User（$sid）安装：计划任务 ${TaskPath}{$(@($HelperTasks.Keys) -join ',')}；输出在 $StateDir\helper-<名称>.txt。示例：schtasks /run /tn ${TaskPath}Status")
}

function Invoke-UninstallHelper {
  foreach ($n in @($HelperTasks.Keys)) { Remove-AirtightTask $n }
  Remove-Item -LiteralPath $HelperFile -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $StateDir) {
    Get-ChildItem -LiteralPath $StateDir -Filter 'helper-*.txt' -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  }
  if (Test-AirtightTask 'Guard') { Set-TaskFolderSecurity }    # the guard stays, its folder goes back to admin only
  else { Remove-ScriptCopy; Remove-AirtightTaskFolderIfEmpty }
  Write-Host (L 'airtight: helper removed' 'airtight: 助手已卸载')
}

switch ($Action) {
  'Up'      { Invoke-Up }
  'Refresh' {
    if (-not (Test-Path $ArgsFile)) { throw (L 'No saved options: run Up first' '没有历史参数，请先执行 Up') }
    $saved = Get-Content $ArgsFile -Raw | ConvertFrom-Json
    $Config = @($saved.Config | Where-Object { $_ }); $NodesFile = $saved.NodesFile
    $NoLan = [switch][bool]$saved.NoLan; $AllowLanDns = [switch][bool]$saved.AllowLanDns
    $NoCoreDirect = [switch][bool]$saved.NoCoreDirect
    Invoke-Up
  }
  'Down'    { Invoke-Down }
  'Status'  {
    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($rules) { Write-Host (L 'airtight: status: on' 'airtight: 状态：已启用'); $rules | Format-Table DisplayName, Enabled, Action -AutoSize }
    else        { Write-Host (L 'airtight: status: off' 'airtight: 状态：未启用') }
  }
  'Detect'  { Invoke-Detect }
  'Doctor'  { Invoke-Doctor }
  'Nodes'   { Get-FirstHopNodes }
  'Pause'   { Invoke-Pause }
  'Guard'   {
    if ($Loop) { Invoke-GuardLoop }
    else {
      $st = Invoke-GuardPass | Select-Object -Last 1
      Write-Host (L "airtight: guard: $($st.action) ($($st.detail))" "airtight: 守护：$($st.action)（$($st.detail)）")
      if (-not $st.ok) { exit 1 }
    }
  }
  'InstallGuard'    { Invoke-InstallGuard }
  'UninstallGuard'  { Invoke-UninstallGuard }
  'InstallHelper'   { Invoke-InstallHelper }
  'UninstallHelper' { Invoke-UninstallHelper }
}
