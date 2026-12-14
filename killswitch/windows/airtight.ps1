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
  .\airtight.ps1 Selftest [-To IP:PORT,...]  # with the switch on, try to leave around the TUN and count what gets out
  .\airtight.ps1 Up -Config auto             # read the config from the running core (recommended)
  .\airtight.ps1 Up -Config "C:\path\profile.yaml" [-NodesFile nodes.txt] [-NoLan] [-AllowLanDns] [-NoCoreDirect]
  .\airtight.ps1 Up -Config auto -AllowVpn vpn.example.com[,203.0.113.7]
                                             # let another VPN's servers through too (host names or IPv4, /16 to /32);
                                             # resolved at Up and Refresh, never a landing node
  .\airtight.ps1 Up -Config auto -BlockServices CoworkVMService[,OtherSvc]
                                             # block these LocalSystem services too: SYSTEM is let out so a core in service
                                             # mode keeps DIRECT, a service named here is not (Doctor lists candidates)
  .\airtight.ps1 Up -Config auto -TrustedLan # open the LAN only on networks marked with Trust
  .\airtight.ps1 Trust [-Label home] | Untrust [-Mac aa:bb:cc:dd:ee:ff | -All] | Networks
                                             # mark this network (its gateway's MAC address) as trusted, unmark it, list them
  .\airtight.ps1 Policy [-Key trusted-lan|allow-vpn|block-services -Value VALUE | -Reset] [-Apply]
                                             # options every Up adds to its own (%ProgramData%\Airtight\policy):
                                             # trusted-lan on|off, allow-vpn "HOST ...", block-services "NAME ..."
                                             # (an empty value or off clears the key);
                                             # with no options it shows the policy. Takes effect at the next Up or Refresh
  .\airtight.ps1 Nodes -Config auto          # preview the first-hop addresses to allow
  .\airtight.ps1 Services                    # no administrator rights needed: the LocalSystem services Doctor lists, as JSON
                                             # (for the desktop app's card), with the block list and the installed copy's state
  # Bootstrap DNS is read from the config (dns.default-nameserver / proxy-server-nameserver); -Bootstrap overrides it
  .\airtight.ps1 Pause -Seconds 120          # allow direct traffic (Wi-Fi sign-in), restore when done or on Ctrl-C
  .\airtight.ps1 Refresh | Status | Down
  .\airtight.ps1 Guard [-Loop]               # put back rules that were removed or changed, and cover a new card, from the
                                             # saved rule set only (no new DNS, no new addresses); never turns the switch on
  .\airtight.ps1 InstallGuard                # run Guard -Loop as SYSTEM from startup (copy in %ProgramFiles%\Airtight Kill Switch\bin)
  .\airtight.ps1 InstallHelper -User NAME    # off by default: let one standard user start fixed commands (Up, UpNoCoreDirect,
                                             # Down, Pause, Refresh, Status, Trust, Untrust) as SYSTEM tasks under \Airtight\,
                                             # nobody else (Trust with no label, Untrust of the current network)
  .\airtight.ps1 UninstallGuard | UninstallHelper
  # Down turns the switch off but leaves the guard and the helper installed; UninstallGuard / UninstallHelper remove them.
  # The guard's last result is in %ProgramData%\Airtight\guard.json, a helper command's output in helper-<Name>.txt.

.NOTES
  中文说明（以管理员身份运行 PowerShell）：
  Detect / Doctor                 识别运行中的内核、配置与 TUN / 检查系统级泄漏途径
  Selftest [-To IP:端口,...]      开启后绕开 TUN 实际试着往外连，数一数漏出去几次（不改任何东西）
  Up -Config auto                 启用（推荐从运行中的内核读取配置）；Refresh 按上次参数重建；Status 查看；Down 关闭
  Up ... -AllowVpn 主机[,主机]     同时放行另一个 VPN 的服务器（主机名或 IPv4，网段 /16 到 /32）；Up 与 Refresh 时解析，
                                  落地节点不会因此放行
  Up ... -BlockServices 服务名[,服务名]
                                  同时封锁这些以 LocalSystem 运行的服务：放行 SYSTEM 是为了让服务模式的内核能直连，
                                  这里列出的服务不再放行（Doctor 会列出候选）
  Up ... -TrustedLan              只在用 Trust 标记过的网络上放行局域网
  Trust [-Label 备注] | Untrust [-Mac MAC | -All] | Networks
                                  把当前网络（按网关的 MAC 地址）标为可信 / 取消 / 列出
  Policy [-Key 键 -Value 值 | -Reset] [-Apply]
                                  每次 Up 都会加上的选项（%ProgramData%\Airtight\policy）：trusted-lan on|off、
                                  allow-vpn "主机 ..."、block-services "服务名 ..."（值为空或 off 即清除该键）；
                                  不带选项时显示策略；下次 Up 或 Refresh 时生效
  Services                        无需管理员权限：以 JSON 输出 Doctor 列出的 LocalSystem 服务（供桌面应用的卡片使用），
                                  以及封锁列表和已安装副本的状态
  Pause -Seconds 120              临时放行直连（Wi-Fi 认证），到时或 Ctrl-C 自动恢复
  Guard [-Loop]                   守护：规则被删除或改动、或出现新网卡时，只按已保存的规则集恢复（不重新解析 DNS、
                                  不新增放行地址，只会恢复或收紧）；kill switch 关闭时什么也不做，绝不自行开启
  InstallGuard / UninstallGuard   安装 / 卸载开机以 SYSTEM 运行的 Guard -Loop 计划任务（脚本副本在 %ProgramFiles%\Airtight Kill Switch\bin）
  InstallHelper -User 用户名       默认关闭：只允许这一个普通用户启动固定命令（Up、UpNoCoreDirect、Down、Pause、Refresh、
                                  Status、Trust、Untrust），以 SYSTEM 计划任务运行，不接受调用者参数，不开网络端口；
                                  Trust 不带备注，Untrust 只取消当前网络；UninstallHelper 卸载
  Down 只关闭 kill switch，守护和助手仍保持安装；用 UninstallGuard / UninstallHelper 卸载它们。
  守护的最近结果在 %ProgramData%\Airtight\guard.json，助手命令的输出在 helper-<名称>.txt。
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('Up', 'Refresh', 'Down', 'Status', 'Detect', 'Doctor', 'Nodes', 'Pause',
               'Guard', 'InstallGuard', 'UninstallGuard', 'InstallHelper', 'UninstallHelper',
               'Trust', 'Untrust', 'Networks', 'Policy', 'Selftest', 'Services')]
  [string]$Action = 'Status',
  [string[]]$Config = @(),
  [string]$NodesFile,
  [switch]$NoLan,
  [switch]$AllowLanDns,
  [switch]$NoCoreDirect,
  [string[]]$AllowVpn = @(),
  [string[]]$BlockServices = @(),
  [switch]$TrustedLan,
  [string]$Label,
  [string]$Mac,
  [switch]$All,
  [int]$Seconds = 120,
  [switch]$Loop,
  [string]$User,
  [string]$Key,
  [string[]]$Value = @(),
  [switch]$Reset,
  [switch]$Apply,
  [string[]]$To = @(),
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
# Folders from Windows, not from the environment: an elevated run gets the user's HKCU\Environment, which could point
# ProgramData or SystemRoot (and so the programs the SYSTEM tasks run) somewhere the user can write
$WindowsDir = [Environment]::GetFolderPath('Windows')
# ProgramData as stored (ProfileList: %SystemDrive%\ProgramData), with SystemDrive and SystemRoot from the Windows
# folder: the shell fills them in from this process's environment, which an elevated run takes from the user
function Get-CommonDataDir([string]$Windows) {
  if ($Windows.Length -lt 3) { return $null }
  $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue
  $v = if ($key) { [string]$key.GetValue('ProgramData', $null, 'DoNotExpandEnvironmentNames') }
  if (-not $v) { $v = '%SystemDrive%\ProgramData' }
  $v = $v -ireplace '%SystemDrive%', $Windows.Substring(0, 2).Replace('$', '$$') -ireplace '%(SystemRoot|windir)%', $Windows.TrimEnd('\').Replace('$', '$$')
  if ($v -match '%') { return $null }
  $v
}
$CommonDataDir = Get-CommonDataDir $WindowsDir
if (-not $WindowsDir -or -not $CommonDataDir) { throw (L 'airtight: Windows did not say where its folders are' 'airtight: Windows 没有给出系统文件夹的位置') }
$StateDir = Join-Path $CommonDataDir 'Airtight'
$ArgsFile = Join-Path $StateDir 'windows.args.json'
$ActiveFile = Join-Path $StateDir 'active'
# What the guard trusts lives in a folder only SYSTEM and Administrators can open
$PrivDir    = Join-Path $StateDir 'private'
$PausedFile = Join-Path $PrivDir 'paused'        # end of a Pause, so the guard leaves the disabled rules alone until then
$RulesFile  = Join-Path $PrivDir 'rules.json'    # the rule set last applied, which the guard puts back
$FpFile     = Join-Path $PrivDir 'rules.fp'      # SHA-256 of that rule set as Windows reports it
$LockFile   = Join-Path $PrivDir 'rules.lock'    # one command at a time changes the rules
$GuardFile  = Join-Path $StateDir 'guard.json'
$SelftestFile = Join-Path $StateDir 'selftest.json'   # the guard's last automatic leak test (after a network change or a wake)
$VpnCache   = Join-Path $PrivDir 'vpn.resolved'  # the addresses -AllowVpn resolved to at Up (the rule sets hold them too)
# Trusted networks (-TrustedLan): the LAN is open only on a network whose gateway is in this list ("mac label" lines).
# Up writes both rule sets with their checksums; the guard only ever swaps between those two, never anything else.
$NetTrustFile = Join-Path $StateDir 'trusted-networks'
$VariantLan   = Join-Path $PrivDir 'rules-lan.json'
$VariantNoLan = Join-Path $PrivDir 'rules-nolan.json'
$VariantSum   = Join-Path $PrivDir 'variants.sha256'
$ProfileFile  = Join-Path $PrivDir 'profile'     # which of the two is up now: lan or nolan
# Policy: options every Up adds to its own (Policy -Key ... -Value ...), so the desktop app's choices also reach the
# helper's fixed "Up -Config auto". Next to the trusted networks, where everyone may read it and only SYSTEM and
# Administrators may write; read only when SYSTEM or Administrators own it and nobody else may change it.
$PolicyFile   = Join-Path $StateDir 'policy'
$HelperFile = Join-Path $StateDir 'helper.json'
# The copy the guard and the helper run. Not Program Files\Airtight: that is where the MSI installs the app (its
# product name), and locking it to administrators left a standard user unable to start the app. 2.1 and earlier
# installed the copy there; InstallGuard / InstallHelper move it, and any elevated run puts that folder's ACL back.
$ProgramFilesDir = [Environment]::GetFolderPath('ProgramFiles')   # from Windows, not from the environment
if (-not $ProgramFilesDir) { throw (L 'airtight: Windows did not say where Program Files is' 'airtight: Windows 没有给出 Program Files 的位置') }
$InstallDir      = Join-Path $ProgramFilesDir 'Airtight Kill Switch\bin'
$InstalledScript = Join-Path $InstallDir 'airtight.ps1'
$LegacyInstallDir = Join-Path $ProgramFilesDir 'Airtight'
$CopyStamp       = Join-Path $StateDir 'installed.sha256'   # SHA-256 of that copy, where everyone may read it
$TaskFolderName  = 'Airtight'
$TaskPath        = '\Airtight\'
$PsExe     = Join-Path $WindowsDir 'System32\WindowsPowerShell\v1.0\powershell.exe'
$CmdExe    = Join-Path $WindowsDir 'System32\cmd.exe'
$AdminSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'      # tasks and folders: SYSTEM and Administrators only
$SelfPath  = $PSCommandPath
$SelfSha   = $null                                 # the running script's SHA-256, taken once at start
try { if ($SelfPath) { $SelfSha = (Get-FileHash -LiteralPath $SelfPath -Algorithm SHA256 -ErrorAction Stop).Hash } } catch { }
# The helper's fixed commands: a task takes no arguments from whoever starts it
$HelperTasks = [ordered]@{
  Up             = 'Up -Config auto'
  UpNoCoreDirect = 'Up -Config auto -NoCoreDirect'
  Down           = 'Down'
  Pause          = 'Pause -Seconds 120'
  Refresh        = 'Refresh'
  Status         = 'Status'
  Trust          = 'Trust'                # this network, no label
  Untrust        = 'Untrust'              # this network only, never -All
}

$Lan4    = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255/32')
$LanDns4 = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
$CoreRe  = '^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore|sing-box)(\.exe)?$'
$TunRe   = 'Wintun|Meta|Mihomo|Clash|sing-box|FlClash'
# No TUN pin here, unlike Linux: the rules sit on the physical cards only and never on a TUN, TAP or WireGuard card, so
# another VPN's own card is not blocked either way. What that VPN sends to its server leaves on the physical card,
# though, and is blocked unless -AllowVpn lets that server through.

# ------------------------------------------------------------------ node parsing
# A sing-box config is JSON: the servers are in its outbounds (and WireGuard endpoints), the bootstrap DNS in dns.servers
function Test-JsonConfig([string]$Path) {
  foreach ($line in Get-Content -LiteralPath $Path -TotalCount 100 -Encoding UTF8) {
    $t = $line.Trim(); if ($t) { return ($t.StartsWith('{') -or $t.StartsWith('//') -or $t.StartsWith('/*')) }   # sing-box allows comments
  }
  $false
}

function Read-SingBoxConfig([string]$Path) {
  # sing-box takes // and /* */ comments, Windows PowerShell's ConvertFrom-Json does not: drop them, but not inside strings
  $text = [regex]::Replace((Get-Content -LiteralPath $Path -Raw -Encoding UTF8), '("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/', { param($m) $m.Groups[1].Value })
  try { $text | ConvertFrom-Json }
  catch { throw (L "Cannot read sing-box config ${Path}: $($_.Exception.Message)" "无法解析 sing-box 配置 ${Path}：$($_.Exception.Message)") }
}

# Same rule as YAML: a node whose detour is another proxy is a landing, reached only through that one
function Get-SingBoxServers([string]$Path, [string]$Mode) {
  $j = Read-SingBoxConfig $Path
  $type = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
  foreach ($o in @($j.outbounds) + @($j.endpoints)) { if ($o -and $o.tag) { $type[[string]$o.tag] = [string]$o.type } }
  $nodes = @()
  foreach ($o in @($j.outbounds)) { if ($o -and $o.server) { $nodes += [pscustomobject]@{ Server = [string]$o.server; Detour = [string]$o.detour } } }
  foreach ($e in @($j.endpoints)) {
    if (-not $e) { continue }
    foreach ($p in @($e.peers)) { if ($p -and $p.address) { $nodes += [pscustomobject]@{ Server = [string]$p.address; Detour = [string]$e.detour } } }
  }
  foreach ($n in $nodes) {
    $isLanding = $n.Detour -and $type[$n.Detour] -ne 'direct'
    if (($Mode -eq 'Landing') -eq [bool]$isLanding) { $n.Server }
  }
}

# Parse the proxies list, telling first hops from landings (nodes with dialer-proxy)
# Landings are reached only through the chain and never allowed direct: a config mistake would show the landing provider your real IP
function Get-Servers([string[]]$Files, [ValidateSet('First', 'Landing')][string]$Mode = 'First') {
  $serverRe = '[\s{,]server:\s*["'']?([^"'',}\s]+)'
  foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) { throw (L "Cannot read config: $f" "无法读取配置：$f") }
    if (Test-JsonConfig $f) { Get-SingBoxServers $f $Mode; continue }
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
  # sing-box: -D/--directory (working dir), -C/--config-directory (config dir, which wins), -c/--config (config
  # file), as "-c FILE" or "--config=FILE"; -cmatch, as -c and -C differ only in case
  $val = '(?:\s+|=)(?:"([^"]+)"|(\S+))'; $cdir = $null
  if ($CommandLine -cmatch "\s(?:-[dD]|--directory)$val") { $dir = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
  if ($CommandLine -cmatch "\s(?:-C|--config-directory)$val") { $cdir = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
  if ($CommandLine -cmatch "\s(?:-[fc]|--config)$val") { $file = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
  if ($file -and -not [System.IO.Path]::IsPathRooted($file) -and $dir) { $file = Join-Path $dir $file }
  if ($cdir) { $dir = $cdir }
  if (-not $file -and $dir -and (Test-Path -LiteralPath (Join-Path $dir 'config.yaml'))) { $file = Join-Path $dir 'config.yaml' }
  if (-not $file -and $dir -and (Test-Path -LiteralPath (Join-Path $dir 'config.json'))) { $file = Join-Path $dir 'config.json' }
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
    (Join-Path $env:USERPROFILE '.config\clash'),
    (Join-Path $env:USERPROFILE '.config\sing-box')
  )
}

# Proxy configs in a folder: mihomo YAML with proxies, sing-box JSON with outbounds
function Get-YamlWithProxies([string]$Dir) {
  foreach ($kind in @(@('*.yaml', '^proxies:'), @('*.json', '"outbounds"'))) {
    Get-ChildItem -LiteralPath $Dir -Recurse -Depth 3 -Filter $kind[0] -File -ErrorAction SilentlyContinue |
      Where-Object { $_.Length -lt 20MB } |
      Where-Object { Select-String -LiteralPath $_.FullName -Pattern $kind[1] -List -Quiet } |
      ForEach-Object { $_.FullName }
  }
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
# (sing-box: the DNS servers with no detour, which go direct)
function Get-BootstrapServers([string[]]$Files) {
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($f in $Files) {
    if (Test-JsonConfig $f) {
      foreach ($d in @((Read-SingBoxConfig $f).dns)) {
        if (-not $d) { continue }
        foreach ($sv in @($d.servers)) {
          if (-not $sv -or $sv.detour) { continue }
          $v = if ($sv.server) { [string]$sv.server } else { [string]$sv.address }
          if ($v -match '\d+\.\d+\.\d+\.\d+') { $out.Add($Matches[0]) }
        }
      }
      continue
    }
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

# ------------------------------------------------------------------ another VPN, trusted networks
# -AllowVpn: a host name, or an IPv4 address or network (/16 to /32). Nothing else, so a typo cannot open the card.
# IPv6 is left out: the rules block all of it on the physical cards.
function Test-VpnHost([string]$Value) {
  if (-not $Value -or $Value.Length -gt 253) { return $false }
  $oct = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  if ($Value -match "^$oct\.$oct\.$oct\.$oct(/([0-9]{1,2}))?$") {
    $first = [int]$Matches[1]; $len = $Matches[6]
    if ($first -eq 0 -or $first -eq 127 -or $first -ge 224) { return $false }
    if ($len -and ([int]$len -lt 16 -or [int]$len -gt 32)) { return $false }
    return $true
  }
  # a host name: letters, digits and hyphens in dot-separated labels, not all digits
  if ($Value -match '^[0-9.]+$') { return $false }
  return ($Value -match '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$')
}

# The IPv4 addresses -AllowVpn names, resolved now (Up and Refresh only; the guard uses the saved rule sets).
# Never a landing: those stay out of the allowed list and keep their own Block rule.
function Resolve-AllowVpn {
  $hosts = @($AllowVpn | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() })
  if (-not $hosts.Count) { return @() }
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($h in $hosts) {
    foreach ($a in @(Resolve-Node $h)) {
      $s = [string]$a
      if ($s -match ':') { Write-Warning (L "IPv6 address $s of $h left out: IPv6 is blocked on the physical cards" "$h 的 IPv6 地址 $s 未放行：物理网卡上的 IPv6 一律封锁"); continue }
      if (($s -split '/')[0] -match '^[0-9.]+$' -and (Test-VpnHost $s)) { $out.Add($s) }
      else { Write-Warning (L "Address $s of $h left out" "$h 的地址 $s 未放行") }
    }
  }
  $addrs = @($out | Sort-Object -Unique)
  if (-not $addrs.Count) { throw (L "No address resolved for -AllowVpn $($hosts -join ', ')" "-AllowVpn $($hosts -join ', ') 没有解析到地址") }
  $land = @($script:LandAddrs)
  $hit = @($addrs | Where-Object { $land -contains $_ })
  if ($hit.Count) {
    Write-Warning (L "These -AllowVpn addresses are landing nodes, so they stay blocked: $($hit -join ', ')" "以下 -AllowVpn 地址是落地节点，仍然封锁：$($hit -join ', ')")
    $addrs = @($addrs | Where-Object { $land -notcontains $_ })
  }
  $addrs
}

# ------------------------------------------------------------------ LocalSystem services (-BlockServices)
# The egress rule lets every SYSTEM process out so a core in service mode keeps DIRECT, and with it every service that
# runs as LocalSystem: a third-party one can then go straight out while the core or the TUN is down (reported in #1).
# -BlockServices names services that get a Block rule of their own, matched by the service's SID. Only a Windows service
# name: letters, digits and _ . $ -, at most 256 characters, and never "Any" (a firewall rule reads that as no filter).
function Test-ServiceName([string]$Value) {
  if (-not $Value -or $Value -eq 'Any') { return $false }
  return ($Value -cmatch '^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,255}\z')
}

# -BlockServices as a list: split at commas and spaces, every name checked, each service once whatever its case
function ConvertTo-ServiceList([string[]]$Names) {
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($n in @(@($Names) | ForEach-Object { ([string]$_) -split '[\s,]+' } | Where-Object { $_ })) {
    if (-not (Test-ServiceName $n)) { throw (L "-BlockServices: not a Windows service name: $($n -replace '[\x00-\x1f\x7f]', '?')" "-BlockServices：不是 Windows 服务名：$($n -replace '[\x00-\x1f\x7f]', '?')") }
    if ($seen.Add($n)) { $n }
  }
}

# A service's settings from the registry (packaged services too, which Win32_Service may leave out), or $null
function Get-ServiceKey([string]$Name) {
  Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue
}

# A service's SID type as the service manager has it (sc.exe qsidtype, right for packaged services too): 0 none,
# 1 unrestricted, 3 restricted. The registry's ServiceSidType when sc.exe gives no answer.
function Get-ServiceSidType([string]$Name, $Key) {
  $r = Invoke-Native 'sc.exe' @('qsidtype', $Name)
  if ($r.Code -eq 0 -and $r.Text -match 'SERVICE_SID_TYPE\s*:\s*(NONE|UNRESTRICTED|RESTRICTED)\b') {
    return @{ NONE = 0; UNRESTRICTED = 1; RESTRICTED = 3 }[$Matches[1]]
  }
  if (-not $Key) { $Key = Get-ServiceKey $Name }
  return [int]$Key.ServiceSidType
}

# The account a service runs as means SYSTEM: LocalSystem in its usual spellings, or nothing set (the default)
function Test-LocalSystemAccount([string]$ObjectName) {
  return (-not $ObjectName -or $ObjectName -eq 'LocalSystem' -or $ObjectName -eq '.\LocalSystem' -or $ObjectName -eq 'NT AUTHORITY\SYSTEM')
}

# A service that looks like a proxy client's own (Clash Verge Rev, Clash Party, FlClash, mihomo): by its name or its
# program's name. Blocking it would block the core's DIRECT connections when the core runs under it.
function Test-ProxyClientService([string]$Name, [string]$Image) {
  return ("$Name $(([string]$Image -split '\\')[-1])" -match 'clash|mihomo|verge|flclash')
}

# The services the running proxy core belongs to: the first process, from the core up through its parents, that a
# service runs in (a client's service mode often starts the core as a child, and the child keeps the service's SID).
# Running: whether a core process was found at all.
function Get-CoreServices {
  $procs = @{}
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $procs[[int]$p.ProcessId] = $p }
  $svcPid = @{}
  foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId })) {
    $svcPid[[int]$s.ProcessId] = @($svcPid[[int]$s.ProcessId]) + [string]$s.Name
  }
  $cores = @($procs.Values | Where-Object { $_.Name -match $CoreRe })
  $out = foreach ($p in $cores) {
    $cur = $p
    for ($i = 0; $cur -and $i -lt 6; $i++) {
      if ($svcPid.ContainsKey([int]$cur.ProcessId)) { $svcPid[[int]$cur.ProcessId] | Where-Object { $_ }; break }
      $up = $procs[[int]$cur.ParentProcessId]
      # a parent's id can be reused once it ends: only a process started before this one can be its parent
      if (-not $up -or $up.ProcessId -eq $cur.ProcessId -or $up.CreationDate -gt $cur.CreationDate) { break }
      $cur = $up
    }
  }
  [pscustomobject]@{ Names = @($out | Sort-Object -Unique); Running = [bool]$cores.Count }
}

# -BlockServices at Up, with SYSTEM let out. Refuses the service the running core belongs to: its rule would block the
# core's DIRECT connections; warns about one that looks like a proxy client's when no core is running to tell. Warns
# when a service is not installed (the rule is added anyway and covers it once it is) or has no service SID, which no
# firewall rule can tell from other SYSTEM processes (the rule is added anyway and works once it has one).
function Test-BlockServices([string[]]$Names) {
  if (-not @($Names).Count) { return }
  $core = Get-CoreServices
  foreach ($n in @($Names)) {
    if ($core.Names -contains $n) { throw (L "-BlockServices: $n runs the proxy core, so its rule would block the core's direct connections (DIRECT); leave it out, or use -NoCoreDirect" "-BlockServices：$n 运行着代理内核，封锁它会挡住内核的直连（DIRECT）；请去掉它，或改用 -NoCoreDirect") }
    $k = Get-ServiceKey $n
    if (-not $core.Running -and (Test-ProxyClientService $n ([string]$k.ImagePath))) {
      Write-Warning (L "Service $n looks like a proxy client's service: if your core runs under it, its rule blocks the core's direct connections (DIRECT). No core is running now to tell" "服务 $n 看起来是代理客户端的服务：如果内核在它之下运行，这条规则会挡住内核的直连（DIRECT）。现在没有运行中的内核，无法判断")
    }
    if (-not $k) { Write-Warning (L "Service $n is not installed; its rule is added anyway and covers it once it is" "服务 $n 未安装；规则照样加上，安装后即生效"); continue }
    if (-not (Get-ServiceSidType $n $k)) {
      Write-Warning (L "Service $n has no service SID, so no firewall rule can tell it from other SYSTEM processes and it can still go direct. The rule is added anyway and works once it has one: sc.exe sidtype $n unrestricted, then restart that service (this changes that service's own configuration); or -NoCoreDirect, which blocks SYSTEM as a whole" "服务 $n 没有服务 SID，防火墙规则无法把它与其他 SYSTEM 进程区分开，它仍可直连。规则照样加上，有了服务 SID 即生效：sc.exe sidtype $n unrestricted，然后重启该服务（这会改动该服务自身的配置）；或用 -NoCoreDirect 封锁全部 SYSTEM 进程")
    }
  }
}

# A %name% in a service's image path as the service manager reads it: from Windows and the system's environment, never
# this process's, which an elevated run takes from the user (HKCU\Environment). An unknown name stays as it is. A system
# variable is read as stored (not expanded with this process's environment), and the %names% in it once more, the same way.
function Get-SystemVariable([string]$Name, [string]$Else, [switch]$Inner) {
  $root = ([string]$WindowsDir).TrimEnd('\')
  switch -regex ($Name) {
    '^(SystemRoot|windir)$' { return $root }
    '^SystemDrive$' { return $root.Substring(0, 2) }
    '^(ProgramFiles|ProgramW6432)$' { return [Environment]::GetFolderPath('ProgramFiles') }
    '^ProgramFiles\(x86\)$' { return [Environment]::GetFolderPath('ProgramFilesX86') }
    '^(ProgramData|ALLUSERSPROFILE)$' { return [string]$CommonDataDir }
  }
  if ($Inner) { return $Else }   # one level: a system variable inside a system variable stays as it is
  $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue
  $v = if ($key) { [string]$key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') }
  if (-not $v) { return $Else }
  [regex]::Replace($v, '%([^%\\]+)%', { param($m) Get-SystemVariable $m.Groups[1].Value $m.Value -Inner })
}

# The program of a service's ImagePath: quotes and arguments dropped, %variables% expanded, \??\ and \SystemRoot\
# resolved, and a path that is not rooted read as one under %SystemRoot%, as the service manager reads it
function ConvertTo-ServiceImage([string]$ImagePath) {
  $root = ([string]$WindowsDir).TrimEnd('\')
  $t = [regex]::Replace(([string]$ImagePath).Trim(), '%([^%\\]+)%', { param($m) Get-SystemVariable $m.Groups[1].Value $m.Value })
  if ($t.StartsWith('"')) { $t = ($t.Substring(1) -split '"', 2)[0] }
  elseif ($t -match '^(.+?\.exe)(\s|$)') { $t = $Matches[1] }
  if ($t.StartsWith('\??\')) { $t = $t.Substring(4) }
  if ($t -match '^\\SystemRoot\\(.*)$') { $t = "$root\$($Matches[1])" }
  elseif ($t -and $t -notmatch '^([A-Za-z]:\\|\\\\)') { $t = "$root\$($t.TrimStart('\'))" }
  $t
}

# Why a signature is not a valid one from Microsoft, or '' when it is: valid (its chain ends at a root this machine
# trusts) and from a certificate whose subject has O=Microsoft Corporation as a field of its own (a quoted CN that merely
# contains it does not count). A signature that could not be read at all is passed in as the error's text.
function Get-MicrosoftSignerProblem($Signature) {
  if (-not $Signature) { return 'no signature' }
  if ($Signature -is [string]) { return "signature not read: $Signature" }
  if ([string]$Signature.Status -ne 'Valid') { return "signature $($Signature.Status): $($Signature.StatusMessage)".TrimEnd(': ') }
  $dn = $null
  if ($Signature.SignerCertificate) { $dn = $Signature.SignerCertificate.SubjectName }
  if (-not $dn) { return 'no signer certificate' }
  $fields = @($dn.Decode([System.Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]::UseNewLines) -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  if ($fields -ccontains 'O=Microsoft Corporation') { return '' }
  return "signed by $($fields -join ', ')"
}

# Microsoft Defender's own services, the only Microsoft programs outside %SystemRoot% that are left out of the counts: each
# by its name and its own program, which must sit in Defender's folders (a Platform version folder, or Windows Defender /
# its ATP folder under %ProgramFiles%) and must be all the service runs, with no arguments: a host such as dotnet.exe or
# pwsh.exe running something else, a copied program elsewhere, or another Microsoft product (SQL Server, Office, Edge
# Update) never counts as Defender.
# Why a service is not one of Defender's own, or '' when it is. $Signature: the program's Authenticode signature, or the
# error text when it could not be read.
function Get-DefenderProblem([string]$Name, [string]$ImagePath, $Signature, [string]$ProgramData, [string]$ProgramFiles) {
  $DefenderServices = @{ WinDefend = 'MsMpEng.exe'; WdNisSvc = 'NisSrv.exe'; MDCoreSvc = 'MpDefenderCoreService.exe'; Sense = 'MsSense.exe' }
  $want = $null
  foreach ($k in $DefenderServices.Keys) { if ($k -eq $Name) { $want = $DefenderServices[$k] } }
  if (-not $want) { return 'not a Defender service' }
  $t = ([string]$ImagePath).Trim()
  if ($t -match '^"([^"]+)"$') { $path = $Matches[1] }
  elseif ($t -notmatch '[\s"]') { $path = $t }
  else { return "not one program without arguments: $t" }
  if ($path.Contains('/') -or $path -match '(^|\\)\.{1,2}(\\|$)' -or $path.Contains('%') -or $path.StartsWith('\\')) { return "not a plain path: $path" }
  $dir = $path.Substring(0, [Math]::Max(0, $path.LastIndexOf('\')))
  $file = $path.Substring($path.LastIndexOf('\') + 1)
  if ($file -ne $want) { return "runs $file, not $want" }
  $pd = $ProgramData.TrimEnd('\'); $pf = $ProgramFiles.TrimEnd('\')
  $parent = $dir.Substring(0, [Math]::Max(0, $dir.LastIndexOf('\'))); $leaf = $dir.Substring($dir.LastIndexOf('\') + 1)
  $inPlace = $(if ($Name -eq 'Sense') { $dir -eq "$pf\Windows Defender Advanced Threat Protection" }
               else { $dir -eq "$pf\Windows Defender" -or ($parent -eq "$pd\Microsoft\Windows Defender\Platform" -and $leaf -match '^\d+(\.\d+)+(-\d+)?$') })
  if (-not $inPlace) { return "not in Defender's folder: $dir" }
  return (Get-MicrosoftSignerProblem $Signature)
}

# Third-party services that run as LocalSystem, from the registry: own- or shared-process services (packaged ones,
# 0x210, too; no drivers, no per-user services) that start automatically or are running, whose program is not under
# %SystemRoot% (so third-party services hosted in svchost.exe are not listed). Name, Display (its display name), Image,
# Sid (whether a service SID lets a firewall rule match it), NameOk (whether -BlockServices takes its name), Microsoft
# (its program is signed by Microsoft: a label only) and Defender (one of Defender's own services, which are not counted;
# DefenderWhy says why one of Defender's names is not). Every service listed here has its program's signature read, for
# the Microsoft label; these are the few third-party candidates left after the filters above, not every service.
function Get-LocalSystemServices {
  $running = @{}; $display = @{}
  foreach ($s in @(Get-Service -ErrorAction SilentlyContinue)) {
    $display[[string]$s.Name] = [string]$s.DisplayName
    if ([string]$s.Status -eq 'Running') { $running[[string]$s.Name] = $true }
  }
  $root = ([string]$WindowsDir).TrimEnd('\') + '\'
  foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
    if (-not $p -or -not (Test-LocalSystemAccount ([string]$p.ObjectName))) { continue }
    $type = [int]$p.Type
    if (($type -band 0x30) -eq 0 -or ($type -band 0xCF) -ne 0) { continue }
    $name = [string]$k.PSChildName
    if ([int]$p.Start -ne 2 -and -not $running.ContainsKey($name)) { continue }
    $img = ConvertTo-ServiceImage ([string]$p.ImagePath)
    if (-not $img -or $img.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
    $ok = Test-ServiceName $name
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $img -ErrorAction Stop } catch { $sig = [string]$_.Exception.Message }
    $def = Get-DefenderProblem $name ([string]$p.ImagePath) $sig $CommonDataDir ([Environment]::GetFolderPath('ProgramFiles'))
    [pscustomobject]@{ Name = $name; Display = $display[$name]; Image = $img; NameOk = $ok; Sid = ($ok -and [bool](Get-ServiceSidType $name $p))
      Microsoft = (-not (Get-MicrosoftSignerProblem $sig)); Defender = (-not $def); DefenderWhy = $(if ($def -eq 'not a Defender service') { '' } else { $def }) }
  }
}

# How Doctor reports one such service: blocked only when it is listed and has a service SID for the rule to match.
# Open: not blocked, and counted (Defender's own services are listed but not counted; anything else signed by Microsoft is).
# Kind, for the app: name (not a name -BlockServices takes), nosid, client (looks like a proxy client's) or blockable.
function Get-ServiceVerdict($Service, [string[]]$Listed, [string[]]$CoreLike) {
  $isListed = @($Listed) -contains $Service.Name
  $how = L 'no service SID: a rule cannot match it (sc.exe sidtype NAME unrestricted, then restart it; or -NoCoreDirect)' '没有服务 SID：规则无法匹配它（sc.exe sidtype 服务名 unrestricted 后重启该服务；或用 -NoCoreDirect）'
  if ($Service.Sid) { $how = L 'has a service SID: -BlockServices can block it' '有服务 SID：可用 -BlockServices 封锁' }
  if ($isListed -and -not $Service.Sid) { $how = L 'listed, but no service SID: the rule cannot match it (sc.exe sidtype NAME unrestricted, then restart it; or -NoCoreDirect)' '已列出，但没有服务 SID：规则无法匹配它（sc.exe sidtype 服务名 unrestricted 后重启该服务；或用 -NoCoreDirect）' }
  if ($isListed -and $Service.Sid) { $how = L 'blocked' '已封锁' }
  if (-not $Service.NameOk) { $how = L 'name not supported by -BlockServices (only -NoCoreDirect blocks it)' '名称不受 -BlockServices 支持（只有 -NoCoreDirect 能封锁）' }
  if (@($CoreLike) -contains $Service.Name) { $how += L "; looks like a proxy client's service: blocking it blocks DIRECT" '；看起来是代理客户端的服务：封锁它会挡住直连' }
  if ($Service.Defender) { $how += L "; Microsoft Defender's own service, part of Windows (not counted)" '；Microsoft Defender 自己的服务，属于 Windows（不计入）' }
  elseif ($Service.Microsoft) { $how += L '; signed by Microsoft' '；由 Microsoft 签名' }
  $kind = 'blockable'
  if (-not $Service.NameOk) { $kind = 'name' } elseif (-not $Service.Sid) { $kind = 'nosid' } elseif (@($CoreLike) -contains $Service.Name) { $kind = 'client' }
  [pscustomobject]@{ Open = -not ($Service.Sid -and $isListed) -and -not $Service.Defender; Text = $how; Kind = $kind }
}

# Whether the kill switch lets SYSTEM out. On: from the rules (a user filter on the egress rule; Windows reports no
# filter as Any). Off: from the options the last Up saved, which Refresh would use.
function Test-SkipsSystem([bool]$On, [string[]]$LocalUsers, [bool]$SavedNoCoreDirect) {
  if ($On) { return [bool]@(@($LocalUsers) | Where-Object { $_ -and $_ -ne 'Any' }).Count }
  return (-not $SavedNoCoreDirect)
}

# An installed guard or helper copy that is not this script may be older and not know the service filter: its guard
# would rebuild the service rules without it (they then block all of SYSTEM, and so DIRECT) and its helper's Up would
# ignore block-services. Read-only: say so, and leave updating the copy to InstallGuard / InstallHelper.
function Test-InstalledCopy {
  if (-not (Get-InstalledCopyState).Differs) { return }
  Write-Warning (L "The installed guard or helper is not this script, likely an older copy: run InstallGuard / InstallHelper again. Until then the guard may rebuild the -BlockServices rules so that they block all of SYSTEM (DIRECT breaks), and the helper may ignore block-services" "已安装的守护或助手与本脚本不同，可能是旧副本：请重新执行 InstallGuard / InstallHelper。在此之前，守护可能把 -BlockServices 规则重建成封锁全部 SYSTEM（直连会断），助手也可能忽略 block-services")
}

function Test-IsAdmin {
  try { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
  catch { return $false }
}

# Whether the guard or the helper is installed, and whether the installed copy differs from this script (older, or newer
# from the command line). As administrator from the tasks and the copy itself; without (the app's Services), from what
# an install leaves where everyone may read: the install folder, guard.json or helper.json, and the copy's SHA-256 (an
# install older than that file has none, so it counts as different). A one-off Guard run leaves guard.json, no folder.
function Get-InstalledCopyState {
  $got = $null
  if (Test-IsAdmin) {
    $g = Test-AirtightTask 'Guard'; $h = Test-HelperInstalled
    if ($g -or $h) { try { $got = (Get-FileHash -LiteralPath $InstalledScript -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }
  } else {
    $dir = (Test-Path -LiteralPath $InstallDir) -or (Test-LegacyCopy)
    $g = $dir -and (Test-Path -LiteralPath $GuardFile); $h = $dir -and (Test-Path -LiteralPath $HelperFile)
    if ($g -or $h) { try { $got = ([string](Get-Content -LiteralPath $CopyStamp -Raw -ErrorAction Stop)).Trim() } catch { } }
  }
  [pscustomobject]@{ Guard = [bool]$g; Helper = [bool]$h; Differs = [bool](($g -or $h) -and -not ($SelfSha -and $got -eq $SelfSha)) }
}

# Services: what the desktop app's card shows. Each LocalSystem service Doctor lists with its verdict and whether the
# block list names it (the policy's block-services, and -BlockServices that the last Up saved: both reach every Up);
# whether SYSTEM is let out at all (not with -NoCoreDirect) and the installed copy's state.
function ConvertTo-ServicesReport($Services, [string[]]$Policy, [string[]]$SavedArgs, [string[]]$CoreLike, [bool]$On, [bool]$SkipsSystem, [bool]$CoreRunning, $Copy, [bool]$Elevated) {
  $Policy = @($Policy | Where-Object { $_ }); $SavedArgs = @($SavedArgs | Where-Object { $_ })
  $listed = @($Policy) + @($SavedArgs)
  $rows = @(foreach ($s in @($Services)) {
    $v = Get-ServiceVerdict $s $listed $CoreLike
    [pscustomobject][ordered]@{
      name = [string]$s.Name; display = [string]$s.Display; product = [string]$s.Product; image = [string]$s.Image
      file = (([string]$s.Image) -split '\\')[-1]; verdict = [string]$v.Kind
      listed = ($listed -contains $s.Name); policy = ($Policy -contains $s.Name); args = ($SavedArgs -contains $s.Name)
      microsoft = [bool]$s.Microsoft; defender = [bool]$s.Defender; defenderWhy = [string]$s.DefenderWhy
    }
  })
  [pscustomobject][ordered]@{
    v = 1; elevated = $Elevated; on = $On; systemExempt = $SkipsSystem; coreRunning = $CoreRunning
    policy = [string[]]$Policy; args = [string[]]$SavedArgs
    copy = [pscustomobject][ordered]@{ guard = [bool]$Copy.Guard; helper = [bool]$Copy.Helper; differs = [bool]$Copy.Differs }
    services = [object[]]$rows
  }
}

# JSON on one line with everything past ASCII escaped, so it reads the same whatever the console's code page
function ConvertTo-AsciiJson($InputObject) {
  $j = ConvertTo-Json -InputObject $InputObject -Depth 5 -Compress
  [regex]::Replace($j, '[^\x00-\x7f]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}

# Read-only and without administrator rights: nothing here changes anything or needs more than a user may read
function Invoke-Services {
  $WarningPreference = 'SilentlyContinue'
  $saved = $null
  try { if (Test-Path -LiteralPath $ArgsFile) { $saved = Get-Content -LiteralPath $ArgsFile -Raw | ConvertFrom-Json } } catch { }
  $rules = @(); $users = @()
  try {
    $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
    $users = @($rules | ForEach-Object { [string]($_ | Get-NetFirewallSecurityFilter).LocalUser })
  } catch { $rules = @(); $users = @() }
  $core = Get-CoreServices
  $svcs = @(Get-LocalSystemServices | Where-Object { $core.Names -notcontains $_.Name } | Sort-Object Name)
  foreach ($s in $svcs) {
    $prod = $null
    try { $prod = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($s.Image).ProductName } catch { }
    $s | Add-Member -NotePropertyName Product -NotePropertyValue $prod
  }
  $coreLike = @($svcs | Where-Object { Test-ProxyClientService $_.Name $_.Image } | ForEach-Object Name)
  $pol = Get-Policy
  $report = ConvertTo-ServicesReport $svcs @($pol.BlockServices) @($saved.BlockServices | ForEach-Object { [string]$_ }) $coreLike `
    (Test-Path -LiteralPath $ActiveFile) (Test-SkipsSystem ([bool]$rules.Count) $users ([bool]$saved.NoCoreDirect)) ([bool]$core.Running) (Get-InstalledCopyState) (Test-IsAdmin)
  ConvertTo-AsciiJson $report
}

# A MAC address as aa:bb:cc:dd:ee:ff, or $null when it is not one (Windows writes AA-BB-CC-DD-EE-FF)
function ConvertTo-MacAddress([string]$Text) {
  if (-not $Text) { return $null }
  $m = $Text.Trim().ToLowerInvariant().Replace('-', ':')
  if ($m -notmatch '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') { return $null }
  if ($m -eq '00:00:00:00:00:00' -or $m -eq 'ff:ff:ff:ff:ff:ff') { return $null }
  return $m
}

# This network, told by its gateway's MAC address: the IPv4 default route with the lowest metric on a physical card,
# its next hop, and that address in the neighbour table. $null when it cannot be told.
function Get-CurrentNet {
  try {
    $phys = @{}
    foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch "$TunRe|TAP|WireGuard" })) {
      $phys[[int]$a.ifIndex] = $true
    }
    $best = $null; [int64]$bestMetric = [int64]::MaxValue
    foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
      $idx = [int]$r.InterfaceIndex
      $hop = [string]$r.NextHop
      if (-not $phys.ContainsKey($idx) -or -not $hop -or $hop -eq '0.0.0.0') { continue }
      [int64]$metric = $r.RouteMetric
      $ipIf = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($ipIf) { $metric += [int64]$ipIf.InterfaceMetric }
      if ($metric -lt $bestMetric) { $best = $r; $bestMetric = $metric }
    }
    if (-not $best) { return $null }
    $n = Get-NetNeighbor -IPAddress ([string]$best.NextHop) -InterfaceIndex ([int]$best.InterfaceIndex) -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Select-Object -First 1
    if (-not $n -or [string]$n.State -eq 'Unreachable' -or [string]$n.State -eq 'Incomplete') { return $null }
    return (ConvertTo-MacAddress ([string]$n.LinkLayerAddress))
  } catch { return $null }
}

# The trusted networks: one object (Mac, Label) per valid line; lines that are not "mac [label]" are skipped
function Get-TrustedNetworks {
  if (-not (Test-Path -LiteralPath $NetTrustFile)) { return }
  if (-not (Test-TrustedOwner $NetTrustFile)) { return }   # only a list that SYSTEM or an administrator wrote
  foreach ($line in @(Get-Content -LiteralPath $NetTrustFile -Encoding UTF8 -ErrorAction SilentlyContinue)) {
    $t = ([string]$line).Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    $parts = @($t -split '\s+', 2)
    $m = ConvertTo-MacAddress $parts[0]
    if (-not $m) { continue }
    $lab = ''
    if ($parts.Count -gt 1) { $lab = $parts[1] }
    [pscustomobject]@{ Mac = $m; Label = $lab }
  }
}

function Test-NetTrusted([string]$NetMac) {
  if (-not $NetMac) { return $false }
  return [bool](@(Get-TrustedNetworks | Where-Object { $_.Mac -eq $NetMac }).Count)
}

# The rule set this network calls for in trusted-LAN mode
function Get-WantProfile { if (Test-NetTrusted (Get-CurrentNet)) { 'lan' } else { 'nolan' } }

# A label for the list: one line, no control characters, at most 40 characters
function ConvertTo-NetLabel([string]$Text) {
  $t = ([string]$Text) -replace '[\x00-\x1f\x7f]', ' '
  $t = $t.Trim()
  if ($t.Length -gt 40) { $t = $t.Substring(0, 40).Trim() }
  $t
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

function New-RuleSpec([string]$DisplayName, [string[]]$RemoteAddress, [string]$Protocol, [string[]]$RemotePort, [string]$LocalUser, [bool]$Bound, [string]$Service) {
  [pscustomobject]@{
    DisplayName   = $DisplayName
    RemoteAddress = @($RemoteAddress | Where-Object { $_ })
    Protocol      = $Protocol
    RemotePort    = @($RemotePort | Where-Object { $_ })
    LocalUser     = $LocalUser
    Bound         = $Bound         # true: on the physical cards only
    Service       = $Service       # only that service's processes (by its SID)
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
    if ($r.Service) { $p.Service = [string]$r.Service }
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
# names, only whether it is bound to cards), and for each bound rule the cards it covers. A service filter goes in only
# when a rule has one, so a rule set without one keeps the fingerprint it always had.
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
    $svc = [string]($r | Get-NetFirewallServiceFilter).Service
    $cards = @($i.InterfaceAlias | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $isBound = $cards.Count -gt 0 -and -not ($cards.Count -eq 1 -and $cards[0] -eq 'Any')
    $where = if ($isBound) { 'cards' } else { 'any' }
    $line = ([string]$r.DisplayName, [string]$r.Direction, [string]$r.Action, [string]$r.Enabled, [string]$r.Profile,
        (Join-Sorted $a.RemoteAddress), [string]$pf.Protocol, (Join-Sorted $pf.RemotePort), [string]$sf.LocalUser, $where) -join '|'
    if ($svc -and $svc -ne 'Any') { $line += "|service=$svc" }
    $lines.Add($line)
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

function Get-FileSha256([string]$Path) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return (-join ($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path)) | ForEach-Object { $_.ToString('x2') })) }
  finally { $sha.Dispose() }
}

function ConvertTo-RuleSetJson([object[]]$Rules) {
  ConvertTo-Json -InputObject ([pscustomobject]@{ Version = 1; Rules = $Rules }) -Depth 6
}

# The rule set for one allowed list. $LanDns: also block DNS to the LAN (when the LAN itself is allowed).
# The proxy core's own connections (to nodes, and DIRECT rules such as your own country's sites) leave on the
# physical card too. A core running as SYSTEM (client service mode) is skipped by the egress rule, so those keep
# working; every other process is still blocked. -NoCoreDirect blocks SYSTEM as well.
# -BlockServices: those services are not let out with SYSTEM. A rule each, on the same cards and ranges as the egress
# rule, matched by the service's SID. Only while SYSTEM is let out: with -NoCoreDirect the egress rule blocks them already.
function New-RuleSpecSet([string[]]$Allowed, [bool]$LanDns) {
  $spec = New-Object System.Collections.Generic.List[object]
  $egressUser = if ($NoCoreDirect) { '' } else { $SkipSystemSddl }
  $ranges = @(Get-BlockRanges $Allowed)
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block non-TUN egress (IPv4)' -RemoteAddress $ranges -LocalUser $egressUser -Bound $true))
  if (-not $NoCoreDirect) {
    foreach ($svc in @($BlockServices | Where-Object { $_ })) {
      $spec.Add((New-RuleSpec -DisplayName "Airtight · Block service $svc (IPv4)" -RemoteAddress $ranges -Service ([string]$svc) -Bound $true))
    }
  }
  # Landings are only ever reached through the front, so nothing, not even the core, may connect to them directly
  if ($script:LandAddrs) {
    $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block direct to landing nodes' -RemoteAddress $script:LandAddrs -Bound $true))
  }
  # IPv6: nodes are almost always IPv4, so block all global unicast IPv6 on physical cards
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block IPv6 on physical cards' -RemoteAddress @('2000::/3') -Bound $true))
  # Stop queries that skip the TUN and go to the router or LAN DNS (Windows smart multi-homed resolution does this)
  if ($LanDns) {
    foreach ($proto in 'UDP', 'TCP') {
      $spec.Add((New-RuleSpec -DisplayName "Airtight · Block LAN DNS ($proto)" -RemoteAddress $LanDns4 -Protocol $proto -RemotePort @('53', '853') -Bound $true))
    }
  }
  # DoT (853): keep the system and browsers from getting around the TUN's DNS hijack (on every interface)
  $spec.Add((New-RuleSpec -DisplayName 'Airtight · Block DoT 853' -Protocol 'TCP' -RemotePort @('853') -Bound $false))
  $spec.ToArray()
}

function Test-LanVariants {
  (Test-Path -LiteralPath $VariantSum) -and (Test-Path -LiteralPath $VariantLan) -and (Test-Path -LiteralPath $VariantNoLan)
}

function Remove-LanVariants {
  foreach ($f in $VariantLan, $VariantNoLan, $VariantSum, $ProfileFile) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

function Get-SavedProfile {
  if (-not (Test-Path -LiteralPath $ProfileFile)) { return '' }
  try { return ([string](Get-Content -LiteralPath $ProfileFile -Raw -Encoding UTF8)).Trim() } catch { return '' }
}

# One of the two rule sets Up wrote ('lan' or 'nolan'), as text, only when it matches the checksum Up saved for it.
# The bytes checked are the bytes returned, so nothing can change in between.
function Read-LanVariant([string]$Which) {
  $file = if ($Which -eq 'lan') { $VariantLan } else { $VariantNoLan }
  $want = $null
  foreach ($line in @(Get-Content -LiteralPath $VariantSum -Encoding UTF8 -ErrorAction Stop)) {
    $f = @(([string]$line).Trim() -split '\s+')
    if ($f.Count -eq 2 -and $f[0] -eq $Which -and $f[1] -match '^[0-9a-f]{64}$') { $want = $f[1] }
  }
  if (-not $want) { throw "no checksum saved for the $Which rule set" }
  if (([int](Get-Item -LiteralPath $file -Force -ErrorAction Stop).Attributes -band 0x400) -ne 0) { throw "the $Which rule set is a link" }   # reparse point
  $bytes = [System.IO.File]::ReadAllBytes($file)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $got = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
  if ($got -ne $want) { throw "the saved $Which rule set does not match its checksum" }
  [System.Text.Encoding]::UTF8.GetString($bytes)
}

# Trusted-LAN mode: put up the saved rule set this network calls for, when it is not the one up now. Only one of the
# two sets Up wrote, and only when its checksum holds. Caller holds the lock. Returns the new profile ('lan' or 'nolan')
# when it switched and $null when there was nothing to do; throws when it should have switched but could not, and
# then the previous rules stay.
function Switch-LanProfile([string[]]$Cards) {
  if (-not (Test-Path -LiteralPath $ActiveFile) -or -not (Test-LanVariants)) { return $null }
  $want = Get-WantProfile
  if ($want -eq (Get-SavedProfile)) { return $null }
  if (-not @($Cards).Count) { return $null }       # no physical card, so nothing leaves either way
  $text = Read-LanVariant $want
  $set = @(($text | ConvertFrom-Json).Rules)
  if (-not $set.Count) { throw "the saved $want rule set is empty" }
  New-AirtightRules $set $Cards
  Write-AtomicFile $RulesFile $text
  Write-AtomicFile $FpFile (Get-RuleState).Fingerprint
  Write-AtomicFile $ProfileFile $want
  return $want
}

# Trust / Untrust: with protection on in trusted-LAN mode, put up the rule set the list now calls for. Caller holds the lock.
function Update-LanForTrust {
  if (-not (Test-Path -LiteralPath $ActiveFile) -or -not (Test-LanVariants)) { return }
  if (Get-PausedUntil) {
    Write-Host (L 'airtight: protection is paused; the LAN follows the list when the pause ends' 'airtight: 防护已暂停；暂停结束后局域网按列表生效')
    return
  }
  try {
    $sw = Switch-LanProfile @(Get-PhysicalAliases 3>$null)
    if ($sw -eq 'lan') { Write-Host (L 'airtight: LAN open on this network (trusted)' 'airtight: 本网络的局域网已放行（可信）') }
    elseif ($sw) { Write-Host (L 'airtight: LAN closed on this network (not trusted)' 'airtight: 本网络的局域网已封锁（非可信）') }
  } catch {
    Write-Warning (L "The rules for this network could not be loaded ($($_.Exception.Message)); the previous rules stay" "当前网络对应的规则无法加载（$($_.Exception.Message)），保留原规则")
  }
}

# ------------------------------------------------------------------ policy
# What a policy says: TrustedLan, AllowVpn (each host checked by Test-VpnHost), BlockServices (each name checked by
# Test-ServiceName), and the lines left out. One "key=value" per line; blank lines and lines starting with # are skipped.
# Only trusted-lan, allow-vpn and block-services mean anything here: the TUN keys of Linux and macOS (tun, any-tun) have
# nothing to do on Windows, where the rules sit on the physical cards only.
function ConvertFrom-PolicyText([string[]]$Lines) {
  $tl = $false
  $vpn = New-Object System.Collections.Generic.List[string]
  $svc = New-Object System.Collections.Generic.List[string]
  $bad = New-Object System.Collections.Generic.List[string]
  foreach ($line in @($Lines)) {
    $t = ([string]$line).Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    if ($t -match '^trusted-lan=(on|off)$') { $tl = $Matches[1] -eq 'on'; continue }
    if ($t -match '^allow-vpn=(.*)$') {
      $hosts = @($Matches[1] -split '[\s,]+' | Where-Object { $_ })
      foreach ($h in $hosts) {
        if (Test-VpnHost $h) { if (-not $vpn.Contains($h)) { $vpn.Add($h) } }
        else { $bad.Add('allow-vpn ' + ($h -replace '[\x00-\x1f\x7f]', '?')) }
      }
      continue
    }
    if ($t -match '^block-services=(.*)$') {
      $v = $Matches[1].Trim()
      if (-not $v -or $v -eq 'off') { $svc.Clear(); continue }    # as Policy -Key block-services -Value off writes it
      foreach ($n in @($Matches[1] -split '[\s,]+' | Where-Object { $_ })) {
        if (Test-ServiceName $n) { if ($svc -notcontains $n) { $svc.Add($n) } }
        else { $bad.Add('block-services ' + ($n -replace '[\x00-\x1f\x7f]', '?')) }
      }
      continue
    }
    $shown = $t -replace '[\x00-\x1f\x7f]', '?'
    if ($shown.Length -gt 80) { $shown = $shown.Substring(0, 80) + '...' }
    $bad.Add($shown)
  }
  [pscustomobject]@{ TrustedLan = $tl; AllowVpn = $vpn.ToArray(); BlockServices = $svc.ToArray(); Ignored = $bad.ToArray() }
}

# The options a policy adds, as they would be typed ('' for none)
function Format-PolicyArgs($Policy) {
  $parts = @()
  if ($Policy.TrustedLan) { $parts += '-TrustedLan' }
  if (@($Policy.AllowVpn).Count) { $parts += ('-AllowVpn ' + (@($Policy.AllowVpn) -join ',')) }
  if (@($Policy.BlockServices).Count) { $parts += ('-BlockServices ' + (@($Policy.BlockServices) -join ',')) }
  $parts -join ' '
}

# Policy -Key -Value: the line to write for that key, or '' to remove it (an empty value, or off). Throws, before
# anything is written, on an unknown key, on a value that is not on or off, and on anything Test-VpnHost or
# Test-ServiceName refuses.
function ConvertTo-PolicyLine([string]$Key, [string[]]$Value) {
  $k = ([string]$Key).Trim().ToLowerInvariant()
  if ($k -eq 'tun' -or $k -eq 'any-tun') {
    throw (L "Policy: $k is for Linux and macOS only. On Windows the rules sit on the physical cards only, so another VPN's card is never blocked; let its servers through with allow-vpn" "策略：$k 只用于 Linux 和 macOS。Windows 上的规则只作用于物理网卡，另一个 VPN 的网卡本就不受影响；它的服务器请用 allow-vpn 放行")
  }
  if ($k -ne 'trusted-lan' -and $k -ne 'allow-vpn' -and $k -ne 'block-services') { throw (L "Policy keys: trusted-lan, allow-vpn, block-services (not '$Key')" "可用的键：trusted-lan、allow-vpn、block-services（不是“$Key”）") }
  $items = @(@($Value) | ForEach-Object { ([string]$_) -split '[\s,]+' } | Where-Object { $_ })
  $v = $items -join ' '
  if (-not $v -or $v -eq 'off') { return '' }
  if ($k -eq 'trusted-lan') {
    if ($v -ne 'on') { throw (L "trusted-lan takes on or off (not '$v')" "trusted-lan 只能是 on 或 off（不是“$v”）") }
    return 'trusted-lan=on'
  }
  $items = @($items | Select-Object -Unique)
  $v = $items -join ' '
  if ($k -eq 'block-services') {
    foreach ($n in $items) {
      if (-not (Test-ServiceName $n)) { throw (L "block-services: not a Windows service name: $n" "block-services：不是 Windows 服务名：$n") }
    }
    return "block-services=$v"
  }
  foreach ($h in $items) {
    if (-not (Test-VpnHost $h)) { throw (L "allow-vpn: not a host name or an IPv4 address or network (/16 to /32): $h" "allow-vpn：不是主机名或 IPv4 地址/网段（/16 到 /32）：$h") }
  }
  return "allow-vpn=$v"
}

# The policy file may be read: a plain file (no link), owned by SYSTEM or Administrators, that nobody else may change
function Test-PolicyFile {
  try {
    if (-not (Test-Path -LiteralPath $PolicyFile -PathType Leaf)) { return $false }
    if (([int](Get-Item -LiteralPath $PolicyFile -Force -ErrorAction Stop).Attributes -band 0x400) -ne 0) { return $false }   # reparse point
    $acl = Get-Acl -LiteralPath $PolicyFile
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-18' -and $owner -ne 'S-1-5-32-544') { return $false }
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
      if ([string]$r.AccessControlType -ne 'Allow') { continue }
      $sid = $r.IdentityReference.Value
      if ($sid -eq 'S-1-5-18' -or $sid -eq 'S-1-5-32-544') { continue }
      # write data, append, write attributes, delete, change permissions, take ownership, generic write or all
      if (([int64][int]$r.FileSystemRights -band 0x500D0116) -ne 0) { return $false }
    }
    return $true
  } catch { return $false }
}

# The policy as Up uses it: nothing (with a warning) unless the file may be read
function Get-Policy {
  if (-not (Test-Path -LiteralPath $PolicyFile)) { return (ConvertFrom-PolicyText @()) }
  if (-not (Test-PolicyFile)) {
    Write-Warning (L "Ignoring ${PolicyFile}: it must be a file owned by SYSTEM or Administrators that nobody else may change" "忽略 $PolicyFile：它必须属于 SYSTEM 或 Administrators，且其他人不可修改")
    return (ConvertFrom-PolicyText @())
  }
  $p = ConvertFrom-PolicyText @(Get-Content -LiteralPath $PolicyFile -Encoding UTF8 -ErrorAction SilentlyContinue)
  foreach ($x in @($p.Ignored)) { Write-Warning (L "Ignoring a policy line: $x" "忽略一行策略：$x") }
  $p
}

# Write the policy in one step and give it the folder's permissions (everyone reads, SYSTEM and Administrators write),
# owned by Administrators. Caller holds the lock. No line left: the file goes.
function Write-PolicyFile([string[]]$Lines) {
  $keep = @(@($Lines) | Where-Object { $_ -and ([string]$_).Trim() -and -not ([string]$_).Trim().StartsWith('#') })
  if (-not $keep.Count) { Remove-Item -LiteralPath $PolicyFile -Force -ErrorAction SilentlyContinue; return }
  Write-AtomicFile $PolicyFile ((@($Lines | Where-Object { $_ }) -join "`n") + "`n")
  $null = Invoke-Native 'icacls.exe' @($PolicyFile, '/setowner', '*S-1-5-32-544', '/Q')
  $null = Invoke-Native 'icacls.exe' @($PolicyFile, '/reset', '/Q')    # drops explicit entries: the folder's permissions only
  if (-not (Test-PolicyFile)) {
    Write-Warning (L "Could not give $PolicyFile safe permissions, so Up will ignore it; check the permissions of $StateDir" "无法为 $PolicyFile 设置安全的权限，Up 会忽略它；请检查 $StateDir 的权限")
  }
}

# Policy: show it; Policy -Key KEY -Value VALUE: set one key (an empty value or off removes it); Policy -Reset: clear it
function Invoke-Policy {
  if ($Reset -and $Key) { throw (L 'Give either -Reset or -Key, not both' '-Reset 与 -Key 只能二选一') }
  if ($Reset) {
    $lock = Enter-RuleLock 30
    try { Remove-Item -LiteralPath $PolicyFile -Force -ErrorAction SilentlyContinue } finally { $lock.Dispose() }
    Write-Host (L 'airtight: policy cleared: Up uses only its own options from the next Up or Refresh' 'airtight: 已清除策略：下次 Up 或 Refresh 起，Up 只用它自己的选项')
    if ($Apply) { Invoke-PolicyApply }
    return
  }
  if (-not $Key) {
    if (@($Value | Where-Object { $_ }).Count) { throw (L 'Give the key too: Policy -Key trusted-lan|allow-vpn|block-services -Value VALUE' '请同时给出键：Policy -Key trusted-lan|allow-vpn|block-services -Value 值') }
    if (-not (Test-Path -LiteralPath $PolicyFile)) { Write-Host (L 'airtight: no policy: Up uses only its own options' 'airtight: 没有策略：Up 只用它自己的选项'); return }
    $p = Get-Policy
    if (-not (Test-PolicyFile)) { return }
    foreach ($line in @(Get-Content -LiteralPath $PolicyFile -Encoding UTF8 -ErrorAction SilentlyContinue)) {
      $t = ([string]$line).Trim()
      if ($t -and -not $t.StartsWith('#')) { Write-Host ('  ' + ($t -replace '[\x00-\x1f\x7f]', '?')) }
    }
    $pa = Format-PolicyArgs $p
    if ($pa) { Write-Host (L "airtight: every Up adds: $pa" "airtight: 每次 Up 附加：$pa") }
    else { Write-Host (L 'airtight: the policy adds nothing' 'airtight: 策略不附加任何选项') }
    return
  }
  $line = ConvertTo-PolicyLine $Key $Value       # refuses before anything is written
  $k = ([string]$Key).Trim().ToLowerInvariant()
  $lock = Enter-RuleLock 30
  try {
    $old = @()
    if (Test-Path -LiteralPath $PolicyFile) {
      # lines of a file someone else could have changed are not carried into one that Up trusts
      if (Test-PolicyFile) { $old = @(Get-Content -LiteralPath $PolicyFile -Encoding UTF8 -ErrorAction SilentlyContinue) }
      else { Write-Warning (L "$PolicyFile could be changed by others, so it is replaced, not kept" "$PolicyFile 可被他人修改，因此整体替换，不保留原内容") }
    }
    $keyRe = '^\s*' + [regex]::Escape($k) + '\s*='
    $lines = @($old | Where-Object { ([string]$_).Trim() -and ([string]$_) -notmatch $keyRe }) + @($line | Where-Object { $_ })
    Write-PolicyFile $lines
  } finally { $lock.Dispose() }
  if ($line -and $k -eq 'block-services') { Test-InstalledCopy }
  if ($line) { Write-Host (L "airtight: policy: $line. It takes effect at the next Up or Refresh." "airtight: 策略：$line，下次 Up 或 Refresh 时生效") }
  else { Write-Host (L "airtight: policy: $k cleared. It takes effect at the next Up or Refresh." "airtight: 策略：已清除 $k，下次 Up 或 Refresh 时生效") }
  if ($Apply) { Invoke-PolicyApply }
}

# Policy ... -Apply: when the kill switch is on, refresh right away (one prompt in the app, not two)
function Invoke-PolicyApply {
  if (Test-Path -LiteralPath $ActiveFile) {
    Write-Host (L 'airtight: the kill switch is on: applying it now' 'airtight: kill switch 已开启：现在应用')
    Invoke-Refresh
  } else { Write-Host (L 'airtight: the kill switch is off: the policy applies at the next Up' 'airtight: kill switch 未开启：策略在下次 Up 时生效') }
}

# ------------------------------------------------------------------ commands
function Invoke-Up {
  # The policy adds its options to the command line's. windows.args.json keeps the command line's alone, so a later
  # change to the policy takes effect at the next Up or Refresh (both read it again).
  $cliAllowVpn = @($AllowVpn | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() })
  $cliTrustedLan = [bool]$TrustedLan
  $cliBlockServices = @(ConvertTo-ServiceList $BlockServices)    # refuses a bad name before anything is looked up
  $pol = Get-Policy
  $AllowVpn = @(@($cliAllowVpn) + @($pol.AllowVpn) | Where-Object { $_ } | Select-Object -Unique)
  $BlockServices = @(ConvertTo-ServiceList (@($cliBlockServices) + @($pol.BlockServices)))
  $TrustedLan = [switch]($cliTrustedLan -or $pol.TrustedLan)
  $polArgs = Format-PolicyArgs $pol
  if ($polArgs) { Write-Host (L "airtight: the policy adds: $polArgs" "airtight: 策略附加：$polArgs") }

  # -AllowVpn is checked before anything is looked up
  foreach ($h in @($AllowVpn | Where-Object { $_ })) {
    if (-not (Test-VpnHost (([string]$h).Trim()))) { throw (L "-AllowVpn: not a host name or an IPv4 address or network (/16 to /32): $h" "-AllowVpn：不是主机名或 IPv4 地址/网段（/16 到 /32）：$h") }
  }
  $trusted = [bool]$TrustedLan -and -not $NoLan
  if ($TrustedLan -and $NoLan) { Write-Warning (L '-TrustedLan does nothing with -NoLan: the LAN stays blocked on every network' '-TrustedLan 与 -NoLan 同用时无效：局域网在任何网络上都封锁') }
  if ($BlockServices.Count -and $NoCoreDirect) {
    Write-Host (L 'airtight: -NoCoreDirect blocks every SYSTEM process, so -BlockServices adds no rule' 'airtight: -NoCoreDirect 已封锁全部 SYSTEM 进程，-BlockServices 不再另加规则')
  } elseif ($BlockServices.Count) {
    Test-BlockServices $BlockServices
    # the rules go in either way: an older guard rebuilding them without their filter only blocks more
    Test-InstalledCopy
    Write-Host (L "airtight: services not let out with SYSTEM: $($BlockServices -join ', ')" "airtight: 不随 SYSTEM 放行的服务：$($BlockServices -join ', ')")
  }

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
  # Another VPN's servers: its own card is not blocked (it is not a physical card), but its traffic to them leaves here
  $vpn = @(Resolve-AllowVpn)
  if ($vpn.Count) { Write-Host (L "airtight: another VPN's servers allowed: $($vpn -join ', ')" "airtight: 放行另一个 VPN 的服务器：$($vpn -join ', ')") }
  $base = @($nodes) + @($Bootstrap) + $vpn

  $aliases = @(Get-PhysicalAliases)
  if (-not $aliases) { throw (L 'No physical network card found' '未找到物理网卡') }

  # The rule set, kept in rules.json so the guard can put back exactly this set without resolving anything.
  # Trusted-LAN mode: both sets now, from the same addresses, one with the LAN and one without; the guard only ever
  # swaps between these two. The one without keeps the limited broadcast (255.255.255.255, never routed) so DHCP
  # still works on a network that is not trusted.
  $profileNow = $null; $lanText = $null; $noLanText = $null
  if ($trusted) {
    $specLan = @(New-RuleSpecSet (@($base) + $Lan4) (-not $AllowLanDns))
    $specNoLan = @(New-RuleSpecSet (@($base) + '255.255.255.255/32') $false)
    $lanText = ConvertTo-RuleSetJson $specLan
    $noLanText = ConvertTo-RuleSetJson $specNoLan
    $profileNow = Get-WantProfile
    if ($profileNow -eq 'lan') { $spec = $specLan; $rulesText = $lanText } else { $spec = $specNoLan; $rulesText = $noLanText }
  } else {
    if ($NoLan) { $spec = @(New-RuleSpecSet $base $false) }
    else { $spec = @(New-RuleSpecSet (@($base) + $Lan4) (-not $AllowLanDns)) }
    $rulesText = ConvertTo-RuleSetJson $spec
  }

  $lock = Enter-RuleLock 60
  try {
    if ($trusted) {
      Write-AtomicFile $VariantLan $lanText
      Write-AtomicFile $VariantNoLan $noLanText
      Write-AtomicFile $VariantSum ("lan $(Get-FileSha256 $VariantLan)`nnolan $(Get-FileSha256 $VariantNoLan)`n")
    } else { Remove-LanVariants }
    Write-AtomicFile $RulesFile $rulesText
    # Refresh replaces the rules without a gap: the new set is created next to the old one, then the old one is
    # removed by name. Removing first would leave a moment with no rules at all, when traffic leaks around the TUN.
    New-AirtightRules $spec $aliases
    try { Write-AtomicFile $FpFile (Get-RuleState).Fingerprint }
    catch {
      Remove-Item -LiteralPath $FpFile -Force -ErrorAction SilentlyContinue
      Write-Warning (L "Could not record the rule set for the guard ($($_.Exception.Message)); run Refresh" "无法为守护记录规则集（$($_.Exception.Message)），请执行 Refresh")
    }
    if ($profileNow) { Write-AtomicFile $ProfileFile $profileNow }
    Write-AtomicFile $VpnCache $(if ($vpn.Count) { ($vpn -join "`n") + "`n" } else { '' })
    # the command line's options only: the policy is read again at every Up and Refresh
    @{ Config = $Config; NodesFile = $NodesFile; NoLan = [bool]$NoLan; AllowLanDns = [bool]$AllowLanDns; NoCoreDirect = [bool]$NoCoreDirect
       AllowVpn = $cliAllowVpn; TrustedLan = $cliTrustedLan; BlockServices = $cliBlockServices } |
      ConvertTo-Json | Set-Content $ArgsFile
    Remove-Item -LiteralPath $PausedFile -Force -ErrorAction SilentlyContinue
    # read by the desktop app to show on/off without administrator rights
    (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') | Set-Content $ActiveFile
  } finally { $lock.Dispose() }

  $off = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
  if ($off) { Write-Warning (L "Windows Firewall is off for these profiles, so the rules have no effect: $($off.Name -join ', ')" "防火墙在以下配置文件中被禁用，规则不会生效：$($off.Name -join ', ')") }

  if ($trusted) {
    if ($profileNow -eq 'lan') { Write-Host (L 'airtight: LAN on this network: open (trusted)' 'airtight: 本网络的局域网：放行（可信）') }
    else { Write-Host (L 'airtight: LAN on this network: closed (not trusted; run Trust to mark it)' 'airtight: 本网络的局域网：封锁（未标为可信，可执行 Trust）') }
  }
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

# Selftest: with the kill switch on, leave the way a leaking app would (a TCP connection from this process, which is
# not SYSTEM, sent by the network card with IP_UNICAST_IF, around the TUN) and count what gets out. Changes nothing.
# Refuses while the switch is off, when an attempt would show your real address (AIRTIGHT_SELFTEST_FORCE=1 lets the
# drills check that the attempt itself works). Exit 0: every attempt blocked; 1: something got out; 2: nothing tested.
function Test-CardTcp([int]$IfIndex, [string]$Ip, [int]$Port) {
  $s = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork,
    [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
  try {
    # IP_UNICAST_IF (31): send by this card whatever the routes say; the index in network byte order
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]31,
      [System.Net.IPAddress]::HostToNetworkOrder([int]$IfIndex))
    $ar = $s.BeginConnect([System.Net.IPAddress]::Parse($Ip), $Port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { return $false }
    $s.EndConnect($ar)
    return $s.Connected
  } catch { return $false } finally { $s.Close() }
}

function Invoke-Selftest {
  $targets = @(if ($To.Count) { $To } else { '1.1.1.1:80', '1.0.0.1:80' })
  foreach ($t in $targets) {
    if ($t -notmatch '^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$') { throw (L "-To needs IPv4:PORT: $t" "-To 需要 IPv4:端口：$t") }
  }
  if (-not (Test-Path -LiteralPath $ActiveFile) -and $env:AIRTIGHT_SELFTEST_FORCE -ne '1') {
    Write-Host (L 'airtight: the kill switch is off: nothing to test (an attempt now would show your real address). Turn it on first' 'airtight: kill switch 未开启：没有可测的（现在去试会暴露你的真实地址）。请先开启')
    exit 2
  }
  $r = Measure-Leaks $targets
  if (-not $r) { exit 2 }
  if ($r.Out -gt 0) { exit 1 }
  if ($r.Blocked -eq 0) { exit 2 }
}

# The guard runs as SYSTEM, which the rules let out on purpose (a client in service mode keeps working), so its own
# attempt would always get out. This makes the same attempts as LOCAL SERVICE, which every Block rule covers: a one-off
# task, its whole script fixed here (only the card index and IPv4:PORT targets, checked, go in), its answer written to a
# folder only SYSTEM, Administrators and LOCAL SERVICE may write. Target -> $true (it answered) or $false; $null on failure.
function Invoke-LowRightsProbe([int]$IfIndex, [string[]]$Targets) {
  foreach ($t in $Targets) { if ($t -notmatch '^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$') { return $null } }
  $dir = Join-Path $StateDir 'probe'
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  $r = Invoke-Native 'icacls.exe' @($dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-19:(OI)(CI)M', '/Q')
  if ($r.Code -ne 0) { return $null }
  $outFile = Join-Path $dir 'result.txt'
  Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
  $list = ($Targets | ForEach-Object { "'$_'" }) -join ','
  $code = @"
`$res = foreach (`$t in @($list)) {
  `$ip, `$port = `$t -split ':'
  `$s = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
  `$ok = `$false
  try {
    `$s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]31, [System.Net.IPAddress]::HostToNetworkOrder([int]$IfIndex))
    `$ar = `$s.BeginConnect([System.Net.IPAddress]::Parse(`$ip), [int]`$port, `$null, `$null)
    if (`$ar.AsyncWaitHandle.WaitOne(3000)) { `$s.EndConnect(`$ar); `$ok = `$s.Connected }
  } catch { } finally { `$s.Close() }
  "`$t `$(if (`$ok) { 'open' } else { 'shut' })"
}
[System.IO.File]::WriteAllText('$outFile.tmp', ((@(`$res) -join "``n") + "``n"))
Move-Item -LiteralPath '$outFile.tmp' -Destination '$outFile' -Force
"@
  $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($code))
  $svc = Get-TaskService
  $folder = Get-AirtightTaskFolder $svc
  if (-not $folder) { Set-TaskFolderSecurity; $folder = Get-AirtightTaskFolder $svc }
  $def = $svc.NewTask(0)
  $def.RegistrationInfo.Author = 'Airtight'
  $def.RegistrationInfo.Description = 'Airtight kill switch: the guard''s leak test, as LOCAL SERVICE'
  $def.Principal.UserId = 'S-1-5-19'
  $def.Principal.LogonType = 5            # TASK_LOGON_SERVICE_ACCOUNT
  $def.Principal.RunLevel = 0             # TASK_RUNLEVEL_LUA
  $def.Settings.Enabled = $true
  $def.Settings.DisallowStartIfOnBatteries = $false
  $def.Settings.StopIfGoingOnBatteries = $false
  $def.Settings.ExecutionTimeLimit = 'PT2M'
  $def.Settings.MultipleInstances = 2     # TASK_INSTANCES_IGNORE_NEW
  $act = $def.Actions.Create(0)
  $act.Path = $PsExe
  $act.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc"
  $ls = ([System.Security.Principal.SecurityIdentifier]'S-1-5-19').Translate([System.Security.Principal.NTAccount]).Value
  try {
    $task = $folder.RegisterTaskDefinition('Probe', $def, 6, $ls, $null, 5, $AdminSddl)
    $null = $task.Run($null)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $outFile) -and $sw.Elapsed.TotalSeconds -lt (10 + 4 * $Targets.Count)) { Start-Sleep -Milliseconds 250 }
    if (-not (Test-Path -LiteralPath $outFile)) { return $null }
    $ans = @{}
    foreach ($line in @(Get-Content -LiteralPath $outFile -Encoding UTF8)) {
      if ($line -match '^(\S+) (open|shut)$' -and $Targets -contains $Matches[1]) { $ans[$Matches[1]] = ($Matches[2] -eq 'open') }
    }
    foreach ($t in $Targets) { if (-not $ans.ContainsKey($t)) { return $null } }
    return $ans
  } catch { return $null }
  finally {
    Remove-AirtightTask 'Probe'
    Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
  }
}

# The probe itself: TCP out of the physical card to each target. @{ Blocked; Out }, or $null when there is no card to test.
# -LowRights: the attempts are made by LOCAL SERVICE (Invoke-LowRightsProbe), for a caller the rules let out (SYSTEM).
function Measure-Leaks([string[]]$targets, [switch]$LowRights) {
  # the physical card with the lowest-metric IPv4 default route
  $phys = @{}
  foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -notmatch "$TunRe|TAP|WireGuard" })) {
    $phys[[int]$a.ifIndex] = $a.Name
  }
  $best = $null; [int64]$bestMetric = [int64]::MaxValue
  foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    if (-not $phys.ContainsKey([int]$r.InterfaceIndex)) { continue }
    [int64]$m = $r.RouteMetric
    $ipIf = Get-NetIPInterface -InterfaceIndex ([int]$r.InterfaceIndex) -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ipIf) { $m += [int64]$ipIf.InterfaceMetric }
    if ($m -lt $bestMetric) { $best = $r; $bestMetric = $m }
  }
  if (-not $best) { Write-Host (L 'airtight: no IPv4 default route on a network card: nothing to test' 'airtight: 网卡上没有 IPv4 默认路由：没有可测的'); return $null }
  $idx = [int]$best.InterfaceIndex; $card = $phys[$idx]
  # an address no Block rule covers is let out on purpose (a proxy node, bootstrap DNS)
  # (only rules that cover TCP to the target's port count: a DoT 853 block says nothing about 443)
  $blocked = @(Get-NetFirewallRule -Group $Group -Action Block -ErrorAction SilentlyContinue | ForEach-Object {
      $pf = $_ | Get-NetFirewallPortFilter
      [pscustomobject]@{ Addr = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress); Proto = [string]$pf.Protocol; Ports = @($pf.RemotePort | ForEach-Object { [string]$_ }) } })
  Write-Host ('== ' + (L "Leak self-test: TCP straight out of $card, around the TUN" "防泄漏实测：TCP 绕开 TUN，直接从 $card 出去"))
  $out = 0; $shut = 0; $probe = @()
  foreach ($t in $targets) {
    $ip, $port = $t -split ':'
    $n = ConvertTo-UInt32 $ip
    $covered = $false
    foreach ($rule in $blocked) {
      if ($rule.Proto -notin 'Any', 'TCP', '6') { continue }
      $portHit = -not $rule.Ports.Count
      foreach ($rp in $rule.Ports) {
        if ($rp -eq 'Any' -or $rp -eq $port) { $portHit = $true }
        elseif ($rp -match '^(\d+)-(\d+)$' -and [int]$port -ge [int]$Matches[1] -and [int]$port -le [int]$Matches[2]) { $portHit = $true }
      }
      if (-not $portHit) { continue }
      foreach ($ra in $rule.Addr) {
        $ra = [string]$ra
        if ($ra -eq 'Any') { $covered = $true }
        elseif ($ra -match '^([\d.]+)-([\d.]+)$') { if ($n -ge (ConvertTo-UInt32 $Matches[1]) -and $n -le (ConvertTo-UInt32 $Matches[2])) { $covered = $true } }
        elseif ($ra -match '^[\d.]+(/\d+)?$') { $g = Get-Range $ra; if ($n -ge $g[0] -and $n -le $g[1]) { $covered = $true } }
        if ($covered) { break }
      }
      if ($covered) { break }
    }
    if ($blocked.Count -and -not $covered) {
      Write-Host "  [SKIP] $t $(L 'is let out on purpose (a proxy node or bootstrap DNS); give another with -To' '是有意放行的地址（代理节点或引导 DNS），请用 -To 换一个')"; continue
    }
    $probe += $t
  }
  $open = @{}
  if ($LowRights) {
    if ($probe.Count) { $open = Invoke-LowRightsProbe $idx $probe; if ($null -eq $open) { return $null } }
  } else {
    foreach ($t in $probe) { $ip, $port = $t -split ':'; $open[$t] = [bool](Test-CardTcp $idx $ip ([int]$port)) }
  }
  foreach ($t in $probe) {
    if ($open[$t]) { Write-Host "  [LEAK] $t $(L 'answered: this way out is open' '有回应：这条路是通的')"; $out++ }
    else { Write-Host "  [OK]   $t $(L 'blocked' '已拦截')"; $shut++ }
  }
  Write-Host ('== ' + (L "Result: $shut blocked, $out got out" "结果：$shut 次被拦截，$out 次出去了"))
  [pscustomobject]@{ Blocked = $shut; Out = $out }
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
  # SYSTEM is let out unless -NoCoreDirect, and with it every service that runs as LocalSystem
  $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
  $saved = $null
  try { if (Test-Path -LiteralPath $ArgsFile) { $saved = Get-Content -LiteralPath $ArgsFile -Raw | ConvertFrom-Json } } catch { }
  $users = @($rules | ForEach-Object { [string]($_ | Get-NetFirewallSecurityFilter).LocalUser })
  if (-not (Test-SkipsSystem ([bool]$rules.Count) $users ([bool]$saved.NoCoreDirect))) {
    Pass (L 'SYSTEM is blocked too (-NoCoreDirect), so no LocalSystem service can go direct' 'SYSTEM 也被封锁（-NoCoreDirect），以 LocalSystem 运行的服务都无法直连')
  } else {
    $listed = @($rules | Get-NetFirewallServiceFilter | ForEach-Object { [string]$_.Service } | Where-Object { $_ -and $_ -ne 'Any' })
    $core = Get-CoreServices
    $svcs = @(Get-LocalSystemServices | Where-Object { $core.Names -notcontains $_.Name } | Sort-Object Name)
    $coreLike = @($svcs | Where-Object { Test-ProxyClientService $_.Name $_.Image } | ForEach-Object Name)
    $verdicts = @($svcs | ForEach-Object { Get-ServiceVerdict $_ $listed $coreLike })
    $open = @($verdicts | Where-Object { $_.Open })
    if (-not $svcs.Count) { Pass (L 'No third-party service runs as LocalSystem (services hosted in svchost.exe are not checked)' '没有以 LocalSystem 运行的第三方服务（不检查寄宿在 svchost.exe 中的服务）') }
    elseif (-not $open.Count) { Pass (L "Every third-party LocalSystem service is blocked (-BlockServices), or is Microsoft Defender's own: $($svcs.Name -join ', ')" "以 LocalSystem 运行的第三方服务都已封锁（-BlockServices），或是 Microsoft Defender 自己的服务：$($svcs.Name -join ', ')") }
    else {
      Warn (L "$($open.Count) third-party service(s) run as LocalSystem, which the kill switch lets out with SYSTEM (so a core in service mode keeps DIRECT): they can connect directly while the core or the TUN is down. Block the ones you do not trust with -BlockServices NAME[,NAME], or block SYSTEM as a whole with -NoCoreDirect" "有 $($open.Count) 个第三方服务以 LocalSystem 运行，kill switch 随 SYSTEM 一起放行（为了让服务模式的内核能直连）：内核或 TUN 停掉时它们可以直接连出去。不信任的用 -BlockServices 服务名[,服务名] 封锁，或用 -NoCoreDirect 封锁全部 SYSTEM 进程")
      for ($i = 0; $i -lt $svcs.Count; $i++) { Write-Host "         $($svcs[$i].Name) · $($svcs[$i].Image) · $($verdicts[$i].Text)" }
    }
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
      # trusted-LAN mode: the network may have changed during the pause
      if ($lock) {
        try { $null = Switch-LanProfile @(Get-PhysicalAliases 3>$null) }
        catch { Write-Warning (L "The rules for this network could not be loaded ($($_.Exception.Message)); the previous rules stay" "当前网络对应的规则无法加载（$($_.Exception.Message)），保留原规则") }
      }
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
    Remove-Item -LiteralPath $SelftestFile -Force -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  } finally { if ($lock) { $lock.Dispose() } }
  Write-Host (L 'airtight: off. Your network is back to normal' 'airtight: 已关闭，网络恢复正常')
  if ((Test-AirtightTask 'Guard') -or (Test-HelperInstalled)) {
    Write-Host (L 'airtight: the guard and the helper stay installed (the guard never turns the switch on by itself); UninstallGuard / UninstallHelper remove them' 'airtight: 守护与助手仍保持安装（守护不会自行开启 kill switch）；用 UninstallGuard / UninstallHelper 卸载')
  }
}

# ------------------------------------------------------------------ trusted networks
# A network is its gateway's MAC address. Only -TrustedLan reads this list; with protection on in that mode a change
# to it takes effect at once.
function Write-TrustedNetworks([object[]]$Nets) {
  $text = (@($Nets | ForEach-Object { if ($_.Label) { "$($_.Mac) $($_.Label)" } else { [string]$_.Mac } }) -join "`n")
  if ($text) { $text += "`n" }
  Write-AtomicFile $NetTrustFile $text
}

function Invoke-Trust {
  $netMac = Get-CurrentNet
  if (-not $netMac) { throw (L 'Cannot tell this network (no default gateway on a physical card with a known MAC address)' '无法识别当前网络（物理网卡上没有默认网关，或网关的 MAC 地址未知）') }
  $lab = ConvertTo-NetLabel $Label
  $lock = Enter-RuleLock 30
  try {
    $nets = @(Get-TrustedNetworks | Where-Object { $_.Mac -ne $netMac }) + @([pscustomobject]@{ Mac = $netMac; Label = $lab })
    Write-TrustedNetworks $nets
    Update-LanForTrust
  } finally { $lock.Dispose() }
  if ($lab) { Write-Host (L "airtight: trusted: $netMac ($lab)" "airtight: 已标为可信：$netMac（$lab）") }
  else { Write-Host (L "airtight: trusted: $netMac" "airtight: 已标为可信：$netMac") }
}

function Invoke-Untrust {
  if (-not (Test-Path -LiteralPath $NetTrustFile)) { Write-Host (L 'airtight: no trusted networks' 'airtight: 没有可信网络'); return }
  $drop = $null
  if (-not $All) {
    if ($Mac) { $drop = ConvertTo-MacAddress $Mac } else { $drop = Get-CurrentNet }
    if (-not $drop) { throw (L 'Give a MAC address (-Mac aa:bb:cc:dd:ee:ff), or -All' '请提供 MAC 地址（-Mac aa:bb:cc:dd:ee:ff），或 -All') }
  }
  $lock = Enter-RuleLock 30
  try {
    if ($All) { Write-TrustedNetworks @() }
    else { Write-TrustedNetworks @(Get-TrustedNetworks | Where-Object { $_.Mac -ne $drop }) }
    Update-LanForTrust
  } finally { $lock.Dispose() }
  if ($All) { Write-Host (L 'airtight: removed every trusted network' 'airtight: 已移除全部可信网络') }
  else { Write-Host (L "airtight: removed $drop" "airtight: 已移除 $drop") }
}

function Invoke-Networks {
  $netMac = Get-CurrentNet
  if (-not $netMac) { Write-Host (L 'airtight: this network: unknown' 'airtight: 当前网络：未知') }
  elseif (Test-NetTrusted $netMac) { Write-Host (L "airtight: this network: $netMac (trusted)" "airtight: 当前网络：$netMac（可信）") }
  else { Write-Host (L "airtight: this network: $netMac" "airtight: 当前网络：$netMac") }
  $nets = @(Get-TrustedNetworks)
  if ($nets.Count) { $nets | ForEach-Object { Write-Host "  $($_.Mac)  $($_.Label)" } }
  else { Write-Host (L 'airtight: no trusted networks' 'airtight: 没有可信网络') }
  if ((Test-Path -LiteralPath $ActiveFile) -and (Test-LanVariants)) {
    if ((Get-SavedProfile) -eq 'lan') { Write-Host (L 'airtight: LAN now: open' 'airtight: 局域网当前：放行') }
    else { Write-Host (L 'airtight: LAN now: closed' 'airtight: 局域网当前：封锁') }
  } else { Write-Host (L 'airtight: trusted-LAN mode is off (Up -TrustedLan, or Policy -Key trusted-lan -Value on, turns it on)' 'airtight: 未启用可信局域网模式（Up -TrustedLan 或 Policy -Key trusted-lan -Value on 开启）') }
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
    if (-not $found.Count) {
      $ns = Invoke-GuardNetSwitch @(Get-PhysicalAliases 3>$null)
      if ($ns) { return $ns }
      return (Write-GuardStatus $true 'none' 'intact')
    }
    $cards = @(Get-PhysicalAliases 3>$null)
    if (-not $cards.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + '; no physical card to bind the rules to')) }
    # UTF-8 said out loud: Windows PowerShell 5.1 would read a file without a BOM as ANSI and mangle the rule names
    $saved = Get-Content -LiteralPath $RulesFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $set = @($saved.Rules)
    if (-not $set.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + '; the saved rule set is empty')) }
    New-AirtightRules $set $cards
    $left = @(Get-RuleProblems $want)
    if ($left.Count) { return (Write-GuardStatus $false 'failed' (($found -join '; ') + ' -> still: ' + ($left -join '; '))) }
    $ns = Invoke-GuardNetSwitch $cards
    if ($ns) { return $ns }
    return (Write-GuardStatus $true 'rearmed' ($found -join '; '))
  } catch {
    return (Write-GuardStatus $false 'failed' ('error: ' + $_.Exception.Message))
  } finally {
    if ($lock) { $lock.Dispose() }
  }
}

# Trusted-LAN mode, in a guard pass that holds the lock: swap to the other saved rule set when the network changed.
# The guard status it wrote, or $null when there was nothing to do.
function Invoke-GuardNetSwitch([string[]]$Cards) {
  $sw = $null
  try { $sw = Switch-LanProfile $Cards }
  catch { return (Write-GuardStatus $false 'failed' ("network changed: the rules for it could not be loaded ($($_.Exception.Message)); the previous rules stay")) }
  if (-not $sw) { return $null }
  if ($sw -eq 'lan') { return (Write-GuardStatus $true 'switched' 'network changed: LAN on (trusted network)') }
  return (Write-GuardStatus $true 'switched' 'network changed: LAN off')
}

# What the network looks like: default routes and IPv4 addresses. A change means a new network.
function Get-NetFp {
  $r = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceIndex)>$($_.NextHop)" } | Sort-Object)
  $a = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' } | ForEach-Object { "$($_.InterfaceIndex)=$($_.IPAddress)" } | Sort-Object)
  ($r + $a) -join ','
}

# After a network change, a wake or a re-arm: test that the rules hold, from the physical card, around the TUN.
# Changes nothing; writes selftest.json for Status and the app. Skipped while off or paused. The attempts are made as
# LOCAL SERVICE: this guard runs as SYSTEM, which the rules let out on purpose (client service mode).
function Invoke-GuardSelftest([string]$Why) {
  if (-not (Test-Path -LiteralPath $ActiveFile) -or (Get-PausedUntil)) { return }
  $targets = @(if ($env:AIRTIGHT_GUARD_SELFTEST_TO) { $env:AIRTIGHT_GUARD_SELFTEST_TO -split '\s+' | Where-Object { $_ } } else { '1.1.1.1:80', '1.0.0.1:80' })
  $r = Measure-Leaks $targets -LowRights 6>$null 3>$null
  if (-not $r -or ($r.Blocked + $r.Out) -eq 0) { return }
  $st = [pscustomobject][ordered]@{
    time    = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    why     = $Why
    blocked = [int]$r.Blocked
    out     = [int]$r.Out
  }
  Write-AtomicFile $SelftestFile (ConvertTo-Json -InputObject $st -Compress)
}

# What changes when the rules or the cards change, cheap enough to read every 5 s
function Get-GuardTick {
  $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
  $on = @($rules | Where-Object { [string]$_.Enabled -eq 'True' }).Count
  $cards = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" } | Sort-Object)
  $ip = @(Get-PhysicalAliases 3>$null)
  # trusted-LAN mode: this network and the list, so a new network (or a changed list) gets a pass at once
  $net = ''
  if (Test-LanVariants) {
    $net = [string](Get-CurrentNet)
    try { if (Test-Path -LiteralPath $NetTrustFile) { $net += '/' + (Get-FileSha256 $NetTrustFile) } } catch { $net += '/?' }
  }
  '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f (Test-Path -LiteralPath $ActiveFile), (Test-Path -LiteralPath $PausedFile), $rules.Count, $on, ($cards -join ','), ($ip -join ','), $net
}

function Invoke-GuardLoop {
  $last = $null
  $full = [System.Diagnostics.Stopwatch]::StartNew()
  $sleep = 5
  if ($env:AIRTIGHT_GUARD_TICK -match '^\d+$' -and [int]$env:AIRTIGHT_GUARD_TICK -ge 1) { $sleep = [int]$env:AIRTIGHT_GUARD_TICK }
  # a network change, a wake (the wall clock jumps past the tick) or a re-arm brings a leak test, one tick later
  $lastNet = $null; $lastWall = [datetime]::UtcNow; $due = $null; $why = ''
  while ($true) {
    try {
      $tick = Get-GuardTick
      if ($tick -ne $last -or $full.Elapsed.TotalSeconds -ge 30) {
        $st = Invoke-GuardPass | Select-Object -Last 1
        $full.Restart()
        $last = Get-GuardTick    # after the pass, so its own rearm does not count as a change
        if ($st -and $st.action -eq 'rearmed') { $why = 'rearm'; $due = [datetime]::UtcNow.AddSeconds($sleep) }
        elseif ($st -and $st.action -eq 'switched') { $why = 'network'; $due = [datetime]::UtcNow.AddSeconds($sleep) }
      }
      $now = [datetime]::UtcNow
      $net = Get-NetFp
      if ($null -ne $lastNet -and $net -ne $lastNet) { $why = 'network'; $due = $now.AddSeconds($sleep) }
      elseif (($now - $lastWall).TotalSeconds -gt ($sleep + 30)) { $why = 'wake'; $due = $now.AddSeconds($sleep) }
      $lastNet = $net; $lastWall = $now
      if ($due -and $now -ge $due) {
        $due = $null
        try { Invoke-GuardSelftest $why } catch { }
      }
    } catch {
      # never exit on one error: record it and look again at the next tick
      try { $null = Write-GuardStatus $false 'failed' ('error: ' + $_.Exception.Message) } catch { }
      $last = $null
    }
    Start-Sleep -Seconds $sleep
  }
}

# ------------------------------------------------------------------ installed copy and scheduled tasks
function Get-BytesSha256([byte[]]$Bytes) {
  $h = [System.Security.Cryptography.SHA256]::Create()
  try { ([System.BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '') } finally { $h.Dispose() }
}

# The source is read once, and those bytes are what gets installed: they must be the script that was checked before it
# ran (the app passes the SHA-256 it checked in AIRTIGHT_SHA; from the command line, the hash taken when it started).
# The app's copy sits in a folder its user can write, so reading it twice would let that user swap it in between.
function Install-ScriptCopy {
  if (-not $SelfPath -or -not (Test-Path -LiteralPath $SelfPath)) { throw (L 'Cannot find this script on disk to install it' '找不到本脚本文件，无法安装') }
  $bytes = [System.IO.File]::ReadAllBytes([System.IO.Path]::GetFullPath($SelfPath))
  $want = Get-BytesSha256 $bytes
  $expect = $(if ($env:AIRTIGHT_SHA) { $env:AIRTIGHT_SHA } else { $SelfSha })
  if (-not $expect -or $want -ne $expect) {
    throw (L "This script changed on disk after it was checked (SHA-256 $want, not $expect); nothing was installed" "本脚本在校验之后被改动过（SHA-256 为 $want，而不是 $expect）；没有安装任何东西")
  }
  $top = Split-Path -Parent $InstallDir
  if (-not (Test-Path -LiteralPath $top)) { New-AdminOnlyFolder $top }   # as the app's launcher makes it, whoever owns new folders
  elseif (-not (Test-AdminWriteOnly $top)) {    # the app's launcher refuses such a folder too
    throw (L "$top is not for administrators only (a link, another owner, or others may change it); nothing was installed" "$top 不是只有管理员能改（是链接、所有者不对，或其他人可以修改）；没有安装任何东西")
  }
  if (-not (Test-Path -LiteralPath $InstallDir)) { New-Item -ItemType Directory -Path $InstallDir | Out-Null }
  # anyone may read the copy (the app compares it with its own before using the helper); only administrators write
  Set-AdminOnlyDir $InstallDir -UsersRead
  try { [System.IO.File]::WriteAllBytes($InstalledScript, $bytes) }
  catch { Remove-Item -LiteralPath $InstalledScript -Force -ErrorAction SilentlyContinue; throw }
  $null = Invoke-Native 'icacls.exe' @($InstalledScript, '/setowner', '*S-1-5-32-544', '/Q')
  $null = Invoke-Native 'icacls.exe' @($InstalledScript, '/reset', '/Q')
  $got = (Get-FileHash -LiteralPath $InstalledScript -Algorithm SHA256).Hash
  if ($want -ne $got) {
    Remove-Item -LiteralPath $InstalledScript -Force -ErrorAction SilentlyContinue
    throw (L "The copy in $InstallDir does not match this script (SHA-256)" "$InstallDir 中的副本与本脚本不一致（SHA-256）")
  }
  Write-AtomicFile $CopyStamp $got       # for Services, which runs without the rights to read the copy itself
  Write-Host (L "airtight: installed $InstalledScript (SHA-256 $got)" "airtight: 已安装 $InstalledScript（SHA-256 $got）")
}

function Remove-ScriptCopy {
  Remove-Item -LiteralPath $InstalledScript -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $CopyStamp -Force -ErrorAction SilentlyContinue
  foreach ($d in $InstallDir, (Split-Path -Parent $InstallDir)) {   # bin, then Airtight Kill Switch (the app's run folder may stay)
    if ((Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue)) {
      Remove-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
    }
  }
  if (Test-LegacyDirPlain) { Remove-Item -LiteralPath (Join-Path $LegacyInstallDir 'airtight.ps1') -Force -ErrorAction SilentlyContinue }
  Repair-LegacyInstallDir
}

# A folder owned by Administrators, for SYSTEM and Administrators only (the SDDL the app's launcher uses)
function New-AdminOnlyFolder([string]$Path) {
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  $ext = 'System.IO.FileSystemAclExtensions' -as [type]   # PowerShell 7 (.NET); Windows PowerShell 5.1 has the overload
  if ($ext -and $ext.GetMethod('CreateDirectory')) { $null = $ext::CreateDirectory($acl, $Path) }
  else { $null = [System.IO.Directory]::CreateDirectory($Path, $acl) }
}

# Not a link; owned by SYSTEM or Administrators; nobody else (TrustedInstaller aside) may change it. The same test as
# the app's launcher applies to this folder.
function Test-AdminWriteOnly([string]$Path) {
  try {
    if ([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) { return $false }
    $admins = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetSecurityDescriptorSddlForm('Access') -cnotmatch '^D:[A-Z]*\(') { return $false }
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $admins) { return $false }
    foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
      $applies = -not ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
      if ($applies -and $ace.AccessControlType -eq 'Allow' -and ([int]$ace.FileSystemRights -band 0x500D0156) -and
          $ace.IdentityReference.Value -notin $admins) { return $false }
    }
    return $true
  } catch { return $false }
}

# The old folder itself, not a link to somewhere else (nothing is deleted through one)
function Test-LegacyDirPlain {
  try { -not ([System.IO.File]::GetAttributes($LegacyInstallDir) -band [System.IO.FileAttributes]::ReparsePoint) } catch { $false }
}

# A guard or helper of 2.1 or earlier: its copy is in the old folder, or that folder is still locked to administrators
# (this user may not list it)
function Test-LegacyCopy {
  if (-not (Test-Path -LiteralPath $LegacyInstallDir -PathType Container)) { return $false }
  if (Test-Path -LiteralPath (Join-Path $LegacyInstallDir 'airtight.ps1')) { return $true }
  try { $null = Get-ChildItem -LiteralPath $LegacyInstallDir -Force -ErrorAction Stop; return $false } catch { return $true }
}

# 2.1 and earlier: the copy in Program Files\Airtight, which was made for administrators only (owner Administrators,
# nothing inherited). When anything else is in that folder (the app, from the MSI), give the folder back Program
# Files' inherited ACL, so a standard user can start the app again; the old copy, if still there for 2.1's tasks,
# gets an ACL of its own that only administrators can write. Only a folder that is empty is removed.
# Runs before every elevated command (the only way back for someone who can no longer start the app), so it never
# stops one: a problem here is a warning.
function Repair-LegacyInstallDir {   # the work is in ...Core; this only turns its errors into a warning
  try { Repair-LegacyInstallDirCore } catch { Write-Warning (L "Cannot check ${LegacyInstallDir}: $($_.Exception.Message)" "无法检查 ${LegacyInstallDir}：$($_.Exception.Message)") }
}

function Repair-LegacyInstallDirCore {
  if (-not (Test-Path -LiteralPath $LegacyInstallDir -PathType Container)) { return }
  $item = Get-Item -LiteralPath $LegacyInstallDir -Force -ErrorAction SilentlyContinue
  if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }   # gone, or not a folder this script made
  $inside = @(Get-ChildItem -LiteralPath $LegacyInstallDir -Force -ErrorAction SilentlyContinue)
  if (-not $inside.Count) { Remove-Item -LiteralPath $LegacyInstallDir -Force -ErrorAction SilentlyContinue; return }
  if (-not @($inside | Where-Object { $_.Name -ne 'airtight.ps1' }).Count) { return }   # only our copy: still in use
  if (-not (Test-LegacyLock $LegacyInstallDir)) { return }
  $r = Invoke-Native 'icacls.exe' @($LegacyInstallDir, '/reset', '/T', '/C', '/Q')
  $old = Join-Path $LegacyInstallDir 'airtight.ps1'
  if (Test-Path -LiteralPath $old) {
    $k = Invoke-Native 'icacls.exe' @($old, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '*S-1-5-32-545:RX', '/Q')
    if ($k.Code -ne 0) { Write-Warning (L "Cannot lock ${old}: $($k.Text)" "无法锁定 ${old}：$($k.Text)") }
  }
  if ($r.Code -eq 0) { Write-Host (L "airtight: gave $LegacyInstallDir back the permissions it inherits from Program Files (an older guard or helper had locked it)" "airtight: 已恢复 $LegacyInstallDir 从 Program Files 继承的权限（旧版守护或助手曾把它锁住）") }
  else { Write-Warning (L "Cannot restore the permissions of ${LegacyInstallDir}: $($r.Text)" "无法恢复 $LegacyInstallDir 的权限：$($r.Text)") }
}

# The lock 2.1 put on that folder, and nothing else: owner Administrators, nothing inherited, and only SYSTEM and
# Administrators in the ACL. A folder with any other ACL is someone else's choice and is left alone.
function Test-LegacyLock([string]$Path) {
  try {
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) { return $false }
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { return $false }
    $ids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
    return ($ids.Count -gt 0 -and -not @($ids | Where-Object { $_ -ne 'S-1-5-18' -and $_ -ne 'S-1-5-32-544' }).Count)
  } catch { return $false }
}

# After InstallGuard / InstallHelper put the copy in its new folder: point the other one's tasks there too, then
# remove the copy that 2.1 and earlier left in Program Files\Airtight
function Complete-LegacyMove {
  $old = Join-Path $LegacyInstallDir 'airtight.ps1'
  if (-not (Test-Path -LiteralPath $old)) { Repair-LegacyInstallDir; return }
  $keep = $false
  if ($Action -ne 'InstallGuard' -and (Test-AirtightTask 'Guard')) { Register-GuardTask }
  if ($Action -ne 'InstallHelper' -and (Test-HelperInstalled)) {
    $sid = $null; try { $sid = [string](Get-Content -LiteralPath $HelperFile -Raw | ConvertFrom-Json).sid } catch { }
    if ($sid -match '^S-1-5-21-[0-9-]+$') { Register-HelperTasks $sid }
    else {                                 # its tasks still run the old copy: leave it for them
      $keep = $true
      Write-Warning (L "The helper's tasks still run $old; run InstallHelper -User NAME again" "助手的计划任务仍在运行 $old；请重新执行 InstallHelper -User 用户名")
    }
  }
  if (-not $keep -and (Test-LegacyDirPlain)) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
  Repair-LegacyInstallDir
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

function Register-GuardTask {
  Remove-AirtightTask 'Guard'             # a running loop of an older copy stops here
  Stop-GuardProcesses
  $argLine = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" Guard -Loop' -f $InstalledScript
  Register-AirtightTask 'Guard' $PsExe $argLine $AdminSddl $true
  Start-ScheduledTask -TaskPath $TaskPath -TaskName 'Guard'
}

function Invoke-InstallGuard {
  Protect-StateDir
  Install-ScriptCopy
  Register-GuardTask
  Complete-LegacyMove
  Write-Host (L "airtight: guard installed and running (task ${TaskPath}Guard, SYSTEM, from startup). It only re-arms the rules while the switch is on; its last result is in $GuardFile" "airtight: 守护已安装并运行（计划任务 ${TaskPath}Guard，SYSTEM，开机启动）。只在 kill switch 开启时恢复规则；最近结果见 $GuardFile")
}

function Invoke-UninstallGuard {
  Remove-AirtightTask 'Guard'
  Stop-GuardProcesses
  Remove-AirtightTask 'Probe'
  Remove-Item -LiteralPath (Join-Path $StateDir 'probe') -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $GuardFile -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $SelftestFile -Force -ErrorAction SilentlyContinue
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
  Register-HelperTasks $sid
  Complete-LegacyMove
  Write-Host (L "airtight: helper installed for $User ($sid): tasks ${TaskPath}{$(@($HelperTasks.Keys) -join ',')}; output in $StateDir\helper-<Name>.txt. Example: schtasks /run /tn ${TaskPath}Status" "airtight: 助手已为 $User（$sid）安装：计划任务 ${TaskPath}{$(@($HelperTasks.Keys) -join ',')}；输出在 $StateDir\helper-<名称>.txt。示例：schtasks /run /tn ${TaskPath}Status")
}

function Register-HelperTasks([string]$sid) {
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

# Up again with the saved command-line options (Invoke-Up reads the policy again). The variables set here are
# this function's own; Invoke-Up, called from it, sees them (PowerShell's dynamic scope).
function Invoke-Refresh {
  if (-not (Test-Path $ArgsFile)) { throw (L 'No saved options: run Up first' '没有历史参数，请先执行 Up') }
  $saved = Get-Content $ArgsFile -Raw | ConvertFrom-Json
  $Config = @($saved.Config | Where-Object { $_ }); $NodesFile = $saved.NodesFile
  $NoLan = [switch][bool]$saved.NoLan; $AllowLanDns = [switch][bool]$saved.AllowLanDns
  $NoCoreDirect = [switch][bool]$saved.NoCoreDirect
  $AllowVpn = @($saved.AllowVpn | Where-Object { $_ } | ForEach-Object { [string]$_ })
  $TrustedLan = [switch][bool]$saved.TrustedLan
  $BlockServices = @($saved.BlockServices | Where-Object { $_ } | ForEach-Object { [string]$_ })
  Invoke-Up
}

# Every command but Services changes or reads what only administrators may (the script used to say #Requires
# -RunAsAdministrator, which would refuse Services too)
if ($Action -ne 'Services' -and -not (Test-IsAdmin)) {
  throw (L "airtight: run $Action in an administrator PowerShell" "airtight: 请在管理员 PowerShell 中运行 $Action")
}
if ($Action -ne 'Services') { Repair-LegacyInstallDir }   # an older guard or helper may have locked the app's folder

switch ($Action) {
  'Up'      { Invoke-Up }
  'Refresh' { Invoke-Refresh }
  'Down'    { Invoke-Down }
  'Status'  {
    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($rules) { Write-Host (L 'airtight: status: on' 'airtight: 状态：已启用'); $rules | Format-Table DisplayName, Enabled, Action -AutoSize }
    else        { Write-Host (L 'airtight: status: off' 'airtight: 状态：未启用') }
    if ($rules -and (Test-Path -LiteralPath $VpnCache)) {
      $v = @(Get-Content -LiteralPath $VpnCache -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ })
      if ($v.Count) { Write-Host (L "airtight: another VPN's servers allowed: $($v -join ', ')" "airtight: 放行另一个 VPN 的服务器：$($v -join ', ')") }
    }
    if (Test-Path -LiteralPath $PolicyFile) {
      $pa = Format-PolicyArgs (Get-Policy)
      if ($pa) { Write-Host (L "airtight: policy: every Up adds $pa" "airtight: 策略：每次 Up 附加 $pa") }
    }
    if ($rules -and (Test-LanVariants)) {
      if ((Get-SavedProfile) -eq 'lan') { Write-Host (L 'airtight: trusted-LAN mode: LAN open (trusted network)' 'airtight: 可信局域网模式：局域网放行（可信网络）') }
      else { Write-Host (L 'airtight: trusted-LAN mode: LAN closed (not a trusted network)' 'airtight: 可信局域网模式：局域网封锁（非可信网络）') }
    }
    if ($rules -and (Test-Path -LiteralPath $SelftestFile)) {
      Write-Host ((L 'airtight: last automatic leak test: ' 'airtight: 最近一次自动实测：') + (Get-Content -LiteralPath $SelftestFile -Raw -Encoding UTF8).Trim())
    }
  }
  'Detect'  { Invoke-Detect }
  'Doctor'  { Invoke-Doctor }
  'Selftest' { Invoke-Selftest }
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
  'Trust'           { Invoke-Trust }
  'Untrust'         { Invoke-Untrust }
  'Networks'        { Invoke-Networks }
  'Policy'          { Invoke-Policy }
  'Services'        { Invoke-Services }
}
