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
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('Up', 'Refresh', 'Down', 'Status', 'Detect', 'Doctor', 'Nodes', 'Pause')]
  [string]$Action = 'Status',
  [string[]]$Config = @(),
  [string]$NodesFile,
  [switch]$NoLan,
  [switch]$AllowLanDns,
  [switch]$NoCoreDirect,
  [int]$Seconds = 120,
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

  # Refresh replaces the rules without a gap: the new set is created next to the old one, then the old one is
  # removed by name. Removing first would leave a moment with no rules at all, when traffic leaks around the TUN.
  $old = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | ForEach-Object Name)
  $common = @{ Group = $Group; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'; InterfaceAlias = $aliases }

  # The proxy core's own connections (to nodes, and DIRECT rules such as your own country's sites) leave on the
  # physical card too. A core running as SYSTEM (client service mode) is skipped by this rule, so those keep
  # working; every other process is still blocked. -NoCoreDirect blocks SYSTEM as well.
  $egress = @{}
  if (-not $NoCoreDirect) { $egress.LocalUser = $SkipSystemSddl }
  New-NetFirewallRule -DisplayName 'Airtight · Block non-TUN egress (IPv4)' @common @egress -RemoteAddress $block4 | Out-Null
  # IPv6: nodes are almost always IPv4, so block all global unicast IPv6 on physical cards
  # Landings are only ever reached through the front, so nothing, not even the core, may connect to them directly
  if ($script:LandAddrs) {
    New-NetFirewallRule -DisplayName 'Airtight · Block direct to landing nodes' @common -RemoteAddress $script:LandAddrs | Out-Null
  }
  New-NetFirewallRule -DisplayName 'Airtight · Block IPv6 on physical cards' @common -RemoteAddress '2000::/3' | Out-Null
  # Stop queries that skip the TUN and go to the router or LAN DNS (Windows smart multi-homed resolution does this)
  if (-not $NoLan -and -not $AllowLanDns) {
    foreach ($proto in 'UDP', 'TCP') {
      New-NetFirewallRule -DisplayName "Airtight · Block LAN DNS ($proto)" @common `
        -RemoteAddress $LanDns4 -Protocol $proto -RemotePort 53, 853 | Out-Null
    }
  }
  # DoT (853): keep the system and browsers from getting around the TUN's DNS hijack
  New-NetFirewallRule -DisplayName 'Airtight · Block DoT 853' -Group $Group `
    -Direction Outbound -Action Block -Profile Any -Protocol TCP -RemotePort 853 | Out-Null
  foreach ($n in $old) { Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }

  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  @{ Config = $Config; NodesFile = $NodesFile; NoLan = [bool]$NoLan; AllowLanDns = [bool]$AllowLanDns; NoCoreDirect = [bool]$NoCoreDirect } |
    ConvertTo-Json | Set-Content $ArgsFile
  # read by the desktop app to show on/off without administrator rights
  (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') | Set-Content (Join-Path $StateDir 'active')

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
  Disable-NetFirewallRule -Group $Group
  Write-Host (L "airtight: direct traffic allowed for $Seconds seconds: finish the Wi-Fi sign-in. Protection returns when time runs out or on Ctrl-C." "airtight: 已临时放行 $Seconds 秒：请完成 Wi-Fi 认证。到时或按 Ctrl-C 自动恢复。")
  try { Start-Sleep -Seconds $Seconds }
  finally { Enable-NetFirewallRule -Group $Group; Write-Host (L 'airtight: protection restored' 'airtight: 已恢复防护') }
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
  'Down'    { Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue; Remove-Item (Join-Path $StateDir 'active') -ErrorAction SilentlyContinue; Write-Host (L 'airtight: off. Your network is back to normal' 'airtight: 已关闭，网络恢复正常') }
  'Status'  {
    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($rules) { Write-Host (L 'airtight: status: on' 'airtight: 状态：已启用'); $rules | Format-Table DisplayName, Enabled, Action -AutoSize }
    else        { Write-Host (L 'airtight: status: off' 'airtight: 状态：未启用') }
  }
  'Detect'  { Invoke-Detect }
  'Doctor'  { Invoke-Doctor }
  'Nodes'   { Get-FirstHopNodes }
  'Pause'   { Invoke-Pause }
}
