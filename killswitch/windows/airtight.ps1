<#
.SYNOPSIS
  Airtight kill switch · Windows (Windows Defender 防火墙)

.DESCRIPTION
  模型：物理网卡出站白名单。
  在所有物理网卡上添加「阻止」规则，目标地址 = 全部地址 − (局域网 ∪ 第一跳节点 ∪ 引导 DNS)。
  Windows 防火墙中「阻止」优先于任何「允许」，因此其他程序的放行规则也无法绕过。
  TUN（Wintun）不是物理网卡，不受影响；代理进程被杀 → TUN 消失 → 全部断网。
  防火墙规则重启后依然有效，天然具备开机兜底能力。

.EXAMPLE
  # 以管理员身份运行 PowerShell
  .\airtight.ps1 Detect                      # 识别运行中的客户端/内核、配置文件、TUN 网卡
  .\airtight.ps1 Doctor                      # 检查本机的系统级泄漏隐患
  .\airtight.ps1 Up -Config auto             # 自动从运行中的内核读取配置（推荐）
  .\airtight.ps1 Up -Config "C:\path\profile.yaml" [-NodesFile nodes.txt] [-NoLan] [-AllowLanDns]
  .\airtight.ps1 Nodes -Config auto          # 预览将被放行的第一跳地址
  .\airtight.ps1 Pause -Seconds 120          # 临时放行（酒店 Wi-Fi 认证页），到时或 Ctrl-C 自动恢复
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
  [int]$Seconds = 120,
  [string[]]$Bootstrap = @('223.5.5.5', '223.6.6.6', '1.12.12.12', '120.53.53.53', '119.29.29.29')
)

$ErrorActionPreference = 'Stop'
$Group    = 'Airtight'
$StateDir = Join-Path $env:ProgramData 'Airtight'
$ArgsFile = Join-Path $StateDir 'windows.args.json'

$Lan4    = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255/32')
$LanDns4 = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
$CoreRe  = '^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore)(\.exe)?$'
$TunRe   = 'Wintun|Meta|Mihomo|Clash|sing-box|FlClash'

# ------------------------------------------------------------------ 节点解析
# 解析 proxies 列表，区分第一跳与落地（带 dialer-proxy 的节点）
# 落地只能经由链路访问，绝不放行直连 —— 否则配置失误会把真实 IP 暴露给落地服务商
function Get-Servers([string[]]$Files, [ValidateSet('First', 'Landing')][string]$Mode = 'First') {
  $serverRe = '[\s{,]server:\s*["'']?([^"'',}\s]+)'
  foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) { throw "无法读取配置：$f" }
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
  } catch { Write-Warning "解析失败：$HostName" }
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

# CIDR / 单个 IPv4 → [start, end]
function Get-Range([string]$Cidr) {
  $parts = $Cidr -split '/'
  $base  = ConvertTo-UInt32 $parts[0]
  $len   = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
  $size  = [uint64][math]::Pow(2, 32 - $len)
  $start = $base - ($base % $size)
  return , @($start, ($start + $size - 1))
}

# 计算 0.0.0.0–255.255.255.255 中，除允许地址外的全部区间
function Get-BlockRanges([string[]]$Allowed) {
  # 用对象保存区间，避免 PowerShell 在只有一个元素时把数组展开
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
  Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -notmatch "$TunRe|TAP|WireGuard" } |
    ForEach-Object { $_.Name }
}

# ------------------------------------------------------------------ 客户端识别
# 从运行中的内核进程命令行读取 -d / -f，与具体客户端无关
# 解析内核命令行中的 -d（工作目录）与 -f（配置文件），支持带引号和空格的路径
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
      [pscustomobject]@{ Pid = $_.ProcessId; Name = $_.Name; Dir = $a.Dir; File = $a.File }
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
      if (-not $auto) { throw '未自动识别到配置：请先启动代理客户端，或用 -Config 指定文件' }
      Write-Host "airtight: 自动识别到 $($auto.Count) 个配置文件"
      $out += $auto
    } else { $out += $c }
  }
  $out
}

# 返回应放行的第一跳 IPv4 地址
function Get-FirstHopNodes {
  $files = @(Expand-Config $Config)
  $hosts = @()
  if ($files.Count) { $hosts += Get-Servers $files 'First' }
  if ($NodesFile)   { $hosts += Get-Content $NodesFile | Where-Object { $_ -and $_ -notmatch '^\s*#' } }
  $hosts = $hosts | ForEach-Object { $_.Trim() } | Sort-Object -Unique
  if (-not $hosts) { throw '至少提供 -Config（可用 auto）或 -NodesFile' }
  $nodes = @($hosts | ForEach-Object { Resolve-Node $_ } | Where-Object { $_ -notmatch ':' } | Sort-Object -Unique)

  # 链式代理：落地地址排除出白名单
  if ($files.Count) {
    $landHosts = @(Get-Servers $files 'Landing' | Sort-Object -Unique)
    if ($landHosts) {
      foreach ($h in $landHosts) {
        $tmp = $null
        if (-not [System.Net.IPAddress]::TryParse($h, [ref]$tmp)) { Write-Warning "落地节点 $h 使用域名，解析会经过本地 DNS（建议改写为 IP）" }
      }
      $land = @($landHosts | ForEach-Object { Resolve-Node $_ } | Sort-Object -Unique)
      $overlap = @($nodes | Where-Object { $land -contains $_ })
      if ($overlap) { Write-Warning "以下地址同时是第一跳与落地，已按落地处理（不放行）：$($overlap -join ', ')" }
      $nodes = @($nodes | Where-Object { $land -notcontains $_ })
      Write-Host "airtight: 识别到 $($land.Count) 个落地地址（链式代理）：只放行第一跳，落地不允许直连"
    }
  }
  $nodes
}

# ------------------------------------------------------------------ 命令
function Invoke-Up {
  $nodes = @(Get-FirstHopNodes)
  if (-not $nodes) { throw '没有解析到任何 IPv4 第一跳节点地址，拒绝启用（否则代理也会被挡住）' }

  $allowed = @($nodes) + $Bootstrap
  if (-not $NoLan) { $allowed += $Lan4 }
  $block4 = Get-BlockRanges $allowed

  $aliases = @(Get-PhysicalAliases)
  if (-not $aliases) { throw '未找到物理网卡' }

  Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  $common = @{ Group = $Group; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'; InterfaceAlias = $aliases }

  New-NetFirewallRule -DisplayName 'Airtight · 阻止非 TUN 出站 (IPv4)' @common -RemoteAddress $block4 | Out-Null
  # IPv6：节点几乎都是 IPv4，直接阻断物理网卡上的全部全球单播 IPv6
  New-NetFirewallRule -DisplayName 'Airtight · 阻止物理网卡 IPv6 出站' @common -RemoteAddress '2000::/3' | Out-Null
  # 禁止绕过 TUN 直接向路由器/局域网 DNS 查询（Windows 的智能多宿主解析会这样做）
  if (-not $NoLan -and -not $AllowLanDns) {
    foreach ($proto in 'UDP', 'TCP') {
      New-NetFirewallRule -DisplayName "Airtight · 阻止局域网 DNS ($proto)" @common `
        -RemoteAddress $LanDns4 -Protocol $proto -RemotePort 53, 853 | Out-Null
    }
  }
  # DoT（853）：防止系统/浏览器绕开 TUN 的 DNS 劫持
  New-NetFirewallRule -DisplayName 'Airtight · 阻止 DoT 853' -Group $Group `
    -Direction Outbound -Action Block -Profile Any -Protocol TCP -RemotePort 853 | Out-Null

  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  @{ Config = $Config; NodesFile = $NodesFile; NoLan = [bool]$NoLan; AllowLanDns = [bool]$AllowLanDns } |
    ConvertTo-Json | Set-Content $ArgsFile

  $off = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
  if ($off) { Write-Warning "防火墙在以下配置文件中被禁用，规则不会生效：$($off.Name -join ', ')" }

  Write-Host "airtight: 已启用 · 网卡 [$($aliases -join ', ')] · 放行 $($nodes.Count) 个第一跳地址 · 局域网 DNS $(if ($AllowLanDns) { '放行' } else { '封锁' })"
  Write-Host 'airtight: 规则持久化，重启后仍然有效。新增网卡（USB 共享、扩展坞）或机场换 IP 后请执行 Refresh。'
}

function Invoke-Detect {
  Write-Host '== 运行中的内核'
  $procs = @(Get-CoreProcesses)
  if ($procs) {
    foreach ($p in $procs) { Write-Host "  $($p.Name) (pid $($p.Pid))`n    工作目录：$($p.Dir)`n    配置文件：$($p.File)" }
  } else { Write-Host '  未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo）' }
  Write-Host '== TUN 网卡'
  $tun = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match $TunRe -or $_.Name -match $TunRe })
  if ($tun) { $tun | ForEach-Object { Write-Host "  $($_.Name) · $($_.InterfaceDescription) · $($_.Status)" } }
  else { Write-Host '  未发现（请在客户端中安装服务模式并开启 TUN）' }
  Write-Host '== 物理网卡（规则作用对象）'
  Get-PhysicalAliases | ForEach-Object { Write-Host "  $_" }
  Write-Host '== 可用于 -Config auto 的配置'
  Get-AutoConfigs | ForEach-Object { Write-Host "  $_" }
  Write-Host '== 建议命令'
  Write-Host '  .\airtight.ps1 Up -Config auto'
}

function Invoke-Doctor {
  $script:ok = 0; $script:warn = 0
  function Pass($m) { Write-Host "  [OK]   $m"; $script:ok++ }
  function Warn($m) { Write-Host "  [WARN] $m" -ForegroundColor Yellow; $script:warn++ }
  Write-Host '== Windows 防泄漏体检'

  $off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
  if ($off) { Warn "防火墙在 $($off.Name -join ', ') 配置文件中被禁用：kill switch 规则不会生效" } else { Pass '防火墙已在所有配置文件中启用' }
  if (Get-CoreProcesses) { Pass '代理内核正在运行' } else { Warn '未发现代理内核进程' }
  if (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match $TunRe -and $_.Status -eq 'Up' }) {
    Pass 'TUN 网卡已启用' } else { Warn '没有活动的 TUN 网卡：不认系统代理的程序会直连（客户端需安装服务模式并开启 TUN）' }
  if (Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue) { Pass 'kill switch 已启用' } else { Warn 'kill switch 未启用' }

  $v6 = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue |
          Where-Object { $_.Enabled -and (Get-PhysicalAliases) -contains $_.Name })
  if ($v6) { Warn "物理网卡启用了 IPv6（$($v6.Name -join ', ')）：kill switch 启用前可能直连（启用后会被拦截）" } else { Pass '物理网卡未启用 IPv6' }

  try {
    $teredo = (Get-NetTeredoConfiguration -ErrorAction Stop).Type
    if ($teredo -ne 'Disabled') { Warn "Teredo 隧道为 $teredo：可能形成绕过代理的 IPv6 通道（建议：netsh interface teredo set state disabled）" } else { Pass 'Teredo 已禁用' }
  } catch { }

  $smart = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
  if ($smart.DisableSmartNameResolution -eq 1) { Pass '已禁用智能多宿主名称解析' }
  else { Warn '智能多宿主名称解析未禁用：Windows 会同时向所有网卡的 DNS 发查询（Airtight 已封锁发往局域网的 DNS；也可在组策略中关闭）' }

  if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    $wslcfg = Join-Path $env:USERPROFILE '.wslconfig'
    if ((Test-Path $wslcfg) -and (Select-String -Path $wslcfg -Pattern '^\s*networkingMode\s*=\s*mirrored' -Quiet)) {
      Pass 'WSL 使用 mirrored 网络模式（受 Windows 防火墙与 TUN 管辖）'
    } else {
      Warn 'WSL 使用默认 NAT 网络：WSL 流量经 Hyper-V NAT 转发，可能不受防火墙出站规则约束。建议在 .wslconfig 中设置 networkingMode=mirrored'
    }
  }
  if (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'vEthernet' }) {
    Warn '存在 Hyper-V 虚拟交换机：虚拟机/容器走 NAT 时可能绕过本机规则，请在虚拟机内也使用代理或 Airtight'
  }
  Write-Host "== 结果：$script:ok 项正常，$script:warn 项需要注意"
}

function Invoke-Pause {
  $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
  if (-not $rules) { throw 'kill switch 未启用，无需暂停' }
  Disable-NetFirewallRule -Group $Group
  Write-Host "airtight: 已临时放行 $Seconds 秒：请完成 Wi-Fi 认证。到时或按 Ctrl-C 自动恢复。"
  try { Start-Sleep -Seconds $Seconds }
  finally { Enable-NetFirewallRule -Group $Group; Write-Host 'airtight: 已恢复防护' }
}

switch ($Action) {
  'Up'      { Invoke-Up }
  'Refresh' {
    if (-not (Test-Path $ArgsFile)) { throw '没有历史参数，请先执行 Up' }
    $saved = Get-Content $ArgsFile -Raw | ConvertFrom-Json
    $Config = @($saved.Config | Where-Object { $_ }); $NodesFile = $saved.NodesFile
    $NoLan = [switch][bool]$saved.NoLan; $AllowLanDns = [switch][bool]$saved.AllowLanDns
    Invoke-Up
  }
  'Down'    { Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue; Write-Host 'airtight: 已关闭，网络恢复正常' }
  'Status'  {
    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($rules) { Write-Host 'airtight: 状态：已启用'; $rules | Format-Table DisplayName, Enabled, Action -AutoSize }
    else        { Write-Host 'airtight: 状态：未启用' }
  }
  'Detect'  { Invoke-Detect }
  'Doctor'  { Invoke-Doctor }
  'Nodes'   { Get-FirstHopNodes }
  'Pause'   { Invoke-Pause }
}
