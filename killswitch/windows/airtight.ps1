<#
.SYNOPSIS
  Airtight kill switch · Windows (Windows Defender 防火墙)

.DESCRIPTION
  模型：物理网卡出站白名单。
  在所有物理网卡上添加一条「阻止」规则，目标地址 = 全部地址 − (局域网 ∪ 节点 ∪ 引导 DNS)。
  Windows 防火墙中「阻止」优先于任何「允许」，因此其他程序的放行规则也无法绕过。
  TUN（Wintun）不是物理网卡，不受影响；代理进程被杀 → TUN 消失 → 全部断网。
  防火墙规则重启后依然有效，天然具备开机兜底能力。

.EXAMPLE
  # 以管理员身份运行 PowerShell
  .\airtight.ps1 Up -Config "$env:USERPROFILE\.config\clash-verge\profiles\xxx.yaml"
  .\airtight.ps1 Up -NodesFile .\nodes.txt -NoLan
  .\airtight.ps1 Refresh
  .\airtight.ps1 Status
  .\airtight.ps1 Down
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('Up', 'Refresh', 'Down', 'Status')]
  [string]$Action = 'Status',
  [string[]]$Config = @(),
  [string]$NodesFile,
  [switch]$NoLan,
  [string[]]$Bootstrap = @('223.5.5.5', '223.6.6.6', '1.12.12.12', '120.53.53.53', '119.29.29.29')
)

$ErrorActionPreference = 'Stop'
$Group     = 'Airtight'
$StateDir  = Join-Path $env:ProgramData 'Airtight'
$ArgsFile  = Join-Path $StateDir 'windows.args.json'

$Lan4 = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '255.255.255.255/32')

# 解析 proxies 列表，区分第一跳与落地（带 dialer-proxy 的节点）
# 落地只能经由链路访问，绝不放行直连 —— 否则配置失误会把真实 IP 暴露给落地服务商
function Get-Servers([string[]]$Files, [ValidateSet('First', 'Landing')][string]$Mode = 'First') {
  $serverRe = '[\s{,]server:\s*["'']?([^"'',}\s]+)'
  foreach ($f in $Files) {
    if (-not (Test-Path $f)) { throw "无法读取配置：$f" }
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
  return , $out.ToArray()
}

function Get-PhysicalAliases {
  Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -notmatch 'Wintun|TAP|WireGuard|Meta|Mihomo|sing-box' } |
    ForEach-Object { $_.Name }
}

function Invoke-Up {
  $hosts = @()
  if ($Config.Count) { $hosts += Get-Servers $Config 'First' }
  if ($NodesFile)    { $hosts += Get-Content $NodesFile | Where-Object { $_ -and $_ -notmatch '^\s*#' } }
  $hosts = $hosts | ForEach-Object { $_.Trim() } | Sort-Object -Unique
  if (-not $hosts) { throw '至少提供 -Config 或 -NodesFile' }

  $nodes = @($hosts | ForEach-Object { Resolve-Node $_ } | Where-Object { $_ -notmatch ':' } | Sort-Object -Unique)

  # 链式代理：落地地址排除出白名单
  if ($Config.Count) {
    $landHosts = @(Get-Servers $Config 'Landing' | Sort-Object -Unique)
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
  if (-not $nodes) { throw '没有解析到任何 IPv4 第一跳节点地址，拒绝启用（否则代理也会被挡住）' }

  $allowed = @($nodes) + $Bootstrap
  if (-not $NoLan) { $allowed += $Lan4 }
  $block4 = Get-BlockRanges $allowed

  $aliases = @(Get-PhysicalAliases)
  if (-not $aliases) { throw '未找到物理网卡' }

  Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue

  New-NetFirewallRule -DisplayName 'Airtight · 阻止非 TUN 出站 (IPv4)' -Group $Group `
    -Direction Outbound -Action Block -Profile Any `
    -InterfaceAlias $aliases -RemoteAddress $block4 | Out-Null

  # IPv6：节点几乎都是 IPv4，直接阻断物理网卡上的全部全球单播 IPv6
  New-NetFirewallRule -DisplayName 'Airtight · 阻止物理网卡 IPv6 出站' -Group $Group `
    -Direction Outbound -Action Block -Profile Any `
    -InterfaceAlias $aliases -RemoteAddress '2000::/3' | Out-Null

  # 封 DoT（853），防止系统/浏览器绕开 TUN 的 DNS 劫持
  New-NetFirewallRule -DisplayName 'Airtight · 阻止 DoT 853' -Group $Group `
    -Direction Outbound -Action Block -Profile Any -Protocol TCP -RemotePort 853 | Out-Null

  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  @{ Config = $Config; NodesFile = $NodesFile; NoLan = [bool]$NoLan } | ConvertTo-Json | Set-Content $ArgsFile

  $profiles = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
  if ($profiles) { Write-Warning "防火墙在以下配置文件中被禁用，规则不会生效：$($profiles.Name -join ', ')" }

  Write-Host "airtight: 已启用 · 网卡 [$($aliases -join ', ')] · 放行 $($nodes.Count) 个节点地址"
  Write-Host 'airtight: 规则持久化，重启后仍然有效。新增网卡（USB 共享、扩展坞）后请执行 Refresh。'
}

switch ($Action) {
  'Up'      { Invoke-Up }
  'Refresh' {
    if (-not (Test-Path $ArgsFile)) { throw '没有历史参数，请先执行 Up' }
    $saved = Get-Content $ArgsFile -Raw | ConvertFrom-Json
    $Config = @($saved.Config | Where-Object { $_ }); $NodesFile = $saved.NodesFile; $NoLan = [switch]$saved.NoLan
    Invoke-Up
  }
  'Down'    { Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue; Write-Host 'airtight: 已关闭，网络恢复正常' }
  'Status'  {
    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    if ($rules) { Write-Host 'airtight: 状态：已启用'; $rules | Format-Table DisplayName, Enabled, Action -AutoSize }
    else        { Write-Host 'airtight: 状态：未启用' }
  }
}
