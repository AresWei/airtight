# Kill-switch drill on a real Windows firewall, with a real mihomo core running as SYSTEM.
#
# What it proves, with numbers:
#   1. Apps cannot leave on the physical card: TCP, UDP DNS, STUN (WebRTC) and DoT are all blocked.
#   2. The core keeps working through the switch (it runs as SYSTEM, like a client's service mode),
#      and with -NoCoreDirect it can only reach the nodes.
#   3. Chaos: the core is killed with Stop-Process -Force again and again; every time, nothing leaks
#      while it is down, and it comes back working.
#   4. Refresh race: thousands of connection attempts while the rules are rebuilt over and over; one
#      that gets through is a leak.
#   5. TunnelVision-style attack (CVE-2024-3661): a /32 route for a public address pushed onto the
#      physical card does not open a way out.
# At the end it prints the leak bound: with n blocked attempts and 0 leaks, the chance of a leak per
# attempt is below 3/n at 95% confidence (the rule of three).
#
# A hosted CI runner talks to GitHub the whole time, so its open connections and its DNS servers are
# put in the nodes file. The protected window is kept short and Down always runs.
#
#   $env:MIHOMO = 'C:\path\mihomo.exe'; .\tests\e2e_windows.ps1 [-Rounds 20]
param([int]$Rounds = 20, [int]$RaceSeconds = 30)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$ks = Join-Path $root 'killswitch\windows\airtight.ps1'
$probe = Join-Path $PSScriptRoot 'e2e_probe.py'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python3).Source }
if (-not $env:MIHOMO) { throw 'set MIHOMO to a mihomo.exe' }
$W = 'C:\airtight-e2e'; $task = 'airtight-e2e-core'
$node = '1.0.0.1'                   # stands in for a proxy node: must stay reachable
$sites = '1.1.1.1', '8.8.8.8'       # ordinary sites: must be blocked
$env:AIRTIGHT_LANG = 'en'

$script:failed = 0; $script:blocked = 0; $script:leaks = 0
function Check([string]$desc, [string]$want, [scriptblock]$test) {
  $got = if (& $test) { 'ok' } else { 'blocked' }
  if ($want -eq 'blocked') { if ($got -eq 'blocked') { $script:blocked++ } else { $script:leaks++ } }
  if ($got -eq $want) { Write-Host "  PASS  $desc" } else { Write-Host "  FAIL  $desc (expected $want, got $got)"; $script:failed++ }
}
function P { & $py -I $probe @args *> $null; $LASTEXITCODE -eq 0 }
function ViaCore([string]$url) { & curl.exe -s -o NUL -m 6 -x http://127.0.0.1:7890 $url 2>$null; $LASTEXITCODE -eq 0 }
function Ks { try { & $ks @args *> (Join-Path $W 'ks.log') } catch { Get-Content (Join-Path $W 'ks.log') -ErrorAction SilentlyContinue; throw } }
function Start-Core {
  for ($i = 0; $i -lt 60; $i++) {
    # the task ignores a start while its last run is still winding down, so ask again now and then
    if ($i % 12 -eq 0) { Start-ScheduledTask -TaskName $task }
    if (ViaCore 'https://1.0.0.1/') { return }
    Start-Sleep -Milliseconds 250
  }
  Get-Content (Join-Path $W 'core.log') -ErrorAction SilentlyContinue; throw 'the core did not start'
}
function Stop-Core { Get-Process mihomo -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Milliseconds 300 }

# ------------------------------------------------------------------ setup
$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
$hadState = Test-Path (Join-Path $env:ProgramData 'Airtight')
New-Item -ItemType Directory -Force $W | Out-Null
Copy-Item $env:MIHOMO (Join-Path $W 'mihomo.exe') -Force
@'
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
mode: direct
log-level: warning
ipv6: false
geo-auto-update: false
'@ | Set-Content (Join-Path $W 'config.yaml') -Encoding ascii
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$W\mihomo.exe`" -d $W > $W\core.log 2>&1"
Register-ScheduledTask -TaskName $task -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null

# Reachable before the switch? A probe that cannot get out anyway proves nothing, so it is skipped.
$tcpSites = @($sites | Where-Object { P tcp $_ 443 })
$dnsSites = @($sites | Where-Object { P dns $_ })
$stunHost = try { ([Net.Dns]::GetHostAddresses('stun.l.google.com') | Where-Object AddressFamily -eq 'InterNetwork')[0].IPAddressToString } catch { $null }
$stunOk = $stunHost -and (P stun $stunHost 19302)
$dotOk = P tcp $node 853
if (-not (P tcp $node 443) -or -not $tcpSites) { Write-Host 'SKIP: this runner cannot reach the test addresses'; exit 0 }
Write-Host "reachable before the switch: tcp [$($tcpSites -join ', ')] dns [$($dnsSites -join ', ')] stun [$stunOk] dot [$dotOk]"

$gwRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$keep = @(& $py -I $probe established) + @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object ServerAddresses)
$evil = '9.9.9.9'                  # the TunnelVision target
$keep = @($keep | Where-Object { $_ -and $_ -notin $sites -and $_ -ne $stunHost -and $_ -ne $evil } | Sort-Object -Unique)
($keep + $node) | Set-Content (Join-Path $W 'nodes.txt') -Encoding ascii
Write-Host "nodes file: the test node and $($keep.Count) runner address(es)"
$ipIf = @(Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object InterfaceAlias)
Get-NetAdapter -Physical | ForEach-Object { Write-Host "physical card: $($_.Name) · $($_.Status) · IP interface $($ipIf -contains $_.Name)" }

Set-NetFirewallProfile -All -Enabled True
try {
  Start-Core
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns
  Start-Sleep 1

  Write-Host '1. Apps cannot leave around the TUN'
  foreach ($s in $tcpSites) { Check "TCP to $s blocked" blocked { P tcp $s 443 } }
  foreach ($s in $dnsSites) { Check "UDP DNS to $s blocked" blocked { P dns $s } }
  if ($stunOk) { Check 'STUN (WebRTC) blocked' blocked { P stun $stunHost 19302 } }
  Check 'DoT to 8.8.8.8:853 blocked' blocked { P tcp 8.8.8.8 853 }
  if ($dotOk) { Check 'DoT is blocked even to a node' blocked { P tcp $node 853 } }
  Check 'the node is reachable' ok { P tcp $node 443 }

  Write-Host '2. The core (SYSTEM) keeps working through the switch'
  Check 'core reaches a DIRECT site' ok { ViaCore 'https://1.1.1.1/' }

  Write-Host "3. Chaos: kill the core $Rounds times"
  $leakBefore = $script:leaks
  for ($r = 1; $r -le $Rounds; $r++) {
    Stop-Core
    foreach ($s in $tcpSites) { if (P tcp $s 443 1) { $script:leaks++ } else { $script:blocked++ } }
    if ($dnsSites) { if (P dns $dnsSites[0] 1) { $script:leaks++ } else { $script:blocked++ } }
    if (ViaCore 'https://1.1.1.1/') { throw 'the proxy answered with the core killed' }
    Start-Core
  }
  Check "no leak while the core was down ($Rounds rounds)" ok { $script:leaks -eq $leakBefore }
  Check 'the core works again after the last restart' ok { ViaCore 'https://1.1.1.1/' }

  Write-Host '4. Refresh race'
  $job = Start-Job -ScriptBlock { param($ks, $n) $env:AIRTIGHT_LANG = 'en'; for ($i = 0; $i -lt $n; $i++) { & $ks Refresh *> $null } } -ArgumentList $ks, 6
  $out = & $py -I $probe race $RaceSeconds $tcpSites[0] 443
  $raceOk = $LASTEXITCODE -eq 0
  $job | Wait-Job -Timeout 180 | Out-Null; $job | Remove-Job -Force
  Write-Host "    $out"
  if ($out -match 'attempts=(\d+) leaks=(\d+)') { $script:blocked += [int]$Matches[1] - [int]$Matches[2]; $script:leaks += [int]$Matches[2] }
  if ($raceOk) { Write-Host '  PASS  nothing got out while the rules were rebuilt' } else { Write-Host '  FAIL  connections got out while the rules were rebuilt'; $script:failed++ }
  # Up with -AllowLanDns makes 3 rules: egress, IPv6 and DoT. More would mean old rules were left behind.
  Check 'exactly one rule set after the race' ok { @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count -eq 3 }

  Write-Host '5. TunnelVision: a malicious /32 route onto the physical card'
  if (P tcp $evil 443) { Write-Host "  note: $evil answered before the route, so this checks a leak" }
  New-NetRoute -DestinationPrefix "$evil/32" -InterfaceIndex $gwRoute.InterfaceIndex -NextHop $gwRoute.NextHop -PolicyStore ActiveStore | Out-Null
  try {
    Check "TCP to $evil via the pushed route blocked" blocked { P tcp $evil 443 }
    Check "UDP DNS to $evil via the pushed route blocked" blocked { P dns $evil }
  } finally { Remove-NetRoute -DestinationPrefix "$evil/32" -Confirm:$false -ErrorAction SilentlyContinue }

  Write-Host '6. -NoCoreDirect: the core may only reach nodes'
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns -NoCoreDirect
  Start-Sleep 1
  Check 'core to a DIRECT site blocked' blocked { ViaCore 'https://1.1.1.1/' }
  Check 'core to the node still works' ok { ViaCore 'https://1.0.0.1/' }
} finally {
  & $ks Down *> $null
  Stop-Core
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
  if (-not $hadState) { Remove-Item (Join-Path $env:ProgramData 'Airtight') -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host '7. Down leaves the network as it was'
Check 'no Airtight rules left' ok { -not (Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue) }
Check "TCP to $($tcpSites[0]) works again" ok { P tcp $tcpSites[0] 443 }

$n = $script:blocked
$bound = if ($n -gt 0) { [math]::Round(300.0 / $n, 3) } else { 100 }
Write-Host ''
Write-Host "blocked attempts: $n · leaks: $($script:leaks) · leak chance per attempt below $bound% (95%, rule of three)"
Remove-Item $W -Recurse -Force -ErrorAction SilentlyContinue
if ($script:failed -or $script:leaks) { exit 1 }
