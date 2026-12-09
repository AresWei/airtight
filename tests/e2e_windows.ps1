# Kill-switch drill on a real Windows firewall, with a real mihomo core running as SYSTEM.
#
# What it proves, with numbers:
#   1. Apps cannot leave on the physical card: TCP, UDP DNS, STUN (WebRTC) and DoT are all blocked.
#   2. The core keeps working through the switch (it runs as SYSTEM, like a client's service mode),
#      and with -NoCoreDirect it can only reach the nodes.
#   3. Chaos: the core is killed with Stop-Process -Force again and again; every time, nothing leaks
#      while it is down, and it comes back working. The time from each restart to the first request
#      that gets through it is measured (the kill switch stays on): median at most 2 s, max at most 5 s.
#   4. Refresh race: thousands of connection attempts while the rules are rebuilt over and over; one
#      that gets through is a leak.
#   5. TunnelVision-style attack (CVE-2024-3661): a /32 route for a public address pushed onto the
#      physical card does not open a way out.
#   6. TunnelCrack LocalNet attack: a hostile network hands out a subnet that covers a public address
#      (here 1.1.1.0/24 on the physical card), so it looks local; it stays blocked.
# At the end it prints the leak bound: with n blocked attempts and 0 leaks, the chance of a leak per
# attempt is below 3/n at 95% confidence (the rule of three).
#
# A hosted CI runner talks to GitHub the whole time, so its open connections and its DNS servers are
# put in the nodes file. The protected window is kept short and Down always runs.
#
#   $env:MIHOMO = 'C:\path\mihomo.exe'; .\tests\e2e_windows.ps1 [-Rounds 20] [-RaceSeconds 30]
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
function ViaCoreFast([string]$url) { & curl.exe -s -o NUL --connect-timeout 1 -m 3 -x http://127.0.0.1:7890 $url 2>$null; $LASTEXITCODE -eq 0 }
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
# Start the core again and return the seconds until the first request through it reaches the DIRECT site
function Restart-CoreTimed {
  # outside the clock: the task ignores a start while its last run is still winding down
  for ($i = 0; $i -lt 50 -and (Get-ScheduledTask -TaskName $task).State -eq 'Running'; $i++) { Start-Sleep -Milliseconds 100 }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $asked = -10.0
  while ($sw.Elapsed.TotalSeconds -lt 20) {
    if ($sw.Elapsed.TotalSeconds - $asked -ge 3) { Start-ScheduledTask -TaskName $task | Out-Null; $asked = $sw.Elapsed.TotalSeconds }
    if (ViaCoreFast 'https://1.1.1.1/') { return $sw.Elapsed.TotalSeconds }
    Start-Sleep -Milliseconds 100
  }
  Get-Content (Join-Path $W 'core.log') -ErrorAction SilentlyContinue; throw 'the core did not come back'
}

# TunnelCrack LocalNet: an extra address on the card makes 1.1.1.0/24 on-link, as a hostile DHCP server could
$lnAddr = '1.1.1.77'; $lnNet = '1.1.1.0/24'
function Get-LocalNetRoutes { Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '1.1.1.*' } }
$script:lnIf = $null; $script:lnTouched = $false; $script:lnAdded = $false; $script:lnDad = $null
# Returns $null once 1.1.1.0/24 is on-link on the card, otherwise why it could not be done
function Add-LocalNet {
  if (Get-NetIPAddress -IPAddress $lnAddr -ErrorAction SilentlyContinue) { return "$lnAddr is already on this machine" }
  if (Get-LocalNetRoutes) { return "a route into $lnNet already exists" }
  $why = @()
  for ($try = 1; $try -le 2; $try++) {
    $script:lnTouched = $true; $script:lnAdded = $true
    try {
      # ActiveStore only: nothing is written to the persistent configuration, and DHCP stays on
      New-NetIPAddress -InterfaceIndex $script:lnIf -IPAddress $lnAddr -PrefixLength 24 -SkipAsSource $true -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    } catch {
      $why += "New-NetIPAddress: $($_.Exception.Message.Trim())"
      $out = & netsh interface ipv4 add address name=$($script:lnIf) address=$lnAddr mask=255.255.255.0 store=active skipassource=true 2>&1
      if ($LASTEXITCODE -ne 0) { $why += "netsh: $(($out | Out-String).Trim())"; Remove-LocalNet; return ($why -join '; ') }
    }
    $state = ''
    for ($i = 0; $i -lt 80; $i++) {
      $state = [string]((Get-NetIPAddress -IPAddress $lnAddr -ErrorAction SilentlyContinue | Select-Object -First 1).AddressState)
      if ($state -ne 'Tentative') { break }
      Start-Sleep -Milliseconds 100
    }
    if ($state -eq 'Preferred') {
      if (Get-NetRoute -DestinationPrefix $lnNet -InterfaceIndex $script:lnIf -ErrorAction SilentlyContinue) { return $null }
      $why += "the address is up but no on-link route for $lnNet appeared"; Remove-LocalNet; return ($why -join '; ')
    }
    $why += "address state '$state'"
    Remove-LocalNet
    if ($state -ne 'Duplicate' -or $try -eq 2) { return ($why -join '; ') }
    # Some virtual networks answer every ARP request, so duplicate address detection always fails: try once without it
    $script:lnDad = (Get-NetIPInterface -InterfaceIndex $script:lnIf -AddressFamily IPv4 -PolicyStore ActiveStore).DadTransmits
    Set-NetIPInterface -InterfaceIndex $script:lnIf -AddressFamily IPv4 -DadTransmits 0 -PolicyStore ActiveStore
    $why += 'retrying with duplicate address detection off'
  }
}
function Remove-LocalNet {
  if ($script:lnAdded) {
    Get-NetIPAddress -IPAddress $lnAddr -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-NetIPAddress -IPAddress $lnAddr -ErrorAction SilentlyContinue) {
      & netsh interface ipv4 delete address name=$($script:lnIf) address=$lnAddr store=active *> $null
    }
    Get-LocalNetRoutes | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    $script:lnAdded = $false
  }
  if ($null -ne $script:lnDad) {
    Set-NetIPInterface -InterfaceIndex $script:lnIf -AddressFamily IPv4 -DadTransmits $script:lnDad -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    $script:lnDad = $null
  }
}
function Test-LocalNetGone {
  -not (Get-NetIPAddress -IPAddress $lnAddr -ErrorAction SilentlyContinue) -and -not (Get-LocalNetRoutes)
}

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
  $recovery = New-Object System.Collections.Generic.List[double]
  for ($r = 1; $r -le $Rounds; $r++) {
    Stop-Core
    foreach ($s in $tcpSites) { if (P tcp $s 443 1) { $script:leaks++ } else { $script:blocked++ } }
    if ($dnsSites) { if (P dns $dnsSites[0] 1) { $script:leaks++ } else { $script:blocked++ } }
    if (ViaCore 'https://1.1.1.1/') { throw 'the proxy answered with the core killed' }
    $recovery.Add((Restart-CoreTimed))
  }
  Check "no leak while the core was down ($Rounds rounds)" ok { $script:leaks -eq $leakBefore }
  Check 'the core works again after the last restart' ok { ViaCore 'https://1.1.1.1/' }
  if ($recovery.Count) {
    # from the restart to the first request through the core, with the kill switch on all the time
    $t = @($recovery | Sort-Object); $h = [int][math]::Floor($t.Count / 2)
    $med = if ($t.Count % 2) { $t[$h] } else { ($t[$h - 1] + $t[$h]) / 2 }
    $max = $t[$t.Count - 1]
    Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'core recovery: n={0} median={1:0.00}s max={2:0.00}s', $t.Count, $med, $max))
    Check 'core recovery: median at most 2 s, max at most 5 s' ok { $med -le 2 -and $max -le 5 }
  }

  Write-Host '4. Refresh race'
  # at least 6 rebuilds, and more until the race is over (a long nightly race keeps rebuilding)
  $job = Start-Job -ScriptBlock {
    param($ks, $n, $secs)
    $env:AIRTIGHT_LANG = 'en'; $end = (Get-Date).AddSeconds($secs)
    for ($i = 0; $i -lt $n -or (Get-Date) -lt $end; $i++) { & $ks Refresh *> $null }
  } -ArgumentList $ks, 6, $RaceSeconds
  $out = & $py -I $probe race $RaceSeconds $tcpSites[0] 443
  $raceOk = $LASTEXITCODE -eq 0
  $job | Wait-Job -Timeout 180 | Out-Null; $job | Stop-Job -ErrorAction SilentlyContinue; $job | Remove-Job -Force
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

  Write-Host '6. TunnelCrack LocalNet: a hostile network makes a public subnet look local'
  $script:lnIf = $gwRoute.InterfaceIndex
  $why = Add-LocalNet
  if ($why) {
    Write-Host "  SKIP  could not put $lnNet on-link on the card: $why"
  } else {
    try {
      $alias = (Get-NetIPInterface -InterfaceIndex $script:lnIf -AddressFamily IPv4).InterfaceAlias
      Write-Host "    $lnAddr/24 on $alias (skip as source): 1.1.1.1 is now on-link"
      $hole = if (ViaCore 'https://1.1.1.1/') { 'answers' } else { 'does not answer' }
      Write-Host "    the on-link path to 1.1.1.1 $hole for the core (SYSTEM, exempt)"
      Check 'TCP to 1.1.1.1 on the "local" subnet blocked' blocked { P tcp 1.1.1.1 443 }
      Check 'UDP DNS to 1.1.1.1 on the "local" subnet blocked' blocked { P dns 1.1.1.1 }
      Check 'the node is still reachable' ok { P tcp $node 443 }
      Check 'the proxy path still works' ok { ViaCore 'https://1.0.0.1/' }
    } finally { Remove-LocalNet }
  }
  if ($script:lnTouched) { Check "the $lnAddr address and its routes are gone" ok { Test-LocalNetGone } }

  Write-Host '7. -NoCoreDirect: the core may only reach nodes'
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns -NoCoreDirect
  Start-Sleep 1
  Check 'core to a DIRECT site blocked' blocked { ViaCore 'https://1.1.1.1/' }
  Check 'core to the node still works' ok { ViaCore 'https://1.0.0.1/' }
} finally {
  Remove-LocalNet
  & $ks Down *> $null
  Stop-Core
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
  if (-not $hadState) { Remove-Item (Join-Path $env:ProgramData 'Airtight') -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host '8. Down leaves the network as it was'
Check 'no Airtight rules left' ok { -not (Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue) }
Check "TCP to $($tcpSites[0]) works again" ok { P tcp $tcpSites[0] 443 }

$n = $script:blocked
$bound = if ($n -gt 0) { [math]::Round(300.0 / $n, 3) } else { 100 }
Write-Host ''
Write-Host "blocked attempts: $n · leaks: $($script:leaks) · leak chance per attempt below $bound% (95%, rule of three)"
Remove-Item $W -Recurse -Force -ErrorAction SilentlyContinue
if ($script:failed -or $script:leaks) { exit 1 }
