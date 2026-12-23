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
#   7. -NoCoreDirect: the core may only reach the nodes.
#   8. Guard: the rules are deleted behind the switch's back; the guard (a SYSTEM task from startup) puts back the
#      very same rule set within 30 s, and once the switch is off it never turns the rules back on.
#      -BlockServices: the service rule sits on the card with its service filter, Up warns about an installed copy that
#      differs, the guard puts the rule back with its filter, and Refresh and Policy -Apply keep it.
#   9. Another VPN alongside: -AllowVpn makes one otherwise blocked host reachable, and only that host (never a landing).
#      Trusted networks: with -TrustedLan the LAN is open only on a network marked with Trust; a network change (the
#      trusted list edited to name a fake gateway MAC, so the runner's real network is never touched) and a guard pass
#      close it, the way back opens it, Untrust closes it, and a tampered saved rule set is never loaded.
#      Policy: bad keys and values are refused; trusted-lan=on and allow-vpn put a plain Up (and Refresh) into
#      trusted-LAN mode with that host let through, Trust with no label opens the LAN, a policy that ordinary users
#      may change is ignored, and Policy -Reset removes it.
#  10. Helper: one named standard user may start the fixed SYSTEM tasks and another may not (the task's security
#      descriptor, and a real start as each user where the runner allows a process under another account); the Trust
#      and Untrust tasks mark and unmark this network and go away with the helper.
# At the end it prints the leak bound: with n blocked attempts and 0 leaks, the chance of a leak per
# attempt is below 3/n at 95% confidence (the rule of three).
#
# A hosted CI runner talks to GitHub the whole time, so its open connections, its DNS servers and the addresses of
# GitHub's runner services are put in the nodes file. The runner keeps opening new connections, and one that fails can
# make it give the job up, so a long chaos or race phase (the nightly drill) is cut into stretches of at most $segMax
# seconds with the switch on: between them it is off for a moment and the new addresses are added. Down always runs:
# if the drill is killed, a SYSTEM task that waits for that turns the switch off, so the job's log still gets out.
#
#   $env:MIHOMO = 'C:\path\mihomo.exe'; .\tests\e2e_windows.ps1 [-Rounds 20] [-RaceSeconds 30]   (or $env:CONCORD)
param([int]$Rounds = 20, [int]$RaceSeconds = 30)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$ks = Join-Path $root 'killswitch\windows\airtight.ps1'
$probe = Join-Path $PSScriptRoot 'e2e_probe.py'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python3).Source }
# $env:CONCORD runs the drill on Concord (FlClash 0.9.6+); the copy keeps the name mihomo.exe either way
if (-not $env:MIHOMO -and -not $env:CONCORD) { throw 'set MIHOMO to a mihomo.exe, or CONCORD to a concord.exe' }
$W = 'C:\airtight-e2e'; $task = 'airtight-e2e-core'; $watchTask = 'airtight-e2e-watch'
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
$script:raceJob = $null
function Stop-RaceJob {
  if ($script:raceJob) { $script:raceJob | Stop-Job -ErrorAction SilentlyContinue; $script:raceJob | Remove-Job -Force -ErrorAction SilentlyContinue; $script:raceJob = $null }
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

# TunnelCrack LocalNet: a hostile DHCP server hands out a subnet that covers a public address, which makes it on-link.
# The drill puts the same on-link route on the card (ActiveStore only). It adds no address to the card: on hosted
# runners a new address on the NIC can cut the runner off from GitHub, and the kill switch only sees the route anyway.
$lnNet = '1.1.1.0/24'
function Get-LocalNetRoutes { Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -eq $lnNet } }
$script:lnIf = $null; $script:lnTouched = $false
# Returns $null once 1.1.1.0/24 is on-link on the card, otherwise why it could not be done
function Add-LocalNet {
  if (Get-LocalNetRoutes) { return "a route for $lnNet already exists" }
  $script:lnTouched = $true
  try {
    New-NetRoute -DestinationPrefix $lnNet -InterfaceIndex $script:lnIf -NextHop 0.0.0.0 -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
  } catch { Remove-LocalNet; return "New-NetRoute: $($_.Exception.Message.Trim())" }
  if (Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -eq $lnNet }) { return $null }
  Remove-LocalNet; return "the route was added but Windows does not pick it for 1.1.1.1"
}
function Remove-LocalNet {
  if ($script:lnTouched) { Get-LocalNetRoutes | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue }
}
function Test-LocalNetGone { -not (Get-LocalNetRoutes) }

# ------------------------------------------------------------------ guard and helper
$adir = Join-Path $env:ProgramData 'Airtight'
$guardJson = Join-Path $adir 'guard.json'
$copy = Join-Path $env:ProgramFiles 'Airtight Kill Switch\bin\airtight.ps1'
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:guardTouched = $false; $script:helperTouched = $false; $script:legacyTouched = $false; $script:testUsers = @(); $script:seclogonStarted = $false
$policyFile = Join-Path $adir 'policy'
$script:policyTouched = $false; $script:netMac = $null
# Run by a test user: start the helper's Status task (Start-ScheduledTask, schtasks if that cmdlet is not usable)
$startStatus = @'
try { Start-ScheduledTask -TaskPath '\Airtight\' -TaskName Status -ErrorAction Stop; exit 0 }
catch { & schtasks.exe /run /tn '\Airtight\Status' *> $null; if ($LASTEXITCODE -eq 0) { exit 0 } else { exit 5 } }
'@

# The rule set as Windows reports it, worked out here apart from the script: one sorted line per rule
function Get-RuleSnapshot {
  $lines = foreach ($r in @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue)) {
    $a = $r | Get-NetFirewallAddressFilter; $pf = $r | Get-NetFirewallPortFilter
    $nf = $r | Get-NetFirewallInterfaceFilter; $sf = $r | Get-NetFirewallSecurityFilter; $vf = $r | Get-NetFirewallServiceFilter
    (@($r.DisplayName, $r.Direction, $r.Action, $r.Enabled, $r.Profile, (@($a.RemoteAddress) -join ','), $pf.Protocol,
       (@($pf.RemotePort) -join ','), (@($nf.InterfaceAlias) -join ','), $sf.LocalUser, $vf.Service) | ForEach-Object { [string]$_ }) -join '|'
  }
  [string[]]$sorted = @($lines)
  [Array]::Sort($sorted, [StringComparer]::Ordinal)
  $sorted -join "`n"
}
# The ranges the egress rule blocks, as Windows itself reports them, and whether an address falls in one: the allowed
# list as the firewall holds it, worked out apart from the script. No egress rule means nothing is blocked.
function ConvertTo-IpNum([string]$Ip) { $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes(); [Array]::Reverse($b); [uint64][BitConverter]::ToUInt32($b, 0) }
function Test-RuleBlocks([string]$Ip) {
  $n = ConvertTo-IpNum $Ip
  $rule = @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*egress*' -and [string]$_.Enabled -eq 'True' })
  if ($rule.Count -ne 1) { return $false }
  foreach ($e in @(($rule[0] | Get-NetFirewallAddressFilter).RemoteAddress)) {
    $t = [string]$e; $lo = $null; $hi = $null
    if ($t -match '^([0-9.]+)-([0-9.]+)$') { $x = $Matches[1]; $y = $Matches[2]; $lo = ConvertTo-IpNum $x; $hi = ConvertTo-IpNum $y }
    elseif ($t -match '^([0-9.]+)/([0-9.]+)$') {
      $x = $Matches[1]; $y = $Matches[2]; $len = 0
      if ($y -match '^[0-9]+$') { $len = [int]$y }
      else { $mask = ConvertTo-IpNum $y; while ($len -lt 32 -and ($mask -band ([uint64]1 -shl (31 - $len)))) { $len++ } }
      $size = [uint64][math]::Pow(2, 32 - $len); $base = ConvertTo-IpNum $x
      $lo = $base - ($base % $size); $hi = $lo + $size - 1
    }
    elseif ($t -match '^[0-9.]+$') { $lo = ConvertTo-IpNum $t; $hi = $lo }
    if ($null -ne $lo -and $n -ge $lo -and $n -le $hi) { return $true }
  }
  $false
}
function Read-GuardStatus { try { Get-Content -LiteralPath $guardJson -Raw -ErrorAction Stop | ConvertFrom-Json } catch { $null } }
function Get-StatusTime($st) {
  # PowerShell 7 turns an ISO time in JSON into a DateTime by itself
  if ($st.time -is [datetime]) { return $st.time.ToUniversalTime() }
  $t = [datetime]::MinValue
  if ([datetime]::TryParse([string]$st.time, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$t)) { return $t }
  [datetime]::MinValue
}
# The first guard.json written at or after $Since (second resolution), with action $Want if given; $null on timeout
function Wait-GuardStatus([datetime]$Since, [double]$Timeout, [string]$Want) {
  $floor = $Since.AddTicks(-($Since.Ticks % [TimeSpan]::TicksPerSecond))
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $Timeout) {
    $st = Read-GuardStatus
    if ($st -and (Get-StatusTime $st) -ge $floor -and (-not $Want -or $st.action -eq $Want)) { return $st }
    Start-Sleep -Milliseconds 250
  }
  $null
}
function Show-GuardStatus($st) { if ($st) { "action=$($st.action) ok=$($st.ok) detail=$($st.detail)" } else { 'none' } }
function Get-AirtightTasks { try { @(Get-ScheduledTask -TaskPath '\Airtight\' -ErrorAction Stop) } catch { @() } }
function Get-GuardProcs { @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { [string]$_.CommandLine -match 'Guard\s+-Loop' }) }
function Get-Sid([string]$Name) { (New-Object Security.Principal.NTAccount $Name).Translate([Security.Principal.SecurityIdentifier]).Value }
# 14 characters: net.exe asks before taking a longer one
function New-TestPassword {
  $chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  $b = New-Object byte[] 10
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  'Aa1-' + (-join ($b | ForEach-Object { $chars[$_ % $chars.Length] }))
}
function New-TestUser([string]$Name, [string]$Password) {
  try {
    New-LocalUser -Name $Name -Password (ConvertTo-SecureString $Password -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires -ErrorAction Stop | Out-Null
    try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $Name -ErrorAction Stop } catch { }
  } catch {
    # the LocalAccounts module does not load in every PowerShell 7
    & net.exe user $Name $Password /add /expires:never *> $null
    if ($LASTEXITCODE -ne 0) { throw "could not create the test user $Name" }
  }
  $script:testUsers += $Name
}
function Remove-TestUser([string]$Name) {
  $sid = $null
  try { $sid = Get-Sid $Name } catch { return }
  try { Remove-LocalUser -Name $Name -ErrorAction Stop } catch { & net.exe user $Name /delete *> $null }
  Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $sid } | Remove-CimInstance -ErrorAction SilentlyContinue
}
# Run powershell as a test user; returns its exit code, or $null if it did not end within a minute
function Invoke-AsUser([string]$Name, [string]$Password, [string]$Command) {
  $cred = New-Object System.Management.Automation.PSCredential ("$env:COMPUTERNAME\$Name", (ConvertTo-SecureString $Password -AsPlainText -Force))
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
  $p = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $enc) -Credential $cred -WorkingDirectory $env:SystemRoot -PassThru
  try { $null = $p.Handle } catch { }    # keep the handle, or the exit code of a process under another account is lost
  if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; return $null }
  $p.ExitCode
}
# Who other than SYSTEM, Administrators and TrustedInstaller can change a file or folder (or owns it)
function Get-UnsafeWriters([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return "missing $Path" }
  $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
  $acl = Get-Acl -LiteralPath $Path
  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin $trusted) { "owner $owner" }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ([string]$r.AccessControlType -ne 'Allow' -or $r.IdentityReference.Value -in $trusted) { continue }
    # write data, append, write attributes, delete, change permissions, take ownership, generic write/all
    if (([int64][int]$r.FileSystemRights -band 0x500D0116) -ne 0) { "$($r.IdentityReference.Value) $($r.FileSystemRights)" }
  }
}
function Get-SddlAces([string]$Sddl) {
  foreach ($m in [regex]::Matches($Sddl, '\(([A-Z]+);[^;]*;([^;]*);[^;]*;[^;]*;([^;)]+)[^)]*\)')) {
    [pscustomobject]@{ Type = $m.Groups[1].Value; Rights = $m.Groups[2].Value; Sid = $m.Groups[3].Value }
  }
}
# Rights that let one read and start a task but not change it
function Test-ReadRunOnly([string]$Rights) {
  if ($Rights -match '^0x[0-9a-fA-F]+$') { return (([Convert]::ToInt64($Rights.Substring(2), 16) -band 0x500D0116) -eq 0) }
  $codes = @([regex]::Matches($Rights, '[A-Z]{2}') | ForEach-Object Value)
  $codes.Count -gt 0 -and -not @($codes | Where-Object { $_ -notin 'FR', 'FX', 'GR', 'GX', 'RC' }).Count
}

# ------------------------------------------------------------------ setup
$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled
$hadState = Test-Path (Join-Path $env:ProgramData 'Airtight')
Remove-Item -LiteralPath $policyFile -Force -ErrorAction SilentlyContinue    # left over from a run that was cut short
New-Item -ItemType Directory -Force $W | Out-Null
Copy-Item $(if ($env:CONCORD) { $env:CONCORD } else { $env:MIHOMO }) (Join-Path $W 'mihomo.exe') -Force
@'
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
mode: direct
log-level: warning
ipv6: false
geo-auto-update: false
'@ | Set-Content (Join-Path $W 'config.yaml') -Encoding ascii
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$W\mihomo.exe`" $(if ($env:CONCORD) { 'run ' })-d $W > $W\core.log 2>&1"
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
$evil = '9.9.9.9'                  # the TunnelVision target
# The hosts the runner talks to: GitHub's usual ones and any its own log names (its folder is near the listener program)
function Get-RunnerHosts {
  'github.com', 'api.github.com', 'pipelines.actions.githubusercontent.com', 'broker.actions.githubusercontent.com'
  'results-receiver.actions.githubusercontent.com', 'token.actions.githubusercontent.com'
  $exe = @(Get-Process Runner.Listener -ErrorAction SilentlyContinue | ForEach-Object Path | Where-Object { $_ })[0]
  $dir = if ($exe) { Split-Path $exe }
  while ($dir -and -not (Test-Path (Join-Path $dir '_diag'))) { $dir = Split-Path $dir }
  if (-not $dir) { return }
  Get-ChildItem (Join-Path $dir '_diag') -Filter '*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 4 |
    ForEach-Object { try { Get-Content -LiteralPath $_.FullName -Raw -ErrorAction Stop } catch { } } |
    ForEach-Object { [regex]::Matches([string]$_, 'https://([a-z0-9.-]+\.(?:(?:github|githubusercontent|githubapp)\.com|windows\.net))\b') | ForEach-Object { $_.Groups[1].Value } } |
    Sort-Object -Unique | Select-Object -First 40
}
# Everything the runner needs, never a test address
function Get-RunnerAddresses {
  $a = @(& $py -I $probe established) + @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object ServerAddresses)
  foreach ($h in @(Get-RunnerHosts | Sort-Object -Unique)) {
    try { $a += @([Net.Dns]::GetHostAddresses($h) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object IPAddressToString) } catch { }
  }
  $a | Where-Object { $_ -and $_ -notin $sites -and $_ -ne $node -and $_ -ne $stunHost -and $_ -ne $evil } | Sort-Object -Unique
}
$keep = @(Get-RunnerAddresses)
($keep + $node) | Set-Content (Join-Path $W 'nodes.txt') -Encoding ascii
Write-Host "nodes file: the test node and $($keep.Count) runner address(es)"
$ipIf = @(Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object InterfaceAlias)
Get-NetAdapter -Physical | ForEach-Object { Write-Host "physical card: $($_.Name) · $($_.Status) · IP interface $($ipIf -contains $_.Name)" }

$segMax = 120
$script:upSince = [Diagnostics.Stopwatch]::StartNew()
# The switch off for a few seconds so the runner's new connections get through, those addresses kept, and on again as
# before, if the next $Need seconds would make the stretch with the switch on longer than $segMax
function Step-Breathe([int]$Need) {
  if ($script:upSince.Elapsed.TotalSeconds + $Need -le $segMax) { return }
  $n0 = $script:keep.Count
  Ks Down
  Start-Sleep 5
  $script:keep = @(@($script:keep) + @(Get-RunnerAddresses) | Sort-Object -Unique)
  ($script:keep + $node) | Set-Content (Join-Path $W 'nodes.txt') -Encoding ascii
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns
  Start-Sleep 1
  $script:upSince.Restart()
  Write-Host "    (switch off for 5 s so the runner keeps GitHub: $($script:keep.Count - $n0) new runner address(es))"
}

# If this process is killed, nothing in it can turn the switch off and the runner stays cut off. This task then does.
$watch = "Wait-Process -Id $PID -ErrorAction SilentlyContinue; 1..5 | ForEach-Object { & '$ks' Down; Start-Sleep 3 }; Unregister-ScheduledTask -TaskName $watchTask -Confirm:`$false"
$watchAction = New-ScheduledTaskAction -Execute $psExe -Argument ('-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($watch)))
Register-ScheduledTask -TaskName $watchTask -Action $watchAction -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $watchTask

Set-NetFirewallProfile -All -Enabled True
function Selftest([string[]]$T) { & $ks Selftest -To $T *> $null; $LASTEXITCODE }
$first = "$(@($tcpSites)[0]):443"
try {
  Check 'selftest refuses while the switch is off (an attempt would show your address)' ok { (Selftest $first) -eq 2 }
  Check '  … made to run anyway, it sees the way out around the TUN is open' ok {
    $env:AIRTIGHT_SELFTEST_FORCE = '1'; try { (Selftest $first) -eq 1 } finally { Remove-Item Env:AIRTIGHT_SELFTEST_FORCE } }
  Start-Core
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns
  Start-Sleep 1
  $script:upSince.Restart()

  Write-Host '1. Apps cannot leave around the TUN'
  foreach ($s in $tcpSites) { Check "TCP to $s blocked" blocked { P tcp $s 443 } }
  foreach ($s in $dnsSites) { Check "UDP DNS to $s blocked" blocked { P dns $s } }
  if ($stunOk) { Check 'STUN (WebRTC) blocked' blocked { P stun $stunHost 19302 } }
  Check 'DoT to 8.8.8.8:853 blocked' blocked { P tcp 8.8.8.8 853 }
  if ($dotOk) { Check 'DoT is blocked even to a node' blocked { P tcp $node 853 } }
  Check 'the node is reachable' ok { P tcp $node 443 }
  Check 'selftest: nothing gets out around the TUN' ok { (Selftest @(@($tcpSites) | ForEach-Object { "${_}:443" })) -eq 0 }
  Check '  … and it leaves a proxy node alone (let out on purpose)' ok { (Selftest "${node}:443") -eq 2 }

  Write-Host '2. The core (SYSTEM) keeps working through the switch'
  Check 'core reaches a DIRECT site' ok { ViaCore 'https://1.1.1.1/' }

  Write-Host "3. Chaos: kill the core $Rounds times"
  $leakBefore = $script:leaks
  $recovery = New-Object System.Collections.Generic.List[double]
  for ($r = 1; $r -le $Rounds; $r++) {
    Step-Breathe 10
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
  # in stretches of at most $segMax seconds; in each, at least 6 rebuilds and more until it is over
  $raceOk = $true; $left = $RaceSeconds
  while ($left -gt 0) {
    $seg = [math]::Min($left, $segMax - 10)
    Step-Breathe ($seg + 10)
    $script:raceJob = Start-Job -ScriptBlock {
      param($ks, $n, $secs)
      $env:AIRTIGHT_LANG = 'en'; $end = (Get-Date).AddSeconds($secs)
      for ($i = 0; $i -lt $n -or (Get-Date) -lt $end; $i++) { & $ks Refresh *> $null }
    } -ArgumentList $ks, 6, $seg
    $out = & $py -I $probe race $seg $tcpSites[0] 443
    if ($LASTEXITCODE -ne 0) { $raceOk = $false }
    $script:raceJob | Wait-Job -Timeout 180 | Out-Null; Stop-RaceJob
    Write-Host "    $out"
    if ($out -match 'attempts=(\d+) leaks=(\d+)') { $script:blocked += [int]$Matches[1] - [int]$Matches[2]; $script:leaks += [int]$Matches[2] } else { $raceOk = $false }
    $left -= $seg
  }
  if ($raceOk) { Write-Host '  PASS  nothing got out while the rules were rebuilt' } else { Write-Host '  FAIL  connections got out while the rules were rebuilt'; $script:failed++ }
  # Up with -AllowLanDns makes 3 rules: egress, IPv6 and DoT. More would mean old rules were left behind.
  Check 'exactly one rule set after the race' ok { @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count -eq 3 }

  Step-Breathe 100    # 5 to 8b keep it on for about that long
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
      Write-Host "    $lnNet on-link on ${alias}: 1.1.1.1 now goes straight onto the card"
      $hole = if (ViaCore 'https://1.1.1.1/') { 'answers' } else { 'does not answer' }
      Write-Host "    the on-link path to 1.1.1.1 $hole for the core (SYSTEM, exempt)"
      Check 'TCP to 1.1.1.1 on the "local" subnet blocked' blocked { P tcp 1.1.1.1 443 }
      Check 'UDP DNS to 1.1.1.1 on the "local" subnet blocked' blocked { P dns 1.1.1.1 }
      Check 'the node is still reachable' ok { P tcp $node 443 }
      Check 'the proxy path still works' ok { ViaCore 'https://1.0.0.1/' }
    } finally { Remove-LocalNet }
  }
  if ($script:lnTouched) { Check "the $lnNet route is gone" ok { Test-LocalNetGone } }

  Write-Host '7. -NoCoreDirect: the core may only reach nodes'
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns -NoCoreDirect
  Start-Sleep 1
  Check 'core to a DIRECT site blocked' blocked { ViaCore 'https://1.1.1.1/' }
  Check 'core to the node still works' ok { ViaCore 'https://1.0.0.1/' }

  Write-Host '8. Guard: rules removed behind the switch come back; with the switch off they stay off'
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns
  Start-Sleep 1
  $snapBefore = Get-RuleSnapshot
  $nRules = @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count
  $since = [datetime]::UtcNow
  # 2.1 installed its copy in Program Files\Airtight, where the MSI installs the app, and locked the folder to
  # administrators, so a standard user could no longer start the app. Plant that, with a stand-in for the app.
  $legacy = Join-Path $env:ProgramFiles 'Airtight'
  $lock = { icacls $legacy /setowner '*S-1-5-32-544' /Q *> $null
            icacls $legacy /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q *> $null
            icacls "$legacy\*" /reset /Q *> $null }
  # never on a machine where that folder is real (the app installed from the MSI)
  $plant = -not (Test-Path -LiteralPath $legacy)
  if ($plant) {
    $script:legacyTouched = $true
    New-Item -ItemType Directory -Path $legacy | Out-Null
    Set-Content -LiteralPath (Join-Path $legacy 'Airtight.exe') 'a stand-in for the app'
    Set-Content -LiteralPath (Join-Path $legacy 'airtight.ps1') '# a copy installed by 2.1'
    & $lock
  } else { Write-Host "  SKIP  the move from 2.1's folder: $legacy exists on this machine" }
  $usersRead = { param($p) [bool]@((Get-Acl -LiteralPath $p).Access | Where-Object { $_.IdentityReference -match 'Users$' -and $_.AccessControlType -eq 'Allow' -and "$($_.FileSystemRights)" -match 'Read' }).Count }
  if ($plant) { Check '  (planted: the app''s folder locked by 2.1, standard users may not read the app)' ok { -not (& $usersRead (Join-Path $legacy 'Airtight.exe')) } }
  $script:guardTouched = $true
  Ks InstallGuard
  $first = Wait-GuardStatus $since 40
  Write-Host "    guard.json after its first pass: $(Show-GuardStatus $first)"
  # also proves that the guard (Windows PowerShell 5.1) reads the rule set as Up (PowerShell 7) recorded it
  Check 'the guard runs and finds the rule set intact' ok { $first -and $first.ok -and $first.action -eq 'none' -and $first.detail -eq 'intact' }
  $ga = [string](Get-ScheduledTask -TaskPath '\Airtight\' -TaskName Guard).Actions[0].Arguments
  Check 'InstallGuard puts its copy in Program Files\Airtight Kill Switch\bin, which standard users may read but not change' ok {
    $ga.Contains($copy) -and (Test-Path -LiteralPath $copy) -and (& $usersRead $copy) -and
    -not @((Get-Acl -LiteralPath $copy).Access | Where-Object { $_.IdentityReference -match 'Users$' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl' }).Count }
  if ($plant) {
    Check '  ... removes the copy 2.1 left in the app''s folder and gives that folder back its inherited ACL: the app stays, and standard users may read it again' ok {
      -not (Test-Path -LiteralPath (Join-Path $legacy 'airtight.ps1')) -and (Test-Path -LiteralPath (Join-Path $legacy 'Airtight.exe')) -and
      -not (Get-Acl -LiteralPath $legacy).AreAccessRulesProtected -and (& $usersRead (Join-Path $legacy 'Airtight.exe')) }
    & $lock
    Ks Status
    Check '  ... and any elevated run does the same when an older guard locked that folder again' ok { -not (Get-Acl -LiteralPath $legacy).AreAccessRulesProtected -and (& $usersRead (Join-Path $legacy 'Airtight.exe')) }
    Remove-Item -LiteralPath $legacy -Recurse -Force; $script:legacyTouched = $false
  }
  $cut = [datetime]::UtcNow
  Remove-NetFirewallRule -Group Airtight
  $sw = [Diagnostics.Stopwatch]::StartNew(); $rearm = $null
  while ($sw.Elapsed.TotalSeconds -lt 40) {
    if (@(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count -ge $nRules) { $rearm = $sw.Elapsed.TotalSeconds; break }
    Start-Sleep -Milliseconds 250
  }
  if ($null -ne $rearm) { Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '    all {0} rules back after {1:0.00}s', $nRules, $rearm)) }
  else { Write-Host "    the rules were not back after 40 s" }
  Check 'the guard puts the rules back within 30 s' ok { $null -ne $rearm -and $rearm -le 30 }
  $after = Wait-GuardStatus $cut 15 'rearmed'
  if (-not $after) { $after = Read-GuardStatus }
  Write-Host "    guard.json after the rearm: $(Show-GuardStatus $after)"
  $snapAfter = Get-RuleSnapshot
  if ($snapAfter -ne $snapBefore) { Write-Host "    before:`n$snapBefore`n    after:`n$snapAfter" }
  Check 'the rule set after the rearm is the one applied before (nothing loosened)' ok { $snapAfter -eq $snapBefore }
  foreach ($s in $tcpSites) { Check "TCP to $s blocked after the rearm" blocked { P tcp $s 443 } }
  Check 'guard.json reports the rearm' ok { $after -and ($after.action -eq 'rearmed' -or $after.ok) }
  # after the rearm the guard tests by itself; SYSTEM is let out on purpose, so the attempts are made as LOCAL SERVICE
  $stJson = Join-Path $adir 'selftest.json'
  $auto = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt 60) {
    $a = $null; try { $a = Get-Content -LiteralPath $stJson -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
    if ($a -and (Get-StatusTime $a) -ge $cut.AddSeconds(-1)) { $auto = $a; break }
    Start-Sleep -Milliseconds 500
  }
  Write-Host ("    selftest.json after the rearm: " + $(if ($auto) { "why=$($auto.why) blocked=$($auto.blocked) out=$($auto.out), about $([int]$sw.Elapsed.TotalSeconds) s after the rearm was seen" } else { 'none' }))
  Check 'after the rearm the guard runs a leak test by itself (as LOCAL SERVICE): nothing gets out' ok { $auto -and [int]$auto.blocked -ge 1 -and [int]$auto.out -eq 0 }
  Check '  ... and says why it ran' ok { $auto -and $auto.why -in 'rearm', 'network', 'wake' }
  Check '  ... the one-off LOCAL SERVICE task is gone again' ok { -not @(Get-AirtightTasks | Where-Object TaskName -eq 'Probe').Count }
  Check '  ... Status shows the result' ok { [string](& $ks Status *>&1 | Out-String) -match 'last automatic leak test' }
  # the other side: the firewall itself turned off. The rules stay as they were, so the guard has nothing to put back
  # and only a test can see it; a rule removed brings a rearm, and with it the next test
  # the last result goes first, so only a test run after this point can count (times are to the second)
  Remove-Item -LiteralPath $stJson -Force -ErrorAction SilentlyContinue
  Set-NetFirewallProfile -All -Enabled False
  $auto2 = $null
  try {
    Start-Sleep 1
    Remove-NetFirewallRule -Group Airtight
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 60) {
      $a = $null; try { $a = Get-Content -LiteralPath $stJson -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
      if ($a) { $auto2 = $a; break }
      Start-Sleep -Milliseconds 500
    }
  } finally { Set-NetFirewallProfile -All -Enabled True }
  Write-Host ("    selftest.json with the firewall off: " + $(if ($auto2) { "why=$($auto2.why) blocked=$($auto2.blocked) out=$($auto2.out)" } else { 'none' }))
  Check 'with the firewall turned off, the guard''s own test reports the way out (out > 0)' ok { $auto2 -and [int]$auto2.out -ge 1 }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt 30 -and @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count -lt $nRules) { Start-Sleep -Milliseconds 250 }
  foreach ($s in $tcpSites) { Check "firewall back on, rules back: TCP to $s blocked" blocked { P tcp $s 443 } }

  Write-Host '8b. -BlockServices: a rule bound to the card with the service filter, kept by the guard, Refresh and the policy'
  # a service that is not installed: Up warns and adds the rule, which is all this needs (the real-firewall test shows it blocks)
  $bs = 'AirtightE2eSvc'
  function Get-SvcRules { @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "*service $bs *" }) }
  function Test-SvcRule {
    $r = @(Get-SvcRules)
    if ($r.Count -ne 1) { return $false }
    $cards = @(($r[0] | Get-NetFirewallInterfaceFilter).InterfaceAlias | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -ne 'Any' })
    ([string]($r[0] | Get-NetFirewallServiceFilter).Service -eq $bs) -and $cards.Count -ge 1 -and [string]$r[0].Action -eq 'Block'
  }
  # an installed copy that is not this script: Up only warns (it never writes the copy) and still adds the rule
  Add-Content -LiteralPath $copy -Value '# an older copy'
  $changed = (Get-FileHash $copy).Hash
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns -BlockServices $bs
  Check 'Up -BlockServices: the service rule is on the card, with the service filter' ok { Test-SvcRule }
  Check '  ... with an installed copy that differs, Up warns and leaves the copy alone' ok { ([string](Get-Content (Join-Path $W 'ks.log') -Raw)) -match 'run InstallGuard / InstallHelper again' -and (Get-FileHash $copy).Hash -eq $changed }
  # the app passes the hash it checked; a script that no longer has it (swapped after the check) is never installed
  $env:AIRTIGHT_SHA = '0' * 64
  $refused = $false
  try { Ks InstallGuard } catch { $refused = $true } finally { Remove-Item Env:AIRTIGHT_SHA -ErrorAction SilentlyContinue }
  Check '  ... InstallGuard refuses a script whose SHA-256 is not the one checked, and leaves the copy and the task alone' ok {
    $refused -and (Get-FileHash $copy).Hash -eq $changed -and @(Get-AirtightTasks | Where-Object TaskName -eq 'Guard').Count -eq 1 }
  Ks InstallGuard
  $since = [datetime]::UtcNow
  $back = Wait-GuardStatus $since 40
  Check '  ... InstallGuard again: the guard finds the new rule set intact (same fingerprint)' ok { $back -and $back.ok -and $back.detail -eq 'intact' }
  Check '  ... and leaves the copy''s SHA-256 where the app''s Services (no administrator rights) can read it' ok { ([string](Get-Content (Join-Path $adir 'installed.sha256') -Raw)).Trim() -eq (Get-FileHash $copy).Hash }
  $nRules = @(Get-NetFirewallRule -Group Airtight).Count
  $snapBefore = Get-RuleSnapshot
  $cut = [datetime]::UtcNow
  Get-SvcRules | Remove-NetFirewallRule
  $st = Wait-GuardStatus $cut 40 'rearmed'
  Write-Host "    guard.json: $(Show-GuardStatus $st)"
  Check 'the service rule removed: the guard puts it back, with its filter, and its fingerprint matches' ok { $st -and $st.ok -and (Test-SvcRule) }
  Check '  ... the same rule set as before' ok { (Get-RuleSnapshot) -eq $snapBefore }
  Ks Refresh
  Check 'Refresh keeps the service rule' ok { Test-SvcRule }
  Ks Up -NodesFile (Join-Path $W 'nodes.txt') -AllowLanDns
  Check 'a new Up without -BlockServices drops it' ok { -not @(Get-SvcRules).Count }
  $script:policyTouched = $true
  Ks Policy -Key block-services -Value $bs -Apply
  Check 'Policy -Key block-services ... -Apply adds it in the same run' ok { Test-SvcRule }
  Ks Policy -Key block-services -Value off -Apply
  Check '  ... and -Value off -Apply takes it away' ok { -not @(Get-SvcRules).Count -and -not (Test-Path -LiteralPath $policyFile) }
  Ks Down
  Start-Sleep 8
  Check 'Down clears the last automatic leak test' ok { -not (Test-Path -LiteralPath $stJson) }
  $offSt = Read-GuardStatus
  Write-Host "    guard.json 8 s after Down: $(Show-GuardStatus $offSt)"
  Check 'with the switch off the guard does not turn the rules back on' ok { -not (Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue) }
  Check 'guard.json says the switch is off' ok { $offSt -and $offSt.ok -and $offSt.detail -eq 'off' }
  Ks UninstallGuard
  Check 'UninstallGuard removes the task' ok { -not @(Get-AirtightTasks | Where-Object TaskName -eq 'Guard').Count }
  Check 'no guard process is left running' ok { -not @(Get-GuardProcs).Count }
  Check 'UninstallGuard removes the installed copy, and its SHA-256' ok { -not (Test-Path $copy) -and -not (Test-Path (Join-Path $adir 'installed.sha256')) }

  Write-Host '9. Another VPN alongside (-AllowVpn); the LAN only on trusted networks (-TrustedLan)'
  $nodesTxt = Join-Path $W 'nodes.txt'
  $priv = Join-Path $adir 'private'
  $trustFile = Join-Path $adir 'trusted-networks'
  $vpnSite = $tcpSites[0]
  $landSite = @($sites | Where-Object { $_ -ne $vpnSite })[0]
  # A LAN host that answers, for checks with real traffic (protection is off here). Hosted runners often have none,
  # so every LAN check is also made on the firewall rule itself, with an address no runner needs.
  $lanTest = '192.168.77.1'
  $lanHost = $null; $lanPort = 0
  foreach ($c in @(@([string]$gwRoute.NextHop, 53), @([string]$gwRoute.NextHop, 443), @([string]$gwRoute.NextHop, 80), @('169.254.169.254', 80))) {
    if (-not $c[0] -or $c[0] -eq '0.0.0.0' -or $c[0] -in $keep) { continue }
    if (P tcp $c[0] $c[1] 2) { $lanHost = $c[0]; $lanPort = $c[1]; break }
  }
  if ($lanHost) { Write-Host "    LAN host for real traffic: ${lanHost}:$lanPort" }
  else { Write-Host '    no LAN host answers on this runner: the LAN checks are made on the firewall rule only' }

  Ks Up -NodesFile $nodesTxt -AllowLanDns -AllowVpn $vpnSite
  Start-Sleep 1
  Check "-AllowVpn ${vpnSite}: the other VPN's server is reachable" ok { P tcp $vpnSite 443 }
  foreach ($s in @($tcpSites | Where-Object { $_ -ne $vpnSite })) { Check "  ... only that host: TCP to $s still blocked" blocked { P tcp $s 443 } }
  foreach ($s in @($dnsSites | Where-Object { $_ -ne $vpnSite })) { Check "  ... UDP DNS to $s still blocked" blocked { P dns $s } }
  Check '  ... it is in the cache (vpn.resolved) and in the allowed list on the egress rule' ok { (@(Get-Content (Join-Path $priv 'vpn.resolved')) -contains $vpnSite) -and -not (Test-RuleBlocks $vpnSite) }
  Remove-NetFirewallRule -Group Airtight
  Ks Guard
  Check '  ... rules removed and put back by a guard pass (saved set, no lookup): still reachable' ok { P tcp $vpnSite 443 }
  foreach ($s in @($tcpSites | Where-Object { $_ -ne $vpnSite })) { Check "  ... and TCP to $s still blocked" blocked { P tcp $s 443 } }

  $snap = Get-RuleSnapshot
  foreach ($badHost in '0.0.0.0/0', '10.0.0.0/8', 'bad host;x') {
    $refused = $false
    try { Ks Up -NodesFile $nodesTxt -AllowLanDns -AllowVpn $badHost } catch { $refused = $true }
    Check "-AllowVpn '$badHost' is refused" ok { $refused }
  }
  Check '  ... and the rules stay as they were' ok { (Get-RuleSnapshot) -eq $snap }

  if ('8.8.8.8' -in $tcpSites -and '1.1.1.1' -in $tcpSites) {
    $named = $true
    try { Ks Up -NodesFile $nodesTxt -AllowLanDns -AllowVpn 'dns.google' } catch { $named = $false }
    if ($named) {
      Check '-AllowVpn dns.google (a host name, resolved at Up): 8.8.8.8 reachable' ok { P tcp 8.8.8.8 443 }
      Check '  ... 1.1.1.1 still blocked' blocked { P tcp 1.1.1.1 443 }
    } else { Write-Host '  SKIP  -AllowVpn dns.google: it did not resolve on this runner' }
  }

  # A config whose chain lands on $landSite: -AllowVpn naming that landing does not open it
  $landCfg = Join-Path $W 'land.yaml'
  @"
proxies:
  - { name: front, type: socks5, server: $node, port: 1080 }
  - { name: land, type: socks5, server: $landSite, port: 1080, dialer-proxy: front }
"@ | Set-Content $landCfg -Encoding ascii
  Ks Up -Config $landCfg -NodesFile $nodesTxt -AllowLanDns -AllowVpn $vpnSite, $landSite
  Start-Sleep 1
  Check "-AllowVpn naming a landing node ($landSite): it stays blocked on the egress rule" ok { Test-RuleBlocks $landSite }
  Check '  ... and its own Block rule is there' ok { @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*landing*' }).Count -eq 1 }
  if ($landSite -in $tcpSites) { Check "  ... TCP to $landSite blocked" blocked { P tcp $landSite 443 } }
  Check "  ... the other -AllowVpn host ($vpnSite) is reachable" ok { P tcp $vpnSite 443 }

  # Trusted networks. The runner's gateway, neighbour table, routes and adapters are never touched: a network change
  # is the trusted list edited to name a fake gateway MAC instead of the real one, then one guard pass.
  Remove-Item -LiteralPath $trustFile -Force -ErrorAction SilentlyContinue    # left over from a run that was cut short
  Ks Up -NodesFile $nodesTxt -AllowLanDns -TrustedLan
  Start-Sleep 1
  Check '-TrustedLan: on a network nobody marked, the LAN is closed (egress rule)' ok { Test-RuleBlocks $lanTest }
  if ($lanHost) { Check "  ... and TCP to $lanHost is blocked" blocked { P tcp $lanHost $lanPort } }
  Check '  ... both rule sets and their checksums are saved' ok { (Test-Path (Join-Path $priv 'rules-lan.json')) -and (Test-Path (Join-Path $priv 'rules-nolan.json')) -and (Test-Path (Join-Path $priv 'variants.sha256')) }
  foreach ($s in $tcpSites) { Check "  ... TCP to $s blocked" blocked { P tcp $s 443 } }
  $trusted = $true
  try { Ks Trust -Label e2e } catch { $trusted = $false }
  if (-not $trusted) {
    Write-Host '  SKIP  Trust: the script cannot tell this runner''s network (no gateway MAC address); the LAN stays closed'
    Check '  ... and the LAN is still closed' ok { Test-RuleBlocks $lanTest }
  } else {
    $realMac = (([string]@(Get-Content -LiteralPath $trustFile)[0]).Trim() -split '\s+')[0]
    Write-Host "    this network: $realMac"
    Check 'Trust opens the LAN at once (egress rule)' ok { -not (Test-RuleBlocks $lanTest) }
    if ($lanHost) { Check "  ... and TCP to $lanHost gets through" ok { P tcp $lanHost $lanPort } }
    foreach ($s in $tcpSites) { Check "  ... the internet still only through the proxy: TCP to $s blocked" blocked { P tcp $s 443 } }
    Check '  ... the list names this network as "mac label"' ok { $realMac -match '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' -and @(Get-Content -LiteralPath $trustFile) -contains "$realMac e2e" }
    $nb = Get-NetNeighbor -IPAddress $gwRoute.NextHop -InterfaceIndex $gwRoute.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($nb) { Check '  ... by the MAC address of the default gateway' ok { ([string]$nb.LinkLayerAddress).ToLowerInvariant().Replace('-', ':') -eq $realMac } }

    [IO.File]::WriteAllText($trustFile, "02:00:00:00:00:99 e2e`n")
    Ks Guard
    $st = Read-GuardStatus
    Write-Host "    guard.json: $(Show-GuardStatus $st)"
    Check 'on another network, a guard pass closes the LAN (egress rule)' ok { Test-RuleBlocks $lanTest }
    if ($lanHost) { Check "  ... and TCP to $lanHost is blocked" blocked { P tcp $lanHost $lanPort } }
    Check '  ... guard.json says why' ok { $st -and $st.ok -and $st.action -eq 'switched' -and $st.detail -eq 'network changed: LAN off' }
    Ks Guard
    $st = Read-GuardStatus
    Check '  ... the rules match the saved fingerprint (the next pass finds them intact)' ok { $st -and $st.ok -and $st.action -eq 'none' -and $st.detail -eq 'intact' }

    [IO.File]::WriteAllText($trustFile, "$realMac e2e`n")
    Ks Guard
    $st = Read-GuardStatus
    Write-Host "    guard.json: $(Show-GuardStatus $st)"
    Check 'back on the trusted network, a guard pass opens it again' ok { -not (Test-RuleBlocks $lanTest) }
    if ($lanHost) { Check "  ... and TCP to $lanHost gets through" ok { P tcp $lanHost $lanPort } }
    Check '  ... guard.json says so' ok { $st -and $st.ok -and $st.action -eq 'switched' -and $st.detail -eq 'network changed: LAN on (trusted network)' }
    Remove-NetFirewallRule -Group Airtight
    Ks Guard
    Check 'rules removed: a guard pass puts back the trusted network''s rule set' ok { (Test-RuleBlocks $tcpSites[0]) -and -not (Test-RuleBlocks $lanTest) }
    foreach ($s in $tcpSites) { Check "  ... still blocking TCP to $s" blocked { P tcp $s 443 } }

    Ks Untrust
    Check 'Untrust closes the LAN at once' ok { Test-RuleBlocks $lanTest }
    if ($lanHost) { Check "  ... and TCP to $lanHost is blocked" blocked { P tcp $lanHost $lanPort } }

    # A tampered rule set: the LAN one with its egress rule taken out, which would open everything if it were loaded
    $lanVar = Join-Path $priv 'rules-lan.json'
    $j = Get-Content -LiteralPath $lanVar -Raw | ConvertFrom-Json
    $j.Rules = @($j.Rules | Where-Object { $_.DisplayName -notlike '*egress*' })
    [IO.File]::WriteAllText($lanVar, (ConvertTo-Json -InputObject $j -Depth 6))
    Ks Trust -Label e2e
    Check 'a tampered rule set is never loaded: Trust leaves the LAN closed' ok { (Test-RuleBlocks $lanTest) -and (Test-RuleBlocks $tcpSites[0]) }
    foreach ($s in $tcpSites) { Check "  ... and TCP to $s stays blocked" blocked { P tcp $s 443 } }
    Ks Guard
    $st = Read-GuardStatus
    Write-Host "    guard.json: $(Show-GuardStatus $st)"
    Check '  ... a guard pass refuses it too and says so (ok=false, action failed)' ok { $st -and -not $st.ok -and $st.action -eq 'failed' -and $st.detail -like 'network changed:*' }
    Check '  ... and the previous rules stay' ok { (Test-RuleBlocks $lanTest) -and (Test-RuleBlocks $tcpSites[0]) }
    Ks Untrust -All
  }

  # The policy: what the desktop app sets, so that the helper's fixed "Up -Config auto" uses it too. As above, the
  # runner's network is never touched and the LAN checks are made on the egress rule.
  Remove-Item -LiteralPath $trustFile -Force -ErrorAction SilentlyContinue
  $argsJson = Join-Path $adir 'windows.args.json'
  $profileTxt = Join-Path $priv 'profile'
  $script:policyTouched = $true
  $badPolicy = @(@('an unknown key', 'lan-everywhere', 'on'), @('a Linux and macOS key (tun)', 'tun', 'Meta'),
                 @('a value that is not on or off', 'trusted-lan', 'maybe'), @('a host list with odd characters', 'allow-vpn', 'a;b'),
                 @('a network wider than /16', 'allow-vpn', '0.0.0.0/0'))
  foreach ($c in $badPolicy) {
    $refused = $false
    try { Ks Policy -Key $c[1] -Value $c[2] } catch { $refused = $true }
    Check "Policy refuses $($c[0]) ($($c[1]) $($c[2])) and writes nothing" ok { $refused -and -not (Test-Path -LiteralPath $policyFile) }
  }
  Ks Policy -Key trusted-lan -Value on
  Ks Policy -Key allow-vpn -Value $vpnSite
  Check 'Policy writes trusted-lan=on and allow-vpn, one key a line' ok { $l = @(Get-Content -LiteralPath $policyFile); ($l -contains 'trusted-lan=on') -and ($l -contains "allow-vpn=$vpnSite") -and $l.Count -eq 2 }
  $unsafe = @(Get-UnsafeWriters $policyFile)
  if ($unsafe.Count) { Write-Host "    can change it: $($unsafe -join '; ')" }
  Check '  ... owned by Administrators, and only SYSTEM and Administrators can change it' ok { -not $unsafe.Count }
  Ks Policy
  Check '  ... Policy with no options shows what every Up adds' ok { ([string](Get-Content -LiteralPath (Join-Path $W 'ks.log') -Raw)) -match "every Up adds: -TrustedLan -AllowVpn $([regex]::Escape($vpnSite))" }

  Ks Up -NodesFile $nodesTxt -AllowLanDns
  Start-Sleep 1
  Check 'the policy puts a plain Up into trusted-LAN mode: both rule sets saved, profile nolan' ok { (Test-Path (Join-Path $priv 'rules-lan.json')) -and (Test-Path (Join-Path $priv 'rules-nolan.json')) -and ([string](Get-Content -LiteralPath $profileTxt -Raw)).Trim() -eq 'nolan' }
  Check '  ... the LAN is closed on this unmarked network (egress rule)' ok { Test-RuleBlocks $lanTest }
  Check "  ... the policy's allow-vpn host $vpnSite is let through (egress rule)" ok { -not (Test-RuleBlocks $vpnSite) }
  Check "  ... TCP to $vpnSite gets through" ok { P tcp $vpnSite 443 }
  foreach ($s in @($tcpSites | Where-Object { $_ -ne $vpnSite })) { Check "  ... TCP to $s still blocked" blocked { P tcp $s 443 } }
  Check '  ... windows.args.json keeps the command line only (no TrustedLan, no AllowVpn)' ok { $a = Get-Content -LiteralPath $argsJson -Raw | ConvertFrom-Json; (-not $a.TrustedLan) -and -not @($a.AllowVpn | Where-Object { $_ }).Count }

  $trustedP = $true
  try { Ks Trust } catch { $trustedP = $false }
  $wantProfile = 'nolan'
  if (-not $trustedP) {
    Write-Host '  SKIP  Trust with no label: the script cannot tell this runner''s network (no gateway MAC address); the LAN stays closed'
    Check '  ... and the LAN is still closed' ok { Test-RuleBlocks $lanTest }
  } else {
    $wantProfile = 'lan'
    $script:netMac = (([string]@(Get-Content -LiteralPath $trustFile)[0]).Trim() -split '\s+')[0]
    Check 'Trust with no label (as the helper runs it) opens the LAN (egress rule)' ok { -not (Test-RuleBlocks $lanTest) }
    Check '  ... and lists this network with no label' ok { ($script:netMac -match '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') -and (@(Get-Content -LiteralPath $trustFile | ForEach-Object { ([string]$_).Trim() }) -contains $script:netMac) }
    foreach ($s in $tcpSites) { if ($s -ne $vpnSite) { Check "  ... TCP to $s still blocked" blocked { P tcp $s 443 } } }
  }
  Ks Refresh
  Start-Sleep 1
  Check "Refresh keeps the policy's mode: both rule sets, profile $wantProfile" ok { (Test-Path (Join-Path $priv 'rules-lan.json')) -and (Test-Path (Join-Path $priv 'rules-nolan.json')) -and ([string](Get-Content -LiteralPath $profileTxt -Raw)).Trim() -eq $wantProfile }
  Check "  ... the LAN stays $(if ($trustedP) { 'open' } else { 'closed' }) (egress rule)" ok { (Test-RuleBlocks $lanTest) -ne $trustedP }
  Check '  ... and the allow-vpn host is still let through' ok { -not (Test-RuleBlocks $vpnSite) }
  if ($trustedP) {
    Ks Untrust
    Check 'Untrust (as the helper runs it) closes the LAN again' ok { Test-RuleBlocks $lanTest }
  }

  Ks Policy -Key allow-vpn -Value off
  Check 'Policy -Key allow-vpn -Value off removes that key only' ok { $l = @(Get-Content -LiteralPath $policyFile); ($l -contains 'trusted-lan=on') -and -not @($l | Where-Object { $_ -like 'allow-vpn=*' }).Count }
  Ks Refresh
  Check '  ... and from the next Refresh that host is blocked again (egress rule)' ok { Test-RuleBlocks $vpnSite }
  # Ordinary users may change it: ignored, so a plain Up is plain again
  & icacls.exe $policyFile /grant '*S-1-5-32-545:(M)' /Q *> $null
  Ks Up -NodesFile $nodesTxt -AllowLanDns
  Check 'a policy that ordinary users may change is ignored: a plain Up opens the LAN, no trusted-LAN rule sets' ok { -not (Test-Path (Join-Path $priv 'rules-lan.json')) -and -not (Test-RuleBlocks $lanTest) }
  & icacls.exe $policyFile /reset /Q *> $null
  Ks Policy -Reset
  Check 'Policy -Reset removes it' ok { -not (Test-Path -LiteralPath $policyFile) }
  # -Apply: what the app sends, so that a change asks for the password once and holds at once
  Ks Policy -Key allow-vpn -Value $vpnSite -Apply
  Start-Sleep 1
  Check "Policy ... -Apply with the kill switch on applies it in the same run: $vpnSite let through (egress rule)" ok { -not (Test-RuleBlocks $vpnSite) }
  Check '  ... and it says so' ok { ([string](Get-Content -LiteralPath (Join-Path $W 'ks.log') -Raw)) -match 'applying it now' }
  Ks Policy -Reset -Apply
  Start-Sleep 1
  Check "Policy -Reset -Apply takes it away in the same run: $vpnSite blocked again (egress rule)" ok { Test-RuleBlocks $vpnSite }
  Check '  ... and the policy is gone' ok { -not (Test-Path -LiteralPath $policyFile) }
  Ks Untrust -All

  Ks Up -NodesFile $nodesTxt -AllowLanDns
  Check 'plain Up again: the trusted-LAN rule sets are gone' ok { -not (Test-Path (Join-Path $priv 'rules-lan.json')) -and -not (Test-Path (Join-Path $priv 'rules-nolan.json')) -and -not (Test-Path (Join-Path $priv 'variants.sha256')) }
  Check '  ... and the LAN is open again as before (no -TrustedLan)' ok { -not (Test-RuleBlocks $lanTest) }
  Remove-Item -LiteralPath $trustFile -Force -ErrorAction SilentlyContinue
  Ks Down

  Write-Host '10. Helper: one named standard user may start the fixed tasks, nobody else'
  $u1 = 'at-e2e-u1'; $u2 = 'at-e2e-u2'
  foreach ($u in $u1, $u2) { Remove-TestUser $u }    # left over from a run that was cut short
  $pw1 = New-TestPassword; $pw2 = New-TestPassword
  New-TestUser $u1 $pw1; New-TestUser $u2 $pw2
  $sid1 = Get-Sid $u1; $sid2 = Get-Sid $u2
  $script:helperTouched = $true
  Ks InstallHelper -User $u1
  Check 'the installed copy is this script (SHA-256)' ok { (Test-Path $copy) -and (Get-FileHash $copy -Algorithm SHA256).Hash -eq (Get-FileHash $ks -Algorithm SHA256).Hash }
  $unsafe = @(Get-UnsafeWriters $copy) + @(Get-UnsafeWriters (Split-Path $copy))
  if ($unsafe.Count) { Write-Host "    can change it: $($unsafe -join '; ')" }
  Check 'only SYSTEM and Administrators can change the installed copy or its folder' ok { -not $unsafe.Count }
  $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
  $sd = $svc.GetFolder('\Airtight').GetTask('Refresh').GetSecurityDescriptor(4)
  Write-Host "    Refresh task: $sd"
  $aces = @(Get-SddlAces $sd)
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $mine = @($aces | Where-Object { $_.Type -eq 'A' -and $_.Sid -eq $sid1 })
  Check "the Refresh task lets $u1 start it (read and execute only)" ok { $mine.Count -ge 1 -and -not @($mine | Where-Object { -not (Test-ReadRunOnly $_.Rights) }).Count }
  Check "the Refresh task gives $u2 nothing" ok { -not @($aces | Where-Object { $_.Type -eq 'A' -and $_.Sid -eq $sid2 }).Count }
  $others = @($aces | Where-Object { $_.Type -eq 'A' -and $_.Sid -notin 'SY', 'BA', 'S-1-5-18', 'S-1-5-32-544', $sid1, $me })
  if ($others.Count) { Write-Host "    also allowed: $(($others | ForEach-Object { "$($_.Sid) $($_.Rights)" }) -join '; ')" }
  Check 'the Refresh task gives no other user or group any access' ok { -not $others.Count }
  $names = @(Get-AirtightTasks | ForEach-Object TaskName)
  Check 'InstallHelper adds the Trust and Untrust tasks' ok { ('Trust' -in $names) -and ('Untrust' -in $names) }
  foreach ($tn in 'Trust', 'Untrust') {
    $taces = @(Get-SddlAces ($svc.GetFolder('\Airtight').GetTask($tn).GetSecurityDescriptor(4)))
    $tmine = @($taces | Where-Object { $_.Type -eq 'A' -and $_.Sid -eq $sid1 })
    $tother = @($taces | Where-Object { $_.Type -eq 'A' -and $_.Sid -notin 'SY', 'BA', 'S-1-5-18', 'S-1-5-32-544', $sid1, $me })
    Check "  ... the $tn task lets $u1 start it (read and execute only), and gives $u2 and anyone else nothing" ok { $tmine.Count -ge 1 -and -not @($tmine | Where-Object { -not (Test-ReadRunOnly $_.Rights) }).Count -and -not $tother.Count }
    $targs = [string]@((Get-ScheduledTask -TaskPath '\Airtight\' -TaskName $tn).Actions)[0].Arguments
    Check "  ... it runs the fixed command '$tn' with no arguments" ok { $targs -match ('airtight\.ps1"\s+' + $tn + '\s+>') }
  }

  # A real start as each user. Hosted runners may not run a process under another account at all; then the
  # security descriptor above is the proof.
  $sl = Get-Service seclogon -ErrorAction SilentlyContinue
  if ($sl -and $sl.Status -ne 'Running') { try { Start-Service seclogon -ErrorAction Stop; $script:seclogonStarted = $true } catch { } }
  $c1 = $null; $c2 = $null; $e1 = $null; $e2 = $null
  try { $c1 = Invoke-AsUser $u1 $pw1 'exit 7' } catch { $e1 = $_.Exception.Message }
  try { $c2 = Invoke-AsUser $u2 $pw2 'exit 7' } catch { $e2 = $_.Exception.Message }
  $skip = $null
  if ($e1 -and $e2) { $skip = "Start-Process -Credential fails here ($e1)" }
  elseif ($e1 -or $e2) { Write-Host "  FAIL  Start-Process -Credential works for one test user only ($u1 $e1 / $u2 $e2)"; $script:failed++; $skip = 'see the line above' }
  elseif ($c1 -ne 7 -or $c2 -ne 7) { $skip = "a process under a test user does not run here (exit codes $c1 / $c2)" }
  if ($skip) {
    Write-Host "  SKIP  starting the Status task as $u1 and $u2 : $skip; the task's security descriptor is the proof"
  } else {
    $statusOut = Join-Path $adir 'helper-Status.txt'
    $run0 = (Get-ScheduledTaskInfo -TaskPath '\Airtight\' -TaskName Status).LastRunTime
    $c = Invoke-AsUser $u2 $pw2 $startStatus
    Start-Sleep 3
    $run2 = (Get-ScheduledTaskInfo -TaskPath '\Airtight\' -TaskName Status).LastRunTime
    Write-Host "    as ${u2}: exit $c, task last run $run2"
    Check "$u2 cannot start the Status task" ok { $c -ne 0 -and $run2 -eq $run0 }
    $wrote = (Get-Item -LiteralPath $statusOut).LastWriteTimeUtc
    $c = Invoke-AsUser $u1 $pw1 $startStatus
    $ran = $false
    for ($i = 0; $i -lt 120 -and -not $ran; $i++) {
      Start-Sleep -Milliseconds 250
      $ran = ((Get-Item -LiteralPath $statusOut).LastWriteTimeUtc -gt $wrote) -and ((Get-ScheduledTask -TaskPath '\Airtight\' -TaskName Status).State -ne 'Running')
    }
    $text = [string](Get-Content -LiteralPath $statusOut -Raw -ErrorAction SilentlyContinue)
    Write-Host "    as ${u1}: exit $c; helper-Status.txt: $($text.Trim())"
    Check "$u1 can start the Status task (it runs as SYSTEM)" ok { $c -eq 0 -and $ran -and $text -match 'airtight' }
    # what the app checks before it uses the helper: a standard user reads the copy byte for byte (through
    # Airtight Kill Switch, which only SYSTEM and Administrators may list) and cannot change it
    $copyHash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash   # not $want: Check has a parameter of that name
    # (opened directly, as the app does: listing the folders on the way is not needed)
    $asUser = @'
try {{ $b = [IO.File]::ReadAllBytes('{0}') }} catch {{ exit 2 }}
$h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '')
if ($h -ne '{1}') {{ exit 3 }}
if (-not (Test-Path -LiteralPath '{2}')) {{ exit 5 }}
Remove-Item Env:PSModulePath -ErrorAction SilentlyContinue   # as the app starts it: PowerShell 7's path breaks 5.1's modules
$out = & '{4}' -NoProfile -ExecutionPolicy Bypass -File '{3}' Services 2>&1 | ForEach-Object {{ "$_" }}
Set-Content -LiteralPath '{5}' $out
$j = $out | Select-Object -Last 1 | ConvertFrom-Json
if (-not $j.copy.helper -or $j.copy.differs) {{ exit 6 }}
try {{ [IO.File]::AppendAllText('{0}', ' '); exit 4 }} catch {{ exit 0 }}
'@ -f $copy, $copyHash, (Split-Path $copy), (Join-Path $env:PUBLIC 'airtight-e2e-ks.ps1'), $psExe, (Join-Path $env:PUBLIC 'airtight-e2e-services.txt')
    Copy-Item -LiteralPath $ks -Destination (Join-Path $env:PUBLIC 'airtight-e2e-ks.ps1') -Force   # the same bytes, where the user may read them
    # a process under another account takes at most 1024 characters of command line: the check goes in a file
    $readPs1 = Join-Path $env:PUBLIC 'airtight-e2e-read.ps1'
    Set-Content -LiteralPath $readPs1 $asUser -Encoding ascii
    $rd = Invoke-AsUser $u2 $pw2 ("Invoke-Expression ([IO.File]::ReadAllText('{0}'))" -f $readPs1)
    $svcOut = Join-Path $env:PUBLIC 'airtight-e2e-services.txt'
    if ($rd -ne 0 -and (Test-Path -LiteralPath $svcOut)) { Write-Host "    Services as ${u2}: $(([string](Get-Content -LiteralPath $svcOut -Raw)).Trim())" }
    Remove-Item -LiteralPath $readPs1, (Join-Path $env:PUBLIC 'airtight-e2e-ks.ps1'), $svcOut -Force -ErrorAction SilentlyContinue
    Write-Host "    as ${u2}: exit $rd (2 cannot open, 3 other bytes, 5 cannot see the folder, 6 Services doesn't see the helper's copy, 4 could write)"
    Check "a standard user ($u2), in Windows PowerShell 5.1, reads the installed copy byte for byte, sees it in Services, and cannot change it" ok { $rd -eq 0 -and (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -eq $copyHash }
  }
  # Trust and Untrust run as SYSTEM: as $u1 where the runner allows that, otherwise started here. Protection is off, so
  # they only change the trusted list.
  $trustFile = Join-Path $adir 'trusted-networks'
  Remove-Item -LiteralPath $trustFile -Force -ErrorAction SilentlyContinue
  foreach ($tn in 'Trust', 'Untrust') {
    $tout = Join-Path $adir "helper-$tn.txt"
    $wrote = (Get-Item -LiteralPath $tout).LastWriteTimeUtc
    if ($skip) { Start-ScheduledTask -TaskPath '\Airtight\' -TaskName $tn; $how = 'started here' }
    else { $c = Invoke-AsUser $u1 $pw1 ($startStatus -replace 'Status', $tn); $how = "as $u1, exit $c" }
    $ran = $false
    for ($i = 0; $i -lt 240 -and -not $ran; $i++) {
      Start-Sleep -Milliseconds 250
      $ran = ((Get-Item -LiteralPath $tout).LastWriteTimeUtc -gt $wrote) -and ((Get-ScheduledTask -TaskPath '\Airtight\' -TaskName $tn).State -ne 'Running')
    }
    $text = [string](Get-Content -LiteralPath $tout -Raw -ErrorAction SilentlyContinue)
    Write-Host "    $tn task ($how): helper-$tn.txt: $($text.Trim())"
    $listed = @(Get-Content -LiteralPath $trustFile -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if (-not $script:netMac) { Check "the $tn task runs (as SYSTEM; this runner's network cannot be told)" ok { $ran -and $text -match 'airtight' } }
    elseif ($tn -eq 'Trust') { Check 'the Trust task runs (as SYSTEM) and marks this network, with no label' ok { $ran -and ($listed -contains $script:netMac) } }
    else { Check 'the Untrust task runs (as SYSTEM) and unmarks this network' ok { $ran -and ($listed -notcontains $script:netMac) } }
  }
  Remove-Item -LiteralPath $trustFile -Force -ErrorAction SilentlyContinue
  Ks UninstallHelper
  Check 'UninstallHelper removes the Trust and Untrust tasks' ok { -not @(Get-AirtightTasks | Where-Object { $_.TaskName -in 'Trust', 'Untrust' }).Count }
  Check 'UninstallHelper removes the tasks' ok { -not @(Get-AirtightTasks).Count }
  Check 'UninstallHelper removes the installed copy' ok { -not (Test-Path $copy) }
  Check 'UninstallHelper removes helper.json and the output files' ok { -not (Test-Path (Join-Path $adir 'helper.json')) -and -not @(Get-ChildItem -LiteralPath $adir -Filter 'helper-*.txt' -ErrorAction SilentlyContinue).Count }
} finally {
  # first the Refresh loop (it holds the rule lock Down waits for, and a Refresh after Down turns the switch on again),
  # then the switch: a cancelled job has a few seconds before it is killed
  Stop-RaceJob
  try { & $ks Down *> $null } catch { Write-Host "  Down failed: $($_.Exception.Message)"; $script:failed++ }
  Remove-LocalNet
  if ($script:guardTouched) { try { & $ks UninstallGuard *> $null } catch { } }
  if ($script:legacyTouched) { Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'Airtight') -Recurse -Force -ErrorAction SilentlyContinue }
  if ($script:helperTouched) { try { & $ks UninstallHelper *> $null } catch { } }
  # a policy or a trusted network left behind would change every later Up on this machine
  if ($script:policyTouched) { Remove-Item -LiteralPath $policyFile -Force -ErrorAction SilentlyContinue }
  if ($script:policyTouched -or $script:helperTouched) { Remove-Item -LiteralPath (Join-Path $adir 'trusted-networks') -Force -ErrorAction SilentlyContinue }
  foreach ($u in $script:testUsers) { try { Remove-TestUser $u } catch { } }
  if ($script:seclogonStarted) { Stop-Service seclogon -ErrorAction SilentlyContinue }
  Stop-Core
  Stop-ScheduledTask -TaskName $watchTask -ErrorAction SilentlyContinue
  foreach ($t in $task, $watchTask) { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
  foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
  if (-not $hadState) { Remove-Item (Join-Path $env:ProgramData 'Airtight') -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host '11. Down leaves the network as it was'
Check 'no Airtight rules left' ok { -not (Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue) }
Check "TCP to $($tcpSites[0]) works again" ok { P tcp $tcpSites[0] 443 }

$n = $script:blocked
$bound = if ($n -gt 0) { [math]::Round(300.0 / $n, 3) } else { 100 }
Write-Host ''
Write-Host "blocked attempts: $n · leaks: $($script:leaks) · leak chance per attempt below $bound% (95%, rule of three)"
Remove-Item $W -Recurse -Force -ErrorAction SilentlyContinue
if ($script:failed -or $script:leaks) { exit 1 }
