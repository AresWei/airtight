# Checks, on a real Windows firewall, the rule shape the kill switch relies on:
# a Block rule with LocalUser "everyone except SYSTEM" must block a normal process
# and let a SYSTEM process (a client's service-mode core) through.
$ErrorActionPreference = 'Stop'
$target = '1.1.1.1'; $port = 443; $group = 'airtight-ci'
$sddl = 'D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)'
$profiles = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultOutboundAction

function Test-Tcp { $c = New-Object Net.Sockets.TcpClient; try { $c.ConnectAsync($target, $port).Wait(4000) -and $c.Connected } catch { $false } finally { $c.Dispose() } }
function Test-AsSystem {
  $out = Join-Path $env:TEMP 'airtight-ci-system.txt'; Remove-Item $out -ErrorAction SilentlyContinue
  $cmd = "`$c = New-Object Net.Sockets.TcpClient; try { `$ok = `$c.ConnectAsync('$target', $port).Wait(4000) -and `$c.Connected } catch { `$ok = `$false }; `$ok | Out-File '$out'"
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command $cmd"
  Register-ScheduledTask -TaskName $group -Action $action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
  try {
    Start-ScheduledTask -TaskName $group
    for ($i = 0; $i -lt 30 -and -not (Test-Path $out); $i++) { Start-Sleep 1 }
    if (-not (Test-Path $out)) { throw 'SYSTEM task produced no result' }
    [bool]::Parse((Get-Content $out -Raw).Trim())
  } finally { Unregister-ScheduledTask -TaskName $group -Confirm:$false }
}

if (-not (Test-Tcp)) { Write-Host "SKIP: $($target):$port is not reachable from this runner"; exit 0 }
Set-NetFirewallProfile -All -Enabled True
try {
  New-NetFirewallRule -DisplayName $group -Group $group -Direction Outbound -Action Block -Profile Any `
    -RemoteAddress $target -LocalUser $sddl | Out-Null
  Start-Sleep 1
  if (Test-Tcp) { throw 'FAIL: the rule did not block the runner user' }
  Write-Host 'PASS normal user blocked'
  if (-not (Test-AsSystem)) { throw 'FAIL: the rule also blocked SYSTEM' }
  Write-Host 'PASS SYSTEM allowed'
} finally {
  Remove-NetFirewallRule -Group $group -ErrorAction SilentlyContinue
  foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
}
