# Checks, on a real Windows firewall, the rule shape the kill switch relies on:
# a Block rule with LocalUser "everyone except SYSTEM" must block a normal process
# and let a SYSTEM process (a client's service-mode core) through.
# -BlockServices (#1): a Block rule matched by a service's SID, made by the script's own New-AirtightRules, must block a
# LocalSystem service whose SID type is unrestricted, which the first rule lets out, and leave other SYSTEM processes alone;
# the fingerprint the guard compares must see a change to that rule's service.
$ErrorActionPreference = 'Stop'
$target = '1.1.1.1'; $port = 443; $group = 'airtight-ci'
$sddl = 'D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)'
$svcName = 'AirtightCiProbe'
$work = Join-Path $env:TEMP 'airtight-ci-svc'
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

# A minimal service: on start it tries one TCP connection and writes True or False to the file named on its command line
$svcSource = @'
using System; using System.IO; using System.Net.Sockets; using System.ServiceProcess; using System.Threading;
public class Probe : ServiceBase {
  static string host, outFile; static int port;
  public static void Main(string[] a) { host = a[0]; port = int.Parse(a[1]); outFile = a[2]; ServiceBase.Run(new Probe()); }
  protected override void OnStart(string[] args) {
    new Thread(delegate () {
      bool ok = false;
      try { using (TcpClient c = new TcpClient()) { ok = c.ConnectAsync(host, port).Wait(4000) && c.Connected; } } catch { }
      File.WriteAllText(outFile + ".tmp", ok ? "True" : "False");
      File.Move(outFile + ".tmp", outFile);
    }).Start();
  }
}
'@
function Install-ProbeService {
  New-Item -ItemType Directory -Force -Path $work | Out-Null
  $src = Join-Path $work 'probe.cs'; $exe = Join-Path $work 'probe.exe'
  Set-Content -LiteralPath $src -Value $svcSource -Encoding ASCII
  $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
  $o = & $csc /nologo /target:exe "/out:$exe" /reference:System.ServiceProcess.dll $src 2>&1
  if ($LASTEXITCODE -ne 0) { throw "csc failed: $o" }
  # New-Service runs it as LocalSystem; then the service SID type the firewall needs to tell it apart
  New-Service -Name $svcName -BinaryPathName "`"$exe`" $target $port `"$(Join-Path $work 'result.txt')`"" -StartupType Manual | Out-Null
  $o = & sc.exe sidtype $svcName unrestricted 2>&1
  if ($LASTEXITCODE -ne 0) { throw "sc sidtype failed: $o" }
  $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
  if ($k.ObjectName -ne 'LocalSystem' -or [int]$k.ServiceSidType -ne 1) { throw "probe service is $($k.ObjectName), SID type $($k.ServiceSidType)" }
}
function Test-AsService {
  $out = Join-Path $work 'result.txt'; Remove-Item $out -ErrorAction SilentlyContinue
  Start-Service -Name $svcName
  try {
    for ($i = 0; $i -lt 40 -and -not (Test-Path $out); $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path $out)) { throw 'the probe service produced no result' }
    [bool]::Parse((Get-Content $out -Raw).Trim())
  } finally { Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue }
}

if (-not (Test-Tcp)) { Write-Host "SKIP: $($target):$port is not reachable from this runner"; exit 0 }

# the script's own rule-set and fingerprint functions; they work on $Group, which is this test's $group (names are
# not case-sensitive in PowerShell)
$path = Join-Path $PSScriptRoot '..\killswitch\windows\airtight.ps1'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errs)
foreach ($f in @('New-RuleSpec', 'New-AirtightRules', 'Join-Sorted', 'Get-RuleState', 'Invoke-Native', 'Get-ServiceKey', 'Get-ServiceSidType',
                 'Test-ServiceName', 'Test-LocalSystemAccount', 'ConvertTo-ServiceImage', 'Get-MicrosoftSignerProblem', 'Get-DefenderProblem',
                 'Get-LocalSystemServices')) {
  $def = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true)
  . ([scriptblock]::Create($def.Extent.Text))
}

# Get-RuleState as it was before -BlockServices (4306425), word for word
function Get-RuleStateBefore {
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

Set-NetFirewallProfile -All -Enabled True
try {
  New-NetFirewallRule -DisplayName $group -Group $group -Direction Outbound -Action Block -Profile Any `
    -RemoteAddress $target -LocalUser $sddl | Out-Null
  Start-Sleep 1
  if (Test-Tcp) { throw 'FAIL: the rule did not block the runner user' }
  Write-Host 'PASS normal user blocked'
  if (-not (Test-AsSystem)) { throw 'FAIL: the rule also blocked SYSTEM' }
  Write-Host 'PASS SYSTEM allowed'

  Install-ProbeService
  # what Doctor reads: the SID type from the service manager, and the service listed once it starts by itself
  if ((Get-ServiceSidType $svcName) -ne 1) { throw "FAIL: Get-ServiceSidType says $(Get-ServiceSidType $svcName), want 1 (unrestricted)" }
  Set-Service -Name $svcName -StartupType Automatic
  $seen = @(Get-LocalSystemServices | Where-Object { $_.Name -eq $svcName })
  Set-Service -Name $svcName -StartupType Manual
  if ($seen.Count -ne 1 -or -not $seen[0].Sid -or -not $seen[0].NameOk) { throw "FAIL: Doctor's list has the probe service as [$($seen | Out-String)]" }
  Write-Host 'PASS Doctor lists the probe service as a LocalSystem service with a service SID'
  # the hole: a LocalSystem service is SYSTEM, so the rule above lets it out
  $egress = New-RuleSpec -DisplayName "$group egress" -RemoteAddress @($target) -LocalUser $sddl -Bound $false
  New-AirtightRules @($egress) @()
  Start-Sleep 1
  if (Test-Tcp) { throw 'FAIL: the egress rule from New-AirtightRules did not block the runner user' }
  if (-not (Test-AsService)) { throw 'FAIL: the LocalSystem service could not connect with only the egress rule up, so the next check would prove nothing' }
  Write-Host 'PASS LocalSystem service let out by the egress rule (the hole -BlockServices closes)'

  # -BlockServices: the same set plus a rule for the service, as New-RuleSpecSet makes it (no user filter, the service's SID)
  $svcRule = New-RuleSpec -DisplayName "$group service $svcName" -RemoteAddress @($target) -Service $svcName -Bound $false
  New-AirtightRules @($egress, $svcRule) @()
  $made = @(Get-NetFirewallRule -Group $group | Get-NetFirewallServiceFilter | ForEach-Object { [string]$_.Service } | Where-Object { $_ -ne 'Any' })
  if (($made -join ',') -ne $svcName) { throw "FAIL: service filters in the group: [$($made -join ',')]" }
  Start-Sleep 1
  if (Test-AsService) { throw 'FAIL: the service rule did not block the LocalSystem service' }
  Write-Host 'PASS LocalSystem service blocked by its own rule'
  if (-not (Test-AsSystem)) { throw 'FAIL: the service rule also blocked another SYSTEM process' }
  Write-Host 'PASS other SYSTEM processes still allowed'
  if (Test-Tcp) { throw 'FAIL: the runner user got out' }

  # the guard sees the service rule changed (pointed at another service) and put back
  # (-Group and -DisplayName do not go together in Get-NetFirewallRule)
  function Get-SvcFilter { Get-NetFirewallRule -Group $group | Where-Object { $_.DisplayName -eq "$group service $svcName" } | Get-NetFirewallServiceFilter }
  $fp = (Get-RuleState).Fingerprint
  Get-SvcFilter | Set-NetFirewallServiceFilter -Service 'AirtightCiOther'
  if ((Get-RuleState).Fingerprint -eq $fp) { throw 'FAIL: the fingerprint missed a change to the service filter' }
  Get-SvcFilter | Set-NetFirewallServiceFilter -Service $svcName
  if ((Get-RuleState).Fingerprint -ne $fp) { throw 'FAIL: the fingerprint changed although the rule set is back' }
  Write-Host 'PASS the fingerprint covers the service filter'

  # a rule set without a service filter keeps the fingerprint it had before -BlockServices, so a guard installed
  # before this change does not see the rules as changed
  New-AirtightRules @($egress, (New-RuleSpec -DisplayName "$group dot" -Protocol 'TCP' -RemotePort @('853') -Bound $false)) @()
  if ((Get-RuleState).Fingerprint -ne (Get-RuleStateBefore).Fingerprint) { throw 'FAIL: the fingerprint of a rule set without a service filter changed' }
  Write-Host 'PASS the fingerprint of a rule set without a service filter is the one it was before'

  # a rule for a service that is not installed is accepted (Up only warns), and keeps its filter
  New-AirtightRules @($egress, (New-RuleSpec -DisplayName "$group absent" -RemoteAddress @($target) -Service 'AirtightCiNotInstalled' -Bound $false)) @()
  $made = @(Get-NetFirewallRule -Group $group | Get-NetFirewallServiceFilter | ForEach-Object { [string]$_.Service } | Where-Object { $_ -ne 'Any' })
  if (($made -join ',') -ne 'AirtightCiNotInstalled') { throw "FAIL: a rule for a service that is not installed: [$($made -join ',')]" }
  Write-Host 'PASS a rule for a service that is not installed'
} finally {
  if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    $null = & sc.exe delete $svcName 2>&1
  }
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -Group $group -ErrorAction SilentlyContinue
  foreach ($p in $profiles) { Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled }
}
