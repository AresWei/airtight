# The real-machine checklist (docs: "airtight 2.0 真机验收清单", W1 to W11), run on a hosted Windows runner against
# the installer that the app workflow built. What only a person at a real PC can see is printed as REAL, not
# passed: SmartScreen, the UAC prompts, the look of the window, the tray icon's menu, a real sleep.
#
# A network change is made by adding a default route on the loopback interface with a huge metric (the guard's
# network fingerprint includes every default route; nothing is ever sent through it), and a wake by suspending
# the guard for 45 s (its wall clock jumps, as after a sleep). The runner's own card and routes are never touched.
#
#   $env:MIHOMO = 'C:\path\mihomo.exe'; $env:SETUP = 'C:\path\Airtight_x64-setup.exe'; .\tests\accept_windows.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root 'killswitch\windows\airtight.ps1'
$probe = Join-Path $PSScriptRoot 'e2e_probe.py'
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command python3).Source }
if (-not $env:MIHOMO -or -not $env:SETUP) { throw 'set MIHOMO and SETUP' }
$W = 'C:\airtight-accept'; $task = 'airtight-accept-core'
$node = '1.0.0.1'; $first = '1.1.1.1'
$adir = Join-Path $env:ProgramData 'Airtight'
$stJson = Join-Path $adir 'selftest.json'
$copy = Join-Path $env:ProgramFiles 'Airtight Kill Switch\bin\airtight.ps1'
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$env:AIRTIGHT_LANG = 'en'
$script:failed = 0; $script:real = @(); $script:loRoute = $false; $script:exe = $null; $script:dir = $null

function Pass([string]$d) { Write-Host "  PASS  $d" }
function Check([string]$d, [scriptblock]$t) { $ok = $false; try { $ok = [bool](& $t) } catch { Write-Host "    $($_.Exception.Message)" }; if ($ok) { Pass $d } else { Write-Host "  FAIL  $d"; $script:failed++ } }
function Real([string]$d) { Write-Host "  REAL  $d"; $script:real += $d }
function P { & $py -I $probe @args *> $null; $LASTEXITCODE -eq 0 }
function ViaCore([string]$url) { & curl.exe -s -o NUL -m 6 -x http://127.0.0.1:7890 $url 2>$null; $LASTEXITCODE -eq 0 }
function WaitUntil([int]$s, [scriptblock]$t) { for ($i = 0; $i -lt $s; $i++) { if (& $t) { return $true }; Start-Sleep 1 }; $false }
# the script the app carries (W1 checks it is this commit's, byte for byte) runs everything, as the app does
$ks = Join-Path $W 'airtight-windows.ps1'
function Ks { try { $global:LASTEXITCODE = 0; & $ks @args *> (Join-Path $W 'ks.log'); if ($LASTEXITCODE) { throw "exit $LASTEXITCODE" }; $true } catch { Get-Content (Join-Path $W 'ks.log') -ErrorAction SilentlyContinue; Write-Host "    $($_.Exception.Message)"; $false } }
function Auto { try { Get-Content -LiteralPath $stJson -Raw -ErrorAction Stop | ConvertFrom-Json } catch { $null } }
function AutoIs([string]$why, [bool]$leak) { $a = Auto; $a -and $a.why -eq $why -and (($a.out -gt 0) -eq $leak) }
function ShowAuto { Write-Host "    selftest.json: $(Get-Content -LiteralPath $stJson -Raw -ErrorAction SilentlyContinue)" }
function GuardProc { Get-CimInstance Win32_Process | Where-Object { [string]$_.CommandLine -match 'airtight\.ps1"?\s+Guard\s+-Loop' } | Select-Object -First 1 }
function AppProcs { if ($script:exe) { @(Get-Process | Where-Object { $_.Path -eq $script:exe }) } else { @() } }
function QuitApp { AppProcs | Stop-Process -Force -ErrorAction SilentlyContinue; $null = WaitUntil 10 { -not (AppProcs) } }
# the app's helper command for one task, as the app runs it (killswitch.rs, helper_command)
function HelperRun([string]$n) {
  $ps = "`$ErrorActionPreference = 'Stop'; `$p = '\Airtight\'; `$n = '$n'; `$t0 = (Get-Date).AddSeconds(-2)`n" +
        "try { Start-ScheduledTask -TaskPath `$p -TaskName `$n } catch { exit 125 }`n" +
        "`$end = (Get-Date).AddSeconds(300)`n" +
        "while ((Get-Date) -lt `$end) { Start-Sleep -Milliseconds 250; `$i = Get-ScheduledTaskInfo -TaskPath `$p -TaskName `$n;" +
        " if (`$i.LastRunTime -ge `$t0 -and (Get-ScheduledTask -TaskPath `$p -TaskName `$n).State -ne 'Running') { exit [int]`$i.LastTaskResult } }`nexit 124"
  & $psExe -NoProfile -NonInteractive -WindowStyle Hidden -Command $ps; $LASTEXITCODE
}
Add-Type -Namespace At -Name Nt -MemberDefinition @'
[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);
[DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);
public delegate bool EnumProc(IntPtr h, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr h, uint cmd);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
'@
# The app's visible top-level windows (not owned by another window): "class | title" each
function VisibleWindows {
  $ids = @(AppProcs | ForEach-Object Id); $out = [Collections.Generic.List[string]]::new()
  $null = [At.Nt]::EnumWindows({ param($h, $l)
    $wp = [uint32]0; $null = [At.Nt]::GetWindowThreadProcessId($h, [ref]$wp)
    if ($ids -contains [int]$wp -and [At.Nt]::IsWindowVisible($h) -and [At.Nt]::GetWindow($h, 4) -eq [IntPtr]::Zero) {
      $c = [Text.StringBuilder]::new(256); $t = [Text.StringBuilder]::new(256)
      $null = [At.Nt]::GetClassName($h, $c, 256); $null = [At.Nt]::GetWindowText($h, $t, 256)
      # tao's own message window (no size, never drawn) is not a window anyone sees
      if ("$c" -ne 'Tao Thread Event Target') { $out.Add("$c | $t") }
    }; $true }.GetNewClosure(), [IntPtr]::Zero)
  $out
}

New-Item -ItemType Directory -Force -Path $W | Out-Null
Copy-Item $env:MIHOMO (Join-Path $W 'mihomo.exe')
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

try {
  Write-Host 'W1. Install from setup.exe and open the app'
  $p = Start-Process -FilePath $env:SETUP -ArgumentList '/S' -Wait -PassThru
  Check "the installer runs silently (exit $($p.ExitCode))" { $p.ExitCode -eq 0 }
  $script:exe = @(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Airtight'), (Join-Path $env:ProgramFiles 'Airtight') -Filter *.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch 'uninstall' } | Select-Object -First 1 -ExpandProperty FullName)[0]
  if ($script:exe) { $script:dir = Split-Path $script:exe; Write-Host "    installed: $script:exe" }
  Check 'the app is installed for this user (no administrator rights needed)' { $script:exe -and $script:exe.StartsWith($env:LOCALAPPDATA) }
  Check "the app carries this commit's Windows script, byte for byte (the helper needs that)" {
    $b = [IO.File]::ReadAllBytes($script:exe); $s = [IO.File]::ReadAllBytes($src)
    $hay = [Text.Encoding]::GetEncoding(28591).GetString($b); $hay.Contains([Text.Encoding]::GetEncoding(28591).GetString($s)) }
  Copy-Item $src $ks
  Start-Process -FilePath $script:exe
  Check 'it opens and keeps running' { WaitUntil 20 { AppProcs } }
  Check '  ... with a window on screen' { WaitUntil 20 { @(VisibleWindows).Count -gt 0 } }
  VisibleWindows | ForEach-Object { Write-Host "    visible: $_" }
  QuitApp
  Real 'SmartScreen (More info, Run anyway) for an unsigned installer'
  Real 'the Protect page as it looks (it is checked in the real Windows window by the app-window-windows job)'

  Write-Host 'W2-W4. On, the leak test, a setting (the same commands the app runs)'
  if (-not (P tcp $first 443)) { throw "this runner cannot reach $first" }
  $keep = @(& $py -I $probe established) + @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object ServerAddresses)
  $keep = @($keep | Where-Object { $_ -and $_ -notin '1.1.1.1', '8.8.8.8' } | Sort-Object -Unique)
  $nodes = Join-Path $W 'nodes.txt'
  ($keep + $node) | Set-Content $nodes -Encoding ascii
  Start-ScheduledTask -TaskName $task
  if (-not (WaitUntil 20 { ViaCore 'https://1.0.0.1/' })) { Get-Content (Join-Path $W 'core.log') -ErrorAction SilentlyContinue; throw 'the core did not start' }
  Remove-Item (Join-Path $adir 'policy') -Force -ErrorAction SilentlyContinue
  Set-NetFirewallProfile -All -Enabled True
  # the runner's own connections go in the nodes file, or the job would lose GitHub; the app runs "Up -Config auto"
  Check 'on' { Ks Up -NodesFile $nodes -AllowLanDns }
  Start-Sleep 1
  Check '  Status says on' { (& $ks Status *>&1 | Out-String) -match 'status: on' }
  Check "  an app (this user) cannot reach $first around the proxy" { -not (P tcp $first 443) }
  Check '  the proxy still works' { ViaCore 'https://1.1.1.1/' }
  Real 'the UAC prompt appears once when turning on from the app'
  & $ks Selftest *> (Join-Path $W 'st.log'); $rc = $LASTEXITCODE
  Get-Content (Join-Path $W 'st.log') | Where-Object { $_ -match '^== Result' } | ForEach-Object { Write-Host "    $_" }
  Check 'W3 leak test: nothing gets out (exit 0)' { $rc -eq 0 }
  Check 'W4 a setting in one step (Policy -Key trusted-lan -Value on -Apply)' { Ks Policy -Key trusted-lan -Value on -Apply }
  Check '  ... the policy file says so' { (Get-Content (Join-Path $adir 'policy') -Raw) -match 'trusted-lan' }
  Check '  ... and the switch is still on and blocking' { -not (P tcp $first 443) }
  Check '  turned back (trusted-lan off)' { Ks Policy -Key trusted-lan -Value off -Apply }
  Real 'one UAC prompt per setting change in the app'

  Write-Host 'W5. Guard and helper (no UAC prompt for on/off)'
  Check 'InstallGuard' { Ks InstallGuard }
  Check '  the guard is running' { WaitUntil 30 { GuardProc } }
  Check "InstallHelper for this user ($env:USERNAME)" { Ks InstallHelper -User $env:USERNAME }
  Check "  the helper's copy is the app's script, byte for byte (the app's own test)" {
    (Test-Path (Join-Path $adir 'helper.json')) -and (Get-FileHash $copy).Hash -eq (Get-FileHash $ks).Hash }
  Check '  off through the helper, as the app does it (its Down task, no prompt)' { (HelperRun 'Down') -eq 0 }
  Check "  off: $first reachable again" { WaitUntil 10 { P tcp $first 443 } }
  $null = Ks Up -NodesFile $nodes -AllowLanDns; Start-Sleep 1
  Check '  on again: blocked' { -not (P tcp $first 443) }
  Real 'the Protect page shows 助手已开启 and turns on/off with no prompt (the helper path is checked above with the app''s own command)'

  Write-Host 'W6. A network change brings a leak test by itself'
  Start-Sleep 8; Remove-Item $stJson -Force -ErrorAction SilentlyContinue
  $lo = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Loopback*' | Select-Object -First 1).InterfaceIndex
  try { New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $lo -NextHop 0.0.0.0 -RouteMetric 9999 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; $script:loRoute = $true } catch { Write-Host "    New-NetRoute: $($_.Exception.Message)" }
  if ($script:loRoute) {
    Check 'after a network change: a test with why=network, nothing out' { WaitUntil 60 { AutoIs 'network' $false } }
    ShowAuto
    Get-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $lo -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false; $script:loRoute = $false
  } else { Real 'a network change (this runner would not take a route on the loopback interface)' }
  Real 'a real Wi-Fi off/on (here a default route on the loopback interface stands in for it)'

  Write-Host 'W7. A wake brings a leak test by itself'
  Start-Sleep 12; Remove-Item $stJson -Force -ErrorAction SilentlyContinue
  $g = GuardProc
  $h = (Get-Process -Id $g.ProcessId).Handle
  $null = [At.Nt]::NtSuspendProcess($h); Start-Sleep 45; $null = [At.Nt]::NtResumeProcess($h)
  Check 'after a 45 s suspend (the clock jumps as after a sleep): a test with why=wake, nothing out' { WaitUntil 60 { AutoIs 'wake' $false } }
  ShowAuto
  Real 'a real sleep of at least a minute (here the guard is suspended and its clock jumps)'

  Write-Host 'W8. Quitting the proxy keeps the network cut'
  Get-Process mihomo -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
  Check 'the proxy is gone' { -not (ViaCore 'https://1.0.0.1/') }
  Check "  and $first stays blocked" { -not (P tcp $first 443) }

  Write-Host 'W9. A leak result brings a system notification'
  Start-Process -FilePath $script:exe; $null = WaitUntil 20 { AppProcs }; Start-Sleep 5
  $t = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  [IO.File]::WriteAllText($stJson, "{`"time`":`"$t`",`"why`":`"rearm`",`"blocked`":0,`"out`":1}")
  Start-Sleep 25
  Check 'the app is still running after reading it' { AppProcs }
  $hist = & $psExe -NoProfile -Command "`$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; try { [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory('io.github.areswei.airtight').Count } catch { 'x' }" 2>$null
  Write-Host "    toasts in Airtight's notification history: $hist"
  if ("$hist".Trim() -match '^[1-9]') { Pass "Windows holds Airtight's toast in its notification history" }
  else { Real 'the toast on screen (the history here is empty or unreadable: a hosted runner may not show toasts)' }
  QuitApp

  Write-Host 'W10. Start at login, hidden, with the tray icon'
  # what the login entry runs (HKCU Run: "<app>" --background; the box writing it is checked by app-window-windows)
  Start-Process -FilePath $script:exe -ArgumentList '--background'
  Check 'the app starts with --background' { WaitUntil 20 { AppProcs } }
  Start-Sleep 5
  $vis = @(VisibleWindows)
  Check '  ... no window on screen' { $vis.Count -eq 0 }
  $vis | ForEach-Object { Write-Host "    visible: $_" }
  Check '  ... and it keeps running in the background' { Start-Sleep 5; AppProcs }
  $icons = @(Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' -ErrorAction SilentlyContinue | Where-Object { [string](Get-ItemProperty $_.PSPath).ExecutablePath -like '*Airtight*' })
  if ($icons) { Pass 'Windows lists its tray icon (NotifyIconSettings)' } else { Real 'the tray icon itself and its menu (this Windows keeps no tray list to read)' }
  QuitApp
  Real 'a real sign out and in (Windows runs HKCU Run only at sign-in)'

  Write-Host 'W11. Off and clean'
  Check 'off' { Ks Down }
  Check 'UninstallHelper' { Ks UninstallHelper }
  Check 'UninstallGuard' { Ks UninstallGuard }
  Check '  no Airtight firewall rules left' { -not (Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue) }
  Check '  no Airtight scheduled tasks left' { -not (Get-ScheduledTask -TaskPath '\Airtight\' -ErrorAction SilentlyContinue) }
  Check '  no guard process' { WaitUntil 15 { -not (GuardProc) } }
  Check '  no on marker' { -not (Test-Path (Join-Path $adir 'active')) }
  Remove-Item $stJson, (Join-Path $adir 'guard.json') -Force -ErrorAction SilentlyContinue
  Check "  $first reachable again" { P tcp $first 443 }
  $un = Join-Path $script:dir 'uninstall.exe'
  if (Test-Path $un) { Start-Process $un -ArgumentList '/S' -Wait; $null = WaitUntil 30 { -not (Test-Path $script:exe) } }
  Check '  the uninstaller removes the app' { -not (Test-Path $script:exe) }
} finally {
  QuitApp
  if ($script:loRoute) { Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -like 'Loopback*' | Remove-NetRoute -Confirm:$false }
  $g = GuardProc; if ($g) { try { $null = [At.Nt]::NtResumeProcess((Get-Process -Id $g.ProcessId).Handle) } catch { } }
  & $ks UninstallHelper *> $null; & $ks UninstallGuard *> $null; & $ks Down *> $null
  Get-Process mihomo -ErrorAction SilentlyContinue | Stop-Process -Force
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}
Write-Host ''
Write-Host 'Only a real PC can show:'; $script:real | ForEach-Object { Write-Host "  - $_" }
if ($script:failed) { Write-Host "ACCEPTANCE (Windows): FAIL ($script:failed)"; exit 1 } else { Write-Host 'ACCEPTANCE (Windows): PASS' }
