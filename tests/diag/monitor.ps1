# Temporary: watches the runner while the Windows drill runs. Runs as SYSTEM (the kill switch lets SYSTEM out), so it
# can still report when the runner itself has been cut off. It reports into a check run on the commit.
param([string]$Name, [int]$ReportAfterMinutes)
$ErrorActionPreference = 'Continue'
$D = 'C:\diag'; $t0 = [datetime]::UtcNow
$out = Join-Path $D 'monitor.log'
function Say($m) { ('{0:HH:mm:ss} {1}' -f [datetime]::UtcNow, $m) | Add-Content $out }
$names = @{}; $lastState = ''
function RunnerDiag {
  $c = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^Runner\.(Listener|Worker)\.exe$' -and $_.ExecutablePath })
  if ($c.Count) { $script:bin = Split-Path $c[0].ExecutablePath }
  if (-not $script:bin) { return @() }
  $p = $script:bin; 1..4 | ForEach-Object { if ($p) { $q = Join-Path $p '_diag'; if (Test-Path $q) { $q }; $p = Split-Path $p } }
}
function Drops {
  # the firewall's own log of what it dropped, without the drill's own test addresses
  $f = 'C:\diag\fw\pfirewall.log'
  if (-not (Test-Path $f)) { return "no firewall log at $f" }
  $h = @{}
  $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite,Delete'); $all = (New-Object IO.StreamReader $fs).ReadToEnd(); $fs.Dispose()
  foreach ($l in ($all -split "`r?`n")) {
    if ($l -notmatch '^\d{4}-') { continue }
    $x = $l -split ' '
    if ($x[2] -ne 'DROP' -or $x[5] -in '1.1.1.1','8.8.8.8','9.9.9.9','1.0.0.1') { continue }
    if ($l -notmatch ' SEND( |$)') { continue }
    $k = "$($x[3]) $($x[5]):$($x[7]) pid=$($x[-1])"
    if ($h[$k]) { $h[$k].n++; $h[$k].last = $x[1] } else { $h[$k] = @{ n = 1; first = $x[1]; last = $x[1]; ip = $x[5] } }
  }
  $h.GetEnumerator() | Sort-Object { $_.Value.first } | ForEach-Object { "$($_.Value.first)-$($_.Value.last) x$($_.Value.n) $($_.Key) $($names[$_.Value.ip])" }
}
function Report($why, $tries = 8) {
  $diag = try { foreach ($dir in (RunnerDiag | Select-Object -Unique)) {
    foreach ($f in Get-ChildItem $dir -Filter '*.log') {
      "== $($f.Name)"
      Get-Content $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match 'renew|cancel|abandon|kill|Exception|SocketEx|lost|retry|exit' -and $_ -notmatch '^\s+at ' } | ForEach-Object { if ($_.Length -gt 230) { $_.Substring(0, 230) } else { $_ } } | Select-Object -First 220
    }
  } } catch { "error: $_" }
  $text = "why: $why`n`n--- monitor`n" + ((Get-Content $out) -join "`n") + "`n`n--- dropped by the firewall (not the drill's test addresses)`n" + ((& { try { Drops } catch { "error: $_" } }) -join "`n") +
    "`n`n--- drill output so far`n" + ((Get-Content "$D\drill.log" -Tail 25 -ErrorAction SilentlyContinue) -join "`n") + "`n`n--- runner diag`n" + ($diag -join "`n")
  if ($text.Length -gt 60000) { $text = $text.Substring(0, 60000) }
  $text | Set-Content "$D\report.txt"
  if ($why -eq 'job step') { return }
  $c = Get-Content "$D\ctx.json" -Raw | ConvertFrom-Json
  $body = @{ name = "diag $Name"; head_sha = $c.sha; status = 'completed'; conclusion = 'neutral'; output = @{ title = $why; summary = 'see text'; text = "``````text`n$text`n``````" } } | ConvertTo-Json -Depth 5
  for ($i = 1; $i -le $tries; $i++) {
    try { Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$($c.repo)/check-runs" -Headers @{ Authorization = "Bearer $($c.token)"; 'User-Agent' = 'diag' } -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 30 | Out-Null; Say "reported (try $i)"; return }
    catch { Say "report try ${i}: $($_.Exception.Message)"; if ($i -eq 5) { Get-NetFirewallRule -Group Airtight | Remove-NetFirewallRule; Say 'rules removed so the report gets out' } ; Start-Sleep 10 }
  }
}
$live = $null
function Live {
  $c = Get-Content "$D\ctx.json" -Raw | ConvertFrom-Json
  $dirs = @(RunnerDiag | Select-Object -Unique)
  $diag = foreach ($dir in $dirs) { foreach ($f in Get-ChildItem $dir -Filter '*.log') { "== $($f.Name)"; Get-Content $f.FullName -Tail 400 -ErrorAction SilentlyContinue | Where-Object { $_ -match 'JobDispatcher|Terminal|cancel|SIGINT|CTRL|kill|Upload|shut|Exit|complet' -and $_ -notmatch '^\s+at ' } | ForEach-Object { if ($_.Length -gt 200) { $_.Substring(0, 200) } else { $_ } } | Select-Object -Last 25 } }
  $text = "``````text`n" + ((Get-Content $out -Tail 45) -join "`n") + "`n--- drill`n" + ((Get-Content "$D\drill.log" -Tail 12 -ErrorAction SilentlyContinue) -join "`n") + "`n--- diag`n" + ($diag -join "`n") + "`n``````"
  $o = @{ output = @{ title = ('live {0:HH:mm:ss}' -f [datetime]::UtcNow); summary = 'live'; text = $text } }
  $h = @{ Authorization = "Bearer $($c.token)"; 'User-Agent' = 'diag' }; $u = "https://api.github.com/repos/$($c.repo)/check-runs"
  try {
    if (-not $script:live) { $o.name = "diag $Name"; $o.head_sha = $c.sha; $o.status = 'completed'; $o.conclusion = 'neutral'; $script:live = (Invoke-RestMethod -Method Post -Uri $u -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Depth 5))) -TimeoutSec 10).id }
    else { Invoke-RestMethod -Method Patch -Uri "$u/$($script:live)" -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Depth 5))) -TimeoutSec 10 | Out-Null }
  } catch { Say "live: $($_.Exception.Message)" }
}
$lastLive = [datetime]::UtcNow
while ($true) {
  if (([datetime]::UtcNow - $lastLive).TotalSeconds -ge 6 -and ([datetime]::UtcNow - $t0).TotalSeconds -ge 45) { Live; $lastLive = [datetime]::UtcNow }
  Get-DnsClientCache -Type A -ErrorAction SilentlyContinue | ForEach-Object { if ($_.Data) { $names[[string]$_.Data] = $_.Entry } }
  $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^Runner\.' -or $_.CommandLine -match 'e2e_windows|drill|airtight' -or $_.Name -eq 'pwsh.exe' })
  $rules = @(Get-NetFirewallRule -Group Airtight -ErrorAction SilentlyContinue).Count
  $rp = @($procs | Where-Object { $_.Name -match '^Runner\.' })
  $conn = foreach ($p in $rp) { Get-NetTCPConnection -OwningProcess $p.ProcessId -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin '0.0.0.0','::','127.0.0.1','::1' } | ForEach-Object { "$($p.Name -replace 'Runner\.|\.exe'):$($_.RemoteAddress)[$($_.State)]" } }
  $mark = Test-Path "$env:ProgramData\Airtight\active"
  $s = "rules=$rules marker=$mark procs=[$((@($procs | ForEach-Object { "$($_.Name)#$($_.ProcessId)" } | Sort-Object)) -join ' ')] conn=[$((@($conn | Sort-Object -Unique)) -join ' ')]"
  if ($s -ne $lastState) { Say $s; $lastState = $s }
  if (Test-Path "$D\finish") { Report 'job step'; New-Item "$D\reported" -ItemType File -Force | Out-Null; return }
  if (([datetime]::UtcNow - $t0).TotalMinutes -ge $ReportAfterMinutes) { Report "no finish step after $ReportAfterMinutes min"; return }
  Start-Sleep 1
}
