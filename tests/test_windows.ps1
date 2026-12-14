# Windows kill switch unit tests: syntax parse, node detection, range calculation
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '..\killswitch\windows\airtight.ps1'
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errs)
if ($errs) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }
$ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
  ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }

function Assert-Eq($name, $got, $want) {
  if (($got -join ',') -ne ($want -join ',')) { throw "FAIL $name : got [$($got -join ',')] want [$($want -join ',')]" }
  Write-Host "PASS $name"
}
$root = Join-Path $PSScriptRoot '..'
$sub  = Join-Path $root 'tests\fixtures\subscription.yaml'
$dc   = Join-Path $root 'config\topologies\double-chain.yaml'
Assert-Eq 'first-hop'  @(Get-Servers @($sub, $dc) 'First' | Sort-Object)   @('198.51.100.21', '198.51.100.22', '203.0.113.50')
Assert-Eq 'landing'    @(Get-Servers @($dc) 'Landing' | Sort-Object)        @('203.0.113.50', '203.0.113.90')
Assert-Eq 'block-gaps' @(Get-BlockRanges @('10.0.0.0/8', '10.1.2.3'))      @('0.0.0.0-9.255.255.255', '11.0.0.0-255.255.255.255')
Assert-Eq 'block-edge' @(Get-BlockRanges @('0.0.0.0/1'))                    @('128.0.0.0-255.255.255.255')
Assert-Eq 'block-all'  @(Get-BlockRanges @('203.0.113.50'))                 @('0.0.0.0-203.0.113.49', '203.0.113.51-255.255.255.255')
$a = Split-CoreCommandLine '"C:\Program Files\Clash Verge\verge-mihomo.exe" -d "C:\Users\a b\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev" -f "C:\Users\a b\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml"'
Assert-Eq 'cmdline-dir'  @($a.Dir)  @('C:\Users\a b\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev')
Assert-Eq 'cmdline-file' @($a.File) @('C:\Users\a b\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml')
$b = Split-CoreCommandLine 'mihomo.exe -d C:\mihomo -f config.yaml'
Assert-Eq 'cmdline-rel'  @($b.File) @('C:\mihomo\config.yaml')
# sing-box (JSON): first hops, landings (detour through another proxy, not a direct outbound), WireGuard peers, and
# the DNS servers that go direct; a "server" inside a password string is not a node
$sbc = Join-Path $root 'tests\fixtures\sing-box-double-chain.json'
$sbe = Join-Path $root 'tests\fixtures\sing-box-edge.json'
Assert-Eq 'sb-first'    @(Get-Servers @($sbc) 'First' | Sort-Object)   @('192.0.2.11', '192.0.2.21', '198.51.100.31', '198.51.100.32', '198.51.100.41', '198.51.100.42', '203.0.113.51', '203.0.113.61', '203.0.113.71', '203.0.113.81', '203.0.113.91', 'hk2.example.com', 'jp2.example.com')
Assert-Eq 'sb-landing'  @(Get-Servers @($sbc) 'Landing' | Sort-Object) @('203.0.113.50', '203.0.113.90')
Assert-Eq 'sb-edge'     @(Get-Servers @($sbe) 'First' | Sort-Object)   @('198.51.100.1', '198.51.100.77', 'node.example.com')
Assert-Eq 'sb-edge-land' @(Get-Servers @($sbe) 'Landing')              @('203.0.113.9')
Assert-Eq 'sb-boot'     @(Get-BootstrapServers @($sbc))                 @('223.5.5.5')
Assert-Eq 'sb-boot-edge' @(Get-BootstrapServers @($sbe))                @('192.0.2.53', '9.9.9.9')
Assert-Eq 'sb-mixed'    @(Get-Servers @($sub, $sbe) 'Landing')          @('203.0.113.9')
$sbt = Join-Path $root 'tests\fixtures\sing-box-tricky.json'   # comments, a key in another case or \u-escaped, null
Assert-Eq 'sb-tricky'      @(Get-Servers @($sbt) 'First' | Sort-Object)   @('198.51.100.1', '198.51.100.2')
Assert-Eq 'sb-tricky-land' @(Get-Servers @($sbt) 'Landing' | Sort-Object) @('203.0.113.10', '203.0.113.11', '203.0.113.9')
$c = Split-CoreCommandLine 'C:\sing-box\sing-box.exe run -D "C:\Users\a b\sing-box" -c config.json'
Assert-Eq 'sb-cmdline'  @($c.Dir, $c.File) @('C:\Users\a b\sing-box', 'C:\Users\a b\sing-box\config.json')
$c = Split-CoreCommandLine 'sing-box.exe run -C C:\sb\conf.d'
Assert-Eq 'sb-cmdline-confdir' @($c.Dir) @('C:\sb\conf.d')
$c = Split-CoreCommandLine 'sing-box.exe run -D C:\sb -C C:\sb\conf.d --config=a.json'
Assert-Eq 'sb-cmdline-long' @($c.Dir, $c.File) @('C:\sb\conf.d', 'C:\sb\a.json')
$c = Split-CoreCommandLine 'sing-box.exe run --config "C:\Users\a b\sb.json" --directory C:\sb'
Assert-Eq 'sb-cmdline-long2' @($c.Dir, $c.File) @('C:\sb', 'C:\Users\a b\sb.json')
$script:Zh = $false; Assert-Eq 'lang-en' @(L 'Status: on' '状态：已启用') @('Status: on')
$script:Zh = $true;  Assert-Eq 'lang-zh' @(L 'Status: on' '状态：已启用') @('状态：已启用')
$script:Zh = $false
$ov = Join-Path $root 'config\topologies\overseas.yaml'
$ch = Join-Path $root 'config\topologies\chain.yaml'
Assert-Eq 'boot-overseas' @(Get-BootstrapServers @($ov)) @('1.0.0.1', '9.9.9.9')
Assert-Eq 'boot-cn'       @(Get-BootstrapServers @($ch)) @('1.12.12.12', '119.29.29.29', '223.5.5.5')
Assert-Eq 'boot-none'     @(Get-BootstrapServers @($sub)) @()
# -AllowVpn input: host names and IPv4 addresses or networks /16 to /32, nothing wider and nothing odd
Assert-Eq 'vpn-ok'  @('vpn.example.com', '203.0.113.7', '203.0.113.0/24', '198.51.100.0/16' | ForEach-Object { Test-VpnHost $_ }) @('True', 'True', 'True', 'True')
Assert-Eq 'vpn-bad' @('0.0.0.0/0', '10.0.0.0/8', '127.0.0.1', '224.0.0.1', '1.2.3.4/33', '01.2.3.4', '1.2.3', 'bad host', 'a;b', '-x.com', '2001:db8::1', '' | ForEach-Object { Test-VpnHost $_ }) @('False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False')
# Trusted networks: a gateway MAC address normalised to aa:bb:cc:dd:ee:ff, anything else refused
Assert-Eq 'mac-norm' @(ConvertTo-MacAddress 'AA-BB-CC-0D-EE-FF') @('aa:bb:cc:0d:ee:ff')
Assert-Eq 'mac-bad'  @(@('00-00-00-00-00-00', 'ff:ff:ff:ff:ff:ff', 'aa:bb:cc:dd:ee', 'aa:bb:cc:dd:ee:fg', 'x') | ForEach-Object { [string](ConvertTo-MacAddress $_) }) @('', '', '', '', '')
Assert-Eq 'net-label' @(ConvertTo-NetLabel ("  home`tnet`n" + ('x' * 50))) @('home net ' + ('x' * 31))
# Policy: trusted-lan on|off and allow-vpn hosts (each one checked like -AllowVpn); every other line is left out and named
$p = ConvertFrom-PolicyText @('# a note', '', 'trusted-lan=on', 'allow-vpn=vpn.example.com, 203.0.113.7  bad;host', 'tun=Meta', 'trusted-lan=maybe')
Assert-Eq 'policy-tl'      @($p.TrustedLan) @('True')
Assert-Eq 'policy-vpn'     @($p.AllowVpn)   @('vpn.example.com', '203.0.113.7')
Assert-Eq 'policy-ignored' @($p.Ignored)    @('allow-vpn bad;host', 'tun=Meta', 'trusted-lan=maybe')
Assert-Eq 'policy-args'    @(Format-PolicyArgs $p) @('-TrustedLan -AllowVpn vpn.example.com,203.0.113.7')
Assert-Eq 'policy-off'     @((ConvertFrom-PolicyText @('trusted-lan=on', 'trusted-lan=off')).TrustedLan) @('False')
Assert-Eq 'policy-none'    @(Format-PolicyArgs (ConvertFrom-PolicyText @())) @('')
# Policy -Key -Value: the line it writes ('' removes the key), and what it refuses before writing anything
Assert-Eq 'policy-set' @((ConvertTo-PolicyLine 'trusted-lan' @('on')), (ConvertTo-PolicyLine 'Trusted-LAN' @('off')),
    (ConvertTo-PolicyLine 'allow-vpn' @('a.example.com,203.0.113.0/24', 'b.example.com a.example.com')), (ConvertTo-PolicyLine 'allow-vpn' @('')),
    (ConvertTo-PolicyLine 'allow-vpn' @('off'))) @('trusted-lan=on', '', 'allow-vpn=a.example.com 203.0.113.0/24 b.example.com', '', '')
$bad = @(@('tun', 'Meta'), @('any-tun', 'on'), @('lan-everywhere', 'on'), @('trusted-lan', 'maybe'), @('trusted-lan', 'on on'),
         @('allow-vpn', 'a;b'), @('allow-vpn', '0.0.0.0/0'), @('allow-vpn', 'ok.example.com 10.0.0.0/8'), @('allow-vpn=x', 'on'))
Assert-Eq 'policy-refused' @($bad | ForEach-Object { $kv = $_; try { $null = ConvertTo-PolicyLine $kv[0] @($kv[1]); 'accepted' } catch { 'refused' } }) @($bad | ForEach-Object { 'refused' })
$m = try { ConvertTo-PolicyLine 'tun' @('Meta') } catch { $_.Exception.Message }
Assert-Eq 'policy-tun-msg' @([bool]($m -match 'Linux and macOS only')) @('True')
# -BlockServices (#1): Windows service names only, never "Any" (no filter at all in a firewall rule); a list split at
# commas and spaces, each service once whatever its case, and a bad name refused before anything is looked up
Assert-Eq 'svc-ok'  @('CoworkVMService', 'clash_verge_service', 'MSSQL$SQLEXPRESS', 'a.b-c', ('s' * 256) | ForEach-Object { Test-ServiceName $_ }) @('True', 'True', 'True', 'True', 'True')
Assert-Eq 'svc-bad' @('', 'Any', 'any', 'a b', 'a\b', 'a/b', 'a;b', '*', '-x', '.x', "a`nb", 'a,b', 'Dienst-ä', ('s' * 257), "Foo`n", 'Foo (x)' | ForEach-Object { Test-ServiceName $_ }) @('False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False', 'False')
Assert-Eq 'svc-list' @(ConvertTo-ServiceList @('CoworkVMService,Foo', ' coworkvmservice  Bar ', 'foo')) @('CoworkVMService', 'Foo', 'Bar')
Assert-Eq 'svc-list-none' @(ConvertTo-ServiceList @()).Count @(0)
$m = try { $null = ConvertTo-ServiceList @('Good', 'bad;name'); 'accepted' } catch { $_.Exception.Message }
Assert-Eq 'svc-list-refused' @([bool]($m -match 'not a Windows service name: bad;name')) @('True')
# Doctor reads a service's program out of its ImagePath the way the service manager does
$env:SystemRoot = 'D:\NotWindows'; $WindowsDir = 'C:\Windows'   # the folder from Windows, not the environment
$CommonDataDir = Get-CommonDataDir 'C:\Windows'
# ProgramData as stored, filled in from the Windows folder, not from SystemDrive (D:) or ProgramData in the environment
$sd = $env:SystemDrive; $env:SystemDrive = 'D:'; $pd = $env:ProgramData; $env:ProgramData = 'D:\Evil'
Assert-Eq 'common-data-dir' @($CommonDataDir, (Get-CommonDataDir 'C:\Windows'), (Get-CommonDataDir 'E:\Win'), [bool](Get-CommonDataDir '')) @('C:\ProgramData', 'C:\ProgramData', 'E:\ProgramData', 'False')
$env:SystemDrive = $sd; $env:ProgramData = $pd
Assert-Eq 'svc-image' @((ConvertTo-ServiceImage '"C:\Program Files\WindowsApps\Claude_1.0_x64__abc\cowork-svc.exe" --service'),
    (ConvertTo-ServiceImage 'C:\Program Files\Foo\foo.exe -k bar'), (ConvertTo-ServiceImage '%SystemRoot%\System32\svchost.exe -k netsvcs'),
    (ConvertTo-ServiceImage '\SystemRoot\System32\x.exe'), (ConvertTo-ServiceImage 'system32\y.exe'), (ConvertTo-ServiceImage '\??\C:\z\z.exe')) `
  @('C:\Program Files\WindowsApps\Claude_1.0_x64__abc\cowork-svc.exe', 'C:\Program Files\Foo\foo.exe', 'C:\Windows\System32\svchost.exe',
    'C:\Windows\System32\x.exe', 'C:\Windows\system32\y.exe', 'C:\z\z.exe')
# other %names% from Windows or the system's environment too, never this process's; an unknown one stays
$pf = $env:ProgramFiles; $env:ProgramFiles = 'D:\Evil'; $env:AirtightNoSuchVar = 'D:\Evil'
Assert-Eq 'svc-image-vars' @((ConvertTo-ServiceImage '"%ProgramFiles%\Foo\foo.exe" -k'), (ConvertTo-ServiceImage '%SystemDrive%\a\b.exe'),
    (ConvertTo-ServiceImage '%AirtightNoSuchVar%\c.exe'), (ConvertTo-ServiceImage '%ProgramData%\d\d.exe')) `
  @("$([Environment]::GetFolderPath('ProgramFiles'))\Foo\foo.exe", 'C:\a\b.exe', 'C:\Windows\%AirtightNoSuchVar%\c.exe', "$CommonDataDir\d\d.exe")
Remove-Item Env:AirtightNoSuchVar; $env:ProgramFiles = $pf
# a system variable as stored (ComSpec is %SystemRoot%\system32\cmd.exe), its %SystemRoot% from Windows, not this process's
Assert-Eq 'svc-image-sysvar' @(ConvertTo-ServiceImage '%ComSpec% /c x') @('C:\Windows\system32\cmd.exe')
# Policy: block-services like allow-vpn, every name checked
$p = ConvertFrom-PolicyText @('block-services=CoworkVMService, Foo  bad;svc Any', 'block-services=Foo Bar')
Assert-Eq 'policy-svc'         @($p.BlockServices) @('CoworkVMService', 'Foo', 'Bar')
Assert-Eq 'policy-svc-ignored' @($p.Ignored)       @('block-services bad;svc', 'block-services Any')
Assert-Eq 'policy-svc-args'    @(Format-PolicyArgs $p) @('-BlockServices CoworkVMService,Foo,Bar')
# block-services=off (or empty), as Policy -Key block-services -Value off would leave it, clears the list
Assert-Eq 'policy-svc-off' @((ConvertFrom-PolicyText @('block-services=Foo', 'block-services=off')).BlockServices.Count, (ConvertFrom-PolicyText @('block-services=Foo', 'block-services=')).BlockServices.Count,
    (ConvertFrom-PolicyText @('block-services=off')).Ignored.Count) @(0, 0, 0)
Assert-Eq 'policy-svc-set' @((ConvertTo-PolicyLine 'block-services' @('CoworkVMService,Foo', 'Foo')), (ConvertTo-PolicyLine 'Block-Services' @('off'))) @('block-services=CoworkVMService Foo', '')
$bad = @(@('block-services', 'a;b'), @('block-services', 'Any'), @('block-services', 'ok a\b'))
Assert-Eq 'policy-svc-refused' @($bad | ForEach-Object { $kv = $_; try { $null = ConvertTo-PolicyLine $kv[0] @($kv[1]); 'accepted' } catch { 'refused' } }) @($bad | ForEach-Object { 'refused' })
# The rule set: with SYSTEM let out, one Block rule per listed service, on the cards, with the egress rule's ranges and
# no user filter; with -NoCoreDirect none (SYSTEM is blocked already); with no list, the rule set it always was
$SkipSystemSddl = 'D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)'
$LanDns4 = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
$script:LandAddrs = @()
$egressName = 'Airtight · Block non-TUN egress (IPv4)'
$NoCoreDirect = $false; $BlockServices = @()
$plain = @(New-RuleSpecSet @('203.0.113.50') $false)
Assert-Eq 'spec-plain' @($plain.DisplayName) @($egressName, 'Airtight · Block IPv6 on physical cards', 'Airtight · Block DoT 853')
Assert-Eq 'spec-plain-svc' @($plain | Where-Object { $_.Service }).Count @(0)
$BlockServices = @('CoworkVMService', 'Foo')
$spec = @(New-RuleSpecSet @('203.0.113.50') $false)
Assert-Eq 'spec-svc-names' @($spec.DisplayName) @($egressName, 'Airtight · Block service CoworkVMService (IPv4)', 'Airtight · Block service Foo (IPv4)', 'Airtight · Block IPv6 on physical cards', 'Airtight · Block DoT 853')
$eg = $spec[0]; $s1 = $spec[1]
Assert-Eq 'spec-egress-user' @($eg.LocalUser) @($SkipSystemSddl)
Assert-Eq 'spec-svc-fields' @($s1.Service, $s1.Bound, [string]$s1.LocalUser, [string]$s1.Protocol, @($s1.RemotePort).Count) @('CoworkVMService', 'True', '', '', 0)
Assert-Eq 'spec-svc-ranges' @($s1.RemoteAddress) @($eg.RemoteAddress)
Assert-Eq 'spec-svc-ranges-v' @($s1.RemoteAddress) @('0.0.0.0-203.0.113.49', '203.0.113.51-255.255.255.255')
# saved as rules.json (and the LAN variants) and read back by the guard with the service filter intact
$back = @((ConvertTo-RuleSetJson $spec | ConvertFrom-Json).Rules)
Assert-Eq 'spec-svc-json' @($back | ForEach-Object { [string]$_.Service }) @('', 'CoworkVMService', 'Foo', '', '')
$NoCoreDirect = $true
$strict = @(New-RuleSpecSet @('203.0.113.50') $false)
Assert-Eq 'spec-strict' @($strict.DisplayName) @($plain.DisplayName)
Assert-Eq 'spec-strict-user' @([string]$strict[0].LocalUser) @('')
$NoCoreDirect = $false; $BlockServices = @()
# Doctor: which accounts mean SYSTEM, which services look like a proxy client's, and when a service counts as blocked
Assert-Eq 'svc-account' @('', 'LocalSystem', 'localsystem', '.\LocalSystem', 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\LocalService', '.\alice' | ForEach-Object { Test-LocalSystemAccount $_ }) @('True', 'True', 'True', 'True', 'True', 'False', 'False')
Assert-Eq 'svc-client' @((Test-ProxyClientService 'clash_verge_service' 'C:\Program Files\Clash Verge\resources\clash-verge-service.exe'),
    (Test-ProxyClientService 'PartySvc' 'C:\x\mihomo-party-service.exe'), (Test-ProxyClientService 'CoworkVMService' 'C:\x\cowork-svc.exe')) @('True', 'True', 'False')
$v = @(@{ Name = 'A'; NameOk = $true; Sid = $true }, @{ Name = 'B'; NameOk = $true; Sid = $false }, @{ Name = 'C'; NameOk = $true; Sid = $true },
       @{ Name = 'D'; NameOk = $true; Sid = $false }, @{ Name = 'E F'; NameOk = $false; Sid = $false }) |
  ForEach-Object { Get-ServiceVerdict ([pscustomobject]$_) @('A', 'B') @('C') }
Assert-Eq 'svc-verdict-open' @($v.Open) @('False', 'True', 'True', 'True', 'True')
Assert-Eq 'svc-verdict-text' @($v | ForEach-Object { ($_.Text -split '[:;(]')[0].Trim() }) @('blocked', 'listed, but no service SID', 'has a service SID', 'no service SID', 'name not supported by -BlockServices')
Assert-Eq 'svc-verdict-client' @([bool]($v[2].Text -match 'blocking it blocks DIRECT')) @('True')
# Doctor: SYSTEM let out, from the rules when on (Windows reports no user filter as Any), else from the saved options
Assert-Eq 'skips-system' @((Test-SkipsSystem $true @('Any', 'D:(D;;CC;;;S-1-5-18)(A;;CC;;;WD)', 'Any') $true), (Test-SkipsSystem $true @('Any', 'Any', '') $false),
    (Test-SkipsSystem $false @() $false), (Test-SkipsSystem $false @() $true)) @('True', 'False', 'True', 'False')
# Services (the app's card): the verdict's kind, then the report as JSON, one line, ASCII only, arrays kept as arrays
Assert-Eq 'svc-verdict-kind' @($v.Kind) @('blockable', 'nosid', 'client', 'nosid', 'name')
$svcs = @([pscustomobject]@{ Name = 'CoworkVMService'; Display = 'Claude'; Product = 'Claude'; Image = 'C:\Program Files\WindowsApps\Claude_1.0_x64__abc\cowork-svc.exe'; NameOk = $true; Sid = $true },
          [pscustomobject]@{ Name = 'clash_verge_service'; Display = 'Clash Verge Service'; Product = $null; Image = 'C:\Program Files\Clash Verge\resources\clash-verge-service.exe'; NameOk = $true; Sid = $true },
          [pscustomobject]@{ Name = 'UpdSvc'; Display = "Upd$([char]0x66f4)"; Product = $null; Image = 'C:\x\updater.exe'; NameOk = $true; Sid = $false },
          [pscustomobject]@{ Name = 'Odd Name'; Display = 'Odd'; Product = $null; Image = 'C:\x\odd.exe'; NameOk = $false; Sid = $false },
          [pscustomobject]@{ Name = 'WinDefend'; Display = 'Microsoft Defender Antivirus Service'; Product = 'Microsoft Windows'; Image = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe'; NameOk = $true; Sid = $true; Microsoft = $true; Defender = $true })
$copy = [pscustomobject]@{ Guard = $true; Helper = $false; Differs = $true }
$json = ConvertTo-AsciiJson (ConvertTo-ServicesReport $svcs @('coworkvmservice', 'Gone') @('UpdSvc') @('clash_verge_service') $true $true $false $copy $false)
Assert-Eq 'svcs-json-line' @(($json -split "`n").Count, [bool]($json -match '[^\x00-\x7f]'), [bool]($json -match '\\u66f4')) @(1, 'False', 'True')
$r = $json | ConvertFrom-Json
Assert-Eq 'svcs-head' @($r.v, $r.elevated, $r.on, $r.systemExempt, $r.coreRunning, $r.copy.guard, $r.copy.helper, $r.copy.differs) @(1, 'False', 'True', 'True', 'False', 'True', 'False', 'True')
Assert-Eq 'svcs-lists' @(($r.policy -join ' '), ($r.args -join ' ')) @('coworkvmservice Gone', 'UpdSvc')
Assert-Eq 'svcs-names' @($r.services.name) @('CoworkVMService', 'clash_verge_service', 'UpdSvc', 'Odd Name', 'WinDefend')
Assert-Eq 'svcs-verdicts' @($r.services.verdict) @('blockable', 'client', 'nosid', 'name', 'blockable')
Assert-Eq 'svcs-files' @($r.services.file) @('cowork-svc.exe', 'clash-verge-service.exe', 'updater.exe', 'odd.exe', 'MsMpEng.exe')
Assert-Eq 'svcs-listed' @($r.services | ForEach-Object { "$($_.listed)/$($_.policy)/$($_.args)" }) @('True/True/False', 'False/False/False', 'True/False/True', 'False/False/False', 'False/False/False')
Assert-Eq 'svcs-microsoft' @($r.services.microsoft) @('False', 'False', 'False', 'False', 'True')
Assert-Eq 'svcs-defender' @($r.services.defender) @('False', 'False', 'False', 'False', 'True')
Assert-Eq 'svcs-display' @($r.services[2].display, [string]$r.services[1].product) @("Upd$([char]0x66f4)", '')
$one = ConvertTo-AsciiJson (ConvertTo-ServicesReport @($svcs[0]) @('A') @() @() $false $false $true $copy $true)
Assert-Eq 'svcs-arrays' @([bool]($one -match '"policy":\["A"\]'), [bool]($one -match '"args":\[\]'), [bool]($one -match '"services":\[\{')) @('True', 'True', 'True')
$none = ConvertTo-AsciiJson (ConvertTo-ServicesReport @() @() @() @() $false $true $false $copy $false)
Assert-Eq 'svcs-empty' @([bool]($none -match '"services":\[\]'), [bool]($none -match '"policy":\[\]')) @('True', 'True')
# Without administrator rights the installed copy is told by what the install left where everyone may read
function Test-IsAdmin { $false }
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("airtight-copy-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
$GuardFile = Join-Path $tmp 'guard.json'; $HelperFile = Join-Path $tmp 'helper.json'; $CopyStamp = Join-Path $tmp 'installed.sha256'; $SelfSha = 'AB12'
$InstallDir = Join-Path $tmp 'Program Files Airtight Kill Switch'; $LegacyInstallDir = Join-Path $tmp 'Program Files Airtight'
$st = @()
$st += Get-InstalledCopyState                                   # nothing installed
Set-Content -LiteralPath $GuardFile '{}'
$st += Get-InstalledCopyState                                   # guard.json from a one-off Guard run, no install folder
New-Item -ItemType Directory -Path $InstallDir | Out-Null
$st += Get-InstalledCopyState                                   # a guard from before the stamp: different
Set-Content -LiteralPath $CopyStamp "ab12`r`n"
$st += Get-InstalledCopyState                                   # the same copy
Remove-Item -LiteralPath $GuardFile; Set-Content -LiteralPath $HelperFile '{}'; Set-Content -LiteralPath $CopyStamp 'CD34'
$st += Get-InstalledCopyState                                   # the helper, another copy
Remove-Item -LiteralPath $InstallDir; Remove-Item -LiteralPath $HelperFile; Set-Content -LiteralPath $GuardFile '{}'
Remove-Item -LiteralPath $CopyStamp; New-Item -ItemType Directory -Path $LegacyInstallDir | Out-Null
Set-Content -LiteralPath (Join-Path $LegacyInstallDir 'Airtight.exe') 'app'
$st += Get-InstalledCopyState                                   # the MSI's app folder and a one-off guard.json: nothing installed
Set-Content -LiteralPath (Join-Path $LegacyInstallDir 'airtight.ps1') '# 2.1'
$st += Get-InstalledCopyState                                   # a guard of 2.1, its copy in that folder: different
Remove-Item -LiteralPath $LegacyInstallDir -Recurse; Remove-Item -LiteralPath $GuardFile
# InstallGuard / InstallHelper install the bytes they read once, and only when they are the script that was checked:
# a source changed after the check is refused before the install folder is touched
$src = Join-Path $tmp 'airtight.ps1'
[System.IO.File]::WriteAllText($src, "# swapped`n")
$SelfPath = $src; $InstallDir = Join-Path $tmp 'install'; $InstalledScript = Join-Path $InstallDir 'airtight.ps1'
$env:AIRTIGHT_SHA = Get-BytesSha256 ([System.Text.Encoding]::UTF8.GetBytes("# checked`n"))
$m = try { Install-ScriptCopy; 'installed' } catch { $_.Exception.Message }
Assert-Eq 'copy-swapped' @([bool]($m -match 'changed on disk after it was checked'), (Test-Path -LiteralPath $InstallDir)) @('True', 'False')
$env:AIRTIGHT_SHA = $null; $SelfSha = $null
$m = try { Install-ScriptCopy; 'installed' } catch { $_.Exception.Message }
Assert-Eq 'copy-no-hash' @([bool]($m -match 'changed on disk after it was checked'), (Test-Path -LiteralPath $InstallDir)) @('True', 'False')
# whether 2.1's copy may still be there: no folder, a folder without it, with it, and one that cannot be listed (as
# for a standard user when it is locked to administrators; here a Get-ChildItem that is refused stands in for that)
$LegacyInstallDir = Join-Path $tmp 'legacy-probe'
$probe = @((Test-LegacyCopy))
New-Item -ItemType Directory -Path $LegacyInstallDir | Out-Null; Set-Content -LiteralPath (Join-Path $LegacyInstallDir 'Airtight.exe') 'app'
$probe += Test-LegacyCopy
Set-Content -LiteralPath (Join-Path $LegacyInstallDir 'airtight.ps1') '# 2.1'
$probe += Test-LegacyCopy
Remove-Item -LiteralPath (Join-Path $LegacyInstallDir 'airtight.ps1')
function Get-ChildItem { throw [UnauthorizedAccessException]::new('Access is denied') }
$probe += Test-LegacyCopy
Remove-Item Function:\Get-ChildItem
Assert-Eq 'legacy-copy-probe' $probe @('False', 'False', 'True', 'True')
Remove-Item -LiteralPath $LegacyInstallDir -Recurse -Force
# 2.1 locked Program Files\Airtight (where the MSI puts the app) to administrators. Locking a folder for real needs an
# elevated token (CI runs these as administrator)
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($elevated) {
  $LegacyInstallDir = Join-Path $tmp 'Airtight'
  $exe = Join-Path $LegacyInstallDir 'Airtight.exe'; $old = Join-Path $LegacyInstallDir 'airtight.ps1'
  New-Item -ItemType Directory -Path $LegacyInstallDir | Out-Null
  Set-Content -LiteralPath $exe 'app'; Set-Content -LiteralPath $old '# 2.1'
  Set-AdminOnlyDir $LegacyInstallDir
  Assert-Eq 'legacy-lock-seen' @(Test-LegacyLock $LegacyInstallDir) @('True')
  # with the app in it, the folder gets Program Files' inherited ACL back; the app stays, the old copy keeps a lock of its own
  Repair-LegacyInstallDir
  # folder protected, app still there, old copy protected, whether Users may write the old copy
  Assert-Eq 'legacy-app-unlocked' @((Get-Acl -LiteralPath $LegacyInstallDir).AreAccessRulesProtected, (Test-Path -LiteralPath $exe),
    (Get-Acl -LiteralPath $old).AreAccessRulesProtected, [bool]((Get-Acl -LiteralPath $old).Access | Where-Object { $_.IdentityReference -match 'Users$' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl' })) @('False', 'True', 'True', 'False')
  # only the old copy in it: 2.1's tasks still run it, the folder stays locked
  Remove-Item -LiteralPath $exe; Set-AdminOnlyDir $LegacyInstallDir
  Repair-LegacyInstallDir
  Assert-Eq 'legacy-copy-only-kept' @(Test-LegacyLock $LegacyInstallDir) @('True')
  # an ACL that is not exactly 2.1's lock (here Users may read) is someone else's: left alone
  Set-AdminOnlyDir $LegacyInstallDir -UsersRead; Set-Content -LiteralPath (Join-Path $LegacyInstallDir 'other.txt') 'x'
  Repair-LegacyInstallDir
  Assert-Eq 'legacy-other-acl-left' @((Get-Acl -LiteralPath $LegacyInstallDir).AreAccessRulesProtected) @('True')
  # empty: removed
  Get-ChildItem -LiteralPath $LegacyInstallDir -Force | Remove-Item -Force
  Repair-LegacyInstallDir
  Assert-Eq 'legacy-empty-removed' @(Test-Path -LiteralPath $LegacyInstallDir) @('False')
  # the folder above the copy, made as the app's launcher makes it (in 5.1 and in 7)
  $top = Join-Path $tmp 'Airtight Kill Switch'
  New-AdminOnlyFolder $top
  $sd = (Get-Acl -LiteralPath $top).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]'Owner, Access')
  Assert-Eq 'top-folder-admin-only' @(($sd -replace '\(A;OICI;FA;;;(SY|BA)\)', ''), ([regex]::Matches($sd, '\(A;OICI;FA;;;(SY|BA)\)').Count)) @('O:BAD:P', '2')
  # an existing top folder is used only if it passes the launcher's test: not when Users may change it, not a link
  $loose = Join-Path $tmp 'loose'; New-Item -ItemType Directory -Path $loose | Out-Null
  $null = Invoke-Native 'icacls.exe' @($loose, '/setowner', '*S-1-5-32-544', '/Q')   # so only the Users entry can make it fail
  $null = Invoke-Native 'icacls.exe' @($loose, '/grant', '*S-1-5-32-545:(OI)(CI)M', '/Q')
  $link = Join-Path $tmp 'link'; $null = Invoke-Native 'cmd.exe' @('/c', 'mklink', '/J', $link, $top)
  Assert-Eq 'top-folder-checked' @((Test-AdminWriteOnly $top), (Test-AdminWriteOnly $loose), (Test-AdminWriteOnly $link)) @('True', 'False', 'False')
  # the old copy is never deleted through a link put in place of the old folder
  $LegacyInstallDir = $link
  Assert-Eq 'legacy-link-refused' @(Test-LegacyDirPlain) @('False')
  $LegacyInstallDir = $loose
  Assert-Eq 'legacy-plain-folder' @(Test-LegacyDirPlain) @('True')
  [System.IO.Directory]::Delete($link)   # the junction only, not what it points to
} else { Write-Host 'SKIP legacy-folder: needs an elevated PowerShell' }
Assert-Eq 'bytes-sha' @(Get-BytesSha256 ([System.Text.Encoding]::ASCII.GetBytes('abc'))) @('BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD')
Remove-Item -LiteralPath $tmp -Recurse -Force
# Signed by Microsoft: a valid signature whose subject has O=Microsoft Corporation as a field of its own; and why not
$dn = { param($s) [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($s) }
$sig = { param($st, $s) [pscustomobject]@{ Status = $st; StatusMessage = 'msg'; SignerCertificate = [pscustomobject]@{ SubjectName = (& $dn $s) } } }
$msSig = & $sig 'Valid' 'CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
Assert-Eq 'ms-signer' @(@((Get-MicrosoftSignerProblem $msSig),
    (Get-MicrosoftSignerProblem (& $sig 'NotSigned' 'CN=Microsoft Windows, O=Microsoft Corporation, C=US')), (Get-MicrosoftSignerProblem (& $sig 'HashMismatch' 'O=Microsoft Corporation')),
    (Get-MicrosoftSignerProblem (& $sig 'Valid' 'CN=Contoso Updater, O=Contoso Ltd, C=US')), (Get-MicrosoftSignerProblem (& $sig 'Valid' 'CN="x, O=Microsoft Corporation", O=Evil')),
    (Get-MicrosoftSignerProblem (& $sig 'Valid' 'CN=x, O=Microsoft Corporation Evil')), (Get-MicrosoftSignerProblem $null),
    (Get-MicrosoftSignerProblem ([pscustomobject]@{ Status = 'Valid'; SignerCertificate = $null })), (Get-MicrosoftSignerProblem 'Access is denied')) | ForEach-Object { ($_ -split ':')[0] -replace ' by .*', ' by' }) `
  @('', 'signature NotSigned', 'signature HashMismatch', 'signed by', 'signed by', 'signed by', 'no signature', 'no signer certificate', 'signature not read')
# Defender's own services, and only they, leave the counts: its names, its programs, in its folders, with no arguments
$plat = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0'
$def = { param($n, $img, $s = $msSig) Get-DefenderProblem $n $img $s 'C:\ProgramData' 'C:\Program Files' }
Assert-Eq 'defender-real' @((& $def 'WinDefend' "`"$plat\MsMpEng.exe`""), (& $def 'MDCoreSvc' "`"$plat\MpDefenderCoreService.exe`""), (& $def 'WdNisSvc' "`"$plat\NisSrv.exe`""),
    (& $def 'WinDefend' '"C:\Program Files\Windows Defender\MsMpEng.exe"'), (& $def 'Sense' '"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe"')) @('', '', '', '', '')
$why = @(
  (& $def 'WinDefend' "`"$plat\MsMpEng.exe`" -x"),                                                    # arguments
  (& $def 'WinDefend' "`"C:\Program Files\dotnet\dotnet.exe`" $plat\MsMpEng.exe"),                     # dotnet hosting something
  (& $def 'WinDefend' '"C:\Program Files\PowerShell\7\pwsh.exe" -File C:\x\MsMpEng.ps1'),              # pwsh running a script
  (& $def 'WinDefend' "`"$plat\..\..\..\..\..\Temp\MsMpEng.exe`""),                                    # out of the folder with ..
  (& $def 'WinDefend' '"C:\ProgramData\Microsoft\Windows Defender\Platform\evil\MsMpEng.exe"'),        # not a version folder
  (& $def 'WinDefend' '"C:\Tools\MsMpEng.exe"'),                                                        # a copy elsewhere
  (& $def 'WinDefend' "`"$plat\NisSrv.exe`""),                                                         # another Defender program
  (& $def 'Sense' "`"$plat\MsSense.exe`""),                                                            # Sense lives in its ATP folder
  (& $def 'WinDefend' "`"$plat\MsMpEng.exe`"" 'Access is denied'),                                     # the signature could not be read
  (& $def 'WinDefend' "`"$plat\MsMpEng.exe`"" (& $sig 'Valid' 'CN=Contoso, O=Contoso Ltd')),          # signed by someone else
  (& $def 'FakeSvc' 'C:\Tools\svchost.exe -k netsvcs'),                                                 # a host copied outside %SystemRoot%
  (& $def 'SQLWriter' '"C:\Program Files\Microsoft SQL Server\90\Shared\sqlwriter.exe"'))               # another Microsoft product
Assert-Eq 'defender-not' @($why | ForEach-Object { ($_ -split '[:,(]')[0] -replace '^signed by .*', 'signed by' }) @('not one program without arguments', 'not one program without arguments', 'not one program without arguments',
  'not a plain path', "not in Defender's folder", "not in Defender's folder", 'runs NisSrv.exe', "not in Defender's folder", 'signature not read', 'signed by', 'not a Defender service', 'not a Defender service')
# Doctor and the card: Defender's own are not counted; anything else signed by Microsoft is, with a label
$vd = Get-ServiceVerdict ([pscustomobject]@{ Name = 'WinDefend'; NameOk = $true; Sid = $true; Microsoft = $true; Defender = $true }) @() @()
$vs = Get-ServiceVerdict ([pscustomobject]@{ Name = 'SQLWriter'; NameOk = $true; Sid = $true; Microsoft = $true; Defender = $false }) @() @()
Assert-Eq 'defender-not-counted' @($vd.Open, $vd.Kind, [bool]($vd.Text -match 'Defender'), $vs.Open, [bool]($vs.Text -match 'signed by Microsoft$')) @('False', 'blockable', 'True', 'True', 'True')
Assert-Eq 'copy-state' @($st | ForEach-Object { "$($_.Guard)/$($_.Helper)/$($_.Differs)" }) @('False/False/False', 'False/False/False', 'True/False/True', 'True/False/False', 'False/True/True', 'False/False/False', 'True/False/True')
# After InstallGuard / InstallHelper put the copy in its new folder, the other one's tasks (installed by 2.1) are pointed
# there before the old copy goes; when the helper's user can't be read, its tasks keep the old copy. (Stubs from here on.)
$mv = Join-Path ([System.IO.Path]::GetTempPath()) ("airtight-move-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $mv | Out-Null
$LegacyInstallDir = $mv; $HelperFile = Join-Path $mv 'helper.json'; $old = Join-Path $mv 'airtight.ps1'
function Repair-LegacyInstallDir { }
function Test-AirtightTask([string]$Name) { $script:hasGuard }
function Test-HelperInstalled { $script:hasHelper }
function Register-GuardTask { $script:calls += 'guard' }
function Register-HelperTasks([string]$sid) { $script:calls += "helper:$sid" }
$move = { param($act, $g, $h, $json)
  $script:Action = $act; $script:hasGuard = $g; $script:hasHelper = $h; $script:calls = @()
  Set-Content -LiteralPath $old '# 2.1'
  if ($json) { Set-Content -LiteralPath $HelperFile $json } else { Remove-Item -LiteralPath $HelperFile -ErrorAction SilentlyContinue }
  $w = @(Complete-LegacyMove 3>&1)
  "$($script:calls -join '+')|$(Test-Path -LiteralPath $old)|$([bool]($w -match 'still run'))" }
Assert-Eq 'move-helper-repoints-guard' @(& $move 'InstallHelper' $true $true '{"user":"u","sid":"S-1-5-21-1-2-3-1001"}') @('guard|False|False')
Assert-Eq 'move-guard-repoints-helper' @(& $move 'InstallGuard' $true $true '{"user":"u","sid":"S-1-5-21-1-2-3-1001"}') @('helper:S-1-5-21-1-2-3-1001|False|False')
Assert-Eq 'move-guard-alone' @(& $move 'InstallGuard' $true $false $null) @('|False|False')
Assert-Eq 'move-helper-user-unknown' @(& $move 'InstallGuard' $true $true '{"user":"u"}') @('|True|True')
Remove-Item -LiteralPath $mv -Recurse -Force
