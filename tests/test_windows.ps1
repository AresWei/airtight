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
$env:SystemRoot = 'C:\Windows'
Assert-Eq 'svc-image' @((ConvertTo-ServiceImage '"C:\Program Files\WindowsApps\Claude_1.0_x64__abc\cowork-svc.exe" --service'),
    (ConvertTo-ServiceImage 'C:\Program Files\Foo\foo.exe -k bar'), (ConvertTo-ServiceImage '%SystemRoot%\System32\svchost.exe -k netsvcs'),
    (ConvertTo-ServiceImage '\SystemRoot\System32\x.exe'), (ConvertTo-ServiceImage 'system32\y.exe'), (ConvertTo-ServiceImage '\??\C:\z\z.exe')) `
  @('C:\Program Files\WindowsApps\Claude_1.0_x64__abc\cowork-svc.exe', 'C:\Program Files\Foo\foo.exe', 'C:\Windows\System32\svchost.exe',
    'C:\Windows\System32\x.exe', 'C:\Windows\system32\y.exe', 'C:\z\z.exe')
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
