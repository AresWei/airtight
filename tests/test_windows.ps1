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
