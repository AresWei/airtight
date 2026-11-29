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
