# Install the Airtight desktop app on Windows from a GitHub release, after checking the download
# against the release's SHA256SUMS.
#
#   irm https://raw.githubusercontent.com/AresWei/airtight/main/app/install.ps1 | iex
#   & ([scriptblock]::Create((irm .../install.ps1))) -Version v0.5.0      # a specific version
#
# A file fetched this way carries no "downloaded from the internet" mark, so SmartScreen does not
# stop the unsigned installer. It installs for the current user; no administrator rights needed.
param([string]$Version = "")

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$api = "https://api.github.com/repos/AresWei/airtight/releases"
$headers = @{ "User-Agent" = "airtight-install" }

if ($Version) { $release = Invoke-RestMethod "$api/tags/$Version" -Headers $headers }
else { $release = @(Invoke-RestMethod "${api}?per_page=1" -Headers $headers)[0] }
$setup = $release.assets | Where-Object { $_.name -like "*-setup.exe" } | Select-Object -First 1
$sums = $release.assets | Where-Object { $_.name -eq "SHA256SUMS" } | Select-Object -First 1
if (-not $setup -or -not $sums) { throw "No Windows installer found in release $($release.tag_name)." }

$dir = Join-Path $env:TEMP ("airtight-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $file = Join-Path $dir $setup.name
    Write-Host "Downloading $($setup.name) ($($release.tag_name))"
    Invoke-WebRequest $setup.browser_download_url -OutFile $file -Headers $headers -UseBasicParsing
    $list = (Invoke-WebRequest $sums.browser_download_url -Headers $headers -UseBasicParsing).Content
    if ($list -is [byte[]]) { $list = [Text.Encoding]::UTF8.GetString($list) }
    $want = ($list -split "`n" | Where-Object { $_.Trim().EndsWith(" " + $setup.name) } | Select-Object -First 1)
    if (-not $want) { throw "SHA256SUMS has no entry for $($setup.name)." }
    $want = $want.Trim().Split(" ")[0]
    $got = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    if ($want -ne $got) { throw "Checksum mismatch: the download does not match SHA256SUMS. Nothing was installed." }
    Write-Host "Checksum OK"
    Start-Process $file -ArgumentList "/S" -Wait
    Write-Host "Installed. Start Airtight from the Start menu."
    $exe = Join-Path $env:LOCALAPPDATA "Airtight\airtight.exe"
    if (Test-Path $exe) { Start-Process $exe }
}
finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
