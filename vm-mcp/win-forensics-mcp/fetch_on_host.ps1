<#
.SYNOPSIS
  Run on the HOST (has internet). Downloads everything win-forensics-mcp needs into one folder
  so it can be copied into the offline analysis VM (FlareVM MCP upload_file, or any approved
  transfer). Nothing here is executed on the host except the downloads.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\fetch_on_host.ps1 -Dest D:\flarevm_upload\dfir_bundle
  powershell -ExecutionPolicy Bypass -File .\fetch_on_host.ps1 -Dest D:\flarevm_upload\dfir_bundle -SkipSymbols

.NOTES
  -Dest should be inside one of FlareVM MCP's FLAREVM_ALLOWED_UPLOAD_ROOTS so the bundle can be
  uploaded with upload_file. The VM side is install_in_vm.ps1.
#>
param(
  [Parameter(Mandatory = $true)][string]$Dest,
  [string]$PythonVersion = "3.13",
  [switch]$SkipSymbols   # Volatility Windows symbol pack is large (~1 GB)
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Get-LatestAsset([string]$Repo, [string]$Pattern, [string]$Exclude = '^$') {
  $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'dfir-fetch' }
  $a = $rel.assets | Where-Object { $_.name -match $Pattern -and $_.name -notmatch $Exclude } | Select-Object -First 1
  if (-not $a) { throw "no asset matching '$Pattern' in $Repo $($rel.tag_name)" }
  $out = Join-Path $Dest $a.name
  Write-Host "  $Repo $($rel.tag_name) -> $($a.name)"
  Invoke-WebRequest $a.browser_download_url -OutFile $out
  return $out
}

Write-Host "[1/6] Eric Zimmerman tools (.NET 9)"
$ez = Join-Path $Dest "EZ"
New-Item -ItemType Directory -Force -Path $ez | Out-Null
$gz = Join-Path $env:TEMP "Get-ZimmermanTools.zip"
Invoke-WebRequest "https://f001.backblazeb2.com/file/EricZimmermanTools/Get-ZimmermanTools.zip" -OutFile $gz
Expand-Archive $gz -DestinationPath (Join-Path $env:TEMP "gzt") -Force
& (Join-Path $env:TEMP "gzt\Get-ZimmermanTools.ps1") -Dest $ez -NetVersion 9
Compress-Archive -Path (Join-Path $ez '*') -DestinationPath (Join-Path $Dest "EZ.zip") -Force
Remove-Item $ez -Recurse -Force

Write-Host "[2/6] .NET 9 runtime (needed by EZ tools)"
Invoke-WebRequest "https://aka.ms/dotnet/9.0/dotnet-runtime-win-x64.exe" -OutFile (Join-Path $Dest "dotnet-runtime-9-win-x64.exe")

Write-Host "[3/6] Hayabusa / Chainsaw / Sigma rules"
$null = Get-LatestAsset "Yamato-Security/hayabusa" 'win-x64\.zip$' 'live-response'
$null = Get-LatestAsset "WithSecureLabs/chainsaw" 'chainsaw_all_platforms\+rules\.zip$'
$null = Get-LatestAsset "SigmaHQ/sigma" '^sigma_all_rules\.zip$'

Write-Host "[4/6] Python wheels (mcp + volatility3) for cp$($PythonVersion -replace '\.','') win_amd64"
$wh = Join-Path $Dest "wheels"
New-Item -ItemType Directory -Force -Path $wh | Out-Null
$py = Get-Command py -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command python -ErrorAction Stop }
& $py.Source -m pip download "mcp>=1.2" "volatility3" "pefile" -d $wh --only-binary=:all: `
  --platform win_amd64 --python-version $PythonVersion --implementation cp
if ($LASTEXITCODE -ne 0) { throw "pip download failed" }

Write-Host "[5/6] Volatility 3 Windows symbol pack"
if ($SkipSymbols) { Write-Host "  skipped (-SkipSymbols): Volatility will need symbols copied later" }
else { Invoke-WebRequest "https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip" -OutFile (Join-Path $Dest "volatility-symbols-windows.zip") }

Write-Host "[6/6] server files"
foreach ($f in 'win_forensics_mcp.py', 'tools.example.json', 'install_in_vm.ps1') {
  Copy-Item (Join-Path $Here $f) $Dest -Force
}

Get-ChildItem $Dest -File | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
Get-ChildItem $Dest -File -Recurse | Get-FileHash -Algorithm SHA256 |
  ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(), $_.Path.Substring($Dest.Length + 1) } |
  Set-Content (Join-Path $Dest "SHA256SUMS.txt") -Encoding UTF8
Write-Host "done → $Dest  (SHA256SUMS.txt written). Next: copy into the VM and run install_in_vm.ps1"
