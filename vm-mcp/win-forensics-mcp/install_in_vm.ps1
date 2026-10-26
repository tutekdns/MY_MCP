<#
.SYNOPSIS
  Run INSIDE the analysis VM (offline, as Administrator). Installs win-forensics-mcp from the
  bundle produced by fetch_on_host.ps1 and (optionally) starts it as an HTTP MCP server bound to
  the host-only adapter, reachable only from the host.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File C:\dfir\bundle\install_in_vm.ps1 -Bundle C:\dfir\bundle `
      -BindIP <VM IP> -HostIP <host IP> -Port 8091 -AutoStart
#>
param(
  [Parameter(Mandatory = $true)][string]$Bundle,
  [string]$Root = "C:\dfir",
  [string]$BindIP = "",                    # VM host-only address (standalone mode)
  [string]$HostIP = "",                    # host's address on that network — the only allowed client
  [int]$Port = 8091,
  [string]$EvidenceRoots = "E:\evidence",
  [switch]$AutoStart,                     # scheduled task at boot + start now
  [string]$FakeNetIni = "",                # e.g. C:\Tools\fakenet\fakenet3.5\configs\default.ini
  [switch]$Hub                              # served through the MCP hub: skip own firewall/task/FakeNet
)
if (-not $Hub -and (-not $BindIP -or -not $HostIP)) { throw "-BindIP and -HostIP are required unless -Hub is used" }
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$tools = Join-Path $Root "tools"; $srv = Join-Path $Root "win-forensics-mcp"; $out = Join-Path $Root "out"
New-Item -ItemType Directory -Force -Path $tools, $srv, $out | Out-Null

Write-Host "[0] verify bundle hashes"
$sums = Join-Path $Bundle "SHA256SUMS.txt"
if (Test-Path $sums) {
  $bad = Get-Content $sums | ForEach-Object {
    $h, $rel = $_ -split '\s{2}', 2
    $f = Join-Path $Bundle $rel
    if (-not (Test-Path $f) -or (Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $h) { $rel }
  }
  if ($bad) { throw "hash mismatch / missing: $($bad -join ', ')" }
  Write-Host "  all hashes match"
} else { Write-Warning "SHA256SUMS.txt not found — skipping verification" }

Write-Host "[1] .NET 9 runtime"
$rt = Join-Path $Bundle "dotnet-runtime-9-win-x64.exe"
$have9 = (& dotnet --list-runtimes 2>$null) -match 'Microsoft\.NETCore\.App 9\.'
if (-not $have9 -and (Test-Path $rt)) { Start-Process $rt -ArgumentList '/install', '/quiet', '/norestart' -Wait }

Write-Host "[2] tools"
Expand-Archive (Join-Path $Bundle "EZ.zip") -DestinationPath (Join-Path $tools "EZ") -Force
$hz = Get-ChildItem $Bundle -Filter 'hayabusa-*win-x64.zip' | Select-Object -First 1
if ($hz) {
  Expand-Archive $hz.FullName -DestinationPath (Join-Path $tools "hayabusa") -Force
  $exe = Get-ChildItem (Join-Path $tools "hayabusa") -Filter 'hayabusa*.exe' -Recurse | Select-Object -First 1
  if ($exe -and $exe.Name -ne 'hayabusa.exe') { Copy-Item $exe.FullName (Join-Path $exe.DirectoryName 'hayabusa.exe') -Force }
}
$cz = Get-ChildItem $Bundle -Filter 'chainsaw_all_platforms*.zip' | Select-Object -First 1
if ($cz) {
  Expand-Archive $cz.FullName -DestinationPath $tools -Force   # → C:\dfir\tools\chainsaw\
  $cexe = Get-ChildItem (Join-Path $tools "chainsaw") -Filter 'chainsaw*windows*.exe' -Recurse | Select-Object -First 1
  if ($cexe) { Copy-Item $cexe.FullName (Join-Path $tools "chainsaw\chainsaw.exe") -Force }
}
$sz = Join-Path $Bundle "sigma_all_rules.zip"
if (Test-Path $sz) { Expand-Archive $sz -DestinationPath (Join-Path $tools "sigma") -Force }
$vs = Join-Path $Bundle "volatility-symbols-windows.zip"
if (Test-Path $vs) {
  $symDir = Join-Path $tools "volatility-symbols"; New-Item -ItemType Directory -Force $symDir | Out-Null
  Copy-Item $vs (Join-Path $symDir "windows.zip") -Force   # Volatility reads the zip directly
}

Write-Host "[3] python packages (offline)"
python -m pip install --no-index --find-links (Join-Path $Bundle "wheels") "mcp>=1.2" volatility3 pefile
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

Write-Host "[4] server files + config"
Copy-Item (Join-Path $Bundle "win_forensics_mcp.py") $srv -Force
if (-not (Test-Path (Join-Path $srv "tools.json"))) {
  Copy-Item (Join-Path $Bundle "tools.example.json") (Join-Path $srv "tools.json")
}
$vol = (Get-Command vol -ErrorAction SilentlyContinue).Source
if ($vol) {
  $cfg = Get-Content (Join-Path $srv "tools.json") -Raw | ConvertFrom-Json
  $cfg.tools.Volatility3.path = $vol
  $cfg | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $srv "tools.json") -Encoding UTF8
}
[Environment]::SetEnvironmentVariable("DFIR_TOOLS", $tools, "Machine")
[Environment]::SetEnvironmentVariable("DFIR_FORENSICS_OUT", $out, "Machine")
[Environment]::SetEnvironmentVariable("DFIR_EVIDENCE_ROOTS", $EvidenceRoots, "Machine")
$env:DFIR_TOOLS = $tools; $env:DFIR_FORENSICS_OUT = $out; $env:DFIR_EVIDENCE_ROOTS = $EvidenceRoots

if ($Hub) {
  Write-Host "[5] hub mode: win-forensics-mcp runs under the MCP hub (no own listener, firewall or task)"
  Write-Host "done."
  return
}
Write-Host "[5] firewall: allow TCP $Port on $BindIP from $HostIP only"
Get-NetFirewallRule -DisplayName "win-forensics-mcp" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "win-forensics-mcp" -Direction Inbound -Protocol TCP -LocalPort $Port `
  -LocalAddress $BindIP -RemoteAddress $HostIP -Action Allow -Profile Any | Out-Null

$py = (Get-Command python).Source
$taskArgs = "`"$srv\win_forensics_mcp.py`" --transport streamable-http --host $BindIP --port $Port"
if ($AutoStart) {
  Write-Host "[6] scheduled task (at startup, SYSTEM)"
  $act = New-ScheduledTaskAction -Execute $py -Argument $taskArgs -WorkingDirectory $srv
  $trg = New-ScheduledTaskTrigger -AtStartup
  Register-ScheduledTask -TaskName "win-forensics-mcp" -Action $act -Trigger $trg -User "SYSTEM" `
    -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask -TaskName "win-forensics-mcp"
  Start-Sleep 4
  $l = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
  if ($l) { Write-Host "  listening on $($l.LocalAddress):$Port" } else { Write-Warning "not listening yet — check $srv" }
}
if ($FakeNetIni) {
  Write-Host "[7] FakeNet: exclude WinRM(5985), SMB(445) and MCP($Port) from diversion"
  Copy-Item $FakeNetIni "$FakeNetIni.bak_$(Get-Date -Format yyyyMMddHHmmss)"
  $ini = Get-Content $FakeNetIni
  $ini = $ini | ForEach-Object {
    if ($_ -match '^\s*BlackListPortsTCP\s*:\s*(.*)$') {
      $ports = @(@($Matches[1] -split '\s*,\s*' | Where-Object { $_ }) + @('445', '5985', "$Port") | Select-Object -Unique)
      "BlackListPortsTCP: " + ($ports -join ', ')
    } else { $_ }
  }
  Set-Content $FakeNetIni $ini -Encoding ASCII
  Write-Host "  $((Select-String -Path $FakeNetIni -Pattern '^BlackListPortsTCP').Line)"
}

Write-Host ""
Write-Host "done. Host registration:"
Write-Host "  claude mcp add --transport http win-forensics http://$BindIP`:$Port/mcp"
if (-not $FakeNetIni) { Write-Host "FakeNet: re-run with -FakeNetIni <default.ini> to exclude 445/5985/$Port from diversion" }
