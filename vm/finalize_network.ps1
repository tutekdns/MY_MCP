<#
.SYNOPSIS
  Runs INSIDE the VM over WinRM after install.ps1 switched the VM to Host-only networking.
  Narrows every inbound rule (WinRM 5985, SMB 445, MCP hub) to the host's address on that network, adds FakeNet exceptions so
  the host keeps reaching the VM while FakeNet diverts traffic, and restarts the MCP hub.
#>
param(
  [Parameter(Mandatory = $true)][string]$HostIP,
  [int]$HubPort = 8090,
  [string]$FakeNetIni = ""          # auto-detected under C:\Tools\fakenet when empty
)
$ErrorActionPreference = "Stop"

# WinRM + SMB are used by FLARE-VM MCP on the host (WSL traffic leaves through the host's VMnet IP)
foreach ($r in @(@{ n = "dfir-winrm"; p = 5985 }, @{ n = "dfir-smb"; p = 445 }, @{ n = "dfir-mcp-hub"; p = $HubPort })) {
  Get-NetFirewallRule -DisplayName $r.n -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName $r.n -Direction Inbound -Protocol TCP -LocalPort $r.p `
    -RemoteAddress $HostIP -Action Allow -Profile Any | Out-Null
  Write-Host "firewall $($r.n): TCP $($r.p) from $HostIP only"
}

if (-not $FakeNetIni) {
  $FakeNetIni = Get-ChildItem 'C:\Tools\fakenet' -Recurse -Filter 'default.ini' -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\configs\\' } | Select-Object -First 1 -ExpandProperty FullName
}
if ($FakeNetIni -and (Test-Path $FakeNetIni)) {
  Copy-Item $FakeNetIni "$FakeNetIni.bak_$(Get-Date -Format yyyyMMddHHmmss)"
  $ini = Get-Content $FakeNetIni | ForEach-Object {
    if ($_ -match '^\s*BlackListPortsTCP\s*:\s*(.*)$') {
      $ports = @(@($Matches[1] -split '\s*,\s*' | Where-Object { $_ }) + @('445', '5985', "$HubPort") | Select-Object -Unique)
      "BlackListPortsTCP: " + ($ports -join ', ')
    } else { $_ }
  }
  Set-Content $FakeNetIni $ini -Encoding ASCII
  Write-Host "FakeNet: $((Select-String -Path $FakeNetIni -Pattern '^BlackListPortsTCP').Line)"
} else { Write-Warning "FakeNet config not found — add 445, 5985, $HubPort to BlackListPortsTCP manually" }

Stop-ScheduledTask -TaskName "dfir-mcp-hub" -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName "dfir-mcp-hub" -ErrorAction SilentlyContinue
Start-Sleep 5
$l = Get-NetTCPConnection -State Listen -LocalPort $HubPort -ErrorAction SilentlyContinue
if ($l) { Write-Host "hub listening on port $HubPort" } else { Write-Warning "hub not listening yet (it starts when the analysis user is logged on)" }
