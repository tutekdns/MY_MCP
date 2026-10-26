<#
.SYNOPSIS
  Runs INSIDE a clean Windows VM, launched once by install.ps1 through VMware Tools
  (vmrun runProgramInGuest). Turns on what the host needs to drive everything else over WinRM:
    * WinRM service + HTTP listener (5985), firewall rule for any profile
    * LocalAccountTokenFilterPolicy = 1   (remote sessions of local admins run elevated)
  If VMware Tools started this process without an elevated token, it relaunches itself with
  "Run as administrator" — the VM console then shows ONE UAC prompt that the user accepts.

  Result is written to C:\Users\Public\dfir_bootstrap\winrm_result.txt  (OK | ERROR: ...)
#>
param([switch]$Elevated)
$ErrorActionPreference = "Stop"
$dir = "C:\Users\Public\dfir_bootstrap"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$result = Join-Path $dir "winrm_result.txt"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  if ($Elevated) { Set-Content $result "ERROR: elevation was declined or failed"; exit 1 }
  Set-Content $result "WAITING: accept the UAC prompt in the VM window"
  try {
    Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList @(
      '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated')
  } catch { Set-Content $result "ERROR: UAC prompt was declined ($_)"; exit 1 }
  exit 0
}

try {
  # network profile: WinRM refuses to configure on 'Public' unless forced
  Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq 'Public' } |
    ForEach-Object { Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -NetworkCategory Private -ErrorAction SilentlyContinue }
  Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
  Set-Service WinRM -StartupType Automatic
  Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord
  Get-NetFirewallRule -DisplayName 'dfir-winrm' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName 'dfir-winrm' -Direction Inbound -Protocol TCP -LocalPort 5985 `
    -Action Allow -Profile Any | Out-Null
  Restart-Service WinRM
  Set-Content $result "OK"
} catch {
  Set-Content $result "ERROR: $_"
  exit 1
}
