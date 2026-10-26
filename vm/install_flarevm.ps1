<#
.SYNOPSIS
  Runs INSIDE the VM as the analysis user (scheduled task created by install.ps1 over WinRM).
  Installs FLARE-VM unattended with the official mandiant installer, or skips if it is already
  installed. FLARE-VM itself reboots the VM several times and resumes through Boxstarter;
  install.ps1 on the host waits for completion (Test-FlareVmDone).

  Status: C:\dfir\flarevm\status.txt
    SKIPPED_ALREADY_INSTALLED | STARTED <time> | ERROR: ...

  The user's password is needed by Boxstarter for reboot resiliency. install.ps1 leaves it in
  C:\dfir\flarevm\pw.dat encrypted with machine-scope DPAPI (ACL: this user + SYSTEM); this script reads it and
  deletes the file immediately.
#>
param(
  [string]$CustomConfig = "",          # optional FLARE-VM config.xml (path or URL)
  [string]$InstallerUrl = "https://raw.githubusercontent.com/mandiant/flare-vm/main/install.ps1"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$dir = "C:\dfir\flarevm"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$status = Join-Path $dir "status.txt"

function Test-FlareVmInstalled {
  if (Test-Path 'C:\ProgramData\_VM\vm.common') { return $true }
  $choco = Get-Command choco -ErrorAction SilentlyContinue
  if ($choco) { return [bool](& choco list --limit-output 2>$null | Where-Object { $_ -match '^installer\.vm\|' }) }
  return $false
}

try {
  if (Test-FlareVmInstalled) { Set-Content $status "SKIPPED_ALREADY_INSTALLED"; exit 0 }

  $pwFile = Join-Path $dir "pw.dat"
  if (-not (Test-Path $pwFile)) { throw "password file missing" }
  Add-Type -AssemblyName System.Security
  $pw = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(
          [IO.File]::ReadAllBytes($pwFile), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
  Remove-Item $pwFile -Force

  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $inst = Join-Path $dir "install.ps1"
  Invoke-WebRequest $InstallerUrl -OutFile $inst
  Unblock-File $inst
  Set-ExecutionPolicy Unrestricted -Scope LocalMachine -Force -ErrorAction SilentlyContinue
  Set-ExecutionPolicy Unrestricted -Scope Process -Force

  Set-Content $status "STARTED $(Get-Date -Format s)"
  $a = @{ password = $pw; noWait = $true; noGui = $true }
  if ($CustomConfig) { $a.customConfig = $CustomConfig }
  & $inst @a *>&1 | Out-File (Join-Path $dir "install_console.log") -Append -Encoding utf8
  $pw = $null
} catch {
  Set-Content $status "ERROR: $_"
  exit 1
}
