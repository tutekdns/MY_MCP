<#
.SYNOPSIS
  One-shot installer, run on the HOST. Sets up the host (Claude Code plugin + MCP registration)
  AND the analysis VM you point at (win-forensics-mcp, tools, firewall, FakeNet exceptions).

  You configure VMware networking yourself (Host-only adapter for the VM). Everything else:

    1. checks prerequisites (Claude Code, Python, WinRM to the VM incl. TrustedHosts and an
       elevated remote session; vmrun only for snapshots)
    2. optional VM snapshot before changes            (-Snapshot, via vmrun)
    3. downloads the offline bundle on the host       (fetch_on_host.ps1)
    4. copies the bundle into the VM                  (WinRM PSSession only)
    5. runs install_in_vm.ps1 inside the VM over WinRM (elevated) — tools, firewall rule bound
       to the host-only IP, FakeNet exceptions, auto-start scheduled task
    6. host side: installs the plugin under ~/.claude/skills, Python deps for the orchestrator,
       registers win-forensics in Claude Code, regenerates agent tool lists
    7. verifies the VM endpoint answers

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 `
     -VmxPath '<VMX Path>' -VmIP <VM IP> -GuestUser <VM account> -Snapshot

.NOTES
  The guest password is asked once (Get-Credential) and never written to disk.
  VM-side installation is done ONLY over WinRM (the same channel FlareVM MCP uses), because a
  WinRM session for a local admin with LocalAccountTokenFilterPolicy=1 runs elevated — needed
  for the firewall rule and the scheduled task. If WinRM is not usable the script stops and
  says why; it never falls back to another transport.
#>
param(
  [Parameter(Mandatory = $true)][string]$VmxPath,
  [Parameter(Mandatory = $true)][string]$VmIP,      # VM host-only address
  [string]$HostIP = "",                      # default: host's address on the VM's subnet (VMnet1)
  [Parameter(Mandatory = $true)][string]$GuestUser, # VM local admin account
  [int]$Port = 8091,
  [string]$GuestRoot = "C:\dfir",
  [string]$EvidenceRoots = "E:\evidence",
  [string]$FakeNetIni = "C:\Tools\fakenet\fakenet3.5\configs\default.ini",
  [string]$BundleDir = "$env:USERPROFILE\dfir_bundle",
  [string]$VmrunPath = "",                   # only for -Snapshot / VM running check
  [string]$ServerName = "win-forensics",
  [switch]$Snapshot,
  [switch]$SkipDownload,                     # reuse an existing -BundleDir
  [switch]$SkipSymbols,                      # skip the ~1 GB Volatility symbol pack
  [switch]$SkipHost,                         # VM side only
  [switch]$ApplyPermissions                  # merge settings/settings.example.json into ~/.claude/settings.json
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Repo = Split-Path -Parent $MyInvocation.MyCommand.Path
$VmMcp = Join-Path $Repo "vm-mcp\win-forensics-mcp"
function Step($n, $t) { Write-Host ""; Write-Host "[$n] $t" -ForegroundColor Cyan }
function Ok($t) { Write-Host "  OK  $t" -ForegroundColor Green }
function Warn($t) { Write-Host "  !!  $t" -ForegroundColor Yellow }

# ------------------------------------------------------------------ 1. prerequisites
Step 1 "prerequisites"
if (-not (Test-Path $VmxPath)) { throw "VMX not found: $VmxPath" }
if (-not $VmrunPath) {
  $VmrunPath = @("${env:ProgramFiles(x86)}\VMware\VMware Workstation\vmrun.exe",
                 "$env:ProgramFiles\VMware\VMware Workstation\vmrun.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if ($VmrunPath) { Ok "vmrun: $VmrunPath (snapshots only)" } else { Warn "vmrun.exe not found — -Snapshot unavailable" }
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
if (-not $py) { throw "Python 3.10+ is required on the host (downloads wheels, runs the orchestrator)" }
Ok "python: $($py.Source)"
if (-not $SkipHost) {
  if (-not (Get-Command claude -ErrorAction SilentlyContinue)) { throw "Claude Code CLI 'claude' not found on PATH" }
  Ok "claude: $((Get-Command claude).Source)"
}
if (-not $HostIP) {
  $prefix = ($VmIP -split '\.')[0..2] -join '.'
  $HostIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "$prefix.*" } | Select-Object -First 1).IPAddress
  if (-not $HostIP) { throw "no host address on $prefix.0/24 — is the VM's Host-only network (VMnet1) up? pass -HostIP" }
}
Ok "host-only: host $HostIP  ->  VM $VmIP"
if ($VmrunPath) {
  $running = & $VmrunPath list | Select-String -SimpleMatch $VmxPath
  if (-not $running) { throw "VM is not running: start it first ($VmxPath)" }
  Ok "VM running"
}
$cred = Get-Credential -UserName $GuestUser -Message "Guest (VM) account for $VmIP — used for this run only"

# WinRM is the only VM transport. Client side: the VM IP must be trusted (NTLM to an IP address).
try { Test-WSMan -ComputerName $VmIP -ErrorAction Stop | Out-Null; Ok "WinRM service answers on ${VmIP}:5985" }
catch { throw "WinRM not reachable on ${VmIP}:5985 — check the VM is on the Host-only network and 'winrm quickconfig' was run in the VM. ($_)" }
$trusted = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
if ($trusted -ne '*' -and ($trusted -split '\s*,\s*') -notcontains $VmIP) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) { throw "$VmIP is not in this host's WinRM TrustedHosts. Re-run this script from an elevated PowerShell (it will add only $VmIP)." }
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value $VmIP -Concatenate -Force
  Ok "added $VmIP to host WinRM TrustedHosts"
} else { Ok "VM IP trusted by host WinRM client" }
$probe = New-PSSession -ComputerName $VmIP -Credential $cred
try {
  $elev = Invoke-Command -Session $probe {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  }
} finally { Remove-PSSession $probe }
if (-not $elev) {
  throw ("WinRM session for '$GuestUser' is not elevated. In the VM (as admin) run: " +
         "Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System LocalAccountTokenFilterPolicy 1 -Type DWord")
}
Ok "WinRM session is elevated (admin)"

# ------------------------------------------------------------------ 2. snapshot
if ($Snapshot) {
  Step 2 "VM snapshot"
  if (-not $VmrunPath) { throw "-Snapshot needs vmrun.exe" }
  $name = "pre-dfir-setup-$(Get-Date -Format yyyyMMdd-HHmmss)"
  & $VmrunPath -T ws snapshot $VmxPath $name
  if ($LASTEXITCODE -ne 0) { throw "snapshot failed" }
  Ok "snapshot '$name'"
} else { Step 2 "VM snapshot (skipped — pass -Snapshot to take one)" }

# ------------------------------------------------------------------ 3. bundle
Step 3 "offline bundle → $BundleDir"
if ($SkipDownload -and (Test-Path (Join-Path $BundleDir "SHA256SUMS.txt"))) { Ok "reusing existing bundle" }
else {
  $fa = @{ Dest = $BundleDir }
  if ($SkipSymbols) { $fa.SkipSymbols = $true }
  & (Join-Path $VmMcp "fetch_on_host.ps1") @fa
}
foreach ($f in 'win_forensics_mcp.py', 'tools.example.json', 'install_in_vm.ps1') { Copy-Item (Join-Path $VmMcp $f) $BundleDir -Force }

# ------------------------------------------------------------------ 4+5. copy + install in VM
$guestBundle = Join-Path $GuestRoot "bundle"
$installArgs = "-Bundle `"$guestBundle`" -Root `"$GuestRoot`" -BindIP $VmIP -HostIP $HostIP -Port $Port " +
               "-EvidenceRoots `"$EvidenceRoots`" -FakeNetIni `"$FakeNetIni`" -AutoStart"
Step 4 "copy bundle into VM (WinRM)"
$s = New-PSSession -ComputerName $VmIP -Credential $cred
try {
  Invoke-Command -Session $s { param($d) New-Item -ItemType Directory -Force -Path $d | Out-Null } -ArgumentList $guestBundle
  Copy-Item -Path (Join-Path $BundleDir '*') -Destination $guestBundle -ToSession $s -Recurse -Force
  Ok "copied → $guestBundle"
  Step 5 "install inside VM (WinRM, elevated)"
  $rc = Invoke-Command -Session $s -ScriptBlock {
    param($b, $a)
    $p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$b\install_in_vm.ps1`" $a" `
           -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$b\install.log" -RedirectStandardError "$b\install.err"
    Get-Content "$b\install.log" -Tail 25 | Write-Host
    if ((Get-Item "$b\install.err").Length) { Get-Content "$b\install.err" -Tail 15 | Write-Host }
    $p.ExitCode
  } -ArgumentList $guestBundle, $installArgs
  if ($rc -ne 0) { throw "install_in_vm.ps1 failed (exit $rc) — see $guestBundle\install.log / install.err in the VM" }
  Ok "VM install finished"
} finally { Remove-PSSession $s }

# ------------------------------------------------------------------ 6. host side
if (-not $SkipHost) {
  Step 6 "host: plugin, Python deps, MCP registration"
  $pluginDir = Join-Path $env:USERPROFILE ".claude\skills\dfir-orchestrator"
  New-Item -ItemType Directory -Force -Path $pluginDir | Out-Null
  robocopy $Repo $pluginDir /MIR /XD .git __pycache__ .dfir /XF *.db /NFL /NDL /NJH /NJS /NP | Out-Null
  Ok "plugin → $pluginDir (loads as dfir-orchestrator@skills-dir next session)"
  & $py.Source -m pip install --quiet -r (Join-Path $pluginDir "server\requirements.txt")
  Ok "python deps"
  & $py.Source (Join-Path $pluginDir "scripts\gen_agents.py") --forensics $ServerName | Out-Null
  Ok "agents regenerated (forensics server: $ServerName)"
  & claude mcp remove --scope user $ServerName 2>$null | Out-Null
  & claude mcp add --scope user --transport http $ServerName "http://${VmIP}:$Port/mcp"
  Ok "registered $ServerName → http://${VmIP}:$Port/mcp"
  if ($ApplyPermissions) {
    $settings = Join-Path $env:USERPROFILE ".claude\settings.json"
    $cur = if (Test-Path $settings) { Copy-Item $settings "$settings.bak_$(Get-Date -Format yyyyMMddHHmmss)"; Get-Content $settings -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
    $add = (Get-Content (Join-Path $Repo "settings\settings.example.json") -Raw | ConvertFrom-Json).permissions
    if (-not $cur.PSObject.Properties['permissions']) { $cur | Add-Member permissions ([pscustomobject]@{ allow = @(); ask = @() }) }
    foreach ($k in 'allow', 'ask') {
      if (-not $cur.permissions.PSObject.Properties[$k]) { $cur.permissions | Add-Member $k @() }
      $cur.permissions.$k = @(@($cur.permissions.$k) + @($add.$k) + @("mcp__$ServerName") | Where-Object { $_ } | Select-Object -Unique)
    }
    $cur | ConvertTo-Json -Depth 10 | Set-Content $settings -Encoding UTF8
    Ok "permissions merged into $settings (backup kept)"
  }
} else { Step 6 "host side (skipped)" }

# ------------------------------------------------------------------ 7. verify
Step 7 "verify"
$ok = Test-NetConnection $VmIP -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue
if ($ok) { Ok "VM endpoint ${VmIP}:$Port answers" } else { Warn "no answer on ${VmIP}:$Port — check $GuestRoot\bundle\install.log in the VM" }
if (-not $SkipHost) { & claude mcp list }
Write-Host ""
Write-Host "Done. Start a new Claude Code session and run /dfir-orchestration." -ForegroundColor Cyan
