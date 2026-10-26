<#
.SYNOPSIS
  One-shot installer, run on the HOST. Sets up the host (Claude Code plugin + MCP registration)
  AND the analysis VM you point at (win-forensics-mcp, tools, firewall, FakeNet exceptions).

  You configure VMware networking yourself (Host-only adapter for the VM). Everything else:

    1. checks prerequisites (Claude Code, Python, VMware vmrun, VM reachability)
    2. optional VM snapshot before changes            (-Snapshot)
    3. downloads the offline bundle on the host       (fetch_on_host.ps1)
    4. copies the bundle into the VM                  (WinRM, or vmrun via VMware Tools)
    5. runs install_in_vm.ps1 inside the VM (elevated) — tools, firewall rule bound to the
       host-only IP, FakeNet exceptions, auto-start scheduled task
    6. host side: installs the plugin under ~/.claude/skills, Python deps for the orchestrator,
       registers win-forensics in Claude Code, regenerates agent tool lists
    7. verifies the VM endpoint answers

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\setup.ps1 `
     -VmxPath "C:\Users\me\Documents\Virtual Machines\reversing 담당\reversing 담당.vmx" `
     -VmIP 192.168.247.128 -GuestUser vic -Snapshot

.NOTES
  The guest password is asked once (Get-Credential) and never written to disk.
  With -Transport Vmrun the password is passed to vmrun.exe on its command line (VMware's
  interface), so it is briefly visible to local processes on the host.
#>
param(
  [Parameter(Mandatory = $true)][string]$VmxPath,
  [string]$VmIP = "192.168.247.128",
  [string]$HostIP = "",                      # default: host's address on the VM's subnet (VMnet1)
  [string]$GuestUser = "vic",
  [int]$Port = 8091,
  [string]$GuestRoot = "C:\dfir",
  [string]$EvidenceRoots = "E:\evidence",
  [string]$FakeNetIni = "C:\Tools\fakenet\fakenet3.5\configs\default.ini",
  [string]$BundleDir = "$env:USERPROFILE\dfir_bundle",
  [ValidateSet("Auto", "WinRM", "Vmrun")][string]$Transport = "Auto",
  [string]$VmrunPath = "",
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
if ($VmrunPath) { Ok "vmrun: $VmrunPath" } else { Warn "vmrun.exe not found (snapshot / vmrun transport unavailable)" }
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

$useWinRM = $false
if ($Transport -ne "Vmrun") {
  try { Test-WSMan -ComputerName $VmIP -ErrorAction Stop | Out-Null; $useWinRM = $true; Ok "WinRM reachable" }
  catch { if ($Transport -eq "WinRM") { throw "WinRM not reachable on ${VmIP}: $_" } else { Warn "WinRM not reachable — using vmrun" } }
}
if (-not $useWinRM -and -not $VmrunPath) { throw "neither WinRM nor vmrun is available" }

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
if ($useWinRM) {
  Step 4 "copy bundle into VM (WinRM)"
  $s = New-PSSession -ComputerName $VmIP -Credential $cred
  try {
    Invoke-Command -Session $s { param($d) New-Item -ItemType Directory -Force -Path $d | Out-Null } -ArgumentList $guestBundle
    Copy-Item -Path (Join-Path $BundleDir '*') -Destination $guestBundle -ToSession $s -Recurse -Force
    Ok "copied"
    Step 5 "install inside VM (elevated)"
    Invoke-Command -Session $s -ScriptBlock {
      param($b, $a)
      $p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$b\install_in_vm.ps1`" $a" `
             -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$b\install.log" -RedirectStandardError "$b\install.err"
      Get-Content "$b\install.log" -Tail 25; if ((Get-Item "$b\install.err").Length) { Get-Content "$b\install.err" -Tail 15 }
      $p.ExitCode
    } -ArgumentList $guestBundle, $installArgs
  } finally { Remove-PSSession $s }
} else {
  Step 4 "copy bundle into VM (vmrun / VMware Tools)"
  $pw = $cred.GetNetworkCredential().Password
  $vr = @('-T', 'ws', '-gu', $GuestUser, '-gp', $pw)
  & $VmrunPath @vr createDirectoryInGuest $VmxPath $guestBundle 2>$null
  Get-ChildItem $BundleDir -Recurse | ForEach-Object {
    $rel = $_.FullName.Substring($BundleDir.Length).TrimStart('\')
    $dst = Join-Path $guestBundle $rel
    if ($_.PSIsContainer) { & $VmrunPath @vr createDirectoryInGuest $VmxPath $dst 2>$null }
    else {
      & $VmrunPath @vr copyFileFromHostToGuest $VmxPath $_.FullName $dst
      if ($LASTEXITCODE -ne 0) { throw "copy failed: $rel" }
    }
  }
  Ok "copied"
  Step 5 "install inside VM"
  & $VmrunPath @vr runProgramInGuest $VmxPath -activeWindow "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `
      "-NoProfile -ExecutionPolicy Bypass -File `"$guestBundle\install_in_vm.ps1`" $installArgs"
  if ($LASTEXITCODE -ne 0) { Warn "installer returned $LASTEXITCODE — if it was an elevation (UAC) issue, re-run with -Transport WinRM or run install_in_vm.ps1 as Administrator in the VM" }
  $pw = $null
}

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
