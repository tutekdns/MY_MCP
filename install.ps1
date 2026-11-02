<#
.SYNOPSIS
  ONE command on the host: sets up the host AND turns a clean Windows VM into a ready analysis VM.

  Before running (see README "설치 전 준비"):
    * VMware Workstation on the host, a Windows 10/11 VM with VMware Tools, VM network = NAT
    * In the VM: Windows Defender + Tamper Protection OFF (FLARE-VM requirement)
    * In the VM: IDA Pro installed (optional — without it the IDA Pro MCP step is skipped)

  What it does
     1  prerequisites (admin, vmrun, VMware Tools running, NAT, Python/Git/Node on the host)
     2  snapshot "dfir-before-install"
     3  turn on WinRM inside the VM through VMware Tools (one UAC prompt in the VM if needed)
     4  copy the VM scripts in (WinRM)
     5  FLARE-VM unattended install (skipped if already installed) — waits through its reboots
     6  Node 22 · REA · forensic tools + win-forensics MCP · IDA Pro MCP · x64dbg MCP · MCP hub
     7  switch the VM to Host-only, lock firewall to the host, FakeNet exceptions, start the hub
     8  snapshot "dfir-ready"
     9  host: FLARE-VM MCP (zixuantemp/flarevm-mcp) natively on Windows, Claude Desktop / Claude
        Code registration, orchestrator plugin, agent tool lists
    10  verify

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -VmxPath '<VMX Path>' -GuestUser '<VM account>'

.NOTES
  The guest password is asked once (Get-Credential). It is handed to the VM only for FLARE-VM's
  reboot resiliency (Boxstarter) and Sysinternals Autologon, via files encrypted with
  machine-scope DPAPI that the VM scripts delete immediately after reading. The one-time
  WinRM bootstrap goes through vmrun, whose interface takes the guest password as a command-line
  argument (briefly visible to local processes on the host).
  Re-running is safe: finished steps (FLARE-VM, Node 22, tools) are detected and skipped.
#>
param(
  [Parameter(Mandatory = $true)][string]$VmxPath,
  [Parameter(Mandatory = $true)][string]$GuestUser,
  [string]$Name = "",                      # instance name — install next to an existing setup (e.g. test → flarevm-mcp-test, vm-test-rea)
  [string]$IdaDir = "",                    # IDA install folder inside the VM (auto-detected)
  [string]$FlareVmMcpRepo = "https://github.com/zixuantemp/flarevm-mcp",
  [string]$FlareVmConfig = "",             # optional FLARE-VM config.xml (path in VM or URL)
  [string]$EvidenceRoots = "E:\evidence",
  [int]$HubPort = 8090,
  [int]$FlareTimeoutHours = 8,
  [string]$VmrunPath = "",
  [switch]$SkipFlareVm,
  [switch]$SkipSymbols,
  [switch]$SkipX64dbg,
  [switch]$SkipHost,
  [switch]$SkipFlareVmMcp,                 # do not install FLARE-VM MCP on the host
  [switch]$NoSnapshot,
  [switch]$KeepNat                         # leave the VM on NAT (not recommended)
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Repo = Split-Path -Parent $MyInvocation.MyCommand.Path
$GuestSetup = "C:\dfir\setup"
function Step($n, $t) { Write-Host ""; Write-Host ("[{0,2}] {1}" -f $n, $t) -ForegroundColor Cyan }
function Ok($t) { Write-Host "   OK  $t" -ForegroundColor Green }
function Warn($t) { Write-Host "   !!  $t" -ForegroundColor Yellow }
function Info($t) { Write-Host "       $t" }

# ================================================================== helpers
function Vmrun { param([Parameter(ValueFromRemainingArguments = $true)]$a) $o = & $script:VmrunPath -T ws @a 2>&1; $script:LastVmrun = $LASTEXITCODE; return $o }
function VmrunGuest { param([Parameter(ValueFromRemainingArguments = $true)]$a)
  $o = & $script:VmrunPath -T ws -gu $GuestUser -gp $script:GuestPw @a 2>&1; $script:LastVmrun = $LASTEXITCODE; return $o }
function Get-VmxValue($key) {
  $l = Get-Content -LiteralPath $VmxPath -Encoding UTF8 | Where-Object { $_ -match "^\s*$([regex]::Escape($key))\s*=" } | Select-Object -First 1
  if ($l) { return ($l -split '=', 2)[1].Trim().Trim('"') } else { return $null }
}
function Set-VmxValue($key, $value) {
  $lines = @(Get-Content -LiteralPath $VmxPath -Encoding UTF8)
  $found = $false
  $lines = $lines | ForEach-Object { if ($_ -match "^\s*$([regex]::Escape($key))\s*=") { $found = $true; "$key = `"$value`"" } else { $_ } }
  if (-not $found) { $lines = @($lines) + "$key = `"$value`"" }
  [IO.File]::WriteAllLines($VmxPath, [string[]]$lines, (New-Object Text.UTF8Encoding($false)))
}
function Wait-Tools([int]$sec = 600) {
  $t0 = Get-Date
  while (((Get-Date) - $t0).TotalSeconds -lt $sec) {
    if ((Vmrun checkToolsState $VmxPath) -match 'running') { return }
    Start-Sleep 5
  }
  throw "VMware Tools not running in the VM after $sec s"
}
function Restart-VmWithNic($type) {
  Info "switching VM network to '$type' (VM restarts)"
  Vmrun stop $VmxPath soft | Out-Null
  $t0 = Get-Date
  while ((Vmrun list) -match [regex]::Escape($VmxPath)) { if (((Get-Date) - $t0).TotalSeconds -gt 300) { Vmrun stop $VmxPath hard | Out-Null }; Start-Sleep 3 }
  Copy-Item -LiteralPath $VmxPath "$VmxPath.bak_$(Get-Date -Format yyyyMMddHHmmss)"
  Set-VmxValue "ethernet0.connectionType" $type
  Vmrun start $VmxPath gui | Out-Null
  Wait-Tools
}
function Get-GuestIP {
  $ip = (Vmrun getGuestIPAddress $VmxPath -wait | Select-Object -Last 1).ToString().Trim()
  if ($ip -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw "could not read the VM IP (vmrun said: $ip)" }
  return $ip
}
function Get-HostIPFor($vmIp) {
  $prefix = ($vmIp -split '\.')[0..2] -join '.'
  $h = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "$prefix.*" } | Select-Object -First 1).IPAddress
  if (-not $h) { throw "no host address on $prefix.0/24 (VMware virtual adapter disabled?)" }
  return $h
}
function Add-TrustedHost($ip) {
  $cur = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
  if ($cur -ne '*' -and ($cur -split '\s*,\s*') -notcontains $ip) {
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value $ip -Concatenate -Force
  }
}
function New-GuestSession($ip, [int]$tries = 30) {
  for ($i = 0; $i -lt $tries; $i++) {
    try { return New-PSSession -ComputerName $ip -Credential $script:Cred -ErrorAction Stop } catch { Start-Sleep 10 }
  }
  throw "WinRM session to $ip failed"
}
function Write-GuestSecret($session, $path) {
  Invoke-Command -Session $session -ScriptBlock {
    param($p, $pw, $u)
    Add-Type -AssemblyName System.Security
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    $b = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($pw), $null,
           [Security.Cryptography.DataProtectionScope]::LocalMachine)
    [IO.File]::WriteAllBytes($p, $b)
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($id in @($u, 'SYSTEM')) {
      $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
    }
    Set-Acl -Path $p -AclObject $acl
  } -ArgumentList $path, $script:GuestPw, $GuestUser
}
function Merge-McpServers($configPath, [hashtable]$servers) {
  $dir = Split-Path $configPath; New-Item -ItemType Directory -Force -Path $dir | Out-Null
  if (Test-Path $configPath) {
    Copy-Item $configPath "$configPath.bak_$(Get-Date -Format yyyyMMddHHmmss)"
    $cfg = Get-Content $configPath -Raw | ConvertFrom-Json
  } else { $cfg = [pscustomobject]@{} }
  if (-not $cfg.PSObject.Properties['mcpServers']) { $cfg | Add-Member mcpServers ([pscustomobject]@{}) }
  foreach ($k in $servers.Keys) {
    if ($cfg.mcpServers.PSObject.Properties[$k]) { $cfg.mcpServers.PSObject.Properties.Remove($k) }
    $cfg.mcpServers | Add-Member $k ([pscustomobject]$servers[$k])
  }
  [IO.File]::WriteAllText($configPath, ($cfg | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
}

# ================================================================== 1. prerequisites
Step 1 "prerequisites"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "run this from an elevated (Administrator) PowerShell" }
if (-not (Test-Path -LiteralPath $VmxPath)) { throw "VMX not found: $VmxPath" }
if (-not $VmrunPath) {
  $VmrunPath = @("${env:ProgramFiles(x86)}\VMware\VMware Workstation\vmrun.exe", "$env:ProgramFiles\VMware\VMware Workstation\vmrun.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $VmrunPath) { throw "vmrun.exe not found — VMware Workstation is required (or pass -VmrunPath)" }
$script:VmrunPath = $VmrunPath; Ok "vmrun: $VmrunPath"
# names used on the host — with -Name nothing of an existing setup is touched
if ($Name -and $Name -notmatch '^[a-z0-9][a-z0-9-]{0,19}$') { throw "-Name: lower-case letters, digits and '-' only (max 20)" }
$sfx = if ($Name) { "-$Name" } else { "" }
$flareName = "flarevm-mcp$sfx"
$vmPrefix = if ($Name) { "vm-$Name-" } else { "vm-" }
$fmRoot = Join-Path $env:USERPROFILE ".flarevm-mcp$sfx"; $fmSrc = Join-Path $env:USERPROFILE "flarevm-mcp$sfx"
$kService = "flarevm$sfx"
if (-not $SkipHost -and -not $SkipFlareVmMcp) {
  $dcfg = Join-Path $env:APPDATA "Claude\claude_desktop_config.json"
  $prev = if (Test-Path $dcfg) { (Get-Content $dcfg -Raw | ConvertFrom-Json).mcpServers.$flareName }
  if ($prev -and "$($prev.command)" -notlike "$fmRoot\*") {
    throw "Claude Desktop already has an MCP named '$flareName' that this installer did not create ($($prev.command)). Re-run with -Name <name> (e.g. -Name test) to install next to it without changing it."
  }
}
if ($Name) { Ok "instance '$Name' → $flareName, ${vmPrefix}<server>, $fmSrc" }
if (-not ((Vmrun list) -match [regex]::Escape($VmxPath))) { Info "starting the VM"; Vmrun start $VmxPath gui | Out-Null }
Wait-Tools 300; Ok "VMware Tools running in the VM"
foreach ($t in @(@{ c = 'python'; id = 'Python.Python.3.12' }, @{ c = 'git'; id = 'Git.Git' }, @{ c = 'node'; id = 'OpenJS.NodeJS.LTS' })) {
  if (-not (Get-Command $t.c -ErrorAction SilentlyContinue)) {
    if ($SkipHost -and $t.c -ne 'python') { continue }
    Info "installing $($t.c) on the host (winget $($t.id))"
    winget install --id $t.id -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not (Get-Command $t.c -ErrorAction SilentlyContinue)) { throw "$($t.c) is required on the host — install it and re-run" }
  }
  Ok "$($t.c): $((Get-Command $t.c).Source)"
}
$nic = Get-VmxValue "ethernet0.connectionType"
$script:Cred = Get-Credential -UserName $GuestUser -Message "VM account '$GuestUser' (used for this run only)"
$script:GuestPw = $script:Cred.GetNetworkCredential().Password

# ================================================================== 2. snapshot
if (-not $NoSnapshot) {
  Step 2 "snapshot 'dfir-before-install'"
  Vmrun snapshot $VmxPath "dfir-before-install-$(Get-Date -Format yyyyMMdd-HHmm)" | Out-Null
  if ($script:LastVmrun -ne 0) { throw "snapshot failed" }; Ok "snapshot taken"
} else { Step 2 "snapshot (skipped)" }
if ($nic -ne 'nat') {
  Warn "VM network is '$nic' — installation needs internet in the VM"
  Restart-VmWithNic 'nat'
}
Ok "VM network: NAT (for installation)"

# ================================================================== 3. WinRM via VMware Tools
Step 3 "enable WinRM inside the VM"
$bootDir = "C:\Users\Public\dfir_bootstrap"
VmrunGuest createDirectoryInGuest $VmxPath $bootDir | Out-Null
VmrunGuest copyFileFromHostToGuest $VmxPath (Join-Path $Repo "vm\enable_winrm.ps1") "$bootDir\enable_winrm.ps1" | Out-Null
if ($script:LastVmrun -ne 0) { throw "could not copy into the VM — check the VM account name/password" }
VmrunGuest deleteFileInGuest $VmxPath "$bootDir\winrm_result.txt" | Out-Null
VmrunGuest runProgramInGuest $VmxPath -noWait -activeWindow -interactive "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `
  "-NoProfile -ExecutionPolicy Bypass -File $bootDir\enable_winrm.ps1" | Out-Null
$res = ""; $t0 = Get-Date; $tmp = Join-Path $env:TEMP "dfir_winrm_result.txt"; $hinted = $false
while (((Get-Date) - $t0).TotalMinutes -lt 10) {
  Start-Sleep 5
  if ((VmrunGuest fileExistsInGuest $VmxPath "$bootDir\winrm_result.txt") -match 'exists') {
    VmrunGuest copyFileFromGuestToHost $VmxPath "$bootDir\winrm_result.txt" $tmp | Out-Null
    $res = (Get-Content $tmp -Raw).Trim()
    if ($res -like 'WAITING*') { if (-not $hinted) { Warn "VM 창에서 관리자 승인(UAC) 창의 '예'를 눌러 주세요"; $hinted = $true }; continue }
    break
  }
}
if ($res -ne 'OK') { throw "WinRM bootstrap did not finish: '$res'" }
$vmIp = Get-GuestIP
Add-TrustedHost $vmIp
$s = New-GuestSession $vmIp
$elev = Invoke-Command -Session $s { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if (-not $elev) { throw "WinRM session is not elevated — LocalAccountTokenFilterPolicy was not applied" }
Ok "WinRM ready at $vmIp (elevated session)"

# ================================================================== 4. copy scripts
Step 4 "copy setup scripts into the VM"
Invoke-Command -Session $s { param($d) Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force -Path $d | Out-Null } -ArgumentList $GuestSetup
Copy-Item (Join-Path $Repo "vm\*.ps1") -Destination $GuestSetup -ToSession $s -Force
Invoke-Command -Session $s { param($d) New-Item -ItemType Directory -Force -Path "$d\win-forensics-mcp" | Out-Null } -ArgumentList $GuestSetup
Copy-Item (Join-Path $Repo "vm-mcp\win-forensics-mcp\*") -Destination "$GuestSetup\win-forensics-mcp" -ToSession $s -Recurse -Force
Ok "copied to $GuestSetup"

# ================================================================== 5. FLARE-VM
Step 5 "FLARE-VM"
# done    = installer.vm (FLARE-VM's last package) present and Chocolatey idle
# running = our install task / FLARE-VM log exists but not done → a previous run timed out: wait, do not start again
$fv = Invoke-Command -Session $s {
  $inst = [bool](choco list --limit-output 2>$null | Where-Object { $_ -match '^installer\.vm\|' })
  $busy = [bool](Get-Process choco, chocolatey -ErrorAction SilentlyContinue)
  $task = [bool](Get-ScheduledTask -TaskName "dfir-flarevm-install" -ErrorAction SilentlyContinue)
  $st = Get-Content 'C:\dfir\flarevm\status.txt' -ErrorAction SilentlyContinue | Select-Object -First 1
  [pscustomobject]@{ done = ($inst -and -not $busy -and -not $task) -or ($inst -and $st -notlike 'STARTED*');
                     running = ($st -notlike 'ERROR*') -and ($task -or $busy -or ($st -like 'STARTED*') -or (Test-Path 'C:\ProgramData\_VM\log.txt')) }
}
$installed = $fv.done
if ($installed) { Ok "already installed — skipping" }
elseif ($SkipFlareVm) { Warn "not installed and -SkipFlareVm given — later steps may fail" }
else {
  if ($fv.running) { Info "FLARE-VM install already in progress (earlier run) — waiting for it, not starting again" }
  else {
  Write-GuestSecret $s "C:\dfir\flarevm\pw.dat"
  Invoke-Command -Session $s -ScriptBlock {
    param($setup, $cfg, $user, $pw)
    $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$setup\install_flarevm.ps1`""
    if ($cfg) { $arg += " -CustomConfig `"$cfg`"" }
    $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
    Register-ScheduledTask -TaskName "dfir-flarevm-install" -Action $act -User $user -Password $pw -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName "dfir-flarevm-install"
  } -ArgumentList $GuestSetup, $FlareVmConfig, $GuestUser, $script:GuestPw
  }
  Info "FLARE-VM is installing (usually several hours, the VM reboots several times)…"
  Remove-PSSession $s -ErrorAction SilentlyContinue
  $t0 = Get-Date; $done = $false; $lastLine = ""
  while (((Get-Date) - $t0).TotalHours -lt $FlareTimeoutHours) {
    Start-Sleep 180
    $st = $null
    try {
      $st = Invoke-Command -ComputerName $vmIp -Credential $script:Cred -ErrorAction Stop -ScriptBlock {
        $log = 'C:\ProgramData\_VM\log.txt'
        [pscustomobject]@{
          status    = (Get-Content 'C:\dfir\flarevm\status.txt' -ErrorAction SilentlyContinue | Select-Object -First 1)
          installer = [bool](choco list --limit-output 2>$null | Where-Object { $_ -match '^installer\.vm\|' })
          busy      = [bool](Get-Process choco, chocolatey -ErrorAction SilentlyContinue)
          idleMin   = if (Test-Path $log) { [int]((Get-Date) - (Get-Item $log).LastWriteTime).TotalMinutes } else { -1 }
          last      = if (Test-Path $log) { (Get-Content $log -Tail 1) } else { "" }
        }
      }
    } catch { Info "(VM rebooting / WinRM not ready…)"; continue }
    if ($st.status -like 'ERROR*') { throw "FLARE-VM installer: $($st.status) (C:\dfir\flarevm\ in the VM)" }
    if ($st.last -and $st.last -ne $lastLine) { Info ("{0:hh\:mm} {1}" -f ((Get-Date) - $t0), $st.last); $lastLine = $st.last }
    if ($st.installer -and -not $st.busy -and $st.idleMin -ge 10) { $done = $true; break }
  }
  if (-not $done) { throw "FLARE-VM did not finish within $FlareTimeoutHours h of waiting. The install keeps running inside the VM — check C:\ProgramData\_VM\log.txt there, then re-run the same command: it resumes waiting (it does not start FLARE-VM again). Use -FlareTimeoutHours to wait longer." }
  $installed = $true
  $s = New-GuestSession $vmIp
  $failed = Invoke-Command -Session $s {
    Unregister-ScheduledTask -TaskName "dfir-flarevm-install" -Confirm:$false -ErrorAction SilentlyContinue
    Get-Content 'C:\ProgramData\_VM\failed_packages.txt' -ErrorAction SilentlyContinue
  }
  Ok "FLARE-VM installed"
  if ($failed) { Warn "packages that failed: $($failed -join ', ')" }
}

# ================================================================== 6. tools + MCP servers
# FLARE-VM MCP drives FLARE-VM tools, so it is only installed once FLARE-VM is present in the VM
$flareVmReady = [bool]$installed -or -not $SkipFlareVm

Step 6 "analysis MCP servers (REA, forensics, IDA Pro, x64dbg) + hub"
Write-GuestSecret $s "C:\dfir\autologon.dat"
$ta = @{ IdaDir = $IdaDir; HubPort = $HubPort; EvidenceRoots = $EvidenceRoots; AnalysisUser = $GuestUser }
$summary = Invoke-Command -Session $s -ScriptBlock {
  param($setup, $a, $skipSym, $skipX)
  if ($skipSym) { $a.SkipSymbols = $true }
  if ($skipX) { $a.SkipX64dbg = $true }
  & "$setup\install_tools.ps1" @a *>&1 | Out-Null
  Get-Content 'C:\dfir\install_summary.json' -Raw | ConvertFrom-Json
} -ArgumentList $GuestSetup, $ta, $SkipSymbols.IsPresent, $SkipX64dbg.IsPresent
foreach ($k in 'node22', 'rea', 'win_forensics', 'ida_pro_mcp', 'smb_share', 'x64dbg_mcp', 'hub', 'autologon') {
  $v = $summary.$k
  if (-not $v) { continue }
  switch ($v.status) { 'ok' { Ok "$k — $($v.detail)" } 'skipped' { Warn "$k skipped — $($v.detail)" } default { Warn "$k FAILED — $($v.detail)" } }
}
$hubServers = Invoke-Command -Session $s { (Get-Content 'C:\dfir\hub\servers.json' -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json).mcpServers.PSObject.Properties.Name }
Remove-PSSession $s

# ================================================================== 7. Host-only + lock down
if (-not $KeepNat) {
  Step 7 "switch to Host-only and lock down"
  Restart-VmWithNic 'hostonly'
  $vmIp = Get-GuestIP
  $hostIp = Get-HostIPFor $vmIp
  Add-TrustedHost $vmIp
  $s = New-GuestSession $vmIp
  Invoke-Command -Session $s -ScriptBlock { param($setup, $h, $p) & "$setup\finalize_network.ps1" -HostIP $h -HubPort $p } -ArgumentList $GuestSetup, $hostIp, $HubPort
  Remove-PSSession $s
  Ok "VM $vmIp (Host-only) — reachable only from host $hostIp"
} else { Step 7 "network (kept on NAT — not isolated!)"; Warn "the VM still has internet access"; $hostIp = Get-HostIPFor $vmIp }

# ================================================================== 8. snapshot
if (-not $NoSnapshot) {
  Step 8 "snapshots 'dfir-ready' and 'clean'"
  Vmrun snapshot $VmxPath "dfir-ready-$(Get-Date -Format yyyyMMdd-HHmm)" | Out-Null
  # FLARE-VM MCP reverts to the snapshot named 'clean' (FLAREVM_CLEAN_SNAPSHOT) between detonations
  while ((Vmrun listSnapshots $VmxPath) -contains 'clean') { Vmrun deleteSnapshot $VmxPath clean | Out-Null; if ($script:LastVmrun -ne 0) { break } }
  Vmrun snapshot $VmxPath clean | Out-Null
  if ($script:LastVmrun -ne 0) { Warn "could not create snapshot 'clean' — create it manually (FLARE-VM MCP needs it for revert)" }
  else { Ok "snapshots taken ('clean' = revert point for FLARE-VM MCP)" }
} else { Step 8 "snapshot (skipped)" }

# ================================================================== 9. host side
if (-not $SkipHost) {
  Step 9 "host: MCP servers, Claude Desktop / Claude Code, plugin"
  $py = (Get-Command python).Source
  $pluginDir = Join-Path $env:USERPROFILE ".claude\skills\dfir-orchestrator"
  New-Item -ItemType Directory -Force -Path $pluginDir | Out-Null
  robocopy $Repo $pluginDir /MIR /XD .git __pycache__ .dfir /XF *.db /NFL /NDL /NJH /NJS /NP | Out-Null
  & $py -m pip install --quiet -r (Join-Path $pluginDir "server\requirements.txt")
  Ok "orchestrator plugin → $pluginDir"

  $desktop = [ordered]@{}
  $desktop['dfir-orchestrator'] = @{ command = $py; args = @((Join-Path $pluginDir "server\orchestrator_mcp.py"));
                                     env = @{ DFIR_ORCH_DB = (Join-Path $env:USERPROFILE ".dfir\orchestrator.db") } }
  foreach ($n in @($hubServers)) {
    $desktop["$vmPrefix$n"] = @{ command = "cmd"; args = @("/c", "npx", "-y", "mcp-remote", "http://${vmIp}:$HubPort/servers/$n/sse", "--allow-http", "--transport", "sse-only") }
  }

  if (-not $SkipFlareVmMcp -and -not $flareVmReady) { Warn "FLARE-VM is not installed in the VM — FLARE-VM MCP skipped (re-run without -SkipFlareVm)" }
  elseif (-not $SkipFlareVmMcp) {
    # zixuantemp/flarevm-mcp is pure Python (mcp, pywinrm, keyring, requests). Its only Linux piece is the
    # smbclient binary for transfers > 8 KB; host\smbclient_shim provides those two commands (put/get)
    # with the Windows SMB client. Password → Windows Credential Manager (keyring), not a file.
    $fmVenv = Join-Path $fmRoot "venv"
    New-Item -ItemType Directory -Force -Path $fmRoot | Out-Null
    if (Test-Path (Join-Path $fmSrc ".git")) { git -C $fmSrc pull --ff-only --quiet } else { git clone --quiet $FlareVmMcpRepo $fmSrc }
    if ($LASTEXITCODE -ne 0) { throw "git clone/pull of $FlareVmMcpRepo failed" }
    if (-not (Test-Path (Join-Path $fmVenv "Scripts\python.exe"))) { & $py -m venv $fmVenv }
    $fmPy = Join-Path $fmVenv "Scripts\python.exe"
    & $fmPy -m pip install --quiet --upgrade pip
    & $fmPy -m pip install --quiet -e $fmSrc (Join-Path $Repo "host\flarevm_win")
    if ($LASTEXITCODE -ne 0) { throw "pip install of flarevm-mcp failed" }
    $prevEnc = $OutputEncoding; $OutputEncoding = New-Object Text.UTF8Encoding($false)
    $script:GuestPw | & $fmPy -c "import sys,keyring; keyring.set_password(sys.argv[1], sys.argv[2], sys.stdin.readline().rstrip('\r\n'))" $kService $GuestUser
    $OutputEncoding = $prevEnc
    if ($LASTEXITCODE -ne 0) { throw "could not store the VM password in Windows Credential Manager" }
    $envLines = @(
      "# written by MY_MCP install.ps1 — password is in Windows Credential Manager (keyring service '$kService')",
      "FLAREVM_HOST=$vmIp", "FLAREVM_USER=$GuestUser",
      "FLAREVM_SMB_SHARE=KaliShare", "FLAREVM_SMB_LOCAL_PATH=C:\Share",
      "KALI_IP=$hostIp", "FLAREVM_VM_ID=$VmxPath", "FLAREVM_CLEAN_SNAPSHOT=clean")
    [IO.File]::WriteAllLines((Join-Path $fmSrc ".env"), [string[]]$envLines, (New-Object Text.UTF8Encoding($false)))
    New-Item -ItemType Directory -Force -Path (Join-Path $env:USERPROFILE "Desktop\analysis") | Out-Null
    # vmrun.exe must be on PATH for the server's built-in VMware snapshot support
    $fmPath = (Join-Path $fmVenv "Scripts") + ";" + (Split-Path $VmrunPath) + ";" + [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $env:PATH_BAK = $env:Path; $env:Path = $fmPath
    $chk = & $fmPy -c "import sys,keyring; from flarevm_mcp import config, integrity; config._password_cache = keyring.get_password(sys.argv[1], config.FLAREVM_USER); config.require_host(); assert config.get_password(); print(config.winrm_endpoint(), integrity._hypervisor())" $kService 2>&1
    $env:Path = $env:PATH_BAK
    if ($LASTEXITCODE -ne 0) { throw "FLARE-VM MCP self-check failed: $chk" }
    $fmExe = Join-Path $fmVenv "Scripts\flarevm-mcp-dfir.exe"   # = flarevm-mcp, password from $kService
    $desktop[$flareName] = @{ command = $fmExe; args = @(); env = @{ PATH = $fmPath; FLAREVM_KEYRING_SERVICE = $kService } }
    Ok "FLARE-VM MCP → $fmSrc  (self-check: $($chk | Select-Object -Last 1))"
    Info "VM 으로 올릴 파일: 바탕화면/다운로드 폴더 · VM 에서 받은 파일: 바탕화면\analysis"
  } else { Warn "-SkipFlareVmMcp — FLARE-VM MCP not installed" }

  Merge-McpServers (Join-Path $env:APPDATA "Claude\claude_desktop_config.json") $desktop
  Ok "Claude Desktop config updated ($($desktop.Keys -join ', ')) — restart Claude Desktop"
  if (Get-Command claude -ErrorAction SilentlyContinue) {
    foreach ($n in @($hubServers)) {
      & claude mcp remove --scope user "$vmPrefix$n" 2>$null | Out-Null
      & claude mcp add --scope user --transport sse "$vmPrefix$n" "http://${vmIp}:$HubPort/servers/$n/sse" | Out-Null
    }
    if ($desktop.Contains($flareName)) {
      & claude mcp remove --scope user $flareName 2>$null | Out-Null
      & claude mcp add --scope user -e "PATH=$fmPath" -e "FLAREVM_KEYRING_SERVICE=$kService" $flareName -- $fmExe | Out-Null
    }
    Ok "Claude Code: registered $(@($hubServers | ForEach-Object { "$vmPrefix$_" }) -join ', ')$(if ($desktop.Contains($flareName)) { ", $flareName" })"
  }
  $xdbgArg = if (@($hubServers) -contains "x64dbg") { "--x64dbg ${vmPrefix}x64dbg" } else { "" }
  $genCmd = "python `"$(Join-Path $pluginDir 'scripts\gen_agents.py')`" --manual --forensics ${vmPrefix}win-forensics --rea ${vmPrefix}rea --flarevm $flareName $xdbgArg"
  if ($Name) {
    Info "agents keep pointing at the existing setup. To point them at '$Name': $genCmd"
  } else {
    $genArgs = @((Join-Path $pluginDir "scripts\gen_agents.py"), "--manual", "--forensics", "vm-win-forensics", "--rea", "vm-rea", "--flarevm", $flareName)
    if (@($hubServers) -contains "x64dbg") { $genArgs += @("--x64dbg", "vm-x64dbg") }
    & $py @genArgs | Out-Null
    Ok "agent tool lists regenerated"
  }
} else { Step 9 "host side (skipped)" }

# ================================================================== 10. verify
Step 10 "verify"
if (Test-NetConnection $vmIp -Port $HubPort -InformationLevel Quiet -WarningAction SilentlyContinue) { Ok "MCP hub answers at ${vmIp}:$HubPort" }
else { Warn "hub not answering yet — it starts when '$GuestUser' is logged on in the VM (autologon was configured)" }
Write-Host ""
Write-Host "완료. Claude Desktop 을 다시 시작한 뒤 /dfir-orchestration 으로 분석을 시작하세요." -ForegroundColor Cyan
