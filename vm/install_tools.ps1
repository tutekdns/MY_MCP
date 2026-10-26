<#
.SYNOPSIS
  Runs INSIDE the VM over WinRM (elevated) after FLARE-VM is installed, while the VM still has
  internet (NAT). Installs the analysis MCP servers and puts them behind one MCP hub:

    Node 22 (side-by-side, C:\dfir\node22)   REA requires Node 22.19+ (23/25 unsupported) and
                                              FLARE-VM ships Node 23, so REA gets its own Node
    REA (rea-agents)                          C:\dfir\rea          — engine: IDA if installed
    Forensic tools + win-forensics-mcp        C:\dfir\tools, C:\dfir\win-forensics-mcp
    IDA Pro MCP (headless idalib)             only if IDA Pro is installed — otherwise skipped
    x64dbg MCP                                C:\dfir\x64dbg-mcp   (uses FLARE-VM's x64dbg)
    MCP hub (mcp-proxy)                       C:\dfir\hub  :8090   /servers/<name>/sse

  The hub runs as a scheduled task at the analysis user's logon (interactive — x64dbg needs a
  desktop). Autologon for that user is configured with Sysinternals Autologon (encrypted).
  Firewall is opened to the local subnet only; install.ps1 narrows it to the host's IP after
  the switch to Host-only (finalize_network.ps1).

  Summary: C:\dfir\install_summary.json
#>
param(
  [string]$Root = "C:\dfir",
  [string]$IdaDir = "",                 # auto-detected when empty
  [int]$HubPort = 8090,
  [string]$EvidenceRoots = "E:\evidence",
  [string]$AnalysisUser = $env:USERNAME,
  [switch]$SkipSymbols,                 # Volatility symbol pack (~1 GB)
  [switch]$SkipX64dbg
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$summary = [ordered]@{ started = (Get-Date -Format s) }
$log = Join-Path $Root "install_tools.log"
function Log($m) { $line = "[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $m; Write-Host $line; Add-Content $log $line }
function Save-Summary { $summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $Root "install_summary.json") -Encoding UTF8 }
function Step([string]$name, [scriptblock]$body) {
  Log "== $name"
  try { $r = & $body; $summary[$name] = @{ status = "ok"; detail = "$r" } }
  catch { Log "   FAILED: $_"; $summary[$name] = @{ status = "failed"; detail = "$_" } }
  Save-Summary
}
function Find-Python {
  foreach ($c in 'python', 'py') { $p = Get-Command $c -ErrorAction SilentlyContinue; if ($p) { return $p.Source } }
  throw "python not found (FLARE-VM normally installs it)"
}
$py = Find-Python

# ------------------------------------------------------------------ Node 22 (side-by-side)
$node22 = Join-Path $Root "node22"
Step "node22" {
  if (Test-Path (Join-Path $node22 "node.exe")) { return "present: $(& (Join-Path $node22 'node.exe') --version)" }
  $idx = Invoke-RestMethod "https://nodejs.org/dist/index.json"
  $v = ($idx | Where-Object { $_.version -like 'v22.*' } | Select-Object -First 1).version
  $zip = Join-Path $env:TEMP "node-$v-win-x64.zip"
  Invoke-WebRequest "https://nodejs.org/dist/$v/node-$v-win-x64.zip" -OutFile $zip
  Expand-Archive $zip -DestinationPath $env:TEMP -Force
  Move-Item (Join-Path $env:TEMP "node-$v-win-x64") $node22 -Force
  "installed $v"
}
$npm = Join-Path $node22 "npm.cmd"
function Install-NodeTool([string]$pkg, [string]$prefix) {
  New-Item -ItemType Directory -Force -Path $prefix | Out-Null
  $env:Path = "$node22;$env:Path"
  & $npm install -g $pkg --prefix $prefix 2>&1 | Out-File (Join-Path $prefix "npm_install.log") -Encoding utf8
  if ($LASTEXITCODE -ne 0) { throw "npm install $pkg failed (see $prefix\npm_install.log)" }
  # npm .cmd shims prefer a node.exe next to them → pin Node 22 for this tool
  Copy-Item (Join-Path $node22 "node.exe") $prefix -Force
}

# ------------------------------------------------------------------ IDA detection
if (-not $IdaDir) {
  $cands = @()
  $cands += Get-ChildItem "$env:ProgramFiles", "${env:ProgramFiles(x86)}" -Directory -Filter 'IDA*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
  $cands += Get-PSDrive -PSProvider FileSystem | ForEach-Object { Get-ChildItem "$($_.Root)" -Directory -Filter 'IDA*' -ErrorAction SilentlyContinue } | Select-Object -ExpandProperty FullName
  $cands += Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match '^IDA' -and $_.InstallLocation } | Select-Object -ExpandProperty InstallLocation
  $IdaDir = $cands | Where-Object { $_ -and ((Test-Path (Join-Path $_ 'ida.exe')) -or (Test-Path (Join-Path $_ 'ida64.exe'))) } | Select-Object -First 1
}
$summary.ida_dir = if ($IdaDir) { $IdaDir } else { "not installed" }
Log ("IDA Pro: " + $summary.ida_dir)

# ------------------------------------------------------------------ REA
$reaPrefix = Join-Path $Root "rea"
Step "rea" {
  Install-NodeTool "rea-agents" $reaPrefix
  $rea = Join-Path $reaPrefix "rea.cmd"
  if (-not (Test-Path $rea)) { throw "rea.cmd not found after install" }
  if ($IdaDir) { [Environment]::SetEnvironmentVariable("IDA_DIR", $IdaDir, "Machine") }
  & $rea doctor --json 2>&1 | Out-File (Join-Path $Root "rea_doctor.json") -Encoding utf8
  "installed (doctor output: $Root\rea_doctor.json)"
}

# ------------------------------------------------------------------ forensic tools + win-forensics-mcp
Step "win_forensics" {
  $bundle = Join-Path $Root "bundle"
  $fa = @{ Dest = $bundle }
  if ($SkipSymbols) { $fa.SkipSymbols = $true }
  & (Join-Path $here "win-forensics-mcp\fetch_on_host.ps1") @fa | Out-File (Join-Path $Root "forensics_fetch.log") -Encoding utf8
  & (Join-Path $here "win-forensics-mcp\install_in_vm.ps1") -Bundle $bundle -Root $Root -EvidenceRoots $EvidenceRoots -Hub |
    Out-File (Join-Path $Root "forensics_install.log") -Encoding utf8
  "installed"
}

# ------------------------------------------------------------------ IDA Pro MCP (headless)
if ($IdaDir) {
  Step "ida_pro_mcp" {
    & $py -m pip install --quiet "https://github.com/mrexodia/ida-pro-mcp/archive/refs/heads/main.zip"
    if ($LASTEXITCODE -ne 0) { throw "pip install ida-pro-mcp failed" }
    $idalibPy = Join-Path $IdaDir "idalib\python"
    if (-not (Test-Path $idalibPy)) { throw "idalib not found in $IdaDir (IDA 9.x Pro required)" }
    & $py -m pip install --quiet $idalibPy
    & $py (Join-Path $idalibPy "py-activate-idalib.py") -d $IdaDir
    if (-not (Get-Command idalib-mcp -ErrorAction SilentlyContinue)) { throw "idalib-mcp not on PATH after install" }
    # GUI plugin (JSON-RPC on 127.0.0.1:13337 while IDA runs) — used by FLARE-VM MCP's ida_* tools
    & ida-pro-mcp --install 2>&1 | Out-File (Join-Path $Root "ida_plugin_install.log") -Encoding utf8
    "installed (headless idalib from $IdaDir + GUI plugin for FLARE-VM MCP)"
  }
} else {
  $summary.ida_pro_mcp = @{ status = "skipped"; detail = "IDA Pro is not installed in the VM" }
  Log "== ida_pro_mcp skipped (IDA Pro not installed)"
}

# ------------------------------------------------------------------ SMB share for FLARE-VM MCP
# FLARE-VM MCP (on the host, WSL) moves files > 8 KB through \\<VM>\KaliShare  →  C:\Share
Step "smb_share" {
  New-Item -ItemType Directory -Force -Path "C:\Share" | Out-Null
  if (-not (Get-SmbShare -Name "KaliShare" -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name "KaliShare" -Path "C:\Share" -FullAccess $AnalysisUser | Out-Null
  }
  $acl = Get-Acl "C:\Share"
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($AnalysisUser, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  Set-Acl "C:\Share" $acl
  New-Item -ItemType Directory -Force -Path "C:\temp" | Out-Null      # FLAREVM_REMOTE_TEMP default
  "\\$env:COMPUTERNAME\KaliShare → C:\Share ($AnalysisUser)"
}

# ------------------------------------------------------------------ x64dbg MCP
$xPrefix = Join-Path $Root "x64dbg-mcp"
if (-not $SkipX64dbg) {
  Step "x64dbg_mcp" {
    $x = Get-ChildItem 'C:\Tools\x64dbg' -Recurse -Filter 'x64dbg.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($x) { [Environment]::SetEnvironmentVariable("X64DBG_PATH", $x.FullName, "Machine"); $env:X64DBG_PATH = $x.FullName }
    Install-NodeTool "x64dbg-mcp" $xPrefix
    $cmd = Join-Path $xPrefix "x64dbg-mcp.cmd"
    & $cmd doctor 2>&1 | Out-File (Join-Path $Root "x64dbg_doctor.log") -Encoding utf8
    "installed (x64dbg: $($x.FullName))"
  }
}

# ------------------------------------------------------------------ MCP hub
Step "hub" {
  & $py -m pip install --quiet mcp-proxy
  if ($LASTEXITCODE -ne 0) { throw "pip install mcp-proxy failed" }
  $hub = Join-Path $Root "hub"; New-Item -ItemType Directory -Force -Path $hub | Out-Null
  $servers = [ordered]@{}
  if ($summary.rea.status -eq "ok") { $servers.rea = @{ command = (Join-Path $reaPrefix "rea.cmd"); args = @("mcp") } }
  if ($summary.win_forensics.status -eq "ok") {
    $servers.'win-forensics' = @{ command = $py; args = @((Join-Path $Root "win-forensics-mcp\win_forensics_mcp.py")) }
  }
  if ($summary.ida_pro_mcp.status -eq "ok") { $servers.ida = @{ command = (Get-Command idalib-mcp).Source; args = @("--stdio") } }
  if ($summary.x64dbg_mcp.status -eq "ok") { $servers.x64dbg = @{ command = (Join-Path $xPrefix "x64dbg-mcp.cmd"); args = @() } }
  @{ mcpServers = $servers } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $hub "servers.json") -Encoding UTF8
  "0.0.0.0" | Set-Content (Join-Path $hub "bind.txt")
  $proxy = (Get-Command mcp-proxy -ErrorAction Stop).Source
  @"
`$ErrorActionPreference = 'Continue'
`$bind = (Get-Content '$hub\bind.txt' -ErrorAction SilentlyContinue | Select-Object -First 1); if (-not `$bind) { `$bind = '0.0.0.0' }
& '$proxy' --host `$bind --port $HubPort --named-server-config '$hub\servers.json' --pass-environment *>> '$hub\hub.log'
"@ | Set-Content (Join-Path $hub "start_hub.ps1") -Encoding UTF8

  $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$hub\start_hub.ps1`"" -WorkingDirectory $hub
  $trg = New-ScheduledTaskTrigger -AtLogOn -User $AnalysisUser
  $pri = New-ScheduledTaskPrincipal -UserId $AnalysisUser -LogonType Interactive -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName "dfir-mcp-hub" -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null

  Get-NetFirewallRule -DisplayName "dfir-mcp-hub" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName "dfir-mcp-hub" -Direction Inbound -Protocol TCP -LocalPort $HubPort `
    -RemoteAddress LocalSubnet -Action Allow -Profile Any | Out-Null
  "servers: $($servers.Keys -join ', ')"
}

# ------------------------------------------------------------------ autologon (hub needs a logged-on desktop)
Step "autologon" {
  $pwFile = Join-Path $Root "autologon.dat"
  if (-not (Test-Path $pwFile)) { return "skipped (no password handed over)" }
  Add-Type -AssemblyName System.Security
  $pw = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(
          [IO.File]::ReadAllBytes($pwFile), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
  Remove-Item $pwFile -Force
  $al = Get-ChildItem 'C:\Tools\sysinternals' -Filter 'Autologon64.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $al) { $pw = $null; throw "Sysinternals Autologon not found — log in manually after reboot to start the hub" }
  & $al.FullName -accepteula $AnalysisUser $env:COMPUTERNAME $pw | Out-Null
  $pw = $null
  "enabled for $AnalysisUser (stored encrypted by Autologon)"
}

$summary.finished = (Get-Date -Format s)
Save-Summary
Log "done — summary: $Root\install_summary.json"
