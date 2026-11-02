<#
.SYNOPSIS
  Host-only install of the DFIR orchestrator for a machine that ALREADY has FLARE-VM MCP and REA set up.
  Nothing is installed in the VM and existing MCP registrations are left as they are.

  1. copies the plugin to %USERPROFILE%\.dfir-orchestrator\plugin and installs its Python packages
  2. generates the agents' tool lists for your existing MCP names (default flarevm-mcp, rea)
  3. Claude Desktop: adds the 'dfir-orchestrator' MCP to the config that already holds flarevm-mcp (backup kept)
  4. Claude Code (if the claude CLI exists): registers dfir-orchestrator, copies agents + skills to ~/.claude,
     and imports flarevm-mcp / rea from the Claude Desktop config when Claude Code does not have them yet

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_orchestrator.ps1
  powershell -ExecutionPolicy Bypass -File .\install_orchestrator.ps1 -FlareVmName flarevm -ReaName rea-mcp
#>
param(
  [string]$FlareVmName = "flarevm-mcp",   # name of your FLARE-VM MCP entry
  [string]$ReaName = "rea",               # name of your REA MCP entry
  [string]$ForensicsName = "",            # win-forensics MCP entry, if you have one (empty = none)
  [string]$X64dbgName = "",               # standalone x64dbg MCP entry, if you have one (FLARE-VM MCP's x64dbg tools are always used)
  [switch]$SkipClaudeCode
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $MyInvocation.MyCommand.Path
function Ok($t) { Write-Host "   OK  $t" -ForegroundColor Green }
function Warn($t) { Write-Host "   !!  $t" -ForegroundColor Yellow }
function Info($t) { Write-Host "       $t" }

# ---------------------------------------------------------------- python + plugin copy
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd -or $pyCmd.Source -like "*WindowsApps*") { throw "Python 3.10+ is required (python.org installer, 'Add to PATH'). The Microsoft Store stub is not enough." }
$py = $pyCmd.Source
$ver = & $py -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ([version]$ver -lt [version]"3.10") { throw "Python $ver found — 3.10+ required" }
Ok "python $ver ($py)"

$home2 = Join-Path $env:USERPROFILE ".dfir-orchestrator"
$dest = Join-Path $home2 "plugin"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
robocopy $Repo $dest /MIR /XD .git __pycache__ .dfir vm vm-mcp host /XF *.db /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "copy to $dest failed (robocopy $LASTEXITCODE)" }
& $py -m pip install --quiet --disable-pip-version-check -r (Join-Path $dest "server\requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
Ok "plugin → $dest"

# the skills call their scripts through ${CLAUDE_PLUGIN_ROOT}, which only exists for real plugins
$rootFwd = $dest -replace '\\', '/'
Get-ChildItem (Join-Path $dest "skills") -Recurse -Filter SKILL.md | ForEach-Object {
  $t = [IO.File]::ReadAllText($_.FullName)
  if ($t.Contains('${CLAUDE_PLUGIN_ROOT}')) {
    [IO.File]::WriteAllText($_.FullName, $t.Replace('${CLAUDE_PLUGIN_ROOT}', $rootFwd), (New-Object Text.UTF8Encoding($false)))
  }
}

$gen = @((Join-Path $dest "scripts\gen_agents.py"), "--manual", "--flarevm", $FlareVmName, "--rea", $ReaName)
if ($ForensicsName) { $gen += @("--forensics", $ForensicsName) } else { $gen += "--no-forensics" }
if ($X64dbgName) { $gen += @("--x64dbg", $X64dbgName) }
& $py @gen | Out-Null
if ($LASTEXITCODE -ne 0) { throw "gen_agents.py failed" }
Ok "agents → tools of '$FlareVmName', '$ReaName'$(if ($ForensicsName) { ", '$ForensicsName'" })"

$db = Join-Path $home2 "orchestrator.db"
$server = Join-Path $dest "server\orchestrator_mcp.py"
& $py -c "import mcp, reportlab, PIL; print('ok')" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "python packages (mcp, reportlab, pillow) did not install — see the error above" }

# ---------------------------------------------------------------- Claude Desktop
# classic installer: %APPDATA%\Claude ; Store/MSIX install: %LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude
$cands = @((Join-Path $env:APPDATA "Claude\claude_desktop_config.json")) +
  @(Get-ChildItem (Join-Path $env:LOCALAPPDATA "Packages") -Directory -Filter "Claude_*" -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName "LocalCache\Roaming\Claude\claude_desktop_config.json" })
$cfgPath = $cands | Where-Object { (Test-Path $_) -and ((Get-Content $_ -Raw) -match [regex]::Escape("`"$FlareVmName`"")) } | Select-Object -First 1
if (-not $cfgPath) { $cfgPath = $cands | Where-Object { Test-Path $_ } | Select-Object -First 1 }
$desktopCfg = $null
if ($cfgPath) {
  Copy-Item $cfgPath "$cfgPath.bak_$(Get-Date -Format yyyyMMddHHmmss)"
  $desktopCfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
  if (-not $desktopCfg.PSObject.Properties['mcpServers']) { $desktopCfg | Add-Member mcpServers ([pscustomobject]@{}) }
  foreach ($n in @($FlareVmName, $ReaName)) { if (-not $desktopCfg.mcpServers.PSObject.Properties[$n]) { Warn "Claude Desktop has no MCP named '$n' — check -FlareVmName / -ReaName" } }
  if ($desktopCfg.mcpServers.PSObject.Properties['dfir-orchestrator']) { $desktopCfg.mcpServers.PSObject.Properties.Remove('dfir-orchestrator') }
  $desktopCfg.mcpServers | Add-Member 'dfir-orchestrator' ([pscustomobject]@{ command = $py; args = @($server); env = [pscustomobject]@{ DFIR_ORCH_DB = $db } })
  [IO.File]::WriteAllText($cfgPath, ($desktopCfg | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding($false)))
  Ok "Claude Desktop: dfir-orchestrator added ($cfgPath, backup next to it) — quit Claude Desktop from the tray and start it again"
} else { Warn "Claude Desktop config not found — Claude Desktop part skipped" }

# ---------------------------------------------------------------- Claude Code
if (-not $SkipClaudeCode -and (Get-Command claude -ErrorAction SilentlyContinue)) {
  $cc = Join-Path $env:USERPROFILE ".claude"
  New-Item -ItemType Directory -Force -Path (Join-Path $cc "agents"), (Join-Path $cc "skills") | Out-Null
  Copy-Item (Join-Path $dest "agents\*.md") (Join-Path $cc "agents") -Force
  Get-ChildItem (Join-Path $dest "skills") -Directory | ForEach-Object {
    robocopy $_.FullName (Join-Path $cc "skills\$($_.Name)") /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
  }
  & claude mcp remove --scope user dfir-orchestrator 2>$null | Out-Null
  & claude mcp add --scope user -e "DFIR_ORCH_DB=$db" dfir-orchestrator -- $py $server | Out-Null
  $have = (& claude mcp list 2>$null) -join "`n"
  # PowerShell before 7.3 drops embedded quotes when calling native programs
  $esc = $PSVersionTable.PSVersion -lt [version]"7.3"
  foreach ($n in @($FlareVmName, $ReaName)) {
    if ($have -match "(?m)^$([regex]::Escape($n)):") { Info "Claude Code already has '$n'"; continue }
    if ($desktopCfg -and $desktopCfg.mcpServers.PSObject.Properties[$n]) {
      $json = $desktopCfg.mcpServers.$n | ConvertTo-Json -Depth 20 -Compress
      if ($esc) { $json = $json -replace '"', '\"' }
      & claude mcp add-json --scope user $n $json | Out-Null
      if ($LASTEXITCODE -eq 0) { Info "imported '$n' from Claude Desktop" } else { Warn "could not import '$n' — add it with 'claude mcp add'" }
    } else { Warn "Claude Code has no '$n' and Claude Desktop has none to import" }
  }
  Ok "Claude Code: dfir-orchestrator registered, 7 agents + skills → $cc"
} elseif (-not $SkipClaudeCode) { Info "claude CLI not found — Claude Code part skipped" }

Write-Host ""
Write-Host "Done. Restart Claude Desktop (and Claude Code), then ask for an analysis, e.g.:" -ForegroundColor Cyan
Write-Host "  /dfir-orchestration  C:\samples\x.exe 를 정적+동적으로 분석하고 보고서까지 만들어줘"
Write-Host "Case database: $db"
