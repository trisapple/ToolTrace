<#
.SYNOPSIS
  Collect ToolTrace application artifacts from a live Windows test VM.

.DESCRIPTION
  Copies the Claude Desktop, ChatGPT desktop (Codex host) folders
  that ToolTrace parses into a KAPE-style layout (OutDir\C\Users\<name>\...),
  preserving timestamps, exports the Sysmon log if present, and writes a
  SHA-256 manifest. Intended for the feasibility study and scripted test runs
  on VMs you control, not for live response on real evidence.

  The NTFS change journal and Prefetch need raw volume access. Collect them
  with KAPE (targets FileSystem,Prefetch) and parse with MFTECmd and PECmd,
  or pass -KapePath and -EzToolsPath to have this script do it.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File collect_artifacts.ps1 -OutDir E:\case01
#>
param(
  [Parameter(Mandatory = $true)][string]$OutDir,
  [string]$User = "*",
  [string]$KapePath = "",
  [string]$EzToolsPath = "",
  # Where to collect from: C:\ for the running system, or a mounted shadow copy such as C:\vss1\.
  [string]$SourceRoot = "C:\",
  # Copy the application folders only (no file times, Sysmon, KAPE or manifest), e.g. for a shadow copy.
  [switch]$AppsOnly
)
if (-not $SourceRoot.EndsWith("\")) { $SourceRoot += "\" }
$usersRoot = Join-Path $SourceRoot "Users"

$ErrorActionPreference = "Continue"
$root = Join-Path $OutDir "C"
New-Item -ItemType Directory -Force -Path $root | Out-Null

$skipDirs = @("Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
              "Crashpad", "models", "hub", "bin", "node_modules", "blob_storage", "vm_bundles")

function Copy-Tree($src, $rel) {
  if (-not (Test-Path $src)) { return }
  $dst = Join-Path $root $rel
  Write-Host "  copying $src"
  robocopy $src $dst /E /COPY:DAT /DCOPY:DAT /R:0 /W:0 /NFL /NDL /NJH /NJS /XD $skipDirs | Out-Null
}

Get-ChildItem $usersRoot -Directory -Filter $User | Where-Object {
  $_.Name -notin @("Public", "Default", "Default User", "All Users")
} | ForEach-Object {
  $u = $_.FullName
  $n = $_.Name
  Write-Host "Profile $n"
  Copy-Tree "$u\.codex"                     "Users\$n\.codex"
  Copy-Tree "$u\.claude"                    "Users\$n\.claude"
  if (Test-Path "$u\.claude.json") {
    New-Item -ItemType Directory -Force -Path (Join-Path $root "Users\$n") | Out-Null
    Copy-Item "$u\.claude.json" (Join-Path $root "Users\$n\.claude.json")
  }
  # Claude Code project settings live in each project folder (<project>\.claude\settings*.json).
  Get-ChildItem $u -Recurse -Force -Directory -Filter ".claude" -Depth 4 -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -ne "$u\.claude" } | ForEach-Object {
      Copy-Tree $_.FullName ($_.FullName.Substring($SourceRoot.Length))
    }
  Copy-Tree "$u\AppData\Roaming\Claude"     "Users\$n\AppData\Roaming\Claude"
  # Claude Desktop 6 and later moves its data here (one folder per publisher id, such as claude_pzs8sxrjxfjjc).
  Copy-Tree "$u\AppData\Local\Claude-Data"  "Users\$n\AppData\Local\Claude-Data"
  Get-ChildItem "$u\AppData\Local\Packages" -Directory -Filter "Claude*" -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Tree "$($_.FullName)\LocalCache\Roaming\Claude" "Users\$n\AppData\Local\Packages\$($_.Name)\LocalCache\Roaming\Claude"
  }
  Get-ChildItem "$u\AppData\Local\Packages" -Directory -Filter "OpenAI*" -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Tree "$($_.FullName)\LocalCache" "Users\$n\AppData\Local\Packages\$($_.Name)\LocalCache"
  }
  # Also record anything else that looks relevant, for the feasibility study.
  Get-ChildItem "$u\AppData\Roaming", "$u\AppData\Local" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "codex|openai|chatgpt|claude" } |
    ForEach-Object { Write-Host "  note: candidate folder $($_.FullName)" }
}

if ($AppsOnly) {
  Write-Host "Application folders copied from $SourceRoot (apps only)"
  return
}

$host_dir = Join-Path $OutDir "host"
New-Item -ItemType Directory -Force -Path $host_dir | Out-Null
# Current times of the user's own files (names and times only, no contents). ToolTrace compares them with the
# change journal to confirm a backdated file (a modification time earlier than its last content change).
Write-Host "Listing the times of files in Desktop, Documents, Downloads and Projects"
$times = Get-ChildItem $usersRoot -Directory -Filter $User | Where-Object {
  $_.Name -notin @("Public", "Default", "Default User", "All Users")
} | ForEach-Object {
  foreach ($d in "Desktop", "Documents", "Downloads", "Projects", "OneDrive") {
    $dir = Join-Path $_.FullName $d
    if (Test-Path $dir) {
      Get-ChildItem $dir -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '\\(node_modules|\.git)\\' } | Select-Object -First 200000
    }
  }
} | Select-Object @{n = "Path"; e = { $_.FullName }}, Length,
    @{n = "CreationTimeUtc"; e = { $_.CreationTimeUtc.ToString("o") }},
    @{n = "LastWriteTimeUtc"; e = { $_.LastWriteTimeUtc.ToString("o") }}
$times | Export-Csv (Join-Path $host_dir "file_times.csv") -NoTypeInformation -Encoding UTF8

$sysmon = "Microsoft-Windows-Sysmon/Operational"
if (Get-WinEvent -ListLog $sysmon -ErrorAction SilentlyContinue) {
  Write-Host "Exporting Sysmon log"
  wevtutil epl $sysmon (Join-Path $host_dir "sysmon.evtx")
} else {
  Write-Host "Sysmon not installed, skipping (ToolTrace will infer writers from time and path)"
}

if ($KapePath -and (Test-Path $KapePath)) {
  $kdest = Join-Path $OutDir "kape"
  Write-Host "Running KAPE (FileSystem, Prefetch)"
  & $KapePath --tsource C: --tdest $kdest --target FileSystem,Prefetch --vss false
  if ($EzToolsPath -and (Test-Path $EzToolsPath)) {
    $j = Get-ChildItem $kdest -Recurse -Force -Filter '$J' | Select-Object -First 1
    $m = Get-ChildItem $kdest -Recurse -Force -Filter '$MFT' | Select-Object -First 1
    if ($j -and $m) {
      & (Join-Path $EzToolsPath "MFTECmd.exe") -f $j.FullName -m $m.FullName --csv $host_dir --csvf mftecmd_J.csv
    }
    $pf = Get-ChildItem $kdest -Recurse -Directory -Filter "Prefetch" | Select-Object -First 1
    if ($pf) { & (Join-Path $EzToolsPath "PECmd.exe") -d $pf.FullName --csv $host_dir --csvf pecmd.csv }
  }
}

Write-Host "Writing SHA-256 manifest"
# Hash everything first, then write: piping straight into Export-Csv would hash the manifest being written.
$manifest = Join-Path $OutDir "manifest.csv"
$hashes = Get-ChildItem $OutDir -Recurse -File -Force | Where-Object { $_.FullName -ne $manifest } |
  Get-FileHash -Algorithm SHA256 | Select-Object Hash, Path
$hashes | Export-Csv $manifest -NoTypeInformation

Write-Host "`nDone. Next:"
Write-Host "  tooltrace locate `"$OutDir`""
Write-Host "  tooltrace analyze `"$OutDir`" --mftecmd-j `"$host_dir\mftecmd_J.csv`" --sysmon `"$host_dir\sysmon.evtx`" -o report"
