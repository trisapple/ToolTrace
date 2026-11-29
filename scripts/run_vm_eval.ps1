<#
.SYNOPSIS
  Score one scripted test run on a Windows 11 test VM, with the journal alone and with Sysmon.

.DESCRIPTION
  Run this on the test VM straight after gt_logger.py has written the ground truth
  and collect_artifacts.ps1 has collected the case, as an administrator (fsutil
  needs it). It:

    1. exports the change journal with the built-in fsutil (if the case has none yet),
    2. runs "tooltrace evaluate" with the journal alone, with ablation,
    3. runs it again with Sysmon, when the case has a Sysmon log,
    4. scores an Autopsy or Plaso timeline as the baseline, when one is given,
    5. compares the record files ToolTrace reads with a LangurTrace export, when one is given,
    6. records the application versions found,

  and writes everything into one results folder, ready for docs\results.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File run_vm_eval.ps1 -Case E:\case01 -Truth E:\case01\ground_truth.csv `
    -Out E:\results\run01 -Timeline E:\case01\autopsy_timeline.csv -LangurTrace E:\case01\langurtrace.csv
#>
param(
  [Parameter(Mandatory = $true)][string]$Case,
  [Parameter(Mandatory = $true)][string]$Truth,
  [Parameter(Mandatory = $true)][string]$Out,
  [string]$ToolTrace = "",                # default: tooltrace if installed, else this repository's copy
  [string]$Timeline = "",                 # Autopsy, Plaso or Timesketch CSV, times in UTC
  [string]$LangurTrace = "",              # any LangurTrace export that lists the files it read
  [string]$Tz = "local",
  [double]$Tolerance = 60
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$hostDir = Join-Path $Case "host"
New-Item -ItemType Directory -Force -Path $hostDir | Out-Null
if (-not $ToolTrace) {
  if (Get-Command tooltrace -ErrorAction SilentlyContinue) {
    $ToolTrace = "tooltrace"
  } else {
    # Not installed: run the copy next to this script (e.g. \\Mac\ToolTrace\src), which needs no packages.
    $src = Join-Path (Split-Path $PSScriptRoot -Parent) "src"
    if (-not (Test-Path (Join-Path $src "tooltrace"))) { throw "tooltrace not installed and no $src; pass -ToolTrace" }
    $env:PYTHONPATH = $src
    $py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "py" }
    $ToolTrace = "$py -m tooltrace"
    Write-Host "Using ToolTrace from $src"
  }
}
$tt = $ToolTrace -split " "

function Invoke-ToolTrace([string]$Name, [string[]]$Arguments) {
  $log = Join-Path $Out "$Name.txt"
  Write-Host "== $Name"
  $exe = $tt[0]
  $pre = @()
  if ($tt.Count -gt 1) { $pre = $tt[1..($tt.Count - 1)] }
  & $exe @pre @Arguments 2>&1 | Tee-Object -FilePath $log
  if ($LASTEXITCODE -ne 0) { Write-Warning "$Name exited with $LASTEXITCODE (see $log)" }
}

# 1. Change journal, exported with Windows' own fsutil (local time, hence -Tz).
$fsutil = Join-Path $hostDir "fsutil_usn.csv"
$mft = Join-Path $hostDir "mftecmd_J.csv"
# An export left by an earlier failed run (e.g. not run as administrator) has no Usn header: redo it.
if ((Test-Path $fsutil) -and -not (Select-String -Path $fsutil -Pattern '^Usn,' -Quiet)) {
  Write-Host "Removing an incomplete journal export from an earlier run"
  Remove-Item $fsutil -Force
}
if (-not (Test-Path $fsutil) -and -not (Test-Path $mft)) {
  Write-Host "Exporting the change journal of C: with fsutil"
  $partial = "$fsutil.partial"
  cmd /c "fsutil usn readjournal C: csv > `"$partial`""
  if ($LASTEXITCODE -ne 0) {
    Remove-Item $partial -Force -ErrorAction SilentlyContinue
    throw "fsutil failed. Run this script as an administrator."
  }
  Move-Item $partial $fsutil -Force
}
$journal = @("--fsutil-usn", $fsutil, "--tz", $Tz)
if (Test-Path $mft) { $journal = @("--mftecmd-j", $mft) }   # full paths when collect_artifacts ran MFTECmd

$common = @("evaluate", $Case, "--truth", $Truth, "--tolerance", "$Tolerance")
# 4. The timeline baseline is scored inside each evaluate run.
if ($Timeline) { $common += @("--timeline", $Timeline) }

# 2. Journal only.
Invoke-ToolTrace "journal" ($common + $journal + @("--ablation", "--json", (Join-Path $Out "journal.json")))

# 3. Journal and Sysmon.
$sysmon = Join-Path $hostDir "sysmon.evtx"
if (Test-Path $sysmon) {
  Invoke-ToolTrace "journal+sysmon" ($common + $journal + @("--sysmon", $sysmon, "--ablation",
                                     "--json", (Join-Path $Out "journal+sysmon.json")))
} else {
  Write-Host "No Sysmon log in $hostDir, skipping the Sysmon condition"
}

# 5. Record files found, against LangurTrace.
if ($LangurTrace) {
  Invoke-ToolTrace "artifacts-vs-langurtrace" @("compare-artifacts", $Case, "--other", $LangurTrace,
                                                 "--name", "LangurTrace", "--json", (Join-Path $Out "artifacts.json"))
}

# 6. Versions, and the full report for the record.
Invoke-ToolTrace "locate" @("locate", $Case)
Invoke-ToolTrace "analyze" (@("analyze", $Case, "-o", (Join-Path $Out "report")) + $journal)
Copy-Item $Truth (Join-Path $Out "ground_truth.csv")

Write-Host "`nDone. Results are in $Out"
Write-Host "Before publishing the case itself, clean it with: python scripts\sanitise_case.py $Case <out> --user <name>"
