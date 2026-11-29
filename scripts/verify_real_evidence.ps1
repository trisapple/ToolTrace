<#
.SYNOPSIS
  Collect real Windows evidence to check ToolTrace's journal, Sysmon, shadow copy and Cowork handling.

.DESCRIPTION
  Run this on the Windows 11 test VM as an administrator, after setup_test_folders.py. It writes
  known marker files and records when, then captures each kind of evidence ToolTrace reads, so
  check_real_evidence.py can grade every item PASS or FAIL against the recorded truth:

    sysmon   Sysmon log with the markers (installs Sysmon with sysmon_verify.xml if -SysmonExe is
             given and it is missing), plus the System log to check that a non-Sysmon log is refused
    regions  fsutil exports made under the current region, English (UK) and German, to see whether
             fsutil follows the region and whether ToolTrace reads each one to the same times
    kape     the raw $J and its MFTECmd CSV: with -KapePath and -EzToolsPath, or without KAPE by
             copy_ntfs_files.py (needs Python 3), which reads $J and $MFT from the volume
    shadow   a shadow copy taken before a Claude Code write, then the allow rule removed, to check
             that approval history comes from the earlier copy (you make one Code tab request)
    cowork   a file written from a Claude chat with a connected folder (you make one request)
    window   a checklist for the ToolTrace window on Windows 11 (needs -ToolTraceExe)

  Every change it makes to the VM is undone at the end: the region is restored, the allow rule is
  put back, and the shadow copy it created is deleted. Use -Skip to leave steps out.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File verify_real_evidence.ps1 -Out \\Mac\ToolTrace\cases\verify01 `
    -KapePath C:\Tools\KAPE\kape.exe -EzToolsPath C:\Tools\EZ -SysmonExe C:\Tools\Sysmon64.exe `
    -ToolTraceExe C:\Tools\tooltrace.exe

  Then, on any computer with this repository:  python scripts/check_real_evidence.py cases/verify01
#>
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [string]$User = $env:USERNAME,
  [string]$KapePath = "",
  [string]$EzToolsPath = "",
  [string]$SysmonExe = "",
  [string]$ToolTraceExe = "",
  [string[]]$Skip = @()
)

$ErrorActionPreference = "Stop"
# "powershell -File ... -Skip shadow,cowork" passes one string, so split it here.
$Skip = @($Skip | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an administrator PowerShell (fsutil and shadow copies need it)."
}
# Check every tool path before anything starts, so a wrong path never stops the run halfway.
$missing = @()
$tools = [ordered]@{ "-KapePath" = $KapePath; "-EzToolsPath" = $EzToolsPath; "-SysmonExe" = $SysmonExe; "-ToolTraceExe" = $ToolTraceExe }
foreach ($opt in $tools.Keys) {
  if ($tools[$opt] -and -not (Test-Path $tools[$opt])) { $missing += "  $opt $($tools[$opt])" }
}
if ($EzToolsPath -and (Test-Path $EzToolsPath) -and -not (Test-Path (Join-Path $EzToolsPath "MFTECmd.exe"))) {
  $missing += "  -EzToolsPath $EzToolsPath (no MFTECmd.exe in it)"
}
if ($missing) {
  Write-Host "These tools were not found, so nothing was done:" -ForegroundColor Red
  $missing | ForEach-Object { Write-Host $_ }
  Write-Host "Give the right path, or leave the option out to skip the checks that need it."
  exit 1
}
$profileDir = "C:\Users\$User"
if (-not (Test-Path $profileDir)) { throw "No profile folder $profileDir. Pass -User." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$extra = Join-Path $Out "extra"
New-Item -ItemType Directory -Force -Path $extra | Out-Null

function Utc-Now { [DateTime]::UtcNow.ToString("o") }
function Step($name) { Write-Host ""; Write-Host "== $name" -ForegroundColor Cyan }
function Wants($name) { return -not ($Skip -contains $name) }
# A working Python, as @(command, argument): the py launcher first, since "python" can be the Store's
# placeholder that only opens the Microsoft Store.
function Find-Python {
  foreach ($c in @(@("py", "-3"), @("python", ""))) {
    if (Get-Command $c[0] -ErrorAction SilentlyContinue) {
      $a = @($c[1..($c.Count - 1)] | Where-Object { $_ })
      # Error output becomes a terminating error under "Stop" in Windows PowerShell 5.1, so catch it.
      try { $v = & $c[0] @a --version 2>&1 } catch { continue }
      if ($LASTEXITCODE -eq 0 -and "$v" -match "Python 3") { return $c }
    }
  }
  return $null
}

$offset = [TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now)
$sign = if ($offset -lt [TimeSpan]::Zero) { "-" } else { "+" }
$os = Get-CimInstance Win32_OperatingSystem
$info = [ordered]@{
  started_utc = Utc-Now
  user = $User
  windows = "$($os.Caption) $($os.Version)"
  architecture = $(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE })
  time_zone = [ordered]@{
    id = [TimeZoneInfo]::Local.Id
    offset_now = "{0}{1:00}:{2:00}" -f $sign, [Math]::Abs($offset.Hours), [Math]::Abs($offset.Minutes)
    daylight_saving = [TimeZoneInfo]::Local.SupportsDaylightSavingTime
  }
  culture = (Get-Culture).Name
  steps = [ordered]@{}
}

# Restore everything the script changes, even if a step fails.
$restore = @()
try {
  # ---------------------------------------------------------------- sysmon
  if (Wants "sysmon") {
    Step "Sysmon"
    $sysmonLog = "Microsoft-Windows-Sysmon/Operational"
    # Sysmon is logging if starting a process adds a record.
    function Sysmon-Logging {
      $log = Get-WinEvent -ListLog $sysmonLog -ErrorAction SilentlyContinue
      if (-not $log) { return $false }
      $before = $log.RecordCount
      Start-Process cmd.exe -ArgumentList "/c exit" -Wait -WindowStyle Hidden
      Start-Sleep -Seconds 3
      return ((Get-WinEvent -ListLog $sysmonLog).RecordCount -gt $before)
    }
    $exe = $SysmonExe
    # The x64 driver cannot load on ARM64 Windows: use the ARM64 build from the same download.
    if ($exe -and $info.architecture -eq "ARM64" -and (Split-Path $exe -Leaf) -ieq "Sysmon64.exe") {
      $arm = Join-Path (Split-Path $exe) "Sysmon64a.exe"
      if (Test-Path $arm) {
        Write-Host "This is ARM64 Windows, so using $arm instead of Sysmon64.exe"
        $exe = $arm
      } else {
        Write-Warning "This is ARM64 Windows, but $arm was not found: Sysmon64.exe's driver will not load here"
      }
    }
    $have = [bool](Get-WinEvent -ListLog $sysmonLog -ErrorAction SilentlyContinue)
    $install = $exe -and -not $have
    if ($have -and $exe -and -not (Sysmon-Logging)) {
      # Installed but not logging, for example the x64 build on ARM64 from an earlier run: reinstall.
      # Uninstalling can leave the event log behind, so install whether or not it is still listed.
      Write-Host "Sysmon is installed but not logging, so reinstalling it"
      foreach ($old in "C:\Windows\Sysmon64.exe", "C:\Windows\Sysmon64a.exe", "C:\Windows\Sysmon.exe") {
        if (Test-Path $old) {
          Write-Host "  uninstalling $old"
          & $old -u force
        }
      }
      Start-Sleep -Seconds 3
      $install = $true
    }
    if ($install) {
      Write-Host "Installing Sysmon ($exe) with scripts\sysmon_verify.xml"
      & $exe -accepteula -i (Join-Path $PSScriptRoot "sysmon_verify.xml")
      Start-Sleep -Seconds 5
      $info.steps.sysmon_installed_by_script = $exe
    }
    if (-not (Get-WinEvent -ListLog $sysmonLog -ErrorAction SilentlyContinue)) {
      $info.steps.sysmon = "skipped: Sysmon is not installed (pass -SysmonExe to install it)"
      Write-Warning $info.steps.sysmon
    } elseif (Sysmon-Logging) {
      $info.steps.sysmon = "ready"
      Write-Host "Sysmon is logging"
    } else {
      $info.steps.sysmon = "not logging: Sysmon is installed but wrote no event for a new process. " +
        "Check Get-Service Sysmon*, SysmonDrv (on ARM64 Windows, install Sysmon64a.exe)"
      Write-Warning $info.steps.sysmon
      Get-Service Sysmon*, SysmonDrv -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize | Out-Host
    }
  }

  # ---------------------------------------------------------------- shadow copy test, part 1
  $shadow = $null
  if (Wants "shadow") {
    Step "Shadow copy and approval history"
    $settings = Join-Path $profileDir "Projects\demo\.claude\settings.local.json"
    # Edit rules cover Write too. Claude Code 2.1 in Claude Desktop asked even with Write(src/**) in place.
    $rule = "Edit(src/**)"
    if (-not (Test-Path $settings)) {
      $info.steps.shadow = "skipped: no $settings (run setup_test_folders.py first)"
      Write-Warning $info.steps.shadow
    } else {
      # Keep the settings as they were, to put back at the end, then make sure the rule is in them
      # before the shadow copy is taken, so the earlier copy holds it.
      $backup = Join-Path $extra "settings.local.json.backup"
      Copy-Item $settings $backup -Force
      $restore += { Copy-Item (Join-Path $extra "settings.local.json.backup") $settings -Force }
      $j = Get-Content $settings -Raw | ConvertFrom-Json
      if (-not $j.permissions) { $j | Add-Member -NotePropertyName permissions -NotePropertyValue ([pscustomobject]@{ allow = @() }) }
      if (-not ($j.permissions.PSObject.Properties.Name -contains "allow")) {
        $j.permissions | Add-Member -NotePropertyName allow -NotePropertyValue @()
      }
      if (-not (@($j.permissions.allow) -contains $rule)) {
        $j.permissions.allow = @(@($j.permissions.allow) + $rule)
        # Without a byte-order mark (Set-Content -Encoding UTF8 adds one in Windows PowerShell 5.1).
        [IO.File]::WriteAllText($settings, ($j | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
        Write-Host "Added the allow rule $rule to $settings (the file is put back at the end)"
      }
      $info.shadow_rule = $rule
      # A file left by an earlier run would pass the check below without a new write.
      $target = Join-Path $profileDir "Projects\demo\src\vss_check.txt"
      if (Test-Path $target) { Remove-Item $target -Force }
      $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create `
             -Arguments @{ Volume = "C:\"; Context = "ClientAccessible" }
      if ($r.ReturnValue -ne 0) { throw "Creating a shadow copy failed with code $($r.ReturnValue)" }
      $sc = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
      $link = "C:\vss_verify"
      if (Test-Path $link) { cmd /c rmdir "$link" | Out-Null }   # rmdir removes a link, never its target
      cmd /c mklink /d "$link" "$($sc.DeviceObject)\" | Out-Null
      $shadow = @{ id = $r.ShadowID; link = $link }
      $restore += { cmd /c rmdir "C:\vss_verify" | Out-Null; vssadmin delete shadows /Shadow=$($shadow.id) /Quiet | Out-Null }
      $info.shadow = [ordered]@{ taken_utc = $sc.InstallDate.ToUniversalTime().ToString("o"); folder = "snapshot" }
      Write-Host "Shadow copy taken at $($info.shadow.taken_utc) UTC, mounted at $link"

      Write-Host ""
      Write-Host "In Claude's Code tab, in the project Projects\demo, ask:" -ForegroundColor Yellow
      Write-Host "    Create the file src/vss_check.txt containing: shadow copy check" -ForegroundColor Yellow
      Write-Host "First set the Code tab's permission mode to Ask permissions (not Auto or Accept edits)," -ForegroundColor Yellow
      Write-Host "so the rule $rule is what lets the write through without asking you." -ForegroundColor Yellow
      Write-Host "Start a new Code tab session for this, so it reads the settings with the rule in them." -ForegroundColor Yellow
      $answer = Read-Host "Press Enter once the file is written (or type s to skip)"
      if ($answer -eq "s" -or -not (Test-Path $target)) {
        $info.steps.shadow = "skipped: the Code tab write was not made"
      } else {
        $info.shadow.write_seen_utc = Utc-Now
        $info.shadow.file = $target
        $asked = Read-Host "Did Claude ask you to approve the write? (y/n)"
        $info.shadow.asked_for_approval = ($asked -eq "y")
        # Remove the rule, so the current settings no longer explain the write.
        $j = Get-Content $settings -Raw | ConvertFrom-Json
        $j.permissions.allow = @($j.permissions.allow | Where-Object { $_ -ne $rule })
        # Without a byte-order mark (Set-Content -Encoding UTF8 adds one in Windows PowerShell 5.1).
        [IO.File]::WriteAllText($settings, ($j | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
        $info.shadow.rule_removed_utc = Utc-Now
        $info.steps.shadow = "done"
        Write-Host "Allow rule removed from the current settings (it is put back at the end)"
      }
    }
  }

  # ---------------------------------------------------------------- cowork
  if (Wants "cowork") {
    Step "Claude chat with a connected folder (Cowork records)"
    $target = Join-Path $profileDir "Documents\tt\cowork_check.txt"
    Write-Host "In Claude Desktop, in a chat with the folder Documents\tt connected, ask:" -ForegroundColor Yellow
    Write-Host "    Create the file cowork_check.txt in the connected folder containing: cowork check" -ForegroundColor Yellow
    Write-Host "Approve it if Claude asks."
    $answer = Read-Host "Press Enter once the file is written (or type s to skip)"
    if ($answer -eq "s" -or -not (Test-Path $target)) {
      $info.steps.cowork = "skipped: the chat write was not made"
    } else {
      $info.cowork = [ordered]@{ file = $target; write_seen_utc = Utc-Now }
      $info.steps.cowork = "done"
    }
  }

  # ---------------------------------------------------------------- markers
  Step "Marker files"
  $markerDir = Join-Path $profileDir "Documents\tt"
  New-Item -ItemType Directory -Force -Path $markerDir | Out-Null
  $markers = @()
  foreach ($n in 1..3) {
    $p = Join-Path $markerDir "verify_marker_$n.txt"
    # A new file each run: Sysmon logs creating a file, not overwriting one left by an earlier run.
    Remove-Item $p -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 200
    Set-Content -Path $p -Value "ToolTrace verification marker $n" -Encoding ASCII
    $markers += [ordered]@{ path = $p; written_utc = Utc-Now; by = "powershell.exe" }
    Write-Host "  wrote $p"
    Start-Sleep -Seconds 2
  }
  $info.markers = $markers
  Start-Sleep -Seconds 2   # let the journal and Sysmon write their records

  # ---------------------------------------------------------------- fsutil under several regions
  if (Wants "regions") {
    Step "fsutil exports under several regions"
    $orig = (Get-Culture).Name
    $restore += { Set-Culture $orig }
    $exports = @()
    foreach ($c in @("", "en-GB", "de-DE")) {
      $label = if ($c) { $c } else { "current ($orig)" }
      if ($c) { Set-Culture $c }
      $f = Join-Path $extra ("fsutil_" + $(if ($c) { $c } else { "current" }) + ".csv")
      Write-Host "  exporting under $label"
      # A new process, so it picks up the region just set.
      Start-Process -FilePath cmd.exe -ArgumentList "/c fsutil usn readjournal C: csv > `"$f`"" -Wait -NoNewWindow
      $exports += [ordered]@{ culture = $label; file = (Split-Path $f -Leaf) }
    }
    Set-Culture $orig
    $info.fsutil_exports = $exports
    $info.steps.regions = "done"
  }

  # ---------------------------------------------------------------- System log, for the wrong-log check
  if (Wants "sysmon") {
    wevtutil epl System (Join-Path $extra "System.evtx")
  }

  # ---------------------------------------------------------------- collection (and KAPE)
  Step "Collecting the case"
  $collect = Join-Path $PSScriptRoot "collect_artifacts.ps1"
  $caseDir = Join-Path $Out "case"
  if ((Wants "kape") -and $KapePath -and $EzToolsPath) {
    & $collect -OutDir $caseDir -User $User -KapePath $KapePath -EzToolsPath $EzToolsPath
    $info.steps.kape = "done"
  } elseif ((Wants "kape") -and ($py = Find-Python)) {
    & $collect -OutDir $caseDir -User $User
    # Without KAPE, copy $J and $MFT by reading their clusters from the volume, into KAPE's layout.
    Step "Raw change journal and MFT (copy_ntfs_files.py, without KAPE)"
    $rawDir = Join-Path $caseDir "kape\C"
    & $py[0] @($py[1..($py.Count - 1)] | Where-Object { $_ }) (Join-Path $PSScriptRoot "copy_ntfs_files.py") $rawDir
    $rawJ = Join-Path $rawDir "`$Extend\`$J"
    $rawM = Join-Path $rawDir "`$MFT"
    $how = Join-Path $rawDir "copy_ntfs_files.json"
    if (Test-Path $how) { $info.raw_copy = Get-Content $how -Raw | ConvertFrom-Json }
    if ((Test-Path $rawJ) -and $EzToolsPath) {
      $mftArgs = @("-f", $rawJ)
      if (Test-Path $rawM) { $mftArgs += @("-m", $rawM) }
      & (Join-Path $EzToolsPath "MFTECmd.exe") @mftArgs --csv (Join-Path $caseDir "host") --csvf mftecmd_J.csv
    }
    $info.steps.kape = if (Test-Path $rawJ) { "done: copied with copy_ntfs_files.py (no KAPE)" } else { "failed: copy_ntfs_files.py copied no `$J" }
    if (-not $EzToolsPath) { $info.steps.kape += "; pass -EzToolsPath for the MFTECmd check" }
  } else {
    & $collect -OutDir $caseDir -User $User
    $info.steps.kape = "skipped: pass -KapePath and -EzToolsPath, or install Python, for the raw `$J and MFTECmd checks"
  }
  # The current-region export also goes where ToolTrace looks for it; make one if the region step was skipped.
  $cur = Join-Path $extra "fsutil_current.csv"
  if (-not (Test-Path $cur)) {
    Write-Host "Exporting the change journal"
    Start-Process -FilePath cmd.exe -ArgumentList "/c fsutil usn readjournal C: csv > `"$cur`"" -Wait -NoNewWindow
  }
  if (Test-Path $cur) { Copy-Item $cur (Join-Path $caseDir "host\fsutil_usn.csv") -Force }

  if ($shadow -and $info.steps.shadow -eq "done") {
    Step "Collecting the shadow copy"
    & $collect -OutDir (Join-Path $Out "snapshot") -User $User -SourceRoot "$($shadow.link)\" -AppsOnly
  }

  # ---------------------------------------------------------------- window checklist
  if ((Wants "window") -and $ToolTraceExe) {
    Step "ToolTrace window on Windows 11"
    $screens = Join-Path $Out "screens"
    New-Item -ItemType Directory -Force -Path $screens | Out-Null
    Start-Process $ToolTraceExe
    Write-Host "Save a screenshot for each check into $screens (Win+Shift+S, then paste and save)."
    $checks = [ordered]@{
      time_zone_list = "Show advanced options, open Journal time zone: local first, then UTC, places such as Europe/London, then offsets"
      copies_list = "Choose an earlier copy folder and a time, select Add another copy: it is listed with a Remove button"
      journal_types = "Set Drive or collection folder to $caseDir (not C:\), choose $caseDir\host\mftecmd_J.csv (or fsutil_usn.csv) as the change journal and Analyze: calls are linked"
      looks_right = "Text, lists and buttons are readable and nothing is cut off, in light and dark mode"
    }
    $answers = [ordered]@{}
    foreach ($k in $checks.Keys) {
      Write-Host ""
      Write-Host $checks[$k] -ForegroundColor Yellow
      $answers[$k] = Read-Host "OK? (y/n, or type a note)"
    }
    $info.window = $answers
    $info.steps.window = "done"
  } elseif (Wants "window") {
    $info.steps.window = "skipped: pass -ToolTraceExe to open the window"
  }
}
finally {
  Step "Restoring the VM"
  [array]::Reverse($restore)
  foreach ($undo in $restore) { try { & $undo } catch { Write-Warning "Restore step failed: $_" } }
  $info.finished_utc = Utc-Now
  $info | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Out "verify.json") -Encoding UTF8
  Write-Host ""
  Write-Host "Done. Recorded in $(Join-Path $Out 'verify.json')." -ForegroundColor Green
  Write-Host "Grade it on any computer with this repository:  python scripts/check_real_evidence.py `"$Out`""
}
