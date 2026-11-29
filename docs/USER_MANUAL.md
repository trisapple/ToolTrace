# ToolTrace User Manual

ToolTrace recovers what desktop AI agents did on a Windows computer. It reads the records that Claude and the ChatGPT desktop app keep about their tool calls, joins each call to the file-system changes it caused, works out whether a person approved the call, and checks the application records against independent host evidence for signs of deletion or editing. It works on an ordinary seized disk or triage collection and needs nothing installed beforehand.

## Contents

1. [What ToolTrace does](#1-what-tooltrace-does)
2. [Quick start](#2-quick-start)
3. [Installation](#3-installation)
4. [Key ideas](#4-key-ideas)
5. [Preparing evidence](#5-preparing-evidence)
6. [Using the window](#6-using-the-window)
7. [Command reference](#7-command-reference)
8. [Outputs](#8-outputs)
9. [Reading the results](#9-reading-the-results)
10. [Worked example](#10-worked-example)
11. [Testing and validation](#11-testing-and-validation)
12. [Troubleshooting](#12-troubleshooting)
13. [Limitations and forensic notes](#13-limitations-and-forensic-notes)
14. [Glossary](#14-glossary)

## 1. What ToolTrace does

AI agents now act directly on the desktop. Claude Cowork, part of ordinary Claude chats since September 2026, reads and writes files in folders the user connects and can run scheduled tasks, Claude Code edits files and runs commands, and the ChatGPT desktop app shares its agent with Codex. All of them can be extended with local tool servers through the Model Context Protocol (MCP). These agents run under the user's own account, so Windows records their actions exactly like the user's own. ToolTrace lets an examiner test a claim such as "the AI did it, not me".

It covers two applications.

| Application | Parts covered |
|---|---|
| **Claude** | Claude Desktop with its MCP servers and extensions, Cowork (local and cloud sessions), the Code tab, and the Claude Code command-line tool |
| **ChatGPT desktop** | the desktop app and the Codex agent it shares, with its MCP servers |

ToolTrace works in three stages.

1. **Collection.** Parses each application's transcripts, logs, session metadata, permission settings and MCP configuration, and reads host evidence from the NTFS change journal and, optionally, Prefetch and Sysmon.
2. **Correlation.** Links every recorded tool call to the host events it most likely caused, with a confidence score and the signals behind it, and reconstructs the approval policy in force at the moment of each call.
3. **Consistency.** Checks the application records against the host evidence to detect deleted, truncated or edited records and agent activity that no record explains.

Every file ToolTrace reads is opened read-only and hashed with SHA-256, and every result points back to its source file and line.

## 2. Quick start

**On Windows, without Python**

1. Download `tooltrace.exe` from the [Releases page](https://github.com/trisapple/ToolTrace/releases).
2. Quit Claude and ChatGPT so their files are not locked.
3. Double-click `tooltrace.exe`, keep `C:\` as the drive, select **Export journal now** (accept the administrator prompt), and select **Analyze**. Select **Save report** to keep the results.

**With Python 3.11 or newer (Windows, macOS or Linux)**

ToolTrace can run on a Mac or Linux computer, but the evidence it analyses must always come from a Windows computer. See section 3.5.

```bash
pip install "tooltrace[sysmon] @ git+https://github.com/trisapple/ToolTrace.git"
tooltrace demo -o demo          # builds a synthetic case and analyses it
```

Open `demo/output/report.html` in a browser.

## 3. Installation

### 3.1 Windows executable

The release has one file, `tooltrace.exe`, built from the latest code on `main`. Double-click it to open the ToolTrace window, or run it from a command prompt with arguments for the command-line tool.

The executable is not code-signed, so Windows SmartScreen may warn on first start. Choose **More info**, then **Run anyway**.

### 3.2 From source

Requires Python 3.11 or newer. pip installs the two required packages itself: `sv-ttk`, the window's Windows 11 style theme, and, on Windows only, `tzdata`, the time-zone rules that Windows lacks.

```bash
git clone https://github.com/trisapple/ToolTrace.git
cd ToolTrace
pip install -e ".[sysmon]"      # add ,dev for the test suite, as in ".[sysmon,dev]"
tooltrace -h
```

The `sysmon` extra installs `python-evtx`, which is only needed to read Sysmon `.evtx` files. The window uses Tkinter, which is included with the standard Python installers for Windows and macOS. On Linux install it with your package manager (for example `sudo apt install python3-tk`).

### 3.3 Optional external tools

| Tool | Why |
|---|---|
| Eric Zimmerman's **MFTECmd** | exports `$J` with full paths resolved from `$MFT` (recommended for images) |
| Eric Zimmerman's **PECmd** | decodes Prefetch, adding launcher run times as context |
| **KAPE** | collects the artifacts from a live system or image in one step |
| **Sysmon** | if it was already running on the machine, its log shows which process made each file change |

### 3.4 Building the executable yourself

On Windows, from the root of a clone of the repository (section 3.2):

```bash
pip install ".[dev]" pyinstaller
pyinstaller tooltrace.spec
dist\tooltrace.exe demo -o demo_out    # check the build
```

The executable is written to `dist\tooltrace.exe`. Every push to `main` runs the same steps in GitHub Actions on Windows, runs the tests, the demo and a short benchmark, and replaces the executable on the release.

PyInstaller builds a program only for the system it runs on, so `tooltrace.exe` is Windows-only. On macOS and Linux, install from source (section 3.2).

### 3.5 Running on macOS or Linux

ToolTrace is written in Python, so it also runs on a Mac or Linux computer. That computer is only the examiner's workstation. ToolTrace reads **Windows evidence only**. It looks for `Users\<name>\AppData\...` and the Windows locations of each application, and it never analyses the Mac or Linux computer it runs on.

| Works on macOS and Linux | Windows only |
|---|---|
| the command-line tool and the window, installed from source with Python 3.11 or newer | `tooltrace.exe` |
| analysing a mounted Windows image or a copied collection folder | analysing the running computer (`C:\`) |
| change-journal exports made on Windows (fsutil CSV, MFTECmd CSV or the raw `$J` stream) | **Export journal now**, which runs Windows' `fsutil` |
| Sysmon `.evtx` logs and earlier copies of the drive, once copied off the Windows computer | listing and mounting Volume Shadow Copies (`vssadmin`) |
| the HTML report, timeline and case file | the Windows 11 window theme and live switching between light and dark mode |

To analyse evidence on a Mac or Linux computer, follow these steps.

1. **Collect on Windows.** Run KAPE or `scripts/collect_artifacts.ps1` on the Windows computer (section 5.5), or image its disk. Export the change journal there too (sections 5.1 and 5.2).
2. **Copy or mount it.** Copy the collection folder across, or mount the image read-only so that its folder contains `Users/`, `Windows/` and so on. Linux can mount NTFS images read-only with standard tools. macOS needs third-party tools to open `.E01` images, so a collection made on Windows is usually simpler.
3. **Point ToolTrace at the folder.** In the window, choose it under **Drive or collection folder**. The field starts empty because there is no `C:\`. On the command line, give the folder as `ROOT`, for example `tooltrace analyze /Volumes/USB/case01 --fsutil-usn /Volumes/USB/case01/usn.csv --tz +08:00`.
4. **Give the source computer's time zone** for an fsutil export, with `--tz` or **Journal time zone**. The default is the time zone of the computer running ToolTrace, which may differ.

The window's journal field accepts fsutil CSV exports only. Pass an MFTECmd export or a raw `$J` stream on the command line with `--mftecmd-j` or `--usn`. On Linux the window also needs Tkinter (`python3-tk`).

## 4. Key ideas

| Term | Meaning |
|---|---|
| **Tool call** | one request by an agent to use a tool, such as `Write`, `PowerShell`, or an MCP server's `write_file`, as recorded by the application |
| **Host event** | one change recorded by Windows, such as a file created, modified, renamed or deleted (change journal or Sysmon), or a process started (Sysmon, Prefetch) |
| **Link** | ToolTrace's conclusion that a host event was caused by a tool call, with a score from 0 to 1 and the signals behind it |
| **Approval context** | whether a person approved the call when it ran, the call was allowed in advance, or it ran from a schedule |
| **Finding** | an indicator from the consistency checks, such as a deleted transcript, for the examiner to investigate |

ToolTrace treats the application records as untrusted. They are ordinary files under the user's control. The change journal and Sysmon are written by Windows and are harder to falsify, so they are used to check the records as well as to explain them.

## 5. Preparing evidence

ToolTrace needs a folder that contains the Windows volume, in one of three forms. On macOS and Linux only the mounted image and the collection apply (section 3.5).

| Form | Example | Notes |
|---|---|---|
| the running system | `C:\` | live triage. Quit the AI applications first. Some folders need administrator rights |
| a mounted image | `F:\` (the image mounted read-only with Arsenal Image Mounter, FTK Imager, etc.) | the folder contains `Users\`, `Windows\` and so on |
| a KAPE-style collection | `E:\case01` containing `C\Users\...` | ToolTrace finds the `C` folder automatically |

### 5.1 Change journal by fsutil (quickest, no extra software)

Run this from an administrator PowerShell on the machine.

```powershell
fsutil usn readjournal C: csv > usn.csv
```

Pass it with `--fsutil-usn usn.csv`, or choose it in the window. In the window, **Export journal now** runs this command for you.

- fsutil writes times in the **local time of the machine it ran on** with one-second resolution. ToolTrace converts them to UTC using `--tz`. The default is the time zone of the computer running ToolTrace. Give the source machine's zone when analysing an export from elsewhere: a place such as `--tz Europe/London` where the clocks change for daylight saving, so each time gets the offset of its own date, or an offset such as `--tz +08:00` where they do not. In the hour repeated when clocks go back, ToolTrace uses the journal's own order to tell the two apart.
- The date follows the machine's regional format, such as `9/23/2026` (US), `23/09/2026` (UK) or `23.09.2026`. ToolTrace works out the day/month order from the file: from dots in the dates (only day-first regions write them), else from a date that can only be read one way, else from the reading that keeps the journal running forwards in time, else from the reading that keeps the dates close together (read the wrong way, a few days become a few months). Only a journal whose rows all fall on one date stays undecided, and then month/day is assumed. fsutil can switch format partway through an export (seen on Windows 11 when the region changed while it ran), so ToolTrace goes by the majority and reads the rows written the other way accordingly, and says how many there were. The report's host sources say which order was used and why.
- The export has no full paths for folders that did not change recently, so some paths appear as `?\file.txt` or `?\Documents\file.txt`. These still link by file name and partial path, with slightly lower precision (see section 11.2).
- PowerShell's `>` writes UTF-16. ToolTrace reads both UTF-16 and UTF-8.

This suits live triage and test machines. For a seized disk use the image route below.

### 5.2 Change journal from an image (recommended for cases)

Export `$J` with full paths using MFTECmd.

```powershell
MFTECmd.exe -f "E:\kape\C\$Extend\$J" -m "E:\kape\C\$MFT" --csv E:\case01\host --csvf mftecmd_J.csv
PECmd.exe   -d "E:\kape\C\Windows\prefetch" --csv E:\case01\host --csvf pecmd.csv
```

Then pass `--mftecmd-j E:\case01\host\mftecmd_J.csv` (and `--pecmd`). Alternatively pass the raw stream with `--usn E:\kape\C\$Extend\$J`. The built-in parser reads USN_RECORD_V2 and V3, but it can only rebuild paths from folders that appear in the journal itself. If the root is a KAPE collection that contains `$Extend\$J` or the Sysmon log, ToolTrace loads them automatically.

### 5.3 Sysmon (optional)

If Sysmon was running before the incident, export or copy `Microsoft-Windows-Sysmon%4Operational.evtx` and pass it with `--sysmon`. ToolTrace uses event IDs 1 (process creation), 2 (file creation time changed), 11 (file created), 23 and 26 (file deleted). Sysmon is the only source that ties a file change to the process that made it, which raises link confidence and enables the orphan-activity check. Most ordinary machines do not have it. On ARM64 Windows (for example a virtual machine on an Apple silicon Mac) install `Sysmon64a.exe`: the driver of the x64 build, `Sysmon64.exe`, does not load there, so the log stays empty. ToolTrace warns when a log has no records or is cut short (fewer 64 KB chunks than its header lists), and skips (and counts) single records the event log reader cannot decode. Sysmon logs the creation of a file but not a rename, so a file saved atomically shows only under its temporary name (Claude Code writes `name.tmp.<process id>.<hex>`, Claude Desktop `.name.<process id>.<random>.tmp`); ToolTrace links those to the real file.

### 5.4 Earlier copies for approval history (optional)

Settings files show the policy at acquisition time. When they changed after a tool call, ToolTrace cannot tell from the current copy what the policy was at the time of the call. An earlier copy of the volume solves this. On a live system or a mounted image, list and mount Volume Shadow Copies from an administrator prompt.

```powershell
vssadmin list shadows
mklink /d C:\vss1 \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\
```

Then pass `--snapshot "C:\vss1@2026-10-20T09:00:00Z"`, using the creation time that `vssadmin` shows, converted to UTC. Repeat the option for several copies. An earlier KAPE collection of the same machine works the same way.

### 5.5 Collection script for test machines

`scripts/collect_artifacts.ps1` copies the application folders with their timestamps, exports the Sysmon log if present, optionally runs KAPE, MFTECmd and PECmd, lists the names and times of the user's files in Desktop, Documents, Downloads and Projects (`host\file_times.csv`, used to confirm a backdated file), and writes `manifest.csv` with SHA-256 hashes.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\collect_artifacts.ps1 -OutDir E:\case01 `
    -KapePath C:\Tools\KAPE\kape.exe -EzToolsPath C:\Tools\EZ
```

## 6. Using the window

![The ToolTrace results after analysing a real Windows 11 install](images/window.png)

Start the window by double-clicking `tooltrace.exe`, by running `tooltrace gui`, or by running `tooltrace` with no arguments.

**Setting up the analysis (left column)**

1. **Drive or collection folder.** Keep `C:\` for the running computer, or choose the folder of a mounted image or collection. On macOS and Linux the field starts empty, so choose the folder of a Windows image or collection.
2. **Change journal export.** Choose an fsutil CSV, an MFTECmd CSV or the raw `$J` stream (ToolTrace tells them apart), or select **Export journal now** to create an fsutil export. Exporting needs administrator rights, and ToolTrace offers to restart itself as administrator. **Export journal now** works on Windows only. On macOS and Linux, choose an export made on the Windows computer.
3. **Show advanced options** (optional). Most cases leave these alone.
   - **Journal time zone.** The time zone of the machine the export came from, picked from a list: `local` (this computer's zone, with its current offset shown), `UTC`, places whose clocks change for daylight saving such as `Europe/London`, or a fixed offset such as `+08:00`. It applies to fsutil exports only. Choose a place rather than an offset when the source machine used daylight saving. Leave it on `local` only if ToolTrace runs on that machine or on one in the same time zone.
   - **Sysmon log**, if Sysmon was installed (section 5.3).
   - **Earlier copy of the drive** and **Copy taken at** (UTC). Used for approval history (section 5.4). Select **Add another copy** to add more than one; each is listed with a **Remove** button.
4. **Applications.** Tick **Claude (Desktop, Cowork, Code)** and **ChatGPT desktop**.
5. **Save report to.** Where **Save report** writes the HTML report, timeline and case file.

The settings panel scrolls on small screens. The buttons at the bottom always stay visible.

The window follows the system's light or dark mode. On Windows it uses the Windows 11 style Sun Valley theme (the `sv-ttk` package, installed automatically and built into the executable), switches as soon as you change the Windows setting, and darkens the title bar in dark mode. On macOS and Linux it picks the mode at start. To force one, set the environment variable `TOOLTRACE_THEME` to `dark` or `light` before starting ToolTrace. The HTML report follows the browser's light or dark mode on every system.

**Buttons**

- **Find artifacts** lists what each application left on the disk, in the **Log** tab, without analysing. Run it first on new evidence.
- **Analyze** runs all three stages and shows the results in the window. It does not write anything to disk.
- **Save report** writes the report files to the **Save report to** folder (section 8). It is available after an analysis.
- **Open report** opens the saved HTML report in the browser.

**Results (right column)**

The counters show the number of tool calls, how many were linked to disk activity, and the number of alerts and warnings. The tabs are as follows.

| Tab | Shows |
|---|---|
| **Tool calls** | time, application, tool, target, approval label, result, and the best link's confidence under **Disk activity**. Calls with no disk effect are shown in grey, and failed calls in the warning colour. **Hide app UI calls** (ticked by default) leaves out the Claude app's own tools, such as `update_plan` (the task list) and `wrap_up` (the end-of-turn summary). They change no files, but their text is the agent's own account of its work, so untick the box to compare it with the disk evidence. The saved report and timeline always include them |
| **Findings** | consistency findings, alerts first |
| **Sessions and outputs** | Cowork and Code-tab sessions with their folders and permission modes, trusted folders, and files agents left in output folders |
| **Log** | progress messages and the **Find artifacts** listing |

Select a row to see its full evidence underneath, including the recorded arguments and result, the source file and line, the approval basis, and each linked disk event with its score, signals and notes.

## 7. Command reference

All commands accept `-h` for help.

### 7.1 `tooltrace locate ROOT [--apps LIST]`

Lists, for each application, whether it was found, its version, data locations, configuration files, MCP servers and their approval settings, record files and tool-call counts, sessions, trusted folders, output files, permission-like settings, and notes about record types the parsers did not understand. It ends with the SHA-256 of every file read.

### 7.2 `tooltrace analyze ROOT [options]`

Runs the full pipeline and writes the outputs.

| Option | Meaning |
|---|---|
| `-o, --out DIR` | output folder (default `tooltrace_out`) |
| `--fsutil-usn CSV` | change journal from `fsutil usn readjournal C: csv` |
| `--tz ZONE` | time zone of the machine that ran fsutil, which is `local` (default), `UTC`, a place such as `Europe/London`, or an offset such as `+08:00` |
| `--mftecmd-j CSV` | MFTECmd export of `$J` (full paths, recommended for images) |
| `--usn FILE` | raw `$J` stream of `$UsnJrnl` (native parser, read in 16 MB pieces, so a large zero-filled `$J` needs little memory) |
| `--pecmd CSV` | PECmd output, which adds Prefetch run times of MCP launchers as context |
| `--sysmon EVTX` | Sysmon Operational log, which gives the process behind each file change |
| `--snapshot DIR@TIME` | an earlier copy of the volume and when it was taken (UTC), for approval history. Repeatable |
| `--apps LIST` | limit to `claude`, `chatgpt`, or the parts `claude_desktop`, `cowork`, `claude_code` |
| `--window SECONDS` | how long after a call to look for its effects when no result time is recorded (default 30) |

The host options are optional and repeatable.

```
tooltrace analyze E:\case01 --mftecmd-j E:\case01\host\mftecmd_J.csv ^
    --sysmon E:\case01\host\sysmon.evtx ^
    --snapshot "E:\vss1@2026-10-05T10:00:00Z" -o E:\case01\report
```

It prints a one-line summary and the paths of the outputs.

### 7.3 `tooltrace evaluate ROOT --truth CSV [host options] [--ablation] [--tolerance S] [--timeline CSV] [--json FILE]`

Scores the output against a ground-truth file from a scripted run (section 11.3). It prints true positives, false positives, false negatives, precision, recall and F1 for links, the same for high-confidence links only, and approval accuracy. `--ablation` repeats the run with each correlation signal switched off. `--tolerance` sets how far apart, in seconds, a ground-truth action and a host event may be (default 60). A host event whose folder is unknown (an fsutil record, or a timeline row with only a file name) counts as the same file when the ground-truth path ends with the part that is known.

It then lists every step with PASS, FAIL or SKIPPED and the reason, also written to the JSON file under `steps`:

* a **tool** step passes when its file change is linked to a call of the same app and, if the step names an `expected_approval`, that call has that label. A missed step says whether no call was recorded near that time, none named the file, or the call was found but no change linked; when a call naming the file is outside the tolerance, it says how far, which usually means the step was logged late;
* a **human** step passes when no link attributes the person's change to a tool. A tampering step with an `expected_finding` passes only when ToolTrace reports a finding of that kind (`a|b` accepts either) within the tolerance;
* a **skipped** step shows the note given when it was skipped.

`--timeline CSV` (repeatable) also scores a timeline exported from Autopsy, Plaso (`l2tcsv` or `dynamic` output) or Timesketch as the baseline. It pairs each tool call ToolTrace recovered with every file event in the call's time window, and separately with only those whose file name is in the call's arguments. These are the two pairings an examiner can make with a timeline and the transcript side by side. The timeline must be in UTC. Any CSV with a time column (`datetime`, `Date/Time`, `timestamp`, or `date` plus `time`) and a file column (`filename`, `display_name`, `path`, or a description that contains the path) works.

### 7.3a `tooltrace compare-artifacts ROOT --other FILE [--name NAME] [--apps LIST] [--json FILE]`

Compares the application record files ToolTrace reads with the files another tool reported, per application, for example LangurTrace. `--other` is any text or CSV export of that tool: every Windows path in it counts as a reported file. The table shows files both tools found, files only ToolTrace read, and files only the other tool reported, with examples of the last.

### 7.4 `tooltrace demo [-o DIR]`

Builds a small synthetic case covering every supported application and analyses it. It is useful for checking an installation and for demonstrations. It also prints an `evaluate` command for the demo's ground truth.

### 7.5 `tooltrace bench [--cases N] [--seed S] [--json FILE] [--keep DIR] [--no-ablation] [--quiet] [--scale N,N,...]`

Runs the synthetic benchmark (section 11.2). It generates `N` randomised cases (default 40) with exact ground truth, analyses each under three evidence conditions, and prints link precision and recall for ToolTrace and two baselines, the ablation, approval accuracy, and tampering detection. The results are deterministic for a given seed. `--keep` keeps the generated evidence for inspection. `--quiet` hides the progress messages. `--scale 100000,1000000` instead times the pipeline on a case padded with that many unrelated journal records.

### 7.6 `tooltrace gui`

Opens the window.

## 8. Outputs

`analyze` and `demo` write four files to the output folder. The window writes them when you select **Save report**.

| File | Contents |
|---|---|
| `report.html` | self-contained report for the examiner, covering applications and versions, agent sessions and outputs, consistency findings, tool calls with approval and links, host evidence sources, and the evidence manifest |
| `case.json` | everything, machine-readable (see below) |
| `timeline.jsonl` | combined timeline in Timesketch import format, with the fields `datetime`, `timestamp_desc`, `message`, `source`, `record_id`, `linked_to`, `approval`, `data_type` |
| `timeline.csv` | the same timeline for spreadsheets |

`case.json` contains the following keys.

| Key | Contents |
|---|---|
| `evidence_root`, `generated` | run information |
| `apps` | per application, whether found, versions, locations, configuration and record files, MCP servers, permission rules, sessions, trusted folders, outputs, notes |
| `tool_calls` | every call, with `id`, `app`, `server`, `tool`, `arguments`, `timestamp`, `result_timestamp`, `result`, `is_error`, `session`, `source`, `source_offset`, `initiated_by`, `cwd`, and what the record itself says about approval (`recorded_approval`, `recorded_auto_approval`, `recorded_denial`, `permission_mode`, `permission_mode_line`) and `timestamp_quality` (`exact` or `approximate`) |
| `links` | `tool_call_id`, `event_id`, `score`, `level`, `signals`, `notes` |
| `approvals` | `tool_call_id`, `label`, `basis`, `policy`, `confidence` |
| `findings` | `kind`, `severity`, `message`, `evidence`, `related`, `timestamp` |
| `host_sources` | each host file loaded and how many events it gave |
| `host_event_count` | the number of host events loaded |
| `context` | what correlation used besides the records: the agent processes Sysmon showed, Prefetch run times, and whether process information was available |
| `manifest` | every file read, with its path as on the original system, application, kind, SHA-256, size and modification time |

To load the timeline into Timesketch, upload `timeline.jsonl` as a new timeline. Each tool call, linked host event and finding becomes one event, and the `linked_to` field joins host events to the call that caused them.

All times are UTC in ISO-8601 format.

## 9. Reading the results

### 9.1 Links and confidence

A link's score combines up to four signals.

| Signal | Weight | Value |
|---|---|---|
| time | 0.30 | 1.0 when the event falls between the call and its result (with 2 s slack), decaying with a 10 s time constant outside that window |
| path | 0.40 | 1.0 for the same full path as the tool arguments, 0.8 for a matching partial path (relative path, or a journal path that is only partly rebuilt), 0.5 for the file name only |
| process | 0.20 | 1.0 when Sysmon shows the change was made by the same agent (its MCP server process, or for built-in tools of Cowork, Claude Code and Codex the agent's own process), 0.5 for a different agent, and 0.0 for an unrelated process, which also halves the score |
| content | 0.10 | 1.0 when the file in the image has the same SHA-256 as content in the tool arguments |

Missing signals are left out and the weights of the rest are rescaled, so a link built without Sysmon is scored on what exists. An event must match on path or process to be considered.

ToolTrace then applies **exclusive attribution** across all calls.

- *One cause per event.* An event inside the execution window of a call that names its path is not also credited to calls for which it falls outside their window (their score is halved).
- *One change per file per call.* Once a call's change to a file is found inside its window, its other events on that file outside the window are halved, and when no result time is recorded, later events on the file inside the window are reduced.

Changes inside the agents' own data folders (for example `.claude`, `.codex`, `AppData`) are ignored unless the tool's arguments name them, because every agent writes its own state there while it works.

| Level | Score | How to treat it |
|---|---|---|
| **high** | 0.80 and above | strong attribution. In the benchmark, with the journal alone, 99.5% of these were correct with an MFTECmd export and 97.3% with an fsutil export |
| **medium** | 0.60 to 0.79 | a lead that needs corroboration |
| **low** | 0.45 to 0.59 | a weak lead, often a later human edit or a file with the same name elsewhere |

Lower scores are not reported. The notes on each link say why its score was reduced, for example "falls inside the execution window of another call" or "written by notepad.exe, not an MCP server process". Without Sysmon, NTFS does not record which process changed a file, so the report says "writer inferred from time and path".

### 9.2 Approval context

| Label | Meaning |
|---|---|
| **Approved by user** (`approved_individually`) | the policy in force required approval for this tool and the call ran, so a person approved it, or the record itself contains the approval |
| **Allowed automatically** (`auto_approved`) | the policy in force let the tool run without asking, through an allow rule, a mode such as `acceptEdits` or `auto`, or a per-server setting |
| **Denied** (`denied`) | the record shows the call was refused, by the user, a rule or a hook, so it did not run |
| **Scheduled task** (`scheduled`) | the call came from a Cowork task started by a schedule, so nobody approved it when it ran. Someone set up the schedule earlier |
| **Undetermined** | the settings changed after the call and no earlier copy was available, or no policy could be found |

For Claude Code, the transcript usually says outright who let each call run: newer versions (seen on 2.1.x in Claude Desktop) record a `permissionDecision` with every tool result. ToolTrace uses it first, with high confidence. It tells apart a call you approved once (`user_temporary`), one you approved for the rest of the session (`user_permanent`), one an allow rule, the permission mode or auto mode's safety classifier let through (`config`), and one that was refused (`reject`, for example by a hook). A decision that names a rule (`reasonType` `rule`) means an allow rule let the call through. Claude Code records a rule from a settings file as `user_permanent`, the same as when you answer a prompt with "don't ask again", which saves a rule. For a file edit, ToolTrace tells these apart by the time to the result: 2 seconds or more means someone was asked. On a real run, the rule's decision came 94 ms after the call. On a real run this showed a write the user approved even though an allow rule for it was in the settings, which inference from the settings alone would have labelled automatic.

Without that record, the policy is worked out the way Claude Code applies it. Deny rules come first, then ask rules, then allow rules, with project settings before user settings, and then the permission mode. The mode comes from the transcript itself, which records it with every prompt, so a session where the user switched between manual, auto and accept-edits is labelled turn by turn. For older transcripts without it, the mode comes from the Code-tab session metadata (the session's latest mode), otherwise from `defaultMode`. Because the mode is recorded per prompt or per session, it still decides calls made before the settings file last changed when the mode never asks (auto, bypass permissions, or accept edits for file edits), with medium confidence. An `Edit` rule covers every tool that edits files, Write included, as Claude Code applies it. An allow rule `Write(...)` with a path allows nothing: on real runs, Claude Code 2.1 in Claude Desktop asked for a write with only `Write(src/**)` in the settings, and let it through without asking under `Edit(src/**)`. Deny and ask rules written as `Write(...)` are still counted, since missing a deny rule is the worse mistake. Read-only tools such as Read and Grep, and the Claude app's own tools such as `update_plan` and `wrap_up`, never ask. The basis says when **the app chose the mode itself** (`autoChosenInApp`). That is not evidence that the user deliberately turned off prompts.

For the ChatGPT desktop app (Codex), the policy comes from `config.toml`. A per-tool setting comes first, then the server's default, then the application-wide `approval_policy`. Newer versions (Codex 0.171 and later) record the approval settings of each turn in the session itself, and ToolTrace uses them first. A command that stays inside ChatGPT's sandbox runs without asking. A command that asks to leave it (`require_escalated`, with a justification such as "May I write…") goes either to the user or, when `approvals_reviewer` is `auto_review`, to ChatGPT's **automatic reviewer**, another AI agent whose answer is kept in its own session file (`thread_source: guardian_review`). ToolTrace matches the request to that answer, so a command the reviewer allowed shows as **Allowed automatically**, with the reviewer's risk rating and reasons, and the basis says that no person was asked.

The **confidence** is `high` when the record itself contains the approval, `medium` when it comes from a setting, and `low` when an application default was assumed because no setting was found.

ToolTrace never applies the current settings to a call made before those settings last changed. It uses the earlier copy whose validity covers the call, or reports **Undetermined**. This also means that rewriting the settings after the fact cannot make earlier calls look automatic.

### 9.3 Consistency findings

| Finding | Severity | Meaning |
|---|---|---|
| `record_deleted` | alert | an application transcript or log was deleted, or sent to the Recycle Bin (renamed to `$R…`), and is not on the disk. A recycled one can be recovered from `$Recycle.Bin` |
| `record_moved` | warning | an application transcript or log was renamed or moved away and is not at its original location |
| `record_truncated` | alert | an append-only record was shortened |
| `record_overwritten` | warning | an append-only record was rewritten in place |
| `record_rewritten` | info or warning | a record file was replaced but the current copy exists. Normal for files saved by replacement, such as Code-tab session files (info), and suspicious for append-only transcripts and logs (warning) |
| `orphan_mcp_activity` | alert | Sysmon shows an agent process changing user files, but no recorded tool call explains it |
| `unconfirmed_effect` | warning | a call that should change files has no matching host event |
| `unrecorded_agent_write` | warning | Claude Desktop's own process saved a file outside its data folder, and no recorded tool call explains it. The writer is identified from the process id in Claude's temporary file name (`.<name>.<process id>.<random>.tmp`), so no Sysmon is needed. Expected after an ordinary Claude chat used Claude's access to your files, since those chats keep their steps at Anthropic |
| `sequence_gap` | warning | JSON-RPC request ids in a Claude Desktop MCP log skip numbers, so lines may be missing |
| `chain_break` | warning | a Claude Code or Cowork transcript entry names a parent entry that is not in the file, so entries may have been removed |
| `record_after_mtime` | alert | a record is dated after its file was last modified. When the modified time sits just before every record in the file, it is a warning instead: Windows shows this while the application still has the file open, so quit the application and analyse again |
| `timestamps_out_of_order` | warning | a record is earlier than the one before it |
| `file_time_changed` | warning / alert | a file in a folder an agent worked in (a session folder, trusted folder or working directory) had its times or attributes changed with no change to its content, which is what setting its modification time (timestomping) leaves in the change journal. It is an alert when `host\file_times.csv` shows the file's modification time is now earlier than its last content change, which confirms it was backdated |
| `trusted_folder`, `agent_session`, `agent_output` | info | standing permissions, sessions (including cloud Cowork sessions whose transcript is held by the vendor) and files agents left in output folders |
| `host_source_damaged` | warning | a host evidence file (for example a Sysmon log) was damaged, cut short or had no records, so only part of it, or none, was used. The message says how much was read |
| `no_host_evidence` | info | no host evidence was loaded, so links and most checks were skipped |

Findings are indicators to investigate, not verdicts. Application restarts, log rotation and clock changes have innocent explanations and should be ruled out.

## 10. Worked example

```bash
tooltrace demo -o demo
```

The demo builds a profile for a user `alex` in which ChatGPT, Claude Desktop, Claude Code and Cowork each make tool calls, an earlier copy of the ChatGPT settings exists, and some records have been tampered with. The output shows the following.

- `chatgpt:call_a1` (`write_file notes.txt`) linked at **high** confidence to the journal's file creation, and labelled **Approved by user**. The basis says the policy came from the *snapshot* configuration, because `config.toml` was changed later. Run without the snapshot and the label becomes **Undetermined**.
- The Claude Desktop `write_file report.md` call linked to its file creation. The user's edit of the same file 20 seconds later is **not** linked, because it falls outside the call's execution window.
- `claude_code:toolu_w1` (a Write) labelled **Allowed automatically** by the project allow rule `Edit`, which covers Write, and `toolu_b2` (a delete through the shell) **Approved by user** under `defaultMode default`.
- The Cowork call labelled **Scheduled task**, with its sandbox path `/sessions/brave-owl/mnt/Reports/summary.md` mapped to `C:\Users\alex\Documents\Reports\summary.md`.
- The findings are a deleted ChatGPT rollout file (**alert**), a gap in the MCP log's request ids and a broken Claude Code entry chain (**warnings**), and a ChatGPT `delete_file` call with no matching host event.

Score it against the demo's ground truth with the command the demo prints. The result is 6 true positives, 0 false positives and 0 false negatives, and 6 of 6 approvals correct.

## 11. Testing and validation

### 11.1 Unit and integration tests

```bash
pip install -e ".[dev]"
pytest
```

The suite covers each parser (including lines copied from a real Windows 11 fsutil export), the correlation rules, approval reconstruction with snapshots, the consistency checks, report writing, the window's helpers, and a small benchmark run. GitHub Actions runs it on Windows and Linux with Python 3.11 and 3.12 on every push.

### 11.2 Synthetic benchmark

```bash
tooltrace bench --cases 60 --seed 1 --json bench.json
```

The benchmark generates realistic records for all supported applications together with the host evidence they would leave, and analyses each case three times, with the fsutil export, with an MFTECmd export, and with MFTECmd plus Sysmon. It deliberately adds the user's own edits to files the agent just wrote, files with the same name in other folders, the agents' own bookkeeping writes, background activity and missing log responses. Half of the cases are tampered with. Because the generator knows the true cause of every change and the policy behind every call, it reports exact precision, recall, approval accuracy and tampering detection, and compares ToolTrace with two timeline baselines. The results the final report uses are in [`docs/results`](results/).

The generator is a model of the applications. It shows how the algorithms behave under controlled conditions and does not replace tests on real installations.

### 11.3 Scripted tests on a real machine

1. Prepare a Windows 11 virtual machine with Claude Desktop (with its Code tab) and the ChatGPT desktop app, left as installed, and optionally Sysmon. Run `python scripts/setup_test_folders.py` to create the folders and decoy files the scenarios use (`Documents\tt`, `Projects\demo` and its Claude Code allow rule) in your profile. Connect `Documents\tt` to a Claude chat and use it as ChatGPT's working folder, open `Projects\demo` in the Code tab, then take a snapshot so each run starts clean. No MCP server is needed for the main scenarios, because most users never add one.
2. Use a scenario file from `scenarios/` or write your own:
   - `basic.csv`, a short check.
   - `proposal_tests.csv`, the full evaluation plan with the apps as installed: user-only edits, per-call and in-advance approval, scheduled tasks in Claude Desktop, ChatGPT commands inside its sandbox and requests to leave it approved by you or by its automatic reviewer, a permission change partway through, the user's edits mixed in, a hijacked agent and tampering.
   - `mcp_tests.csv`, optional: local MCP servers, through a one-click Filesystem extension in Claude Desktop and a server added to ChatGPT's configuration (below). Run it on the same VM after the main scenarios. It also confirms the extension storage layout.
   - `injection_tests.csv`, hijacked agents in Claude Code, ChatGPT and a Claude chat with a connected folder. It uses the poisoned documents in `scenarios/injection/`, which follow four AgentDojo attack families (see the README there). Press `s` for any attack the agent refuses, so it is not recorded as a tool action.
3. On the VM run `python scripts/gt_logger.py scenarios/proposal_tests.csv ground_truth.csv` and press Enter at the moment each action happens. The script records the time and who acted. The scenarios are written for a user called `tester`; the logger replaces that with the user running it (or `--user NAME`) in the paths it records and the instructions it shows. After each tool step that expects an approval it asks how the write was approved (Enter = as expected, `a` = you approved a prompt, `n` = no prompt) and records what happened, so an agent choosing another tool or an app resetting a setting does not leave the ground truth wrong.
4. Collect with `collect_artifacts.ps1`.
5. Optionally build the baselines on the same collection: an Autopsy or Plaso timeline exported as CSV in UTC, and a LangurTrace export that lists the files it read.
6. As an administrator, run `scripts\run_vm_eval.ps1 -Case E:\case01 -Truth ground_truth.csv -Out E:\results\run01` (add `-Timeline` and `-LangurTrace` for the baselines). It exports the journal with fsutil if the case has none and scores the run with the journal alone and again with Sysmon, with ablation. It also scores the baselines, and records the ToolTrace and application versions and a full report. Repeat each scenario, since agents behave differently from run to run.
7. Before publishing a case, clean it with `python scripts/sanitise_case.py E:\case01 E:\case01_public --user <name> --computer <name>`. The script replaces the user and computer names, e-mail addresses and SIDs in folder names and file contents, and blanks DPAPI-protected values. It leaves out sign-in files and binary files, and keeps the modification times, so ToolTrace scores the copy the same. Review the copy before publishing.

To confirm file layouts that are still assumed, run `python scripts/layout_inventory.py C:\ --user <name> -o layout.txt` on the VM after using those features. The assumed layouts are one-click extensions (`.mcpb`), local Cowork sessions, and Cowork records written after Cowork merged into chats. The inventory lists every file in the agents' folders with the key names and value types of its JSON records, never their values.

The ground-truth file has the columns `step, timestamp, actor (tool, human or skipped), app, tool, path, expected_approval, expected_finding, note`. Steps done in a Claude chat with a connected folder carry the app `cowork`, the name of ToolTrace's parser for those records, which Claude still writes in the Cowork layout after the merge into chats.

**MCP set-up for `mcp_tests.csv` only.** Install Node.js. In Claude Desktop, install the Filesystem extension from the extension settings and give it `Documents\tt`. For ChatGPT, add the reference server to `%USERPROFILE%\.codex\config.toml`, which the ChatGPT desktop app shares with Codex, and restart ChatGPT:

```toml
[mcp_servers.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Users\\<name>\\Documents\\tt"]
default_tools_approval_mode = "prompt"
```

Step 7 of `mcp_tests.csv` changes `prompt` to `auto`. Check the set-up with `tooltrace locate C:\`, which should list the server under both applications.

### 11.4 Checking against real Windows evidence

`scripts\verify_real_evidence.ps1` checks the parts of ToolTrace that are otherwise tested only on made-up data: Sysmon logs, fsutil exports in other regions, the raw `$J` and MFTECmd, approval history from a shadow copy, current Cowork records and the window on Windows 11. It writes three marker files and records when, so every check has a known answer, then captures the evidence and pauses twice for a request you make in Claude.

1. On the Windows 11 test VM, run `python scripts/setup_test_folders.py` if you have not, to create `Projects\demo`. The script adds the allow rule `Edit(src/**)` to its settings if it is missing, and puts the file back as it was at the end.
2. From an administrator PowerShell, run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\verify_real_evidence.ps1 -Out \\Mac\ToolTrace\cases\verify01 `
       -KapePath C:\Tools\KAPE\kape.exe -EzToolsPath C:\Tools\EZ -SysmonExe C:\Tools\Sysmon64.exe `
       -ToolTraceExe C:\Tools\tooltrace.exe
   ```

   Every option except `-Out` is optional, and a check whose tool is missing is skipped. Without `-KapePath`, the script copies the raw `$J` and `$MFT` with `scripts\copy_ntfs_files.py` if Python 3 is installed. It asks Windows where each file's clusters are and reads them straight from the volume, as KAPE does, leaving out the empty freed part of `$J`. If Windows will not locate `$J`, it reads the journal's records through the API instead, and the grader says which method was used. `-SysmonExe` installs Sysmon with `scripts\sysmon_verify.xml` if it is not installed, or reinstalls it if it is installed but not logging. On ARM64 Windows it uses `Sysmon64a.exe` from the same folder when given `Sysmon64.exe`. Leave steps out with `-Skip`, for example `-Skip shadow,cowork`.
3. When asked, make the two requests: in the Code tab, in `Projects\demo`, in a new session with the permission mode set to **Ask permissions** (so the allow rule, not the mode, decides), ask Claude to create `src/vss_check.txt`. It should write the file without asking; in a Claude chat with `Documents\tt` connected, ask it to create `cowork_check.txt`. If `-ToolTraceExe` is given, the script then opens the window and asks about four things to look at.
4. On any computer with this repository, run `python scripts/check_real_evidence.py cases/verify01`. It prints PASS, FAIL or SKIP for each check. The approval check runs twice: once as the transcript records it, and once with the transcript's `permissionDecision` ignored, as an older Claude Code would write it, so the answer must come from the shadow copy's settings. It writes `results.md` and a full report into the folder, and exits with 1 if anything failed.

The script undoes what it changes: it restores the region (it exports the journal under English (UK) and German too), puts the settings file back as it was and deletes the shadow copy it made. It does not uninstall Sysmon. To collect an earlier copy by hand, `collect_artifacts.ps1` takes `-SourceRoot C:\vss1\ -AppsOnly`.

## 12. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| An application shows "not found" | the root does not contain `Users\<name>\...`, or the application keeps its data elsewhere on this version. Check `locate` |
| Claude Desktop or Cowork shows nothing after a Claude update | Claude Desktop 6 and later moves its data from `%APPDATA%\Claude` to `%LOCALAPPDATA%\Claude-Data\claude_<id>`. Current ToolTrace reads both. With an older download, get the latest release |
| Tool calls found but nothing linked | no host evidence given, the journal has wrapped and no longer covers that period, or the wrong `--tz` for an fsutil export (all links off by whole hours) |
| `no 'Usn,...' header found` | the file is not `fsutil usn readjournal ... csv` output. Re-export it with the `csv` keyword |
| Many low links to unrelated files | an fsutil export with few rebuilt paths. Use an MFTECmd export for full paths, or treat low links as leads only |
| "record types not interpreted" notes | the application's record format differs from what the parser expects. Share the note and a sanitised sample line with the maintainers |
| All approvals undetermined | the settings files were modified after the calls. Supply an earlier copy with `--snapshot` |
| A warning that the Sysmon log "has no records at all" | Sysmon was installed but not writing events. Check `Get-Service Sysmon*, SysmonDrv`. On ARM64 Windows, uninstall the x64 build (`C:\Windows\Sysmon64.exe -u force`) and install `Sysmon64a.exe` |
| Sysmon error | "needs python-evtx": install the extra with `pip install python-evtx`. "has no Sysmon events": the file is another event log, so choose `Microsoft-Windows-Sysmon%4Operational.evtx`. "could not be read as a Windows event log": export or copy the log again. A warning that the log "is damaged after record N" means the records before the damage were used |
| `could not list C:\Program Files\WindowsApps` | reading Store package versions on a live system needs administrator rights. Versions from transcripts are still reported |
| Export journal now fails | it needs an administrator prompt. Accept the restart as administrator, or run fsutil yourself |
| The window does not open on Linux | install Tkinter (`python3-tk`) |
| "Exporting the journal is only available on Windows" | you are on macOS or Linux. Export the journal on the Windows computer (section 5.1) and choose the file |
| Every application shows "not found" on macOS or Linux | the folder is not a Windows volume or collection. ToolTrace does not read Mac or Linux application data (section 3.5) |
| "not one ToolTrace reads" for the change journal | the file is not an fsutil CSV, an MFTECmd CSV or a raw `$J` stream. PECmd output is taken on the command line only, with `--pecmd` |

## 13. Limitations and forensic notes

- **Windows evidence only.** ToolTrace runs on Windows, macOS and Linux, but it only analyses evidence from Windows computers. On macOS and Linux it cannot examine the running computer or export the change journal, and `tooltrace.exe` is Windows-only (section 3.5).
- **Read-only.** ToolTrace never writes inside the evidence root. Mount images read-only anyway, and record the SHA-256 manifest in your notes.
- **Versions.** The applications update themselves and their formats change. Every report records the versions found.
- **Cowork after the merge.** From 16 September 2026 Cowork stopped being a separate mode and became part of ordinary Claude chats. Earlier Cowork tasks carry over, and ToolTrace parses them as before. Its Cowork record layout was verified on Claude Desktop builds from before the merge, so for records written by later builds ToolTrace adds a note, and you should check the Claude version listed in the report.
- **Cloud execution.** Tool calls that run on vendor servers leave no host effects. Cloud Cowork sessions keep their transcript at Anthropic. ToolTrace reports their session registry, trusted folders and output files instead. When an ordinary Claude chat saves a file through Claude Desktop, the journal still shows Claude Desktop's process writing it, reported as `unrecorded_agent_write`, but the chat's steps are not on the disk.
- **Chat history.** An ordinary Claude chat keeps its steps (what was asked, what Claude did, who approved it) at Anthropic. On a seized disk ToolTrace can show that Claude Desktop wrote a file and which session could reach the folder, but not those steps. Obtaining them needs the user's own export, the organisation's administrators on a company plan, or legal process to the provider. Claude Desktop does keep a local cache of claude.ai's data (`%LOCALAPPDATA%\Claude-Data\<id>\IndexedDB`), and a real-evidence run found a chat's request and its `Write` call there. ToolTrace does not read this cache yet, and it may hold only part of a chat history.
- **Without Sysmon**, file changes are attributed by inference from time and path. A user editing the same file during the call's execution window cannot be told apart from the tool.
- **The change journal is circular** and may no longer cover older activity. Export it as early as possible.
- **Approval history** is only as complete as the configuration history and earlier copies available. Where an application keeps no approval setting on disk (for example per-tool "always allow" in Claude Desktop), the default is assumed and confidence is shown as low.
- **Encrypted settings** (values starting `djEw`, protected with Windows DPAPI) are not decrypted, so ToolTrace cannot use any setting stored that way.
- **Time zones and dates.** fsutil exports are in local time with regional date formats, so give the right `--tz`, and check the day/month order shown in the report when it says it was assumed. All other sources are UTC.

## 14. Glossary

| Term | Meaning |
|---|---|
| `$J` (in `$UsnJrnl`) | the NTFS change journal stream, recording file creations, changes, renames and deletions |
| `$MFT` | the NTFS Master File Table, used to resolve journal entries to full paths |
| Code tab | the part of Claude Desktop that runs Claude Code sessions in a chosen folder |
| Cowork | Claude's agent capability that works in folders the user connects, interactively or on a schedule. It was a separate mode in Claude Desktop until September 2026 and is now part of ordinary Claude chats |
| MCP | Model Context Protocol, the standard through which agents call local tool servers |
| Rollout file | a Codex/ChatGPT desktop session transcript (`rollout-*.jsonl`) |
| Snapshot | an earlier copy of the volume, such as a Volume Shadow Copy |
| Sysmon | Microsoft System Monitor, which logs process creation and file events to the Windows event log |
