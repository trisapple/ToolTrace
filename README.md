# ToolTrace

Post-hoc forensic recovery of AI tool use from desktop LLM applications on Windows.

AI agents now act directly on the desktop. Claude Cowork, part of ordinary Claude chats since September 2026, reads and writes files in folders the user connects and can run scheduled tasks unattended, Claude Code edits files and runs commands, the ChatGPT desktop app shares the Codex agent, and all of them can be extended with local tools through the Model Context Protocol (MCP).

ToolTrace covers two applications: **Claude** (Claude Desktop with Cowork and extensions, its Code tab, and the Claude Code command-line tool) and the **ChatGPT desktop app**. These actions run under the user's own account, so the operating system records them exactly like the user's own activity. ToolTrace recovers the agents' records from a disk image and joins them with host evidence, so an examiner can test claims such as "the AI did it, not me".

For each tool call it reports:

- **what it changed on the host**, as links to NTFS change-journal (and optionally Sysmon) events, each with a confidence score and the signals behind it
- **whether a human approved it**, using the approval policy that was in force *at the time of the call*, reconstructed from configuration history and snapshots, or whether it ran unattended from a schedule
- **which application version produced the evidence**, since the applications update themselves and formats can change
- **whether the application's records are consistent** with the host, flagging deleted or truncated transcripts, broken transcript entry chains, gaps in log sequences, file changes by agent processes with no recorded tool call, and records dated after their file was last written

ToolTrace needs nothing installed on the machine before the incident. It works on an ordinary seized disk.

> **Status.** The Claude parsers (Cowork cloud sessions, Code-tab sessions, Claude Code transcripts), the ChatGPT desktop parser (agent version 0.171) and the fsutil change-journal import are **validated on a real Windows 11 install**, where every agent write recorded on the computer was linked at high confidence with no false links. On a 60-case synthetic benchmark with exact ground truth, high-confidence links reached 0.995 precision and 1.000 recall with the change journal alone (0.998 / 0.999 with Sysmon), all 2,200 approval labels were correct, and all 49 injected tampering acts were detected with no false alarms. Local Cowork sessions and one-click extensions are parsed from layouts not yet confirmed on a real install.

**New here?** Start with the [user manual](docs/USER_MANUAL.md).

## Using the window

![ToolTrace window showing tool calls, approval and linked disk activity](docs/images/window.png)

Double-click `tooltrace.exe` (or run `tooltrace gui`). Choose the drive or collection folder, optionally select **Export journal now** to capture the NTFS change journal (needs administrator rights), optionally add a mounted shadow copy so earlier permission settings can be checked, tick **Claude** and **ChatGPT desktop**, and select **Analyze**. The window shows every tool call with its approval and linked disk activity, the findings, and any agent sessions and output files. Select a row to see its evidence, or select **Open report** for the full HTML report.

## Download

The [Releases page](https://github.com/trisapple/ToolTrace/releases) has `tooltrace.exe` (double-click for the window, or use it from the command line). No Python is needed for the executable.

## Quick start (command line)

```bash
pip install -e ".[sysmon]"        # Python 3.11+
tooltrace demo -o demo            # build a synthetic case and analyse it
tooltrace bench --cases 20        # synthetic benchmark with exact ground truth
```

Open `demo/output/report.html`. Then analyse a real collection:

```bash
tooltrace locate  E:\case01                                   # what artifacts exist?
tooltrace analyze E:\case01 --mftecmd-j E:\case01\host\mftecmd_J.csv \
                            --sysmon    E:\case01\host\sysmon.evtx -o report
```

On Windows without Python, download `tooltrace.exe` from the Releases page and run the same commands. See the [user manual](docs/USER_MANUAL.md) for every option.

## Supported sources

| Source | What ToolTrace reads |
|---|---|
| Claude Cowork | `local-agent-mode-sessions\...\local_<id>.json` (task metadata, connected folders, schedule) and `audit.jsonl` transcripts, with sandbox paths mapped back to host folders. Verified before Cowork merged into Claude chat (Sep 2026), and later records are parsed the same way and flagged |
| Claude Code | `~/.claude/projects/**/*.jsonl` transcripts, `settings.json` permission rules and modes (user and project), `~/.claude.json` |
| ChatGPT desktop (Codex host) | `~/.codex/config.toml` (MCP servers, approval modes), `~/.codex/sessions/**/*.jsonl` |
| Claude Desktop | `claude_desktop_config.json`, one-click extensions, `logs/mcp-server-*.log` (standard and MSIX installs) |
| NTFS change journal | built-in `fsutil usn readjournal` CSV (no extra software), raw `$UsnJrnl:$J` (native parser), or MFTECmd CSV (full paths) |
| Prefetch | PECmd CSV |
| Sysmon | Operational `.evtx` (process tree, file create/delete) |
| Snapshots | earlier copies of the volume, e.g. mounted Volume Shadow Copies |

## Documentation

- [User manual](docs/USER_MANUAL.md): installation, the window, every command, inputs, outputs, how to read the report, troubleshooting

## Repository layout

```
src/tooltrace/
  apps/            claude_desktop.py, cowork.py, claude_code.py, chatgpt.py
  host/            fsutil.py (fsutil CSV), usn.py (native $J), eztools.py (MFTECmd/PECmd CSV), sysmon.py
  correlate.py     links tool calls to host events (time, path, process, content)
  approval.py      approval policy at the time of each call
  consistency.py   checks application records against the host
  report.py        HTML report, Timesketch JSONL, CSV, case.json
  evaluate.py      precision/recall against ground truth, with ablation
  baselines.py     scoring Autopsy/Plaso timelines and other tools' artifact lists as baselines
  bench.py         synthetic benchmark with exact ground truth and baselines
  demo.py          synthetic test case
  gui.py           the ToolTrace window
scripts/           setup_test_folders.py (test folders), collect_artifacts.ps1 (test VM collection), gt_logger.py (ground truth),
                   run_vm_eval.ps1 (scores a VM run), sanitise_case.py (cleans a case for publishing),
                   layout_inventory.py (records folder layouts without contents),
                   verify_real_evidence.ps1 and check_real_evidence.py (checks against real Windows evidence),
                   copy_ntfs_files.py (copies the raw $J and $MFT without KAPE)
scenarios/         scripted test scenarios
docs/results/      benchmark and speed results
tests/             pytest suite
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

`pytest` and `tooltrace bench` need no Windows machine. `scripts/` and `scenarios/` are only needed to repeat the real-machine tests (user manual, sections 11.3 and 11.4).

Every push to `main` builds `tooltrace.exe` with GitHub Actions and replaces the file on the single release.
