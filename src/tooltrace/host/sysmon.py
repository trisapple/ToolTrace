"""Sysmon event log parser (Microsoft-Windows-Sysmon%4Operational.evtx).

Uses the optional python-evtx package. Event IDs used:
  1  process creation         (process tree, command lines)
  2  file creation time changed
  11 file created / overwritten
  23 file deleted (archived)  26 file delete detected
Sysmon is the one source that ties a file change to the process that made it.
"""
from __future__ import annotations

from contextlib import ExitStack
import re
from collections import Counter
import xml.etree.ElementTree as ET

from ..evidence import parse_timestamp
from ..model import HostEvent

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
FILE_EVENTS = {2: "modify", 11: "create", 23: "delete", 26: "delete"}
PROVIDER = "Microsoft-Windows-Sysmon"


def parse_sysmon_xml_records(xml_records, source: str) -> list[HostEvent]:
    events: list[HostEvent] = []
    sysmon_records, others = 0, Counter()
    for idx, xml in xml_records:
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            continue
        sysn = root.find(f"{NS}System")
        if sysn is None:
            continue
        prov = sysn.find(f"{NS}Provider")
        name = prov.get("Name", "") if prov is not None else ""
        if name != PROVIDER:               # other logs reuse the same event IDs for other things
            others[name or "unknown"] += 1
            continue
        sysmon_records += 1
        try:
            eid = int(sysn.findtext(f"{NS}EventID") or 0)
        except ValueError:
            continue
        if eid != 1 and eid not in FILE_EVENTS:
            continue
        data = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")}
        ts = parse_timestamp(data.get("UtcTime", "").replace(" ", "T") + "Z") if data.get("UtcTime") else None
        if ts is None:
            tc = sysn.find(f"{NS}TimeCreated")
            ts = parse_timestamp(tc.get("SystemTime")) if tc is not None else None
        if ts is None:
            continue
        pid = data.get("ProcessId")
        common = dict(process=data.get("Image"), process_guid=_guid(data.get("ProcessGuid")),
                      pid=int(pid) if pid and pid.isdigit() else None, source=source,
                      source_offset=idx)
        if eid == 1:
            events.append(HostEvent(id=f"sysmon:{idx}", timestamp=ts, kind="process",
                                    name=(data.get("Image") or "").split("\\")[-1],
                                    command_line=data.get("CommandLine"),
                                    parent_process=data.get("ParentImage"),
                                    parent_guid=_guid(data.get("ParentProcessGuid")),
                                    reasons=["ProcessCreate"], **common))
        else:
            target = data.get("TargetFilename")
            events.append(HostEvent(id=f"sysmon:{idx}", timestamp=ts, kind=FILE_EVENTS[eid],
                                    path=target, name=(target or "").split("\\")[-1],
                                    reasons=[f"SysmonEvent{eid}"], **common))
    if not sysmon_records and others:
        top = ", ".join(n for n, _ in others.most_common(3))
        raise RuntimeError(f"{source} has no Sysmon events: its records come from {top}. "
                           "Choose Microsoft-Windows-Sysmon%4Operational.evtx.")
    return events


def _guid(g: str | None) -> str | None:
    return re.sub(r"[{}]", "", g).lower() if g else None


def parse_sysmon_evtx(path: str, notes: list[str] | None = None) -> list[HostEvent]:
    """Damage partway through keeps the records before it and adds a line to notes (or fails without notes).
    Single records that cannot be decoded are skipped and counted in notes; an empty log adds a note too."""
    try:
        import Evtx.Evtx as evtx
    except ImportError as e:  # pragma: no cover - depends on optional package
        raise RuntimeError("Sysmon parsing needs python-evtx: pip install python-evtx") from e

    def unreadable(e: Exception, done: int) -> RuntimeError:
        where = f" after {done} records" if done else ""
        return RuntimeError(f"{path} could not be read as a Windows event log{where} ({type(e).__name__}: {e}). "
                            "Export the Sysmon Operational log again, or copy the .evtx file itself.")

    state = {"read": 0, "skipped": 0, "error": None}

    def damaged(e: Exception) -> bool:
        """Note damage after some records were read, or raise if none were (or no notes were asked for)."""
        done = state["read"] + state["skipped"]
        if not done or notes is None:
            raise unreadable(e, done) from e
        notes.append(f"{path} is damaged after record {done}: the {done} records before it were read, "
                     f"anything after it was not ({type(e).__name__}: {e}).")
        return True

    def records(log):
        # Read chunk by chunk (64 KB blocks of records), to tell how many the header says there should be.
        try:
            expected = log.get_file_header().chunk_count()
            chunks = iter(log.chunks())
        except Exception as e:  # not an event log at all
            raise unreadable(e, 0) from e
        seen = 0
        while True:
            try:
                chunk = next(chunks)
                recs = iter(chunk.records())
            except StopIteration:
                break
            except Exception as e:  # python-evtx raises assorted errors on damaged or non-evtx files
                damaged(e)
                return
            seen += 1
            while True:
                try:
                    r = next(recs)
                except StopIteration:
                    break
                except Exception as e:
                    damaged(e)
                    return
                try:
                    item = (r.record_num(), r.xml())
                except Exception as e:  # one record python-evtx cannot decode: skip it, keep the rest
                    state["skipped"] += 1
                    state["error"] = state["error"] or e
                    continue
                state["read"] += 1
                yield item
        if seen < expected:
            # python-evtx stops quietly at the end of a file cut short (a partial copy or download).
            damaged(EOFError(f"the file ends after chunk {seen} of the {expected} its header lists"))

    with ExitStack() as stack:
        try:
            log = stack.enter_context(evtx.Evtx(path))
        except Exception as e:
            raise unreadable(e, 0) from e
        events = parse_sysmon_xml_records(records(log), path)
    if notes is not None:
        if state["skipped"]:
            e = state["error"]
            notes.append(f"{path}: {state['skipped']} of {state['read'] + state['skipped']} records could not be "
                         f"decoded and were skipped ({type(e).__name__}: {e}); the others were read.")
        if not state["read"] and not state["skipped"]:
            notes.append(f"{path} has no records at all, so Sysmon was not writing events when it was exported. "
                         "Check that the Sysmon service and its driver are running (on ARM64 Windows, install "
                         "Sysmon64a.exe rather than Sysmon64.exe).")
    return events


class ProcessTree:
    """Process creation events indexed by GUID, for launch-chain analysis."""

    def __init__(self, events: list[HostEvent]):
        self.by_guid = {e.process_guid: e for e in events
                        if e.kind == "process" and e.process_guid and "ProcessCreate" in e.reasons}

    def ancestors(self, guid: str | None, limit: int = 12) -> list[HostEvent]:
        chain, seen = [], set()
        cur = self.by_guid.get(guid) if guid else None
        while cur is not None and len(chain) < limit and cur.process_guid not in seen:
            seen.add(cur.process_guid)
            chain.append(cur)
            cur = self.by_guid.get(cur.parent_guid)
        return chain
