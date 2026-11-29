"""Score ToolTrace output against a ground-truth log from a scripted run.

Ground truth CSV columns:
  step, timestamp (ISO-8601 UTC), actor ("tool" or "human"), app, tool, path,
  expected_approval (approved_individually / auto_approved, blank for humans)

Link metrics: every linked host event is attributed to the closest
ground-truth action on the same path (within the tolerance). If that action
was performed by a tool of the same app, the action counts as found (TP).
Otherwise the link is a false positive, for example a human edit wrongly
attributed to a tool. Tool actions with no link are false negatives.
Links to events outside the run (before the first ground-truth action or
after the last, beyond the tolerance) are not scored: the ground truth says
nothing about them.

Approval: each tool action with an expected label is judged on the call
linked to it. When no call is linked, the closest call of the same app that
names the file is used, so a label is never credited to an unrelated call.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from datetime import timedelta

from .correlate import atomic_target
from .evidence import norm_path, parse_timestamp
from .model import ToolCall
from .pipeline import Case


@dataclass
class Scores:
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float
    approval_correct: int
    approval_total: int

    @property
    def approval_accuracy(self) -> float:
        return self.approval_correct / self.approval_total if self.approval_total else 0.0


def load_truth(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["ts"] = parse_timestamp(r.get("timestamp"))
        r["npath"] = norm_path(r.get("path"))
        r["actor"] = (r.get("actor") or "").strip().lower()
    return rows


def same_file(event_path: str | None, truth_path: str | None) -> bool:
    """Full paths must match. An event whose folder could not be resolved (only a name, or "?\\dir\\name"
    from the journal) matches a ground-truth path that ends with the part that is known.

    The temporary file of an atomic save (name.tmp.<pid>.<hex>) counts as the file it becomes, as it does
    when linking: on a real run every Claude Code Write left one, and each was scored as a false link."""
    ep = norm_path(atomic_target(event_path) or event_path)
    if not ep or not truth_path:
        return False
    if re.match(r"^[a-z]:\\", ep):
        return ep == truth_path
    known = ep.lstrip("?\\")
    return bool(known) and (truth_path == known or truth_path.endswith("\\" + known))


def _attribute(case: Case, truth: list[dict], tol: timedelta):
    """Attribute every linked host event to the closest ground-truth action on the same file.

    Returns the rows found (by id), the call linked to each found row, the rows a link wrongly attributed to a
    tool (by id, with the call), and the number of false links.
    """
    calls = {c.id: c for c in case.calls}
    events = {e.id: e for e in case.events}
    rows = [r for r in truth if r["npath"] and r["ts"] is not None]
    start = min((r["ts"] for r in rows), default=None)
    end = max((r["ts"] for r in rows), default=None)
    matched_rows, fp = set(), 0
    linked_call: dict[int, ToolCall] = {}
    wrong: dict[int, list[ToolCall]] = {}
    for link in case.links:
        call, event = calls.get(link.tool_call_id), events.get(link.event_id)
        if call is None or event is None:
            continue
        if start is not None and not (start - tol <= event.timestamp <= end + tol):
            continue
        near = [r for r in rows if same_file(event.path or event.name, r["npath"])
                and abs(event.timestamp - r["ts"]) <= tol]
        if not near:
            fp += 1
            continue
        r = min(near, key=lambda r: abs(event.timestamp - r["ts"]))
        if r["actor"] == "tool" and r.get("app") == call.app:
            matched_rows.add(id(r))
            prev = linked_call.get(id(r))
            if prev is None or abs(call.timestamp - r["ts"]) < abs(prev.timestamp - r["ts"]):
                linked_call[id(r)] = call
        else:
            fp += 1
            wrong.setdefault(id(r), []).append(call)
    return matched_rows, linked_call, wrong, fp


def _judged_call(case: Case, r: dict, linked_call: dict, tol: timedelta) -> ToolCall | None:
    """The call an approval label is judged on: the linked one, else the closest same-app call naming the file."""
    best = linked_call.get(id(r))
    if best is None:
        name = (r["npath"] or "").rsplit("\\", 1)[-1]
        cands = [c for c in case.calls if c.app == r.get("app") and c.timestamp
                 and abs(c.timestamp - r["ts"]) <= tol * 2 and name and name in str(c.arguments).lower()]
        best = min(cands, key=lambda c: abs(c.timestamp - r["ts"])) if cands else None
    return best


def score(case: Case, truth: list[dict], tolerance: float = 60.0) -> Scores:
    tol = timedelta(seconds=tolerance)
    tool_rows = [r for r in truth if r["actor"] == "tool" and r["npath"]]
    matched_rows, linked_call, _, fp = _attribute(case, truth, tol)
    tp = len(matched_rows)
    fn = len(tool_rows) - tp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    appr = {a.tool_call_id: a for a in case.approvals}
    correct = total = 0
    for r in truth:
        exp = (r.get("expected_approval") or "").strip()
        if not exp or r["ts"] is None:
            continue
        total += 1
        best = _judged_call(case, r, linked_call, tol)
        a = appr.get(best.id) if best else None
        if a and a.label == exp:
            correct += 1
    return Scores(tp, fp, fn, round(precision, 3), round(recall, 3), round(f1, 3), correct, total)


def step_results(case: Case, truth: list[dict], tolerance: float = 60.0) -> list[dict]:
    """Pass or fail for every step of a scripted run, with the reason.

    tool step      passes when its file change is linked to a call of the same app and, when the step expects an
                   approval label, that call has it.
    human step     passes when no link attributes the person's change to a tool. A step with an
                   expected_finding (tampering) passes only when ToolTrace reports a finding of that kind
                   ("a|b" accepts either) within the tolerance of the step.
    skipped step   is reported with its note and neither passes nor fails.
    """
    tol = timedelta(seconds=tolerance)
    matched_rows, linked_call, wrong, _ = _attribute(case, truth, tol)
    appr = {a.tool_call_id: a for a in case.approvals}
    out = []
    for r in truth:
        res = {"step": r.get("step"), "actor": r["actor"], "app": r.get("app") or "", "path": r.get("path") or "",
               "note": r.get("note") or ""}
        if r["actor"] == "skipped" or r["ts"] is None:
            out.append(res | {"result": "skipped", "detail": r.get("note") or "skipped when recorded"})
            continue
        if r["actor"] == "tool":
            exp = (r.get("expected_approval") or "").strip()
            call = _judged_call(case, r, linked_call, tol)
            label = appr[call.id].label if call and call.id in appr else None
            if id(r) not in matched_rows:
                same_app = [c for c in case.calls if c.app == r.get("app") and c.timestamp
                            and abs(c.timestamp - r["ts"]) <= tol * 2]
                if not same_app:
                    why = f"no {r.get('app')} tool call was recorded on this computer near this time"
                elif call is None:
                    why = f"{len(same_app)} {r.get('app')} call(s) near this time, none naming this file"
                else:
                    why = f"call {call.id} names the file, but no change to it was linked within {tolerance:g} s"
                name = (r["npath"] or "").rsplit("\\", 1)[-1]
                naming = [c for c in case.calls if c.app == r.get("app") and c.timestamp and name
                          and name in str(c.arguments).lower()]
                if call is None and naming:
                    c = min(naming, key=lambda c: abs(c.timestamp - r["ts"]))
                    secs = (c.timestamp - r["ts"]).total_seconds()
                    why += (f"; the closest call naming this file ({c.id}) is {abs(secs):.0f} s "
                            f"{'before' if secs < 0 else 'after'} the logged time, so check the logged time")
                out.append(res | {"result": "fail", "detail": "not found: " + why, "approval": label or ""})
            elif exp and label != exp:
                out.append(res | {"result": "fail", "detail": f"found, but approval {label} (expected {exp})",
                                  "approval": label or ""})
            else:
                out.append(res | {"result": "pass", "approval": label or "",
                                  "detail": f"linked to {linked_call[id(r)].id}" + (f", approval {label}" if exp else "")})
            continue
        bad = wrong.get(id(r), [])
        kinds = [k.strip() for k in (r.get("expected_finding") or "").split("|") if k.strip()]
        if kinds:
            hits = [f for f in case.findings if f.kind in kinds and f.timestamp
                    and abs(f.timestamp - r["ts"]) <= tol]
            if hits:
                out.append(res | {"result": "pass", "detail": f"{hits[0].kind}: {hits[0].message[:140]}"})
            else:
                out.append(res | {"result": "fail", "detail": f"no {' or '.join(kinds)} finding near this time"})
        elif bad:
            out.append(res | {"result": "fail", "detail": f"the person's change was attributed to {bad[0].id}"})
        else:
            out.append(res | {"result": "pass", "detail": "not attributed to any tool"})
    return out
