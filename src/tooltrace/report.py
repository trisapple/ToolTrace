"""Write case outputs.

  case.json        everything, machine-readable
  timeline.jsonl   Timesketch-compatible (message, datetime, timestamp_desc)
  timeline.csv     same timeline for spreadsheets
  report.html      self-contained report for the examiner
"""
from __future__ import annotations

import csv
import html
import json
from collections import Counter, defaultdict
from pathlib import Path

from .model import iso, to_jsonable
from .pipeline import Case


def write_all(case: Case, out_dir: str) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "case.json", "jsonl": out / "timeline.jsonl",
             "csv": out / "timeline.csv", "html": out / "report.html"}
    paths["json"].write_text(json.dumps(case_dict(case), indent=2), encoding="utf-8")
    rows = timeline_rows(case)
    with open(paths["jsonl"], "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with open(paths["csv"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["datetime", "timestamp_desc", "source", "message", "record_id",
                                          "linked_to", "approval"], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    paths["html"].write_text(render_html(case), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}


def case_dict(case: Case) -> dict:
    ctx = dict(case.context)
    ctx["mcp_processes"] = {k: list(v) for k, v in ctx.get("mcp_processes", {}).items()}
    return to_jsonable({
        "evidence_root": case.root, "generated": case.generated,
        "host_sources": case.host_sources, "apps": case.apps, "tool_calls": case.calls,
        "links": case.links, "approvals": case.approvals, "findings": case.findings,
        "context": ctx, "manifest": case.manifest, "host_event_count": len(case.events),
    })


def timeline_rows(case: Case) -> list[dict]:
    appr = {a.tool_call_id: a for a in case.approvals}
    links_by_event = defaultdict(list)
    for l in case.links:
        links_by_event[l.event_id].append(l)
    linked_events = set(links_by_event)
    rows = []
    for c in case.calls:
        if c.timestamp is None:
            continue
        a = appr.get(c.id)
        rows.append({"datetime": iso(c.timestamp), "timestamp_desc": "Tool call requested",
                     "source": f"tooltrace:{c.app}", "record_id": c.id,
                     "message": f"[{c.app}] {c.server or '-'}.{c.tool}({_args_short(c.arguments)})",
                     "approval": a.label if a else "", "data_type": "tooltrace:tool_call"})
    for e in case.events:
        if e.id not in linked_events:
            continue
        best = max(links_by_event[e.id], key=lambda l: l.score)
        rows.append({"datetime": iso(e.timestamp), "timestamp_desc": f"File {e.kind}",
                     "source": "tooltrace:host", "record_id": e.id,
                     "message": f"{e.kind} {e.path or e.name} ({best.level} link to {best.tool_call_id})",
                     "linked_to": best.tool_call_id, "data_type": "tooltrace:host_event"})
    for f in case.findings:
        if f.timestamp:
            rows.append({"datetime": iso(f.timestamp), "timestamp_desc": "Consistency finding",
                         "source": "tooltrace:finding", "record_id": f.kind,
                         "message": f"[{f.severity}] {f.message}", "data_type": "tooltrace:finding"})
    rows.sort(key=lambda r: r["datetime"])
    return rows


def _args_short(args: dict, n: int = 120) -> str:
    s = json.dumps({k: (v if not isinstance(v, str) or len(v) < 60 else v[:57] + "...")
                    for k, v in args.items()}, default=str)
    return s if len(s) <= n else s[:n] + "..."


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


# Each rule is a selector followed by its declarations. Every declaration is written as a
# rule of its own, so the style sheet needs no separators between declarations.
LIGHT = [
    (":root", "--bg:#fbfaf7", "--fg:#1d1f21", "--muted:#666", "--line:#ddd8cc", "--card:#fff", "--hi:#1f7a4d",
     "--mid:#b07d10", "--lo:#9a4d20", "--alert:#b3261e", "--warn:#9a6700", "--code:#f2efe8"),
    ("*", "box-sizing:border-box"),
    ("body", "margin:0", "background:var(--bg)", "color:var(--fg)",
     'font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif'),
    ("main", "max-width:1200px", "margin:0 auto", "padding:24px"),
    ("h1", "font-size:26px", "margin:0 0 4px"),
    ("h2", "font-size:19px", "margin:32px 0 10px", "border-bottom:1px solid var(--line)", "padding-bottom:6px"),
    (".muted", "color:var(--muted)"),
    (".cards", "display:grid", "grid-template-columns:repeat(auto-fit,minmax(150px,1fr))", "gap:10px", "margin-top:16px"),
    (".card", "background:var(--card)", "border:1px solid var(--line)", "border-radius:8px", "padding:12px"),
    (".card b", "display:block", "font-size:24px"),
    (".scroll", "overflow-x:auto"),
    ("table", "border-collapse:collapse", "width:100%", "background:var(--card)", "font-size:13.5px"),
    ("th,td", "border-bottom:1px solid var(--line)", "padding:6px 8px", "text-align:left", "vertical-align:top"),
    ("th", "position:sticky", "top:0", "background:var(--card)"),
    ("code", "background:var(--code)", "padding:1px 4px", "border-radius:4px", "font-size:12.5px", "word-break:break-all"),
    (".high", "color:var(--hi)", "font-weight:600"),
    (".medium", "color:var(--mid)", "font-weight:600"),
    (".low", "color:var(--lo)", "font-weight:600"),
    (".alert", "color:var(--alert)", "font-weight:600"),
    (".warning", "color:var(--warn)", "font-weight:600"),
    (".info", "color:var(--muted)", "font-weight:600"),
    ("td.args", "min-width:240px", "max-width:340px"),
    ("td.links", "min-width:360px"),
    ("td.tool", "min-width:180px", "max-width:260px"),
    ("td.appr", "min-width:220px", "max-width:300px"),
    (".src", "font-size:12px", "word-break:break-all"),
    ("td.nowrap", "white-space:nowrap"),
    ("details", "margin:2px 0"),
    ("summary", "cursor:pointer"),
    ("ul", "margin:4px 0 4px 18px", "padding:0"),
]
DARK = [
    (":root", "--bg:#171717", "--fg:#e8e6e1", "--muted:#9a9a9a", "--line:#333", "--card:#1f1f1f", "--hi:#5cc48f",
     "--mid:#e0b04a", "--lo:#e08a5a", "--alert:#ff7b72", "--warn:#e3b341", "--code:#262626"),
]


def _css(rules) -> str:
    return "\n".join(f"{selector}{{{decl}}}" for selector, *decls in rules for decl in decls)


CSS = "\n" + _css(LIGHT) + "\n@media (prefers-color-scheme:dark){\n" + _css(DARK) + "\n}\n"


def render_html(case: Case) -> str:
    appr = {a.tool_call_id: a for a in case.approvals}
    events = {e.id: e for e in case.events}
    links_by_call = defaultdict(list)
    for l in case.links:
        links_by_call[l.tool_call_id].append(l)
    call_ctx = case.context.get("call_context", {})
    sev = Counter(f.severity for f in case.findings)
    linked_calls = sum(1 for c in case.calls if links_by_call.get(c.id))
    p = []
    p.append(f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width, initial-scale=1'>"
             f"<title>ToolTrace report</title><style>{CSS}</style></head><body><main>")
    p.append(f"<h1>ToolTrace report</h1><div class='muted'>Evidence root <code>{_e(case.root)}</code> · "
             f"generated {_e(iso(case.generated.replace(microsecond=0)))}</div>")
    p.append("<div class='cards'>")
    for label, val in [("Tool calls", len(case.calls)), ("Calls linked to host", linked_calls),
                       ("Host events", len(case.events)), ("Alerts", sev.get("alert", 0)),
                       ("Warnings", sev.get("warning", 0))]:
        p.append(f"<div class='card'><b>{val}</b>{label}</div>")
    p.append("</div>")
    if not case.context.get("have_process_info"):
        p.append("<p class='muted'>No Sysmon data was supplied, so the process behind each file change is "
                 "inferred from time and path. Link confidence reflects this.</p>")

    from .apps.versions import summary as version_summary
    p.append("<h2>Applications</h2><div class='scroll'><table><tr><th>App</th><th>Found</th><th>Version</th>"
             "<th>Locations</th><th>MCP servers</th><th>Tool calls</th><th>Notes</th></tr>")
    for r in case.apps:
        servers = "".join(f"<li><code>{_e(s.name)}</code> {_e(s.command)} {_e(' '.join(s.args))}"
                          f"{' · approval ' + _e(s.approval_default) if s.approval_default else ''}</li>"
                          for s in r.servers)
        notes = "".join(f"<li>{_e(n)}</li>" for n in r.notes[:10])
        if r.permission_hints:
            notes += (f"<li>{len(r.permission_hints)} permission-like settings found "
                      f"(unverified, see case.json)</li>")
        p.append(f"<tr><td>{_e(r.app)}</td><td>{'yes' if r.installed else 'no'}</td>"
                 f"<td>{_e(version_summary(r)) if r.installed else ''}</td>"
                 f"<td>{'<br>'.join(_e(x) for x in r.locations)}</td><td><ul>{servers}</ul></td>"
                 f"<td>{len(r.tool_calls)}</td><td><ul>{notes}</ul></td></tr>")
    p.append("</table></div>")

    sessions = [(r.app, s) for r in case.apps for s in r.sessions]
    outputs = [(r.app, o) for r in case.apps for o in r.outputs]
    trusted = [(r.app, t) for r in case.apps for t in r.trusted_folders]
    if sessions or outputs or trusted:
        p.append("<h2>Agent sessions and outputs</h2>")
        if sessions:
            p.append("<div class='scroll'><table><tr><th>App</th><th>Session</th><th>Mode</th><th>Folders</th>"
                     "<th>Registry modified (UTC)</th></tr>")
            for app, s in sessions:
                p.append(f"<tr><td>{_e(app)}</td><td><code>{_e(s['id'])}</code></td><td>{_e(s['mode'])}</td>"
                         f"<td>{'<br>'.join(_e(f) for f in s['folders'])}</td><td>{_e(iso(s.get('registry_modified')))}</td></tr>")
            p.append("</table></div>")
            if any(s["mode"] == "remote" for _, s in sessions):
                p.append("<p class='muted'>Remote sessions run in the vendor's cloud. Their transcripts are not on "
                         "this disk. The evidence is the session registry, trusted folders, and output files.</p>")
        if trusted:
            p.append("<p>Trusted folders: " + ", ".join(f"<code>{_e(t['path'])}</code> ({_e(app)})" for app, t in trusted) + "</p>")
        if outputs:
            p.append("<div class='scroll'><table><tr><th>App</th><th>Output file</th><th>Size</th>"
                     "<th>Created (UTC)</th><th>Modified (UTC)</th><th>Session</th></tr>")
            for app, o in outputs:
                p.append(f"<tr><td>{_e(app)}</td><td><code>{_e(o['path'])}</code></td><td>{o['size']}</td>"
                         f"<td>{_e(iso(o['created']))}</td><td>{_e(iso(o['modified']))}</td><td>{_e(o.get('session') or '')}</td></tr>")
            p.append("</table></div>")

    p.append("<h2>Consistency findings</h2>")
    if case.findings:
        p.append("<div class='scroll'><table><tr><th>Severity</th><th>Time</th><th>Finding</th><th>Evidence</th></tr>")
        for f in case.findings:
            ev = ", ".join(f.evidence[:5] + f.related[:5])
            p.append(f"<tr><td class='{_e(f.severity)}'>{_e(f.severity)}</td><td>{_e(iso(f.timestamp))}</td>"
                     f"<td>{_e(f.message)}</td><td><code>{_e(ev)}</code></td></tr>")
        p.append("</table></div>")
    else:
        p.append("<p class='muted'>No inconsistencies found.</p>")

    p.append("<h2>Tool calls</h2><div class='scroll'><table><tr><th>Time (UTC)</th><th>App</th><th>Tool</th>"
             "<th>Arguments</th><th>Approval</th><th>Linked host events</th></tr>")
    from .consistency import journal_coverage, no_effect_reason
    coverage = journal_coverage(case.events)
    for c in case.calls:
        a = appr.get(c.id)
        ls = sorted(links_by_call.get(c.id, []), key=lambda l: -l.score)
        items = []
        for l in ls:
            e = events.get(l.event_id)
            desc = f"{e.kind} <code>{_e(e.path or e.name)}</code> at {_e(iso(e.timestamp))}" if e else _e(l.event_id)
            sig = ", ".join(f"{k} {v}" for k, v in l.signals.items())
            notes = "".join(f"<li>{_e(n)}</li>" for n in l.notes)
            items.append(f"<details><summary><span class='{l.level}'>{l.level} {l.score}</span> {desc}</summary>"
                         f"<ul><li>signals: {_e(sig)}</li>{notes}</ul></details>")
        for note in call_ctx.get(c.id, []):
            items.append(f"<div class='muted'>Prefetch: {_e(note)}</div>")
        appr_html = (f"<span title='{_e(a.basis)}'>{_e(a.label.replace('_', ' '))}</span>"
                     f"<div class='muted'>{_e(a.basis)} ({_e(a.confidence)} confidence)</div>") if a else ""
        tq = "" if c.timestamp_quality == "exact" else " <span class='muted'>(approx.)</span>"
        p.append(f"<tr><td class='nowrap'>{_e(iso(c.timestamp))}{tq}</td><td>{_e(c.app)}</td>"
                 f"<td class='tool'><code>{_e(c.server + '.' if c.server else '')}{_e(c.tool)}</code>{' <span class=alert>error</span>' if c.is_error else ''}"
                 f"<div class='muted src'>{_e(c.source)} #{_e(c.source_offset)}</div></td>"
                 f"<td class='args'><code>{_e(_args_short(c.arguments, 300))}</code></td><td class='appr'>{appr_html}</td>"
                 f"<td class='links'>{''.join(items) or f'<span class=muted>none. {_e(no_effect_reason(c, coverage))}</span>'}</td></tr>")
    p.append("</table></div>")

    p.append("<h2>Evidence manifest</h2><div class='scroll'><table><tr><th>File</th><th>App</th><th>Kind</th>"
             "<th>SHA-256</th><th>Size</th><th>Modified (UTC)</th></tr>")
    for m in case.manifest:
        p.append(f"<tr><td><code>{_e(m.path)}</code></td><td>{_e(m.app)}</td><td>{_e(m.kind)}</td>"
                 f"<td><code>{_e(m.sha256)}</code></td><td>{m.size}</td><td>{_e(iso(m.mtime))}</td></tr>")
    p.append("</table></div>")
    if case.host_sources:
        p.append("<h2>Host evidence sources</h2><ul>" + "".join(
            f"<li><code>{_e(k)}</code> · {v} events</li>" for k, v in case.host_sources.items()) + "</ul>")
    p.append("</main></body></html>")
    return "".join(p)
