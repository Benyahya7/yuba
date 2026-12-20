"""Static dashboard generator (Phase 2 — extends report.py's approach).

Reads every mission record on disk plus its audit log, and produces ONE
self-contained HTML page at ``reports/dashboard.html``: mission list with
states, findings totals by severity, per-mission severity counts, and
each mission's audit-chain validity. No server, no JavaScript, no
external assets — the page is generated from real on-disk data only.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import findings as findings_mod
from . import mission as mission_mod
from .audit import verify_chain
from .report import REPORTS_DIR

_SEV_CLASS = {"Critical": "crit", "High": "high", "Medium": "med",
              "Low": "low", "Info": "info"}


def collect_dashboard_data() -> dict:
    missions: list[dict] = []
    totals = {sev: 0 for sev in findings_mod.SEVERITIES}
    if mission_mod.MISSIONS_DIR.exists():
        for path in sorted(mission_mod.MISSIONS_DIR.glob("*.json")):
            try:
                mission = json.loads(path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            if "mission_id" not in mission:
                continue
            chain_ok, chain_msg = verify_chain(
                mission_mod.audit_path(mission["mission_id"]))
            counts = findings_mod.count_by_severity(
                mission.get("findings", []))
            for sev, n in counts.items():
                totals[sev] = totals.get(sev, 0) + n
            missions.append({
                "mission_id": mission["mission_id"],
                "name": mission.get("name", ""),
                "status": mission.get("status", ""),
                "scope_id": mission.get("scope_id", ""),
                "targets": mission.get("targets", []),
                "stages": mission.get("stages", []),
                "created_at": mission.get("created_at", ""),
                "finding_counts": counts,
                "suggestion_count": len(mission.get("suggestions", [])),
                "audit_chain_valid": chain_ok,
                "audit_chain_message": chain_msg,
            })
    return {"missions": missions, "finding_totals": totals}


def generate_dashboard() -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    data = collect_dashboard_data()
    totals = data["finding_totals"]
    total_findings = sum(totals.values())
    chains_valid = sum(1 for m in data["missions"] if m["audit_chain_valid"])

    sev_cells = "".join(
        f'<span class="badge {_SEV_CLASS[sev]}">{sev}: {totals[sev]}</span>'
        for sev in findings_mod.SEVERITIES)
    def _badges(m: dict) -> str:
        # Built outside the row f-string: backslashes inside f-string
        # expressions are a SyntaxError on Python < 3.12.
        return " ".join(
            '<span class="badge %s">%s: %s</span>' % (_SEV_CLASS[s], s, n)
            for s, n in m["finding_counts"].items() if n)

    rows = "\n".join(
        f"<tr><td>{html.escape(m['name'])}</td>"
        f"<td><code>{html.escape(m['mission_id'])}</code></td>"
        f"<td>{html.escape(m['status'])}</td>"
        f"<td>{html.escape(m['scope_id'])}</td>"
        f"<td>{html.escape(', '.join(m['targets']))}</td>"
        f"<td>{html.escape(', '.join(m['stages']))}</td>"
        f"<td>{_badges(m)}</td>"
        f"<td>{m['suggestion_count']}</td>"
        f"<td>{'VALID' if m['audit_chain_valid'] else 'INVALID — ' + html.escape(m['audit_chain_message'])}</td></tr>"
        for m in data["missions"]
    ) or '<tr><td colspan="9">No missions on disk yet.</td></tr>'

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Yuba by Benyahya — Dashboard</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}}
code{{font-size:.85em}}.badge{{display:inline-block;border-radius:.6em;padding:.05em .5em;margin:.1em;font-size:.85em;color:#fff}}
.crit{{background:#8b0000}}.high{{background:#d35400}}.med{{background:#b7950b;color:#000}}.low{{background:#2471a3}}.info{{background:#616a6b}}</style></head><body>
<h1>Yuba by Benyahya — Dashboard</h1>
<p><strong>Missions:</strong> {len(data['missions'])} &nbsp;|&nbsp;
<strong>Total findings:</strong> {total_findings} &nbsp;|&nbsp;
<strong>Audit chains valid:</strong> {chains_valid}/{len(data['missions'])}</p>
<p>{sev_cells}</p>
<table><tr><th>Name</th><th>Mission</th><th>Status</th><th>Scope</th><th>Targets</th><th>Stages</th><th>Findings</th><th>Suggestions</th><th>Audit chain</th></tr>{rows}</table>
<p><em>Static page generated from on-disk mission data by Yuba by Benyahya (Phase 2). Authorized testing only.</em></p>
</body></html>
"""
    out = REPORTS_DIR / "dashboard.html"
    out.write_text(doc, encoding="utf-8")
    return out
