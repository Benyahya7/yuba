"""Yuba web page — the easy face of the platform (Phase 3).

A local web page that anybody can use: no commands, no tool names, no
jargon. It is only a front-end — every button goes through the exact
same gated code paths as the command line:

- "Create the check"  → build a scope, sign it with the scope key on
  this computer (:func:`aegis.scope.sign_scope`), create a mission
  (:func:`aegis.mission.create_mission`) → status PENDING_APPROVAL.
  Nothing runs.
- "Approve"           → :func:`aegis.mission.approve_mission` with the
  approver key on this computer.
- "Run the check"     → :func:`aegis.runner.run_mission`, which
  re-verifies the signature, the approval, and the scope all over
  again before any tool is touched. The gate is not weakened — the
  page cannot approve or run anything the CLI could not.
- The **Tools** section (Phase 4) shows each check engine as Ready /
  Not installed and offers a "Get the free tools" button
  (:mod:`aegis.toolsetup`) that downloads the free portable builds
  from their official sources. Downloading never runs anything.

Safety properties of the page itself:

- Standard library only (``http.server``); binds **127.0.0.1 only** —
  it is not reachable from any other computer.
- No external assets, no JavaScript, no network calls; works offline.
- Private keys never leave this computer and are never shown on any
  page (only the one-click setup button creates them, via
  :mod:`aegis.keys`).

Run it with::

    python -m aegis.cli serve            # then open http://127.0.0.1:8765
    python -m aegis.webui --port 8765
"""

from __future__ import annotations

import html
import re
import uuid
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import agents as agents_mod
from . import dashboard as dashboard_mod
from . import keys, mission as mission_mod
from . import report as report_mod
from . import scope as scope_mod
from . import tools as tools_mod
from . import toolsetup as toolsetup_mod
from .audit import AuditLog
from .runner import RunnerRefused, run_mission

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCOPES_DIR = PROJECT_ROOT / "scopes"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

PRODUCT = "Yuba"
TAGLINE = ("Check a computer or a website for security problems — "
           "safely, and only with approval.")

# ---------------------------------------------------------------------------
# Plain-language vocabulary (the ONLY words the page ever shows)
# ---------------------------------------------------------------------------

STATUS_WORDS = {
    mission_mod.STATUS_PENDING: "Waiting for approval",
    mission_mod.STATUS_APPROVED: "Approved",
    mission_mod.STATUS_RUNNING: "Running",
    mission_mod.STATUS_DONE: "Finished",
}

# Checkbox name -> (scope stage, label, one-line explanation)
CHECK_OPTIONS = [
    ("check_running", "recon", "See what's running",
     "Find which programs are switched on and can be reached."),
    ("check_weaknesses", "vuln", "Look for known weaknesses",
     "Compare what is there against a list of known problems."),
    ("check_website", "web", "Check the website",
     "Look over the website for unsafe settings and hidden pages."),
]
DANGER_OPTION = (
    "check_database", "exploit-sql",
    "Try to break into the database (advanced)",
    "A stronger test that tries to trick the website's database into "
    "giving up information. Only for websites you own. It stays off "
    "unless you switch it on here.",
)
ALL_OPTIONS = CHECK_OPTIONS + [DANGER_OPTION]
STAGE_LABELS = {stage: label for _, stage, label, _ in ALL_OPTIONS}

TOOL_PLAIN_NAMES = {
    "nmap": "Program scan",
    "nuclei": "Known-weakness scan",
    "nikto": "Website check",
    "ffuf": "Hidden-page search",
    "sqlmap": "Database break-in test",
}

RISK_WORDS = {
    "Critical": "very serious risk",
    "High": "high risk",
    "Medium": "medium risk",
    "Low": "low risk",
    "Info": "just for information",
}

_SEV_CLASS = {"Critical": "crit", "High": "high", "Medium": "med",
              "Low": "low", "Info": "info"}

_TARGET_OK = re.compile(r"^[A-Za-z0-9.\-/:]+$")
_MISSION_ID_OK = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def plain_finding(finding: dict) -> str:
    """One plain-English sentence for a finding, ending with its risk.

    Written from the finding's tool + title + severity; falls back to
    the finding's own title when no plainer sentence fits.
    """
    title = str(finding.get("title", "")).strip()
    tool = str(finding.get("tool", ""))
    sev = str(finding.get("severity", "Info"))
    low = title.lower()
    target = str(finding.get("target", ""))
    evidence = str(finding.get("evidence", ""))
    if tool == "nmap" and "cleartext" in low:
        sentence = ("An old-style program is running that sends "
                    "passwords and data with no protection")
    elif tool == "nmap" and "ftp" in low:
        sentence = ("A file-transfer program is running that sends "
                    "data with no protection")
    elif tool == "nmap" and low.startswith("open port"):
        sentence = ("A program is running and can be reached from the "
                    f"network ({evidence})" if evidence else
                    "A program is running and can be reached from the network")
    elif tool == "nuclei":
        sentence = f"A known weakness was found: {title}"
    elif tool == "nikto" and "outdated" in low:
        sentence = "An outdated program is running on the website"
    elif tool == "nikto":
        sentence = f"Something on the website could be set up more safely: {title}"
    elif tool == "ffuf" and "sensitive path" in low:
        sentence = ("A sensitive page or file on the website can be "
                    f"opened by anyone: {target}")
    elif tool == "ffuf" and "protected path" in low:
        sentence = f"A private page exists on the website, and it is locked: {target}"
    elif tool == "ffuf":
        sentence = f"A page was found on the website: {target}"
    elif tool == "sqlmap" and "injection" in low:
        sentence = ("The website's database can be tricked into "
                    "giving up information")
    elif tool == "sqlmap":
        sentence = "We learned which database program the website uses"
    else:
        sentence = title or "Something was found"
    if len(sentence) > 300:
        sentence = sentence[:297] + "…"
    return f"{sentence} — {RISK_WORDS.get(sev, 'just for information')}"


def plain_result_line(result: dict) -> str:
    """One plain line describing how one part of a check went."""
    name = TOOL_PLAIN_NAMES.get(str(result.get("tool", "")),
                                str(result.get("tool", "Check")))
    status = result.get("status")
    if status == "ok":
        return f"{name}: ran and finished."
    if status == "tool_unavailable":
        if tools_mod.is_windows():
            return (f"{name}: could not run — the tool it needs is not "
                    "installed on this computer yet. You can get it "
                    "free from the Tools section on the home page.")
        return (f"{name}: could not run — the tool it needs is not "
                "installed on the scanning computer yet.")
    if status == "timeout":
        return f"{name}: took too long and was stopped."
    return f"{name}: ran into a problem and did not finish."


def display_status(mission: dict) -> str:
    """Plain status word for a mission, including 'Refused'.

    The runner never changes a refused mission's stored status, so a
    refusal is recognised from the audit record: the last runner event
    is a refusal and the check never finished.
    """
    status = mission.get("status", "")
    if status == mission_mod.STATUS_APPROVED:
        try:
            events = [e["event"] for e in AuditLog(
                mission_mod.audit_path(mission["mission_id"])).entries()]
        except Exception:  # noqa: BLE001 — display must never crash the page
            events = []
        runner_events = [e for e in events if e.startswith("runner.")]
        if runner_events and runner_events[-1] == "runner.refused":
            return "Refused"
    return STATUS_WORDS.get(status, status)


def _plain_refusal(reason: str) -> str:
    if "not approved" in reason or "PENDING_APPROVAL" in reason:
        return ("This check has not been approved yet, so nothing ran. "
                "Approve it first, then run it.")
    if "OUT OF SCOPE" in reason or "not allowed by scope" in reason:
        return ("This check asked for something that was not in the "
                "signed permission for it, so Yuba refused and nothing ran.")
    if "signature" in reason.lower():
        return ("The signed permission for this check did not pass its "
                "safety check, so Yuba refused and nothing ran.")
    return ("Yuba refused to run this check and nothing ran. "
            "The details are in the check's record.")


# ---------------------------------------------------------------------------
# Actions — these are the UI's handlers; the HTTP layer only calls these.
# Each one goes through the existing gated code paths, unchanged.
# ---------------------------------------------------------------------------

def keys_ready() -> bool:
    """True when both safety keypairs already exist on this computer."""
    return all((keys.KEYS_DIR / f"{role}.key.pem").exists()
               for role in keys.ROLES)


def handle_setup() -> list[str]:
    """One-click setup: create any missing keypairs via aegis.keys."""
    ready = []
    for role in keys.ROLES:
        try:
            keys.generate_keypair(role)
        except FileExistsError:
            pass
        ready.append(role)
    return ready


def handle_get_tools() -> list[dict]:
    """The 'Get the free tools' button: download the free engines
    that are missing (aegis.toolsetup). Downloads only — nothing is
    run, and downloads never approve or start a check."""
    return toolsetup_mod.download_free_tools()


def _clean_target(raw: str) -> str:
    target = (raw or "").strip()
    for scheme in ("https://", "http://"):
        if target.lower().startswith(scheme):
            target = target[len(scheme):]
            break
    target = target.rstrip("/")
    if not target:
        raise ValueError("Please type the address of a computer or website.")
    if len(target) > 255 or not _TARGET_OK.match(target) or ".." in target:
        raise ValueError(
            "That address does not look right. Use an address like "
            "192.168.1.10 or example.com.")
    return target


def stages_from_form(form: dict) -> list[str]:
    """Map the plain checkboxes to scope stages, in a fixed order."""
    return [stage for name, stage, _, _ in ALL_OPTIONS if form.get(name)]


def handle_new_check(form: dict) -> dict:
    """Create a check: build + sign a scope, create the mission.

    The mission is left PENDING_APPROVAL — this handler never approves
    and never runs anything.
    """
    if not keys_ready():
        raise ValueError(
            "Yuba is not set up yet. Go back to the home page and use "
            "the 'Set up Yuba' button first.")
    target = _clean_target(form.get("target", ""))
    stages = stages_from_form(form)
    if not stages:
        raise ValueError("Please choose at least one kind of check.")
    name = (form.get("name") or "").strip()[:80] or f"Check of {target}"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", target).strip("-")[:24] or "target"
    scope = {
        "scope_id": f"yuba-{date.today().isoformat()}-{slug}-{uuid.uuid4().hex[:6]}",
        "client": "Created on this computer with the Yuba web page",
        "targets": [target],
        "stages": stages,
        "expires": (date.today() + timedelta(days=30)).isoformat(),
        "notes": ("Permission for this check, signed on this computer "
                  "by the Yuba web page. Only the address above may be "
                  "checked, and only in the ways ticked."),
    }
    signed = scope_mod.sign_scope(scope)  # signs with the local scope key
    SCOPES_DIR.mkdir(parents=True, exist_ok=True)
    scope_path = SCOPES_DIR / f"{scope['scope_id']}.json"
    import json as _json
    scope_path.write_text(_json.dumps(signed, indent=2, sort_keys=True),
                          encoding="utf-8")
    return mission_mod.create_mission(scope_path, name, [target], stages)


def handle_approve(mission_id: str) -> dict:
    """Approve a check with the local approver key (existing gate path)."""
    return mission_mod.approve_mission(mission_id)


def handle_run(mission_id: str) -> tuple[dict, str | None]:
    """Run a check through the real runner.

    Returns (mission, plain refusal message or None). A refusal is not
    an error of the page — the gate doing its job — so it is reported
    in plain words and nothing has run.
    """
    try:
        mission = run_mission(mission_id)
    except RunnerRefused as exc:
        return mission_mod.load_mission(mission_id), _plain_refusal(str(exc))
    # Suggest-only ideas for what to check next (never execute anything).
    try:
        agents_mod.run_agents(mission_id)
        mission = mission_mod.load_mission(mission_id)
    except Exception:  # noqa: BLE001 — ideas are a bonus, never block a run
        pass
    return mission, None


def handle_ideas(mission_id: str) -> list[dict]:
    """Record the agents' suggestions for a mission (suggest-only)."""
    return agents_mod.run_agents(mission_id)


def _load_mission_or_none(mission_id: str) -> dict | None:
    if not _MISSION_ID_OK.match(mission_id or ""):
        return None
    try:
        return mission_mod.load_mission(mission_id)
    except mission_mod.MissionError:
        return None


def _list_missions() -> list[dict]:
    missions: list[dict] = []
    if mission_mod.MISSIONS_DIR.exists():
        import json as _json
        for path in mission_mod.MISSIONS_DIR.glob("*.json"):
            try:
                m = _json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if "mission_id" in m:
                missions.append(m)
    missions.sort(key=lambda m: m.get("created_at", ""), reverse=True)
    return missions


# ---------------------------------------------------------------------------
# Page rendering (plain language, inline CSS, no external assets, no JS)
# ---------------------------------------------------------------------------

_CSS = """
body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;
padding:0 1rem;line-height:1.5;color:#1a1a1a;background:#fdfdfa}
h1{font-size:1.9rem;margin-bottom:.2rem}h2{margin-top:2rem}
.tag{color:#555;margin-top:0}
a{color:#1d4ed8}
.card{border:1px solid #ddd;border-radius:.6rem;padding:1rem 1.2rem;
margin:1rem 0;background:#fff}
.chip{display:inline-block;border-radius:.6em;padding:.05em .55em;
margin:.1em .15em;font-size:.85em;color:#fff}
.crit{background:#8b0000}.high{background:#d35400}.med{background:#b7950b;color:#000}
.low{background:#2471a3}.info{background:#616a6b}
.status{font-weight:600}
.btn{display:inline-block;background:#1d4ed8;color:#fff;border:0;
border-radius:.5rem;padding:.7rem 1.4rem;font-size:1.05rem;cursor:pointer}
.btn:hover{background:#1e40af}
.btn.secondary{background:#e5e7eb;color:#111}
.btn.danger{background:#b91c1c}
label.check{display:block;border:1px solid #ddd;border-radius:.6rem;
padding:.8rem 1rem;margin:.6rem 0;background:#fff;cursor:pointer}
label.check input{transform:scale(1.3);margin-right:.6rem}
label.check .why{display:block;color:#555;margin-left:1.9rem;font-size:.95em}
.dangerzone{border:2px solid #b91c1c;border-radius:.6rem;padding:.4rem 1rem 1rem;
margin-top:1.2rem;background:#fff7f7}
.dangerzone h3{color:#b91c1c}
input[type=text]{width:100%;box-sizing:border-box;padding:.6rem;
font-size:1rem;border:1px solid #bbb;border-radius:.4rem}
.notice{border-radius:.6rem;padding:.8rem 1rem;margin:1rem 0}
.notice.good{background:#e8f5e9;border:1px solid #66bb6a}
.notice.bad{background:#fdecea;border:1px solid #e57373}
.notice.info{background:#e8eefc;border:1px solid #90a4e8}
small{color:#555}
table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #eee;padding:.45rem .4rem;text-align:left;vertical-align:top}
"""


def _page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>{html.escape(title)} — {PRODUCT}</title>"
            f"<style>{_CSS}</style></head><body>{body}</body></html>")


def _severity_chips(mission: dict) -> str:
    from . import findings as findings_mod
    counts = findings_mod.count_by_severity(mission.get("findings", []))
    chips = "".join(
        f'<span class="chip {_SEV_CLASS[sev]}">{sev}: {n}</span>'
        for sev, n in counts.items() if n)
    return chips or '<span class="chip info">No findings yet</span>'


def _notice(text: str | None, kind: str = "info") -> str:
    if not text:
        return ""
    return f'<div class="notice {kind}">{html.escape(text)}</div>'


_TOOL_STATUS_WORDS = {
    "ready": "Ready",
    "not_installed": "Not installed",
    "advanced": "Advanced",
}


def _render_tools_section() -> str:
    """The Tools section: each engine, Ready or not, in plain words,
    plus the 'Get the free tools' button when something free is
    missing. Driven by aegis.toolsetup."""
    rows = []
    for entry in toolsetup_mod.tool_status():
        note = ""
        if entry["note"]:
            note_text = html.escape(entry["note"])
            url = toolsetup_mod.NMAP_DOWNLOAD_URL
            if entry["tool"] == "nmap" and url in entry["note"]:
                note_text = note_text.replace(
                    html.escape(url),
                    f'<a href="{html.escape(url)}">the official nmap '
                    "download page</a>")
            note = f"<br><small>{note_text}</small>"
        word = _TOOL_STATUS_WORDS.get(entry["status"], entry["status"])
        rows.append(
            f"<tr><td><strong>{html.escape(entry['plain_name'])}</strong>"
            f"{note}</td>"
            f"<td class=\"status\">{html.escape(word)}</td></tr>")
    button = ""
    if toolsetup_mod.any_downloadable_missing():
        button = (
            '<form method="post" action="/tools/get">'
            "<p>Some of the engines are free to download, with no "
            "installer and nothing extra. This button gets them from "
            "their official homes and puts them in Yuba's tools "
            "folder. Downloading a tool never runs it — a tool is "
            "only ever used inside a check you approved.</p>"
            '<button class="btn" type="submit">Get the free tools</button>'
            "</form>")
    return ('<div class="card"><h2>Tools</h2>'
            "<p>These are the engines that do the actual checking. "
            "A check can only run the engines that are ready.</p>"
            "<table><tr><th>Engine</th><th>Status</th></tr>"
            + "".join(rows) + "</table>" + button + "</div>")


def render_home(notice: str | None = None, notice_kind: str = "info") -> str:
    body = [f"<h1>{PRODUCT}</h1><p class=\"tag\">{html.escape(TAGLINE)}</p>",
            _notice(notice, notice_kind)]
    if not keys_ready():
        body.append(
            '<div class="card"><h2>First, set up Yuba</h2>'
            "<p>One click creates Yuba's safety keys on this computer. "
            "They are what make sure nothing can be checked without a "
            "signed permission and an approval. The keys never leave "
            "this computer.</p>"
            '<form method="post" action="/setup">'
            '<button class="btn" type="submit">Set up Yuba</button>'
            "</form></div>")
    else:
        body.append(
            '<p><a href="/new"><button class="btn" type="button">'
            "Start a new check</button></a></p>")
    body.append(_render_tools_section())
    missions = _list_missions()
    body.append("<h2>Your checks</h2>")
    if not missions:
        body.append("<p>No checks yet. Start your first one above.</p>")
    else:
        rows = []
        for m in missions:
            created = str(m.get("created_at", ""))[:10]
            rows.append(
                f"<tr><td><a href=\"/mission/{html.escape(m['mission_id'])}\">"
                f"{html.escape(str(m.get('name', '')))}</a><br>"
                f"<small>{html.escape(', '.join(m.get('targets', [])))}"
                f" · {html.escape(created)}</small></td>"
                f"<td class=\"status\">{html.escape(display_status(m))}</td>"
                f"<td>{_severity_chips(m)}</td></tr>")
        body.append("<table><tr><th>Check</th><th>Status</th>"
                    "<th>Findings</th></tr>" + "".join(rows) + "</table>")
    body.append(
        "<p><small>Yuba only checks computers and websites you own or "
        "have permission to check. Nothing ever runs without approval, "
        "and every step is written into a tamper-proof record. "
        '<a href="/dashboard">See the overview page</a>.</small></p>')
    return _page("Home", "".join(body))


def render_new_check(error: str | None = None) -> str:
    boxes = []
    for name, _stage, label, why in CHECK_OPTIONS:
        boxes.append(
            f'<label class="check"><input type="checkbox" name="{name}" value="on">'
            f"<strong>{html.escape(label)}</strong>"
            f'<span class="why">{html.escape(why)}</span></label>')
    d_name, _d_stage, d_label, d_why = DANGER_OPTION
    danger = (
        '<div class="dangerzone"><h3>Stronger test — off by default</h3>'
        f'<label class="check"><input type="checkbox" name="{d_name}" value="on">'
        f"<strong>{html.escape(d_label)}</strong>"
        f'<span class="why">{html.escape(d_why)}</span></label></div>')
    body = (
        "<h1>Start a new check</h1>"
        + _notice(error, "bad")
        + '<form method="post" action="/new">'
        "<p><label><strong>What should Yuba check?</strong><br>"
        "Type the address of a computer or a website — one you own or "
        "have permission to check.<br>"
        '<input type="text" name="target" placeholder="e.g. 192.168.1.10 or example.com" required>'
        "</label></p>"
        "<p><label>Give this check a name (you can leave this empty)<br>"
        '<input type="text" name="name" placeholder="e.g. My laptop">'
        "</label></p>"
        "<h2>What should the check do?</h2>"
        + "".join(boxes) + danger
        + '<div class="notice info">Creating a check does not run '
        "anything. On the next page you will be asked to approve it, "
        "and nothing can run before you do.</div>"
        '<p><button class="btn" type="submit">Create the check</button> '
        '<a href="/">Back to all checks</a></p></form>')
    return _page("Start a new check", body)


def render_mission(mission_id: str, notice: str | None = None,
                   notice_kind: str = "info") -> str | None:
    mission = _load_mission_or_none(mission_id)
    if mission is None:
        return None
    status_word = display_status(mission)
    checks = ", ".join(STAGE_LABELS.get(s, s) for s in mission.get("stages", []))
    body = [f"<h1>{html.escape(str(mission.get('name', 'Check')))}</h1>",
            _notice(notice, notice_kind)]
    body.append(
        f"<p><strong>Checking:</strong> "
        f"{html.escape(', '.join(mission.get('targets', [])))}<br>"
        f"<strong>What it does:</strong> {html.escape(checks)}<br>"
        f"<strong>Status:</strong> <span class=\"status\">"
        f"{html.escape(status_word)}</span></p>")

    status = mission.get("status")
    if status == mission_mod.STATUS_PENDING:
        body.append(
            '<div class="card"><h2>Approve this check</h2>'
            "<p>Nothing has run yet. When you approve, Yuba signs this "
            "check with the approver key kept on this computer. Only "
            "then can it be run — and only against the address above, "
            "only in the ways listed above.</p>"
            f'<form method="post" action="/mission/{mission_id}/approve">'
            '<button class="btn" type="submit">Approve this check</button>'
            "</form></div>")
    elif status == mission_mod.STATUS_APPROVED:
        body.append(
            '<div class="card"><h2>Run this check</h2>'
            "<p>This check is approved. Running it will test the address "
            "above in the ways listed. Before anything runs, Yuba "
            "checks the signed permission and the approval all over "
            "again.</p>"
            f'<form method="post" action="/mission/{mission_id}/run">'
            '<button class="btn" type="submit">Run the check</button>'
            "</form></div>")

    results = mission.get("results", [])
    if results:
        lines = "".join(f"<li>{html.escape(plain_result_line(r))}</li>"
                        for r in results)
        body.append(f"<h2>How the check went</h2><ul>{lines}</ul>")

    findings = mission.get("findings", [])
    if status == mission_mod.STATUS_DONE:
        body.append("<h2>What Yuba found</h2>")
        if findings:
            items = []
            for f in findings:
                sev = str(f.get("severity", "Info"))
                items.append(
                    f'<li><span class="chip {_SEV_CLASS.get(sev, "info")}">'
                    f"{html.escape(sev)}</span> "
                    f"{html.escape(plain_finding(f))}<br>"
                    f"<small>On {html.escape(str(f.get('target', '')))}"
                    + (f" — {html.escape(str(f.get('evidence', '')))}"
                       if f.get("evidence") else "")
                    + "</small></li>")
            body.append("<ul>" + "".join(items) + "</ul>")
        else:
            body.append("<p>Nothing was found. (If a part of the check "
                        "could not run, that is explained above.)</p>")

        suggestions = mission.get("suggestions", [])
        body.append("<h2>Ideas for what to check next</h2>")
        if suggestions:
            items = "".join(
                f"<li><strong>{html.escape(str(s.get('action', '')))}</strong>"
                + (f"<br><small>{html.escape(str(s.get('rationale', '')))}</small>"
                   if s.get("rationale") else "")
                + "</li>"
                for s in suggestions)
            body.append("<ul>" + items + "</ul>")
        else:
            body.append(
                "<p>No ideas recorded yet.</p>"
                f'<form method="post" action="/mission/{mission_id}/ideas">'
                '<button class="btn secondary" type="submit">'
                "Get ideas for what to check next</button></form>")
        body.append(
            "<p><small>These ideas come from Yuba's helpers. They are "
            "only ideas — they never run by themselves. To act on one, "
            "a person creates a new check and approves it.</small></p>")

    body.append(
        f'<p><a href="/report/{mission_id}">Open the full report</a> · '
        '<a href="/dashboard">See the overview page</a> · '
        '<a href="/">Back to all checks</a></p>')
    return _page(str(mission.get("name", "Check")), "".join(body))


# ---------------------------------------------------------------------------
# HTTP layer — routing only; all work happens in the handlers above.
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "Yuba/3"

    def log_message(self, *args):  # keep the terminal quiet
        pass

    def _send_html(self, page: str, status: int = 200) -> None:
        data = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        parsed = parse_qs(raw)
        return {k: v[0] for k, v in parsed.items()}

    # -- GET -------------------------------------------------------------
    def do_GET(self):  # noqa: N802 (http.server naming)
        path = urlparse(self.path).path
        if path == "/":
            self._send_html(render_home())
        elif path == "/new":
            self._send_html(render_new_check())
        elif path == "/dashboard":
            dash = dashboard_mod.generate_dashboard()
            self._send_html(dash.read_text(encoding="utf-8"))
        elif path.startswith("/mission/"):
            page = render_mission(path[len("/mission/"):])
            if page is None:
                self._send_html(_page("Not found",
                                      "<h1>Check not found</h1>"
                                      '<p><a href="/">Back to all checks</a></p>'),
                                status=404)
            else:
                self._send_html(page)
        elif path.startswith("/report/"):
            mission_id = path[len("/report/"):]
            if _load_mission_or_none(mission_id) is None:
                self._send_html(_page("Not found", "<h1>Check not found</h1>"),
                                status=404)
            else:
                _json_path, html_path = report_mod.generate_report(mission_id)
                self._send_html(html_path.read_text(encoding="utf-8"))
        else:
            self._send_html(_page("Not found", "<h1>Page not found</h1>"),
                            status=404)

    # -- POST ------------------------------------------------------------
    def do_POST(self):  # noqa: N802 (http.server naming)
        path = urlparse(self.path).path
        if path == "/setup":
            handle_setup()
            self._redirect("/")
        elif path == "/tools/get":
            results = handle_get_tools()
            lines = "; ".join(str(r.get("detail", "")) for r in results)
            failed = any(r.get("status") == "error" for r in results)
            self._send_html(render_home(
                notice=f"Tools: {lines}" if lines else None,
                notice_kind="bad" if failed else "good"))
        elif path == "/new":
            try:
                mission = handle_new_check(self._form())
            except ValueError as exc:
                self._send_html(render_new_check(error=str(exc)), status=400)
            else:
                self._redirect(f"/mission/{mission['mission_id']}")
        elif path.startswith("/mission/"):
            parts = path.strip("/").split("/")
            if len(parts) == 3:
                mission_id, action = parts[1], parts[2]
                if _load_mission_or_none(mission_id) is None:
                    self._send_html(
                        _page("Not found", "<h1>Check not found</h1>"),
                        status=404)
                    return
                if action == "approve":
                    try:
                        handle_approve(mission_id)
                        note, kind = ("Approved. Nothing has run yet — "
                                      "run the check when you are ready."), "good"
                    except Exception as exc:  # noqa: BLE001
                        note, kind = f"Could not approve: {exc}", "bad"
                    page = render_mission(mission_id, note, kind)
                elif action == "run":
                    _mission, refusal = handle_run(mission_id)
                    if refusal:
                        page = render_mission(mission_id, refusal, "bad")
                    else:
                        page = render_mission(
                            mission_id,
                            "The check has finished. What it found is "
                            "listed below.", "good")
                elif action == "ideas":
                    try:
                        handle_ideas(mission_id)
                        page = render_mission(
                            mission_id,
                            "Ideas recorded below. Remember: they never "
                            "run by themselves.", "good")
                    except Exception as exc:  # noqa: BLE001
                        page = render_mission(
                            mission_id, f"Could not get ideas: {exc}", "bad")
                else:
                    page = None
                if page is None:
                    self._send_html(
                        _page("Not found", "<h1>Page not found</h1>"),
                        status=404)
                else:
                    self._send_html(page)
                return
            self._send_html(_page("Not found", "<h1>Page not found</h1>"),
                            status=404)
        else:
            self._send_html(_page("Not found", "<h1>Page not found</h1>"),
                            status=404)


def make_server(port: int = DEFAULT_PORT,
                host: str = DEFAULT_HOST) -> ThreadingHTTPServer:
    """Create the server (127.0.0.1 only) without starting it."""
    return ThreadingHTTPServer((host, port), _Handler)


def serve(port: int = DEFAULT_PORT, host: str = DEFAULT_HOST) -> None:
    server = make_server(port, host)
    print(f"{PRODUCT} is ready. Open this page in your browser:")
    print(f"  http://{host}:{server.server_address[1]}/")
    print("Only this computer can see it. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="yuba-ui", description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    serve(port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
