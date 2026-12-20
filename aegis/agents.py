"""AI agent layer — Phase 2: six suggest-only agents.

Hard architectural rule (unchanged from Phase 1):

- Agents receive mission context + normalised findings and return
  *suggestions*: proposed next actions, each with a rationale, the
  evidence behind it, and the tool/stage it would need.
- Agents have NO reference to tool wrappers, the runner, or the
  dispatcher, and NO way to execute anything. There is deliberately no
  ``execute`` method on this interface and there never will be. This
  module imports neither ``tools`` nor ``runner`` nor ``dispatcher`` nor
  ``subprocess`` — a test asserts that.
- The only write an agent run performs is appending its suggestions to
  the mission record and an ``agents.suggested`` entry to the audit log.
  A human reviews suggestions and, if they choose, creates and approves a
  NEW mission through the existing gate. Suggestions never trigger a run.

Phase 2 implementation is a deterministic, offline, rule-based engine —
no LLM, no API keys, no network calls. An LLM-backed suggester can later
implement the same :class:`Agent` interface without touching the gate.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

from . import findings as findings_mod
from . import mission as mission_mod
from .audit import AuditLog


@dataclass
class Suggestion:
    action: str                      # what a human could choose to do next
    rationale: str                   # why
    agent: str = ""                  # which agent proposed it
    tool: str | None = None          # tool it would need, if any
    stage: str | None = None         # scope stage it would need (None = no
                                     # gated execution involved, e.g. reporting)
    target: str | None = None
    evidence: list[str] = field(default_factory=list)


class Agent:
    """Base class. Subclasses implement :meth:`suggest` ONLY."""

    name = "base"

    def suggest(self, mission_context: dict,
                evidence: list[dict]) -> list[Suggestion]:
        raise NotImplementedError


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


class ReconAgent(Agent):
    name = "recon"

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = []
        results = mission_context.get("results", [])
        nmap_ok = any(r.get("tool") == "nmap" and r.get("status") == "ok"
                      for r in results)
        if not nmap_ok:
            out.append(Suggestion(
                action="Run an nmap service/version scan of the in-scope targets",
                rationale="No successful nmap result exists for this mission "
                          "(tool unavailable or stage not run); service "
                          "enumeration is the base evidence every other "
                          "stage builds on.",
                agent=self.name, tool="nmap", stage="recon",
                evidence=[f"nmap results: "
                          f"{[r.get('status') for r in results if r.get('tool') == 'nmap']}"],
            ))
        if "vuln" not in mission_context.get("stages", []):
            out.append(Suggestion(
                action="Add a 'vuln' stage (nuclei) in a follow-up mission",
                rationale="This mission ran no vulnerability templates; "
                          "recon evidence alone cannot confirm weaknesses.",
                agent=self.name, tool="nuclei", stage="vuln",
                evidence=[f"mission stages: {mission_context.get('stages')}"],
            ))
        return out


class OSINTAgent(Agent):
    name = "osint"

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = []
        for target in mission_context.get("targets", []):
            if _is_ip(target) or "/" in target:
                out.append(Suggestion(
                    action=f"Look up ASN / ownership and reverse DNS for {target}",
                    rationale="Attribution context for an IP target is "
                              "gathered manually from public records before "
                              "any active follow-up.",
                    agent=self.name, tool=None, stage="recon", target=target,
                ))
            else:
                out.append(Suggestion(
                    action=f"Review certificate-transparency logs and "
                           f"enumerate subdomains of {target}",
                    rationale="Public CT logs reveal hostnames the client "
                              "may not have listed; any new host still "
                              "needs to be added to a signed scope before "
                              "active testing.",
                    agent=self.name, tool=None, stage="recon", target=target,
                ))
        return out


class VulnerabilityAgent(Agent):
    name = "vulnerability"

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = []
        for f in evidence:
            if f.get("severity") in ("Critical", "High"):
                out.append(Suggestion(
                    action=f"Validate '{f['title']}' on {f['target']} with a "
                           f"targeted nuclei template in a follow-up mission",
                    rationale="High-severity findings should be re-checked "
                              "with a focused template before they go in a "
                              "client report.",
                    agent=self.name, tool="nuclei", stage="vuln",
                    target=f["target"], evidence=[f["evidence"]],
                ))
        if not out:
            web_ports = [f for f in evidence
                         if f.get("tool") == "nmap"
                         and any(s in f["title"] for s in ("http", "https"))]
            for f in web_ports:
                out.append(Suggestion(
                    action=f"Run a baseline nuclei scan against the web "
                           f"service on {f['target']}",
                    rationale="A web service is exposed but no template "
                              "scan has covered it yet.",
                    agent=self.name, tool="nuclei", stage="vuln",
                    target=f["target"], evidence=[f["evidence"]],
                ))
        return out


class WebAgent(Agent):
    name = "web"

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = []
        web_targets = sorted({
            f["target"] for f in evidence
            if f.get("tool") == "nmap"
            and any(s in f["title"] for s in ("http", "https"))})
        for target in web_targets:
            out.append(Suggestion(
                action=f"Run nikto against the web service on {target}",
                rationale="Web server misconfigurations and known-bad "
                          "files are nikto's specialty.",
                agent=self.name, tool="nikto", stage="web", target=target))
            out.append(Suggestion(
                action=f"Run ffuf content discovery against {target}",
                rationale="Hidden paths (admin panels, backups, .env "
                          "files) are a common web exposure.",
                agent=self.name, tool="ffuf", stage="web", target=target))
        if web_targets and "exploit-sql" not in mission_context.get("stages", []):
            out.append(Suggestion(
                action="If the client authorises it, extend the signed "
                       "scope with stage 'exploit-sql' and test web "
                       "parameters with sqlmap",
                rationale="sqlmap is locked behind its own scope stage by "
                          "design; this mission's scope does not include "
                          "it, so no SQL-injection testing is permitted "
                          "yet.",
                agent=self.name, tool="sqlmap", stage="exploit-sql",
                target=web_targets[0]))
        return out


class NetworkAgent(Agent):
    name = "network"

    _RISKY = ("telnet", "ftp", "rlogin", "rsh")

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = []
        for f in evidence:
            if any(s in f["title"].lower() for s in self._RISKY):
                out.append(Suggestion(
                    action=f"Ask the client to disable or tunnel the "
                           f"cleartext service behind '{f['title']}' on "
                           f"{f['target']}, then re-run recon to verify",
                    rationale="Cleartext services expose credentials; the "
                              "fix is configuration, and verification is a "
                              "fresh gated recon mission.",
                    agent=self.name, tool="nmap", stage="recon",
                    target=f["target"], evidence=[f["evidence"]],
                ))
        ports_by_target: dict[str, int] = {}
        for f in evidence:
            if f.get("tool") == "nmap" and f["title"].startswith("Open port"):
                ports_by_target[f["target"]] = \
                    ports_by_target.get(f["target"], 0) + 1
        for target, count in sorted(ports_by_target.items()):
            if count > 3:
                out.append(Suggestion(
                    action=f"Review network segmentation for {target} "
                           f"({count} open ports observed)",
                    rationale="A broad exposed surface suggests the host "
                              "sits on a flat network segment.",
                    agent=self.name, tool=None, stage="recon", target=target,
                    evidence=[f"{count} open-port findings for {target}"],
                ))
        return out


class ReportingAgent(Agent):
    name = "reporting"

    def suggest(self, mission_context, evidence):
        out: list[Suggestion] = [Suggestion(
            action="Generate the mission report (JSON + HTML) and refresh "
                   "the dashboard",
            rationale="Every completed mission should leave a client-ready "
                      "report tied to its audit chain.",
            agent=self.name, tool=None, stage=None,
        )]
        counts = findings_mod.count_by_severity(evidence)
        if counts.get("Critical", 0):
            out.append(Suggestion(
                action=f"Escalate now: {counts['Critical']} Critical "
                       f"finding(s) — notify the client before the full "
                       f"report cycle",
                rationale="Critical findings carry active risk; waiting "
                          "for a periodic report would leave the client "
                          "exposed.",
                agent=self.name, tool=None, stage=None,
                evidence=[f"Critical findings: {counts['Critical']}"],
            ))
        return out


ALL_AGENTS: list[Agent] = [
    ReconAgent(), OSINTAgent(), VulnerabilityAgent(),
    WebAgent(), NetworkAgent(), ReportingAgent(),
]


def run_agents(mission_id: str) -> list[dict]:
    """Run every agent over a mission and persist their suggestions.

    Writes ONLY to the mission record (``mission["suggestions"]``) and the
    audit log (``agents.suggested``). Never calls the runner, a
    dispatcher, or a tool wrapper — suggestions are inert until a human
    acts on them through the gate.
    """
    mission = mission_mod.load_mission(mission_id)
    findings = mission.get("findings")
    if findings is None:
        findings = findings_mod.normalize_results(mission.get("results", []))
    suggestions: list[dict] = []
    for agent in ALL_AGENTS:
        for s in agent.suggest(mission, findings):
            suggestions.append(asdict(s))
    mission["suggestions"] = suggestions
    mission_mod.save_mission(mission)
    AuditLog(mission_mod.audit_path(mission_id)).append("agents.suggested", {
        "count": len(suggestions),
        "agents": [a.name for a in ALL_AGENTS],
    })
    return suggestions
