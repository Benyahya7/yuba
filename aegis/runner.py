"""Mission runner — the only code path that executes tools.

Before anything runs, the runner re-verifies, in order:

1. the mission's approver signature (mission must be APPROVED);
2. the scope snapshot embedded in the mission still verifies against the
   scope signer's key, and its hash matches the hash recorded at creation;
3. **every** target is inside the signed scope;
4. **every** requested stage is allowed by the scope and has a tool
   integration.

Any failure aborts the whole mission before a single tool executes, and the
refusal itself is written to the audit log.

Execution itself is delegated to a dispatcher (Phase 2: local by default;
a Kali VM dispatcher slots in behind the same interface later). The local
dispatcher re-runs the same gate checks before calling any wrapper —
defence in depth. After execution, raw results are normalised into
findings by :mod:`aegis.findings` and stored on the mission record.
"""

from __future__ import annotations

from . import findings as findings_mod
from . import mission as mission_mod
from . import scope as scope_mod
from . import tools
from .audit import AuditLog
from .dispatcher import Dispatcher, LocalDispatcher


class RunnerRefused(Exception):
    """Raised when the gate stops a mission. The refusal is audit-logged."""


def run_mission(mission_id: str, dispatcher: Dispatcher | None = None) -> dict:
    mission = mission_mod.load_mission(mission_id)
    log = AuditLog(mission_mod.audit_path(mission_id))
    dispatcher = dispatcher or LocalDispatcher()

    def refuse(reason: str) -> RunnerRefused:
        log.append("runner.refused", {"reason": reason})
        return RunnerRefused(reason)

    # 1. Approver gate.
    try:
        mission_mod.verify_approval(mission)
    except mission_mod.MissionError as exc:
        raise refuse(str(exc)) from exc

    # 2. Scope integrity: embedded snapshot must verify and match creation hash.
    scope = mission["scope_snapshot"]
    try:
        scope_mod.verify_scope(scope)
    except scope_mod.ScopeError as exc:
        raise refuse(f"embedded scope failed verification: {exc}") from exc
    if mission_mod.scope_hash(scope) != mission["scope_hash"]:
        raise refuse("embedded scope hash does not match the hash recorded at creation")

    # 3 + 4. Targets and stages against the signed scope — all-or-nothing.
    for target in mission["targets"]:
        if not scope_mod.target_in_scope(scope, target):
            raise refuse(f"target OUT OF SCOPE: {target}")
    for stage in mission["stages"]:
        if not scope_mod.stage_in_scope(scope, stage):
            raise refuse(f"stage not allowed by scope: {stage}")
        if stage not in tools.STAGE_TOOLS:
            raise refuse(f"stage {stage!r} has no tool integration")

    mission["status"] = mission_mod.STATUS_RUNNING
    mission_mod.save_mission(mission)
    log.append("runner.started", {"targets": mission["targets"],
                                  "stages": mission["stages"],
                                  "dispatcher": dispatcher.name})

    results = []
    for stage in mission["stages"]:
        for result in dispatcher.dispatch(mission, stage):
            results.append(result)
            if result["status"] == "tool_unavailable":
                log.append("tool.unavailable", {"tool": result["tool"],
                                                "target": result["target"],
                                                "detail": result["detail"]})
            else:
                log.append("tool.executed", {"tool": result["tool"],
                                              "target": result["target"],
                                              "status": result["status"]})
    mission["results"] = results

    findings = findings_mod.normalize_results(results)
    mission["findings"] = findings
    log.append("findings.parsed", {
        "count": len(findings),
        "by_severity": findings_mod.count_by_severity(findings),
    })

    mission["status"] = mission_mod.STATUS_DONE
    mission_mod.save_mission(mission)
    log.append("runner.finished", {"result_count": len(results),
                                   "finding_count": len(findings)})
    return mission
