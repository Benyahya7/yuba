"""Mission lifecycle — the approver gate.

States: PENDING_APPROVAL ──(approver signature)──▶ APPROVED ──▶ RUNNING ──▶ DONE

Creation requires a scope whose Ed25519 signature verifies. Approval requires
a signature from the separate *approver* key over the mission's identity
(mission_id + scope hash + targets + stages), so an approval cannot be
transplanted onto a different mission or a modified scope.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import keys, scope as scope_mod
from .audit import AuditLog

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MISSIONS_DIR = PROJECT_ROOT / "missions"

STATUS_PENDING = "PENDING_APPROVAL"
STATUS_APPROVED = "APPROVED"
STATUS_RUNNING = "RUNNING"
STATUS_DONE = "DONE"


class MissionError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def mission_path(mission_id: str) -> Path:
    return MISSIONS_DIR / f"{mission_id}.json"


def audit_path(mission_id: str) -> Path:
    return MISSIONS_DIR / f"{mission_id}.audit.jsonl"


def scope_hash(scope: dict) -> str:
    return hashlib.sha256(scope_mod.canonical_bytes(scope)).hexdigest()


def _approval_payload(mission: dict) -> bytes:
    body = {
        "mission_id": mission["mission_id"],
        "scope_hash": mission["scope_hash"],
        "targets": mission["targets"],
        "stages": mission["stages"],
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_mission(scope_path: str | Path, name: str, targets: list[str],
                   stages: list[str]) -> dict:
    """Create a mission. Raises unless the scope signature verifies."""
    scope = scope_mod.load_scope(scope_path)
    scope_mod.verify_scope(scope)  # hard gate: unsigned/invalid scope stops here
    for stage in stages:
        if not scope_mod.stage_in_scope(scope, stage):
            raise MissionError(
                f"stage {stage!r} is not allowed by scope {scope_mod.scope_id_of(scope)!r}"
            )
    mission_id = uuid.uuid4().hex[:12]
    mission = {
        "mission_id": mission_id,
        "name": name,
        "scope_id": scope_mod.scope_id_of(scope),
        "scope_hash": scope_hash(scope),
        "scope_snapshot": scope,
        "targets": targets,
        "stages": stages,
        "status": STATUS_PENDING,
        "created_at": _now(),
        "approval": None,
        "results": [],
    }
    MISSIONS_DIR.mkdir(parents=True, exist_ok=True)
    save_mission(mission)
    AuditLog(audit_path(mission_id)).append("mission.created", {
        "name": name,
        "scope_id": mission["scope_id"],
        "scope_hash": mission["scope_hash"],
        "targets": targets,
        "stages": stages,
    })
    return mission


def save_mission(mission: dict) -> None:
    mission_path(mission["mission_id"]).write_text(
        json.dumps(mission, indent=2, sort_keys=True), encoding="utf-8"
    )


def load_mission(mission_id: str) -> dict:
    path = mission_path(mission_id)
    if not path.exists():
        raise MissionError(f"mission not found: {mission_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def approve_mission(mission_id: str) -> dict:
    """Approver sign-off: signs the mission identity with the approver key."""
    mission = load_mission(mission_id)
    if mission["status"] != STATUS_PENDING:
        raise MissionError(
            f"mission {mission_id} is {mission['status']}, not {STATUS_PENDING}"
        )
    priv = keys.load_private_key("approver")
    sig = priv.sign(_approval_payload(mission))
    mission["approval"] = {
        "signed_by": keys.fingerprint("approver"),
        "signature": base64.b64encode(sig).decode("ascii"),
        "approved_at": _now(),
    }
    mission["status"] = STATUS_APPROVED
    save_mission(mission)
    AuditLog(audit_path(mission_id)).append("mission.approved", {
        "approver_fingerprint": mission["approval"]["signed_by"],
    })
    return mission


def verify_approval(mission: dict) -> None:
    """Raise MissionError unless the mission carries a valid approver signature."""
    if mission.get("status") not in (STATUS_APPROVED, STATUS_RUNNING, STATUS_DONE):
        raise MissionError(
            f"mission {mission['mission_id']} is {mission.get('status')} — "
            "not approved; the runner refuses to run it"
        )
    approval = mission.get("approval")
    if not approval or not approval.get("signature"):
        raise MissionError(f"mission {mission['mission_id']} has no approval record")
    try:
        sig = base64.b64decode(approval["signature"], validate=True)
    except Exception as exc:
        raise MissionError("approval signature is not valid base64") from exc
    pub = keys.load_public_key("approver")
    try:
        pub.verify(sig, _approval_payload(mission))
    except InvalidSignature as exc:
        raise MissionError(
            "approval signature INVALID — mission content changed after approval"
        ) from exc
