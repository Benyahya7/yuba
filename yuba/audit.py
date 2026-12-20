"""Hash-chained, append-only audit log.

Each mission has one JSONL audit file. Every entry looks like:

    {"seq": 3, "ts": "...", "event": "mission.approved", "data": {...},
     "prev_hash": "<sha256 of previous entry>", "hash": "<sha256 of this entry>"}

``hash`` = SHA-256 over ``prev_hash`` + the canonical JSON of the entry
without its own ``hash`` field. Editing, deleting, or reordering any entry
breaks the chain and is detected by :func:`verify_chain`.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS_HASH = "0" * 64


def _entry_hash(entry_without_hash: dict) -> str:
    payload = entry_without_hash["prev_hash"] + json.dumps(
        {k: v for k, v in entry_without_hash.items() if k != "prev_hash"},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _read_entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        entries = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries

    def append(self, event: str, data: dict | None = None) -> dict:
        entries = self._read_entries()
        prev_hash = entries[-1]["hash"] if entries else GENESIS_HASH
        entry = {
            "seq": len(entries),
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "data": data or {},
            "prev_hash": prev_hash,
        }
        entry["hash"] = _entry_hash(entry)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def entries(self) -> list[dict]:
        return self._read_entries()


def verify_chain(path: str | Path) -> tuple[bool, str]:
    """Return (ok, message). Detects edits, deletions, and reordering."""
    path = Path(path)
    if not path.exists():
        return False, f"audit log not found: {path}"
    entries = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            return False, f"line {i} is not valid JSON — log has been tampered with"
    prev_hash = GENESIS_HASH
    for i, entry in enumerate(entries):
        if entry.get("seq") != i:
            return False, f"entry {i}: seq mismatch (expected {i}, got {entry.get('seq')}) — entries deleted or reordered"
        if entry.get("prev_hash") != prev_hash:
            return False, f"entry {i}: prev_hash mismatch — chain broken before this entry"
        claimed = entry.get("hash")
        body = {k: v for k, v in entry.items() if k != "hash"}
        if _entry_hash(body) != claimed:
            return False, f"entry {i}: hash mismatch — entry content was modified after writing"
        prev_hash = claimed
    return True, f"chain intact: {len(entries)} entries verified"
