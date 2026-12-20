"""Scope policy: the authorization contract for every mission.

A scope is a JSON (or YAML) document:

    {
      "scope_id": "client-x-2026-01",
      "client": "Example Corp",
      "targets": ["192.168.1.0/24", "10.0.0.5", "lab.example.com"],
      "stages": ["recon"],                # allowed tool stages
      "expires": "2026-12-31",            # optional ISO date
      "_signature": "<base64 Ed25519 signature over the canonical scope>"
    }

The signature covers the canonical form of everything except ``_signature``
itself. Any later edit — one character — invalidates it. A mission cannot be
created from an unsigned or invalidly signed scope; there is no override flag.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from datetime import date
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import keys

SIG_FIELD = "_signature"
SIGNER_FIELD = "_signed_by"

# Tool stages this platform knows about. A scope may only allow a subset.
# "exploit-sql" (Phase 2) is deliberately its OWN stage, separate from "web"
# and "vuln": sqlmap stays locked unless a signed scope explicitly lists it.
KNOWN_STAGES = ("recon", "web", "vuln", "exploit", "exploit-sql")


class ScopeError(Exception):
    """Raised whenever a scope is missing, malformed, unsigned, or invalid."""


def canonical_bytes(scope: dict) -> bytes:
    """Deterministic bytes that get signed/verified (signature fields excluded)."""
    body = {k: v for k, v in scope.items() if k not in (SIG_FIELD, SIGNER_FIELD)}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def load_scope(path: str | Path) -> dict:
    path = Path(path)
    if not path.exists():
        raise ScopeError(f"scope file not found: {path}")
    text = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        import yaml

        scope = yaml.safe_load(text)
    else:
        scope = json.loads(text)
    if not isinstance(scope, dict):
        raise ScopeError("scope file must contain a JSON/YAML object")
    return scope


def validate_structure(scope: dict) -> None:
    for field in ("scope_id", "targets", "stages"):
        if field not in scope:
            raise ScopeError(f"scope is missing required field: {field}")
    if not isinstance(scope["targets"], list) or not scope["targets"]:
        raise ScopeError("scope.targets must be a non-empty list")
    unknown = [s for s in scope["stages"] if s not in KNOWN_STAGES]
    if unknown:
        raise ScopeError(f"scope lists unknown stage(s): {unknown} (known: {KNOWN_STAGES})")
    exp = scope.get("expires")
    if exp:
        try:
            exp_date = date.fromisoformat(str(exp))
        except ValueError as exc:
            raise ScopeError(f"scope.expires is not an ISO date: {exp!r}") from exc
        if exp_date < date.today():
            raise ScopeError(f"scope expired on {exp_date.isoformat()}")


def sign_scope(scope: dict) -> dict:
    """Return a copy of ``scope`` with a fresh Ed25519 signature attached."""
    validate_structure(scope)
    priv = keys.load_private_key("scope_signer")
    sig = priv.sign(canonical_bytes(scope))
    signed = dict(scope)
    signed[SIG_FIELD] = base64.b64encode(sig).decode("ascii")
    signed[SIGNER_FIELD] = keys.fingerprint("scope_signer")
    return signed


def verify_scope(scope: dict) -> None:
    """Raise ScopeError unless the scope carries a valid signer signature."""
    validate_structure(scope)
    sig_b64 = scope.get(SIG_FIELD)
    if not sig_b64:
        raise ScopeError("scope is UNSIGNED — a mission cannot be created from it")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise ScopeError("scope signature is not valid base64") from exc
    pub = keys.load_public_key("scope_signer")
    try:
        pub.verify(sig, canonical_bytes(scope))
    except InvalidSignature as exc:
        raise ScopeError(
            "scope signature INVALID — the scope was modified after signing "
            "or was signed by a different key"
        ) from exc


def scope_id_of(scope: dict) -> str:
    return str(scope["scope_id"])


def target_in_scope(scope: dict, target: str) -> bool:
    """True if ``target`` (host, IP, or CIDR) is fully covered by the scope.

    - Exact hostname / IP entries match literally.
    - IP targets match if they fall inside a scoped CIDR/IP entry.
    - CIDR targets match only if they are a subnet of a scoped CIDR entry.
    """
    target = target.strip()
    entries = [str(e).strip() for e in scope["targets"]]
    if target in entries:
        return True
    try:
        target_net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False  # a hostname that isn't listed literally is out of scope
    for entry in entries:
        try:
            entry_net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue  # hostname entry; literal match already handled above
        if target_net.version != entry_net.version:
            continue
        if target_net.subnet_of(entry_net):
            return True
    return False


def stage_in_scope(scope: dict, stage: str) -> bool:
    return stage in scope.get("stages", [])
