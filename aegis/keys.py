"""Ed25519 key management.

Two independent keypairs exist by design:

- ``scope_signer`` — signs scope policies. A mission cannot be created from a
  scope that does not verify against this key.
- ``approver`` — signs mission approvals. A mission cannot run until an
  approval signed with this key exists.

Private keys live in ``keys/`` (gitignored). Key material is NEVER printed,
logged, or included in any output of this program.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = PROJECT_ROOT / "keys"

ROLES = ("scope_signer", "approver")


def _priv_path(role: str) -> Path:
    return KEYS_DIR / f"{role}.key.pem"


def _pub_path(role: str) -> Path:
    return KEYS_DIR / f"{role}.pub.pem"


def generate_keypair(role: str, overwrite: bool = False) -> Path:
    """Generate and store a keypair for ``role``. Returns the public key path."""
    if role not in ROLES:
        raise ValueError(f"unknown key role: {role!r} (expected one of {ROLES})")
    priv_path, pub_path = _priv_path(role), _pub_path(role)
    if priv_path.exists() and not overwrite:
        raise FileExistsError(f"key for role {role!r} already exists: {priv_path}")
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    return pub_path


def load_private_key(role: str) -> Ed25519PrivateKey:
    path = _priv_path(role)
    if not path.exists():
        raise FileNotFoundError(
            f"no private key for role {role!r} at {path} — run `aegis keygen` first"
        )
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_public_key(role: str) -> Ed25519PublicKey:
    path = _pub_path(role)
    if not path.exists():
        raise FileNotFoundError(f"no public key for role {role!r} at {path}")
    return serialization.load_pem_public_key(path.read_bytes())


def fingerprint(role: str) -> str:
    """Short SHA-256 fingerprint of the role's public key (safe to display)."""
    import hashlib

    raw = load_public_key(role).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return hashlib.sha256(raw).hexdigest()[:16]
