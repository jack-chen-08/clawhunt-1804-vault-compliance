"""Field-level envelope encryption: AES-256-GCM with key id in the header.

Ciphertext format: v1:<key_id>:<nonce_b64>:<ct_b64>:<tag_b64>

- per-record random 12-byte nonce (never reused)
- AAD binds table/column/token so a ciphertext cannot be moved to another row
- key_id travels with the record so rotation never needs bulk re-encryption
"""
from __future__ import annotations

import base64
import os
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = "v1"
NONCE_BYTES = 12


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def encrypt(plaintext: str, key: bytes, key_id: str, aad: bytes) -> str:
    if len(key) != 32:
        raise ValueError("AES-256-GCM needs a 32-byte key")
    nonce = os.urandom(NONCE_BYTES)
    blob = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    ct, tag = blob[:-16], blob[-16:]
    return ":".join([VERSION, key_id, _b64(nonce), _b64(ct), _b64(tag)])


def decrypt(ciphertext: str, key_lookup, aad: bytes) -> str:
    """key_lookup(key_id) -> bytes. Raises ValueError on bad envelope, InvalidTag on tamper."""
    parts = ciphertext.split(":")
    if len(parts) != 5 or parts[0] != VERSION:
        raise ValueError("malformed ciphertext envelope")
    _, key_id, nonce_b64, ct_b64, tag_b64 = parts
    key = key_lookup(key_id)
    nonce = _unb64(nonce_b64)
    if len(nonce) != NONCE_BYTES:
        raise ValueError("nonce must be 12 bytes")
    blob = _unb64(ct_b64) + _unb64(tag_b64)
    return AESGCM(key).decrypt(nonce, blob, aad).decode("utf-8")


def header_key_id(ciphertext: str) -> str:
    parts = ciphertext.split(":")
    if len(parts) != 5 or parts[0] != VERSION:
        raise ValueError("malformed ciphertext envelope")
    return parts[1]


def mask(value: str, kind: str) -> str:
    """Masking for list/detail views: 138****8000 / 王**."""
    if kind == "phone":
        return value[:3] + "****" + value[-4:] if len(value) >= 7 else "****"
    if kind == "name":
        return (value[0] + "*" * max(1, len(value) - 1)) if value else ""
    if kind == "bank_card":
        return value[:4] + "****" + value[-4:] if len(value) >= 8 else "****"
    if kind == "id_card":
        return value[:4] + "*" * 10 + value[-4:] if len(value) >= 10 else "****"
    return "****"


def aad_for(table: str, column: str, token: str) -> bytes:
    return f"{table}:{column}:{token}".encode("utf-8")


def new_key() -> bytes:
    return os.urandom(32)


def key_fingerprint(key: bytes) -> str:
    import hashlib

    return hashlib.sha256(key).hexdigest()[:12]


def _unused(x: Tuple[bytes, str]) -> None:  # pragma: no cover - typing helper
    pass
