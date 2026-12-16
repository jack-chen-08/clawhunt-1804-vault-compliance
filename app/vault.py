"""Personal-data vault: tokenize / detokenize on top of app.crypto + app.kms.

The database only ever holds `vault_<32 hex>` tokens on business tables and
`v1:<key_id>:...` ciphertext here.  Plaintext never touches a column.
"""
from __future__ import annotations

import sqlite3
import uuid
from typing import Dict, Optional

from . import audit, crypto
from .clock import Clock
from .kms import KMS

TABLE = "vault_entry"
COLUMN = "value"


class VaultNotFound(Exception):
    def __init__(self, token: str) -> None:
        super().__init__(f"token not found: {token}")
        self.token = token


class TenantMismatch(Exception):
    pass


def tokenize(conn: sqlite3.Connection, kms: KMS, value: str, kind: str, clock: Clock) -> str:
    """Encrypt one value and return an opaque token.  Two calls on the same
    plaintext produce different ciphertexts (fresh nonce) and different tokens."""
    token = "vault_" + uuid.uuid4().hex
    key_id = kms.current_key_id()
    key = kms.get_key(key_id)
    aad = crypto.aad_for(TABLE, COLUMN, token)
    ciphertext = crypto.encrypt(value, key, key_id, aad)
    conn.execute(
        "INSERT INTO vault_entry(token, type, ciphertext, key_id, created_at) VALUES (?,?,?,?,?)",
        (token, kind, ciphertext, key_id, clock.iso_now()),
    )
    return token


def detokenize(conn: sqlite3.Connection, kms: KMS, token: str) -> str:
    row = conn.execute("SELECT token, type, ciphertext, key_id FROM vault_entry WHERE token=?", (token,)).fetchone()
    if row is None:
        raise VaultNotFound(token)
    aad = crypto.aad_for(TABLE, COLUMN, token)
    try:
        return crypto.decrypt(row["ciphertext"], kms.get_key, aad)
    except ValueError:
        raise
    except Exception as exc:  # InvalidTag from cryptography
        raise ValueError(f"decryption failed for {token}: {exc}") from exc


def mask_value(conn: sqlite3.Connection, kms: KMS, token: str) -> str:
    """Masked rendering for list/detail views (never plaintext)."""
    row = conn.execute("SELECT type FROM vault_entry WHERE token=?", (token,)).fetchone()
    if row is None:
        return "****"
    return crypto.mask(detokenize(conn, kms, token), row["type"])


def entry(conn: sqlite3.Connection, token: str) -> Optional[Dict]:
    row = conn.execute(
        "SELECT token, type, key_id, created_at, ciphertext FROM vault_entry WHERE token=?", (token,)
    ).fetchone()
    return dict(row) if row else None


def delete(conn: sqlite3.Connection, token: str) -> bool:
    cur = conn.execute("DELETE FROM vault_entry WHERE token=?", (token,))
    return cur.rowcount > 0


def log_detokenize(
    conn: sqlite3.Connection, clock: Clock, *, operator: str, token: str, reason: str, result: str, reason_code: str = ""
) -> None:
    audit.append(
        conn,
        at=clock.iso_now(),
        operator=operator,
        action="detokenize",
        target=token,
        payload={"reason": reason, "result": result, "reason_code": reason_code},
    )
