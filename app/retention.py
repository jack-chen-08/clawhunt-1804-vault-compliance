"""Retention, deletion and consent revocation.

Everything is driven by an injected clock so tests can jump 91 days ahead and
watch the cleanup job do the right thing:

  * candidate whose retention_until < now  -> anonymise + purge vault entries
  * conversation older than 30 days        -> delete
  * minor (under 18)                       -> retention_until = created + 24h, cleaned first
  * consent revoked                        -> immediate cascade delete, row kept anonymous for audit
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from . import audit, vault
from .authz import parse_token
from .clock import Clock, iso
from .kms import KMS

CONVERSATION_RETENTION_DAYS = 30
CANDIDATE_RETENTION_DAYS = 90
MINOR_RETENTION_HOURS = 24


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _log_deletion(conn: sqlite3.Connection, *, table: str, row_id: str, mode: str, reason: str, at: str, operator: str) -> None:
    conn.execute(
        "INSERT INTO deletion_log(target_table, target_id, mode, reason, at, operator) VALUES (?,?,?,?,?,?)",
        (table, row_id, mode, reason, at, operator),
    )


def run(conn: sqlite3.Connection, kms: KMS, clock: Clock, operator: str = "system") -> Dict[str, int]:
    now = clock.now()
    now_iso = iso(now)
    counts = {"anonymized": 0, "vault_purged": 0, "conversations_deleted": 0}

    rows = conn.execute(
        "SELECT id, name_token, phone_token, retention_until FROM candidate "
        "WHERE anonymous=0 AND retention_until IS NOT NULL"
    ).fetchall()
    for r in rows:
        due = _parse(r["retention_until"])
        if due is None or due > now:
            continue
        for col in ("name_token", "phone_token"):
            tok = r[col]
            if tok and vault.delete(conn, tok):
                counts["vault_purged"] += 1
        conn.execute(
            "UPDATE candidate SET name_token=NULL, phone_token=NULL, area_text='[已匿名]', "
            "anonymous=1, anonymized_at=?, updated_at=? WHERE id=?",
            (now_iso, now_iso, r["id"]),
        )
        _log_deletion(
            conn, table="candidate", row_id=r["id"], mode="anonymize",
            reason="retention_expired", at=now_iso, operator=operator,
        )
        counts["anonymized"] += 1

    cutoff = iso(now - timedelta(days=CONVERSATION_RETENTION_DAYS))
    convs = conn.execute("SELECT id, candidate_id FROM conversation WHERE created_at < ?", (cutoff,)).fetchall()
    for c in convs:
        conn.execute("DELETE FROM conversation WHERE id=?", (c["id"],))
        _log_deletion(
            conn, table="conversation", row_id=str(c["id"]), mode="delete",
            reason="conversation_retention_30d", at=now_iso, operator=operator,
        )
        counts["conversations_deleted"] += 1

    audit.append(
        conn,
        at=now_iso,
        operator=operator,
        action="retention.run",
        target="retention",
        payload=counts,
    )
    return counts


def revoke_consent(conn: sqlite3.Connection, kms: KMS, clock: Clock, *, candidate_id: str, operator: str) -> Dict[str, int]:
    """Withdrawing consent deletes everything personal immediately.

    The candidate row itself stays as an anonymous tombstone so that the audit
    trail and the rights requests still resolve.
    """
    row = conn.execute("SELECT id, name_token, phone_token FROM candidate WHERE id=?", (candidate_id,)).fetchone()
    if row is None:
        raise KeyError(candidate_id)
    now_iso = clock.iso_now()
    purged = 0
    for col in ("name_token", "phone_token"):
        tok = row[col]
        if tok and vault.delete(conn, tok):
            purged += 1
    cur = conn.execute("DELETE FROM conversation WHERE candidate_id=?", (candidate_id,))
    removed_conv = cur.rowcount
    conn.execute(
        "UPDATE candidate SET name_token=NULL, phone_token=NULL, area_text='[已撤回]', "
        "experience_text=NULL, start_text=NULL, status='rejected', anonymous=1, "
        "anonymized_at=?, updated_at=? WHERE id=?",
        (now_iso, now_iso, candidate_id),
    )
    _log_deletion(
        conn, table="candidate", row_id=candidate_id, mode="cascade_delete",
        reason="consent_revoked", at=now_iso, operator=operator,
    )
    audit.append(
        conn,
        at=now_iso,
        operator=operator,
        action="consent.revoke",
        target=candidate_id,
        payload={"vault_purged": purged, "conversations_deleted": removed_conv},
    )
    return {"vault_purged": purged, "conversations_deleted": removed_conv}


def mark_minor(conn: sqlite3.Connection, candidate_id: str, created_at: str) -> str:
    """Retention for a minor is 24 hours from collection."""
    due = iso(_parse(created_at) + timedelta(hours=MINOR_RETENTION_HOURS))
    conn.execute(
        "UPDATE candidate SET minor=1, retention_until=? WHERE id=?", (due, candidate_id)
    )
    return due
