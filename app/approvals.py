"""Approvals for privileged reads (detokenize / export) and rights requests.

Privileged actions need a one-time credential issued by an approver:
  POST /approvals            -> pending request
  POST /approvals/{id}/grant -> credential valid 5 minutes, bound to action+target+requester
The credential is consumed by the first matching detokenize/export call.
"""
from __future__ import annotations

import sqlite3
import uuid
from datetime import timedelta
from typing import Dict

from . import audit
from .clock import Clock, iso

CREDENTIAL_TTL_MINUTES = 5

RIGHTS_DUE_DAYS = {
    "view": 15,
    "copy": 15,
    "correct": 30,
    "delete": 30,
}


class ApprovalRequired(Exception):
    code = "approval_required"


class ApprovalInvalid(Exception):
    code = "approval_invalid"


def request_approval(conn: sqlite3.Connection, clock: Clock, *, action: str, target: str, reason: str, requested_by: str) -> str:
    aid = "apr_" + uuid.uuid4().hex[:16]
    conn.execute(
        "INSERT INTO approval(id, action, target, reason, requested_by, status, created_at) VALUES (?,?,?,?,?,?,?)",
        (aid, action, target, reason, requested_by, "pending", clock.iso_now()),
    )
    audit.append(
        conn, at=clock.iso_now(), operator=requested_by, action="approval.request",
        target=target, payload={"approval_id": aid, "action": action, "reason": reason},
    )
    return aid


def grant(conn: sqlite3.Connection, clock: Clock, *, approval_id: str, granted_by: str) -> str:
    row = conn.execute("SELECT * FROM approval WHERE id=?", (approval_id,)).fetchone()
    if row is None:
        raise KeyError(approval_id)
    if row["requested_by"] == granted_by:
        raise PermissionError("self_approval_forbidden")
    token = "grant_" + uuid.uuid4().hex
    expires = iso(clock.now() + timedelta(minutes=CREDENTIAL_TTL_MINUTES))
    conn.execute(
        "UPDATE approval SET status='granted', granted_by=?, granted_at=?, token=?, expires_at=? WHERE id=?",
        (granted_by, clock.iso_now(), token, expires, approval_id),
    )
    audit.append(
        conn, at=clock.iso_now(), operator=granted_by, action="approval.grant",
        target=row["target"], payload={"approval_id": approval_id, "action": row["action"]},
    )
    return token


def consume(conn: sqlite3.Connection, clock: Clock, *, token: str, action: str, target: str, operator: str) -> None:
    """Raises ApprovalRequired / ApprovalInvalid.  A credential works once."""
    row = conn.execute("SELECT * FROM approval WHERE token=?", (token,)).fetchone()
    if row is None:
        raise ApprovalRequired("no such approval credential")
    if row["used_at"]:
        raise ApprovalInvalid("credential already used")
    if row["action"] != action or row["target"] != target or row["requested_by"] != operator:
        raise ApprovalInvalid("credential bound to another action/target/requester")
    if row["expires_at"] < clock.iso_now():
        raise ApprovalInvalid("credential expired")
    conn.execute("UPDATE approval SET used_at=? WHERE id=?", (clock.iso_now(), row["id"]))


def open_rights_request(conn: sqlite3.Connection, clock: Clock, *, candidate_id: str, kind: str) -> Dict:
    if kind not in RIGHTS_DUE_DAYS:
        raise ValueError(f"unknown rights request type: {kind}")
    rid = "rq_" + uuid.uuid4().hex[:16]
    due = iso(clock.now() + timedelta(days=RIGHTS_DUE_DAYS[kind]))
    conn.execute(
        "INSERT INTO rights_request(id, candidate_id, type, status, due_at, created_at) VALUES (?,?,?,?,?,?)",
        (rid, candidate_id, kind, "open", due, clock.iso_now()),
    )
    return {"id": rid, "type": kind, "status": "open", "due_at": due}


def sweep_overdue(conn: sqlite3.Connection, clock: Clock) -> int:
    cur = conn.execute(
        "UPDATE rights_request SET status='overdue' WHERE status='open' AND due_at < ?", (clock.iso_now(),)
    )
    return cur.rowcount
