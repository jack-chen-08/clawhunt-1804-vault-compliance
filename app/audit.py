"""Append-only audit log secured by a hash chain.

hash = sha256(prev_hash || canonical_json(row))
The first row chains off 64 zeros.  Any edit to a row breaks its own hash and
every row after it, which is exactly what verify/audit_chain.py reports.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Tuple

GENESIS = "0" * 64
HASHED_FIELDS = ("seq", "at", "operator", "action", "target", "payload")


def canonical(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_hash(prev_hash: str, row: Dict[str, Any]) -> str:
    body = canonical({k: row[k] for k in HASHED_FIELDS})
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


def append(
    conn: sqlite3.Connection,
    *,
    at: str,
    operator: str,
    action: str,
    target: str = "",
    payload: Any = None,
) -> int:
    """Insert one audit row and return its seq.  Caller must hold write_lock()."""
    payload_text = canonical(payload if payload is not None else {})
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = cur["hash"] if cur else GENESIS
        seq = (cur["seq"] + 1) if cur else 1
        row = {
            "seq": seq,
            "at": at,
            "operator": operator,
            "action": action,
            "target": target,
            "payload": payload_text,
        }
        h = row_hash(prev_hash, row)
        conn.execute(
            "INSERT INTO audit_log(seq, at, operator, action, target, payload, prev_hash, hash) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (seq, at, operator, action, target, payload_text, prev_hash, h),
        )
        conn.execute("COMMIT")
        return seq
    except Exception:
        conn.execute("ROLLBACK")
        raise


def verify(conn: sqlite3.Connection) -> Tuple[bool, List[Dict[str, Any]]]:
    """Return (ok, problems).  problem = {seq, at, action, expected, actual, affected}."""
    rows = conn.execute(
        "SELECT seq, at, operator, action, target, payload, prev_hash, hash FROM audit_log ORDER BY seq"
    ).fetchall()
    problems: List[Dict[str, Any]] = []
    prev_hash = GENESIS
    for idx, r in enumerate(rows):
        expected = row_hash(prev_hash, dict(r))
        if r["prev_hash"] != prev_hash:
            problems.append(
                {
                    "seq": r["seq"],
                    "at": r["at"],
                    "action": r["action"],
                    "expected": prev_hash,
                    "actual": r["prev_hash"],
                    "affected": len(rows) - idx,
                    "kind": "chain_link",
                }
            )
        if expected != r["hash"]:
            problems.append(
                {
                    "seq": r["seq"],
                    "at": r["at"],
                    "action": r["action"],
                    "expected": expected,
                    "actual": r["hash"],
                    "affected": len(rows) - idx - 1,
                    "kind": "row_hash",
                }
            )
        prev_hash = r["hash"]
    return (len(problems) == 0), problems


def tail(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT seq, at, operator, action, target, payload, prev_hash, hash FROM audit_log ORDER BY seq DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
