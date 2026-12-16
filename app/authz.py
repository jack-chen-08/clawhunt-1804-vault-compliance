"""RBAC + data scope.

Five roles, each with a fixed permission set and a data scope (city + stations).
`require(perm)` is used as a FastAPI dependency; scope is enforced when a row is
loaded (`in_scope`), never by hand-written WHERE clauses in each handler.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

ROLES: Dict[str, set] = {
    "recruiter": {"candidate:view", "candidate:update", "consent:view", "approval:request", "vault:detokenize"},
    "station_manager": {"candidate:view", "candidate:update", "booking:create", "station:manage", "approval:request"},
    "ops": {"candidate:view", "metrics:view", "config:manage"},
    "admin": {
        "candidate:view", "candidate:update", "station:manage", "config:manage",
        "approval:request", "approval:grant", "export:create", "vault:detokenize",
        "rights:manage", "metrics:view", "audit:read",
    },
    "auditor": {"audit:read", "rights:view", "candidate:view"},
}

ROLE_ALIASES = {
    "招聘专员": "recruiter",
    "站长": "station_manager",
    "运营": "ops",
    "管理员": "admin",
    "审计员": "auditor",
}


class Forbidden(Exception):
    code = "forbidden"


class OutOfScope(Exception):
    code = "out_of_scope"


def normalise_role(role: str) -> str:
    return ROLE_ALIASES.get(role, role)


def perms_for(role: str) -> set:
    return set(ROLES.get(normalise_role(role), set()))


def can(operator: Dict[str, Any], perm: str) -> bool:
    return perm in perms_for(operator["role"])


def issue_token(operator: Dict[str, Any], secret: str) -> str:
    claims = {"op": operator["id"], "role": operator["role"], "city": operator["city"]}
    body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def parse_token(token: str, secret: str) -> Optional[Dict[str, Any]]:
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except Exception:
        return None
    return claims


def load_operator(conn: sqlite3.Connection, operator_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT id, name, role, city, stations FROM operator WHERE id=?", (operator_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["stations"] = json.loads(d.get("stations") or "[]")
    return d


def in_scope(operator: Dict[str, Any], row: Dict[str, Any]) -> bool:
    """City-wide roles see all stations of their city; others only their stations."""
    if operator.get("city") != row.get("city"):
        return False
    role = normalise_role(operator["role"])
    if role in ("admin", "ops", "auditor"):
        return True
    return row.get("station_id") in set(operator.get("stations") or [])


def assert_in_scope(operator: Dict[str, Any], row: Dict[str, Any]) -> None:
    if not in_scope(operator, row):
        raise OutOfScope(f"operator {operator['id']} cannot access {row.get('id')}")


def allowed_station_ids(operator: Dict[str, Any], all_stations: Iterable[str]) -> List[str]:
    if normalise_role(operator["role"]) in ("admin", "ops", "auditor"):
        return list(all_stations)
    return [s for s in all_stations if s in set(operator.get("stations") or [])]


def admin_operators(role: str) -> str:
    """Useful in tests: role for provisioning."""
    return normalise_role(role)


def seed_operators(conn: sqlite3.Connection) -> None:
    rows = [
        ("E10086", "张三", "recruiter", "杭州市", ["demo-01"]),
        ("E10087", "李四", "station_manager", "杭州市", ["demo-01"]),
        ("E10088", "王五", "ops", "杭州市", ["demo-01", "demo-02"]),
        ("E10089", "赵六", "admin", "杭州市", ["demo-01", "demo-02"]),
        ("E10090", "钱七", "auditor", "杭州市", ["demo-01", "demo-02"]),
        ("E10091", "孙八", "recruiter", "宁波市", ["nb-01"]),
        ("E10092", "周九", "admin", "杭州市", ["demo-01", "demo-02"]),
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO operator(id, name, role, city, stations) VALUES (?,?,?,?,?)",
        [(i, n, normalise_role(r), c, json.dumps(s, ensure_ascii=False)) for i, n, r, c, s in rows],
    )


DEFAULT_SECRET = os.environ.get("AUTHZ_SECRET", "dev-secret-change-me")
