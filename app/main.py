"""FastAPI surface for the data-security & compliance module (task 5/5).

Endpoints follow the shared contract v1: prefix /api/v1, JSON, error body
{code, message}.  Every privileged read (detokenize, export) is audited and
requires a one-time approval credential.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from . import approvals, audit, authz, retention, vault
from .clock import Clock, iso
from .db import connect, write_lock
from .kms import FileKMS, MockKMS

MIN_REASON_CHARS = 4


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message


def create_app(db_path: str = ":memory:", kms=None, clock: Optional[Clock] = None, secret: Optional[str] = None) -> FastAPI:
    app = FastAPI(title="Personal data vault & compliance module", version="1.0.0")
    conn = connect(db_path)
    authz.seed_operators(conn)
    app.state.conn = conn
    app.state.kms = kms or MockKMS()
    app.state.clock = clock or Clock()
    app.state.secret = secret or authz.DEFAULT_SECRET

    def _error(request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status, content={"code": exc.code, "message": exc.message})

    @app.exception_handler(ApiError)
    async def _api_error_handler(request: Request, exc: ApiError):
        return _error(request, exc)

    @app.exception_handler(authz.OutOfScope)
    async def _scope_error_handler(request: Request, exc: authz.OutOfScope):
        return JSONResponse(status_code=403, content={"code": "out_of_scope", "message": str(exc)})

    # ---------------------------------------------------------------- auth

    def current_operator(authorization: str = Header(default="")) -> Dict[str, Any]:
        token = authorization.split(" ", 1)[1] if authorization.lower().startswith("bearer ") else ""
        claims = authz.parse_token(token, app.state.secret) if token else None
        if not claims:
            raise ApiError(401, "unauthorized", "missing or invalid token")
        op = authz.load_operator(app.state.conn, claims["op"])
        if op is None:
            raise ApiError(401, "unauthorized", "unknown operator")
        return op

    def require(perm: str):
        def dep(op: Dict[str, Any] = Depends(current_operator)) -> Dict[str, Any]:
            if not authz.can(op, perm):
                raise ApiError(403, "forbidden", f"missing permission {perm}")
            return op

        return dep

    # --------------------------------------------------------------- vault

    @app.post("/api/v1/vault/tokenize")
    def tokenize(payload: dict = Body(...), op: Dict[str, Any] = Depends(require("candidate:update"))):
        kind = payload.get("type")
        value = payload.get("value")
        if kind not in ("name", "phone", "id_card", "bank_card", "address"):
            raise ApiError(422, "invalid_type", "type must be name|phone|id_card|bank_card|address")
        if not value:
            raise ApiError(422, "value_required", "value is required")
        token = vault.tokenize(app.state.conn, app.state.kms, str(value), kind, app.state.clock)
        with write_lock():
            audit.append(
                app.state.conn, at=app.state.clock.iso_now(), operator=op["id"],
                action="vault.tokenize", target=token, payload={"type": kind},
            )
        return {"token": token}

    def _scope_check_token(op: Dict[str, Any], token: str) -> None:
        row = app.state.conn.execute(
            "SELECT id, city, station_id FROM candidate WHERE name_token=? OR phone_token=?", (token, token)
        ).fetchone()
        if row is not None and not authz.in_scope(op, dict(row)):
            raise authz.OutOfScope(token)

    @app.post("/api/v1/vault/detokenize")
    def detokenize(
        payload: dict = Body(...),
        op: Dict[str, Any] = Depends(current_operator),
        x_approval: str = Header(default=""),
    ):
        token = payload.get("token", "")
        reason = (payload.get("reason") or "").strip()
        clock = app.state.clock

        def deny(status: int, code: str, message: str):
            with write_lock():
                audit.append(
                    conn, at=clock.iso_now(), operator=op["id"], action="detokenize", target=token,
                    payload={"result": "denied", "reason_code": code, "reason": reason, "ip": "127.0.0.1"},
                )
            raise ApiError(status, code, message)

        if len(reason) < MIN_REASON_CHARS:
            deny(422, "reason_required", f"reason must be at least {MIN_REASON_CHARS} characters")
        if not authz.can(op, "vault:detokenize"):
            deny(403, "forbidden", "operator lacks vault:detokenize")
        try:
            _scope_check_token(op, token)
        except authz.OutOfScope:
            deny(403, "out_of_scope", "token belongs to a candidate outside your data scope")
        if not x_approval:
            deny(403, "approval_required", "detokenize needs an approval credential")
        try:
            approvals.consume(conn, clock, token=x_approval, action="detokenize", target=token, operator=op["id"])
        except (approvals.ApprovalRequired, approvals.ApprovalInvalid) as exc:
            deny(403, exc.code, str(exc))
        try:
            value = vault.detokenize(conn, app.state.kms, token)
        except vault.VaultNotFound:
            deny(410, "gone", "token no longer exists (deleted by retention or consent revocation)")
        with write_lock():
            audit.append(
                conn, at=clock.iso_now(), operator=op["id"], action="detokenize", target=token,
                payload={"result": "ok", "reason": reason},
            )
        return {"token": token, "value": value}

    # ---------------------------------------------------------- candidates

    @app.get("/api/v1/candidates")
    def list_candidates(op: Dict[str, Any] = Depends(require("candidate:view"))):
        rows = conn.execute("SELECT * FROM candidate ORDER BY created_at").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if not authz.in_scope(op, d):
                continue
            out.append(
                {
                    "id": d["id"],
                    "name_masked": vault.mask_value(conn, app.state.kms, d["name_token"]) if d["name_token"] else "[已匿名]",
                    "phone_masked": vault.mask_value(conn, app.state.kms, d["phone_token"]) if d["phone_token"] else "[已匿名]",
                    "birth_ym": d["birth_ym"],
                    "area_text": d["area_text"],
                    "job_type": d["job_type"],
                    "status": d["status"],
                    "station_id": d["station_id"],
                    "city": d["city"],
                    "anonymous": bool(d["anonymous"]),
                }
            )
        with write_lock():
            audit.append(
                conn, at=app.state.clock.iso_now(), operator=op["id"], action="candidate.list",
                target="candidate", payload={"returned": len(out)},
            )
        return {"items": out}

    # ------------------------------------------------------------- consent

    @app.get("/api/v1/consent")
    def get_consent(candidate_id: str, op: Dict[str, Any] = Depends(require("consent:view"))):
        row = conn.execute(
            "SELECT id, city, station_id, consent_version, consent_at, consent_channel FROM candidate WHERE id=?",
            (candidate_id,),
        ).fetchone()
        if row is None:
            raise ApiError(404, "not_found", "candidate not found")
        authz.assert_in_scope(op, dict(row))
        return {
            "candidate_id": candidate_id,
            "version": row["consent_version"],
            "at": row["consent_at"],
            "channel": row["consent_channel"],
        }

    @app.post("/api/v1/consent/revoke")
    def revoke_consent(payload: dict = Body(...), op: Dict[str, Any] = Depends(require("candidate:update"))):
        candidate_id = payload.get("candidate_id", "")
        row = conn.execute("SELECT id, city, station_id FROM candidate WHERE id=?", (candidate_id,)).fetchone()
        if row is None:
            raise ApiError(404, "not_found", "candidate not found")
        if not authz.in_scope(op, dict(row)):
            raise ApiError(403, "out_of_scope", "candidate outside your data scope")
        result = retention.revoke_consent(conn, app.state.kms, app.state.clock, candidate_id=candidate_id, operator=op["id"])
        return {"candidate_id": candidate_id, **result}

    # -------------------------------------------------------------- rights

    @app.post("/api/v1/rights/{kind}")
    def create_rights(kind: str, payload: dict = Body(...), op: Dict[str, Any] = Depends(require("candidate:update"))):
        candidate_id = payload.get("candidate_id", "")
        if kind not in approvals.RIGHTS_DUE_DAYS:
            raise ApiError(422, "invalid_type", "kind must be view|correct|delete|copy")
        row = conn.execute("SELECT id FROM candidate WHERE id=?", (candidate_id,)).fetchone()
        if row is None:
            raise ApiError(404, "not_found", "candidate not found")
        result = approvals.open_rights_request(conn, app.state.clock, candidate_id=candidate_id, kind=kind)
        with write_lock():
            audit.append(
                conn, at=app.state.clock.iso_now(), operator=op["id"], action="rights.request",
                target=candidate_id, payload={"type": kind, "request_id": result["id"]},
            )
        return result

    @app.get("/api/v1/rights")
    def list_rights(op: Dict[str, Any] = Depends(require("rights:view"))):
        approvals.sweep_overdue(conn, app.state.clock)
        rows = conn.execute("SELECT * FROM rights_request ORDER BY created_at").fetchall()
        return {"items": [dict(r) for r in rows]}

    # ----------------------------------------------------------- approvals

    @app.post("/api/v1/approvals")
    def create_approval(payload: dict = Body(...), op: Dict[str, Any] = Depends(require("approval:request"))):
        aid = approvals.request_approval(
            conn, app.state.clock,
            action=payload.get("action", ""), target=payload.get("target", ""),
            reason=payload.get("reason", ""), requested_by=op["id"],
        )
        return {"id": aid, "status": "pending"}

    @app.post("/api/v1/approvals/{approval_id}/grant")
    def grant_approval(approval_id: str, op: Dict[str, Any] = Depends(require("approval:grant"))):
        try:
            token = approvals.grant(conn, app.state.clock, approval_id=approval_id, granted_by=op["id"])
        except KeyError:
            raise ApiError(404, "not_found", "approval not found")
        except PermissionError:
            raise ApiError(403, "self_approval_forbidden", "approver must differ from requester")
        return {"approval_id": approval_id, "credential": token, "expires_in_seconds": approvals.CREDENTIAL_TTL_MINUTES * 60}

    # -------------------------------------------------------------- export

    @app.post("/api/v1/export")
    def export(
        payload: dict = Body(...),
        op: Dict[str, Any] = Depends(require("export:create")),
        x_approval: str = Header(default=""),
    ):
        if not x_approval:
            raise ApiError(403, "approval_required", "export needs an approval credential")
        try:
            approvals.consume(conn, app.state.clock, token=x_approval, action="export", target="candidate", operator=op["id"])
        except (approvals.ApprovalRequired, approvals.ApprovalInvalid) as exc:
            raise ApiError(403, exc.code, str(exc))
        rows = conn.execute(
            "SELECT id, birth_ym, area_text, job_type, status, station_id, city FROM candidate ORDER BY created_at"
        ).fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "birth_ym", "area_text", "job_type", "status", "station_id", "city"])
        n = 0
        for r in rows:
            d = dict(r)
            if not authz.in_scope(op, d):
                continue
            writer.writerow([d["id"], d["birth_ym"], d["area_text"], d["job_type"], d["status"], d["station_id"], d["city"]])
            n += 1
        data = buf.getvalue()
        digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO export_log(operator, scope, row_count, format, file_hash, created_at) VALUES (?,?,?,?,?,?)",
            (op["id"], json.dumps({"city": op["city"]}), n, "csv", digest, app.state.clock.iso_now()),
        )
        with write_lock():
            audit.append(
                conn, at=app.state.clock.iso_now(), operator=op["id"], action="export",
                target="candidate", payload={"row_count": n, "file_hash": digest},
            )
        return {"row_count": n, "file_hash": digest, "content": data}

    # ----------------------------------------------------------- retention

    @app.post("/api/v1/retention/run")
    def run_retention(op: Dict[str, Any] = Depends(require("config:manage"))):
        counts = retention.run(conn, app.state.kms, app.state.clock, operator=op["id"])
        return counts

    # --------------------------------------------------------------- audit

    @app.get("/api/v1/audit")
    def read_audit(limit: int = 50, op: Dict[str, Any] = Depends(require("audit:read"))):
        with write_lock():
            audit.append(
                conn, at=app.state.clock.iso_now(), operator=op["id"], action="audit.read",
                target="audit_log", payload={"limit": limit},
            )
        return {"items": audit.tail(conn, limit)}

    @app.get("/api/v1/audit/verify")
    def verify_audit(op: Dict[str, Any] = Depends(require("audit:read"))):
        ok, problems = audit.verify(conn)
        return {"ok": ok, "problems": problems}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
