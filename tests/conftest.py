"""Shared fixtures: frozen clock, in-memory KMS, seeded candidates."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import authz, vault
from app.clock import FrozenClock, iso
from app.kms import MockKMS
from app.main import create_app

SECRET = "test-secret"
T0 = datetime(2026, 1, 1, 8, 0, 0, tzinfo=timezone.utc)

ROLE_OPERATORS = {
    "recruiter": ("E10086", "杭州市"),
    "station_manager": ("E10087", "杭州市"),
    "ops": ("E10088", "杭州市"),
    "admin": ("E10089", "杭州市"),
    "admin2": ("E10092", "杭州市"),
    "auditor": ("E10090", "杭州市"),
    "recruiter_ningbo": ("E10091", "宁波市"),
}


@pytest.fixture
def env(tmp_path):
    kms = MockKMS()
    clock = FrozenClock(T0)
    app = create_app(str(tmp_path / "test.db"), kms=kms, clock=clock, secret=SECRET)
    ns = SimpleNamespace(app=app, conn=app.state.conn, kms=kms, clock=clock, client=TestClient(app))
    return ns


def auth(role: str) -> dict:
    op_id, city = ROLE_OPERATORS[role]
    token = authz.issue_token({"id": op_id, "role": role, "city": city}, SECRET)
    return {"Authorization": f"Bearer {token}"}


def seed_candidate(env, cid="c1", *, city="杭州市", station="demo-01", phone="13800138000", name="张伟",
                   created_days_ago=0, retention_days=90, minor=False):
    conn, kms, clock = env.conn, env.kms, env.clock
    name_token = vault.tokenize(conn, kms, name, "name", clock)
    phone_token = vault.tokenize(conn, kms, phone, "phone", clock)
    created = T0 - timedelta(days=created_days_ago)
    conn.execute(
        "INSERT INTO candidate(id, name_token, phone_token, birth_ym, area_text, job_type, has_ebike, start_text,"
        " experience_text, health_cert, source_channel, station_id, city, status, consent_version, consent_at,"
        " consent_channel, retention_until, minor, anonymous, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            cid, name_token, phone_token, "1995-06", "杭州市西湖区", "全职", 1, "随时", "两年", "有", "wechat",
            station, city, "new", "v1.2", iso(created), "wechat", iso(created + timedelta(days=retention_days)),
            1 if minor else 0, 0, iso(created), iso(created),
        ),
    )
    return {"id": cid, "name_token": name_token, "phone_token": phone_token}
