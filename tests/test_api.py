import json

from app import audit, vault
from tests.conftest import auth, seed_candidate


def _request_and_grant(client, requester_role, action, target, reason="核对候选人手机号", grantor="admin"):
    res = client.post("/api/v1/approvals", json={"action": action, "target": target, "reason": reason}, headers=auth(requester_role))
    assert res.status_code == 200, res.text
    aid = res.json()["id"]
    res = client.post(f"/api/v1/approvals/{aid}/grant", headers=auth(grantor))
    assert res.status_code == 200, res.text
    return res.json()["credential"]


def test_detokenize_requires_reason(env):
    ids = seed_candidate(env)
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "看"}, headers=auth("recruiter"))
    assert res.status_code == 422
    assert res.json()["code"] == "reason_required"
    row = env.conn.execute("SELECT action, payload FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    assert row["action"] == "detokenize" and json.loads(row["payload"])["result"] == "denied"


def test_auditor_cannot_detokenize(env):
    ids = seed_candidate(env)
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "例行审计检查"},
                          headers=auth("auditor"))
    assert res.status_code == 403
    assert res.json()["code"] == "forbidden"


def test_out_of_scope_operator_is_blocked(env):
    ids = seed_candidate(env)
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "核对手机号"},
                          headers=auth("recruiter_ningbo"))
    assert res.status_code == 403
    assert res.json()["code"] == "out_of_scope"


def test_detokenize_needs_approval_then_succeeds_once(env):
    ids = seed_candidate(env)
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "核对手机号"},
                          headers=auth("recruiter"))
    assert res.status_code == 403 and res.json()["code"] == "approval_required"

    cred = _request_and_grant(env.client, "recruiter", "detokenize", ids["phone_token"])
    headers = {**auth("recruiter"), "X-Approval": cred}
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "核对手机号"}, headers=headers)
    assert res.status_code == 200
    assert res.json()["value"] == "13800138000"

    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "核对手机号"}, headers=headers)
    assert res.status_code == 403 and res.json()["code"] == "approval_invalid"


def test_self_approval_is_rejected(env):
    res = env.client.post("/api/v1/approvals", json={"action": "detokenize", "target": "t", "reason": "自查"}, headers=auth("admin"))
    aid = res.json()["id"]
    res = env.client.post(f"/api/v1/approvals/{aid}/grant", headers=auth("admin"))
    assert res.status_code == 403 and res.json()["code"] == "approval_invalid" or res.json()["code"] == "self_approval_forbidden"


def test_gone_after_consent_revocation(env):
    ids = seed_candidate(env)
    res = env.client.post("/api/v1/consent/revoke", json={"candidate_id": "c1"}, headers=auth("recruiter"))
    assert res.status_code == 200
    assert res.json()["vault_purged"] == 2
    cred = _request_and_grant(env.client, "recruiter", "detokenize", ids["phone_token"])
    headers = {**auth("recruiter"), "X-Approval": cred}
    res = env.client.post("/api/v1/vault/detokenize", json={"token": ids["phone_token"], "reason": "复核撤回结果"}, headers=headers)
    assert res.status_code == 410 and res.json()["code"] == "gone"


def test_candidate_list_is_masked_and_scoped(env):
    seed_candidate(env, cid="c1", station="demo-01")
    seed_candidate(env, cid="c2", station="demo-02", phone="13900139000", name="李娜")
    seed_candidate(env, cid="c3", city="宁波市", station="nb-01", phone="15000150000", name="王芳")

    res = env.client.get("/api/v1/candidates", headers=auth("recruiter"))
    items = res.json()["items"]
    assert [i["id"] for i in items] == ["c1"]  # station-scoped
    assert items[0]["phone_masked"] == "138****8000"
    assert items[0]["name_masked"] == "张*"

    res = env.client.get("/api/v1/candidates", headers=auth("ops"))
    assert {i["id"] for i in res.json()["items"]} == {"c1", "c2"}  # city-wide, still not 宁波
    for item in res.json()["items"]:
        assert "13800138000" not in json.dumps(item, ensure_ascii=False)


def test_consent_endpoint(env):
    seed_candidate(env)
    res = env.client.get("/api/v1/consent?candidate_id=c1", headers=auth("recruiter"))
    assert res.status_code == 200
    assert res.json()["version"] == "v1.2" and res.json()["channel"] == "wechat"
    res = env.client.get("/api/v1/consent?candidate_id=c1", headers=auth("recruiter_ningbo"))
    assert res.status_code == 403 and res.json()["code"] == "out_of_scope"


def test_export_requires_approval_and_writes_log(env):
    seed_candidate(env, cid="c1")
    seed_candidate(env, cid="c2", phone="13900139000", name="李娜")
    res = env.client.post("/api/v1/export", json={"format": "csv"}, headers=auth("admin"))
    assert res.status_code == 403 and res.json()["code"] == "approval_required"

    cred = _request_and_grant(env.client, "admin", "export", "candidate", grantor="admin2")
    res = env.client.post("/api/v1/export", json={"format": "csv"}, headers={**auth("admin"), "X-Approval": cred})
    assert res.status_code == 200
    body = res.json()
    assert body["row_count"] == 2
    assert len(body["file_hash"]) == 64
    assert "13800138000" not in body["content"]
    log = env.conn.execute("SELECT row_count, file_hash, operator FROM export_log").fetchone()
    assert log["row_count"] == 2 and log["file_hash"] == body["file_hash"]


def test_rights_request_due_dates_and_overdue(env):
    seed_candidate(env)
    res = env.client.post("/api/v1/rights/delete", json={"candidate_id": "c1"}, headers=auth("recruiter"))
    assert res.status_code == 200
    assert res.json()["due_at"] == "2026-01-31T08:00:00Z"  # +30 days
    res = env.client.post("/api/v1/rights/view", json={"candidate_id": "c1"}, headers=auth("recruiter"))
    assert res.json()["due_at"] == "2026-01-16T08:00:00Z"  # +15 days
    res = env.client.get("/api/v1/rights", headers=auth("auditor"))
    assert {i["status"] for i in res.json()["items"]} == {"open"}
    env.clock.advance(days=16)
    res = env.client.get("/api/v1/rights", headers=auth("auditor"))
    statuses = {i["type"]: i["status"] for i in res.json()["items"]}
    assert statuses == {"delete": "open", "view": "overdue"}


def test_retention_endpoint_permissions(env):
    seed_candidate(env)
    res = env.client.post("/api/v1/retention/run", headers=auth("recruiter"))
    assert res.status_code == 403
    env.clock.advance(days=91)
    res = env.client.post("/api/v1/retention/run", headers=auth("ops"))
    assert res.status_code == 200 and res.json()["anonymized"] == 1


def test_audit_chain_still_valid_after_all_calls(env):
    seed_candidate(env)
    env.client.get("/api/v1/candidates", headers=auth("ops"))
    env.client.post("/api/v1/vault/detokenize", json={"token": "vault_x", "reason": "看一下"}, headers=auth("recruiter"))
    ok, problems = audit.verify(env.conn)
    assert ok, problems
    res = env.client.get("/api/v1/audit/verify", headers=auth("auditor"))
    assert res.json()["ok"] is True
