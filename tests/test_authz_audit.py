import sqlite3

from app import audit, authz
from app.db import write_lock
from tests.conftest import auth


def test_five_roles_and_aliases():
    for zh, en in authz.ROLE_ALIASES.items():
        assert authz.normalise_role(zh) == en
    assert set(authz.ROLES) == {"recruiter", "station_manager", "ops", "admin", "auditor"}
    assert "vault:detokenize" not in authz.perms_for("auditor")
    assert "audit:read" not in authz.perms_for("recruiter")
    assert "vault:detokenize" in authz.perms_for("recruiter")


def test_token_signature_and_tamper():
    tok = authz.issue_token({"id": "E10089", "role": "admin", "city": "杭州市"}, "s3cret")
    assert authz.parse_token(tok, "s3cret")["op"] == "E10089"
    assert authz.parse_token(tok, "wrong") is None
    assert authz.parse_token(tok + "x", "s3cret") is None


def test_scope_city_and_station():
    recruiter = {"id": "E10086", "role": "recruiter", "city": "杭州市", "stations": ["demo-01"]}
    ops = {"id": "E10088", "role": "ops", "city": "杭州市", "stations": ["demo-01", "demo-02"]}
    same_station = {"id": "c1", "city": "杭州市", "station_id": "demo-01"}
    other_station = {"id": "c2", "city": "杭州市", "station_id": "demo-02"}
    other_city = {"id": "c3", "city": "宁波市", "station_id": "demo-01"}
    assert authz.in_scope(recruiter, same_station)
    assert not authz.in_scope(recruiter, other_station)
    assert authz.in_scope(ops, other_station)
    assert not authz.in_scope(ops, other_city)


def _append(conn, i):
    return audit.append(conn, at="2026-01-01T08:00:00Z", operator="E10089", action="test.append",
                        target="t", payload={"i": i})


def test_hash_chain_grows_and_verifies(env):
    for i in range(5):
        _append(env.conn, i)
    ok, problems = audit.verify(env.conn)
    assert ok and problems == []
    rows = list(reversed(audit.tail(env.conn, 5)))
    assert rows[0]["prev_hash"] == audit.GENESIS
    for prev, cur in zip(rows, rows[1:]):
        assert cur["prev_hash"] == prev["hash"]


def test_tampered_payload_is_detected(env):
    for i in range(3):
        _append(env.conn, i)
    env.conn.execute("UPDATE audit_log SET payload=? WHERE seq=2", ('{"i": 99}',))
    ok, problems = audit.verify(env.conn)
    assert not ok
    assert problems[0]["seq"] == 2
    assert problems[0]["kind"] in ("row_hash", "chain_link")


def test_deleted_row_breaks_chain(env):
    for i in range(4):
        _append(env.conn, i)
    env.conn.execute("DELETE FROM audit_log WHERE seq=2")
    ok, problems = audit.verify(env.conn)
    assert not ok
    assert any(p["kind"] == "chain_link" and p["seq"] == 3 for p in problems)


def test_concurrent_appends_keep_one_chain(env):
    import threading

    def worker(n):
        for i in range(10):
            with write_lock():
                audit.append(
                    env.conn, at="2026-01-01T08:00:00Z", operator=f"T{n}", action="test.concurrent",
                    target="t", payload={"n": n, "i": i},
                )

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ok, problems = audit.verify(env.conn)
    assert ok, problems
    assert env.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='test.concurrent'").fetchone()[0] == 100


def test_audit_appends_are_not_visible_to_non_auditor(env):
    res = env.client.get("/api/v1/audit", headers=auth("recruiter"))
    assert res.status_code == 403
    assert res.json()["code"] == "forbidden"
    res = env.client.get("/api/v1/audit", headers=auth("auditor"))
    assert res.status_code == 200
    assert res.json()["items"][-1]["action"] == "audit.read"
