from datetime import timedelta

from app import audit, retention, vault
from app.clock import iso
from app.vault import VaultNotFound
from tests.conftest import T0, seed_candidate


def test_retention_anonymizes_after_90_days(env):
    seed_candidate(env)
    env.clock.advance(days=89)
    assert retention.run(env.conn, env.kms, env.clock)["anonymized"] == 0
    env.clock.advance(days=2)  # day 91
    counts = retention.run(env.conn, env.kms, env.clock)
    assert counts["anonymized"] == 1
    assert counts["vault_purged"] == 2
    row = env.conn.execute("SELECT name_token, phone_token, area_text, anonymous, anonymized_at FROM candidate WHERE id='c1'").fetchone()
    assert row["name_token"] is None and row["phone_token"] is None
    assert row["area_text"] == "[已匿名]"
    assert row["anonymous"] == 1
    assert row["anonymized_at"] == iso(env.clock.now())
    log = env.conn.execute("SELECT mode, reason FROM deletion_log").fetchone()
    assert (log["mode"], log["reason"]) == ("anonymize", "retention_expired")


def test_conversations_deleted_after_30_days(env):
    seed_candidate(env)
    env.conn.execute("INSERT INTO conversation(candidate_id, body, created_at) VALUES ('c1','hello',?)", (iso(T0),))
    env.clock.advance(days=29)
    assert retention.run(env.conn, env.kms, env.clock)["conversations_deleted"] == 0
    env.clock.advance(days=2)
    assert retention.run(env.conn, env.kms, env.clock)["conversations_deleted"] == 1
    assert env.conn.execute("SELECT COUNT(*) FROM conversation").fetchone()[0] == 0


def test_minor_retention_is_24_hours(env):
    seed_candidate(env, cid="m1", minor=True, retention_days=1)
    due = retention.mark_minor(env.conn, "m1", iso(T0))
    assert due == iso(T0 + timedelta(hours=24))
    env.clock.advance(hours=23)
    assert retention.run(env.conn, env.kms, env.clock)["anonymized"] == 0
    env.clock.advance(hours=2)
    assert retention.run(env.conn, env.kms, env.clock)["anonymized"] == 1


def test_consent_revocation_is_immediate(env):
    ids = seed_candidate(env)
    env.conn.execute("INSERT INTO conversation(candidate_id, body, created_at) VALUES ('c1','hi',?)", (iso(T0),))
    out = retention.revoke_consent(env.conn, env.kms, env.clock, candidate_id="c1", operator="E10086")
    assert out == {"vault_purged": 2, "conversations_deleted": 1}
    with pytest_raises_vault_gone(env, ids["phone_token"]):
        pass
    row = env.conn.execute("SELECT anonymous, status, area_text, name_token FROM candidate WHERE id='c1'").fetchone()
    assert row["anonymous"] == 1 and row["status"] == "rejected" and row["area_text"] == "[已撤回]"
    assert row["name_token"] is None
    log = env.conn.execute("SELECT mode, reason FROM deletion_log").fetchone()
    assert (log["mode"], log["reason"]) == ("cascade_delete", "consent_revoked")


def pytest_raises_vault_gone(env, token):
    import contextlib

    @contextlib.contextmanager
    def _ctx():
        try:
            vault.detokenize(env.conn, env.kms, token)
        except VaultNotFound:
            yield
            return
        raise AssertionError("token should be gone")

    return _ctx()


def test_retention_audits_every_run(env):
    seed_candidate(env)
    retention.run(env.conn, env.kms, env.clock)
    ok, problems = audit.verify(env.conn)
    assert ok, problems
    last = env.conn.execute("SELECT action FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    assert last["action"] == "retention.run"
