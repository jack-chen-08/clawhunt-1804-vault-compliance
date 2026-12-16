from datetime import timedelta

import pytest
from cryptography.exceptions import InvalidTag

from app import crypto, vault
from app.clock import iso
from app.kms import MockKMS
from app.vault import VaultNotFound


def test_envelope_roundtrip_and_header():
    kms = MockKMS()
    key_id = kms.current_key_id()
    ct = crypto.encrypt("13800138000", kms.get_key(key_id), key_id, crypto.aad_for("vault_entry", "value", "t1"))
    assert ct.startswith(f"v1:{key_id}:")
    assert len(ct.split(":")) == 5
    assert crypto.header_key_id(ct) == key_id
    assert crypto.decrypt(ct, kms.get_key, crypto.aad_for("vault_entry", "value", "t1")) == "13800138000"


def test_same_plaintext_never_repeats_ciphertext():
    kms = MockKMS()
    k = kms.get_key(kms.current_key_id())
    aad = crypto.aad_for("vault_entry", "value", "t1")
    ids = {crypto.encrypt("张伟", k, kms.current_key_id(), aad) for _ in range(50)}
    assert len(ids) == 50


def test_tampered_ciphertext_is_rejected():
    kms = MockKMS()
    kid = kms.current_key_id()
    aad = crypto.aad_for("vault_entry", "value", "t1")
    ct = crypto.encrypt("张伟", kms.get_key(kid), kid, aad)
    parts = ct.split(":")
    body = bytearray(crypto._unb64(parts[3]))
    body[0] ^= 0x01
    tampered = ":".join([parts[0], parts[1], parts[2], crypto._b64(bytes(body)), parts[4]])
    with pytest.raises(InvalidTag):
        crypto.decrypt(tampered, kms.get_key, aad)


def test_aad_binds_row_token():
    kms = MockKMS()
    kid = kms.current_key_id()
    ct = crypto.encrypt("张伟", kms.get_key(kid), kid, crypto.aad_for("vault_entry", "value", "t1"))
    with pytest.raises(InvalidTag):
        crypto.decrypt(ct, kms.get_key, crypto.aad_for("vault_entry", "value", "t2"))


def test_mask_formats():
    assert crypto.mask("13800138000", "phone") == "138****8000"
    assert crypto.mask("张伟", "name") == "张*"
    assert crypto.mask("6222021234567890123", "bank_card") == "6222****0123"
    assert crypto.mask("330106199001011234", "id_card") == "3301**********1234"


def test_key_rotation_keeps_old_records_readable():
    kms = MockKMS()
    old_kid = kms.current_key_id()
    old_ct = crypto.encrypt("13800138000", kms.get_key(old_kid), old_kid, crypto.aad_for("vault_entry", "value", "t1"))
    new_kid = kms.rotate()
    assert new_kid != old_kid
    new_ct = crypto.encrypt("13800138000", kms.get_key(new_kid), new_kid, crypto.aad_for("vault_entry", "value", "t2"))
    assert crypto.header_key_id(new_ct) == new_kid
    # decrypt uses the key id embedded in the envelope, not the current key
    assert crypto.decrypt(old_ct, kms.get_key, crypto.aad_for("vault_entry", "value", "t1")) == "13800138000"
    assert crypto.decrypt(new_ct, kms.get_key, crypto.aad_for("vault_entry", "value", "t2")) == "13800138000"


def test_vault_tokenize_detokenize_and_delete(env):
    tok = vault.tokenize(env.conn, env.kms, "13800138000", "phone", env.clock)
    assert tok.startswith("vault_") and len(tok) == 6 + 32
    row = env.conn.execute("SELECT ciphertext, key_id FROM vault_entry WHERE token=?", (tok,)).fetchone()
    assert "13800138000" not in row["ciphertext"]
    assert row["key_id"] == env.kms.current_key_id()
    assert vault.detokenize(env.conn, env.kms, tok) == "13800138000"
    assert vault.mask_value(env.conn, env.kms, tok) == "138****8000"
    assert vault.delete(env.conn, tok) is True
    with pytest.raises(VaultNotFound):
        vault.detokenize(env.conn, env.kms, tok)


def test_vault_two_tokens_for_same_value(env):
    a = vault.tokenize(env.conn, env.kms, "13800138000", "phone", env.clock)
    b = vault.tokenize(env.conn, env.kms, "13800138000", "phone", env.clock)
    assert a != b
    assert vault.detokenize(env.conn, env.kms, a) == vault.detokenize(env.conn, env.kms, b)


def test_rotation_mixed_generations_all_decrypt(env):
    old_kid = env.kms.current_key_id()
    old_tokens = [vault.tokenize(env.conn, env.kms, f"1380013800{i}", "phone", env.clock) for i in range(3)]
    new_kid = env.kms.rotate()
    new_tokens = [vault.tokenize(env.conn, env.kms, f"1390013900{i}", "phone", env.clock) for i in range(3)]
    rows = env.conn.execute("SELECT token, key_id FROM vault_entry").fetchall()
    kids = {r["key_id"] for r in rows}
    assert kids == {old_kid, new_kid}
    for i, tok in enumerate(old_tokens):
        assert vault.detokenize(env.conn, env.kms, tok) == f"1380013800{i}"
    for i, tok in enumerate(new_tokens):
        assert vault.detokenize(env.conn, env.kms, tok) == f"1390013900{i}"
