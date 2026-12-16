import json
from pathlib import Path

from redact import redact, restore
from redact.eval import main as eval_main

SAMPLES = Path(__file__).resolve().parents[1] / "redact" / "samples" / "samples.jsonl"


def _rows():
    return [json.loads(x) for x in SAMPLES.read_text(encoding="utf-8").splitlines() if x.strip()]


def test_sample_set_is_220_rows():
    rows = _rows()
    assert len(rows) == 220
    assert all({"id", "category", "text", "expect"} <= set(r) for r in rows)


def test_eval_reports_full_recall_and_no_false_positives(capsys, tmp_path):
    out = tmp_path / "report.json"
    eval_main(["--samples", str(SAMPLES), "--json", str(out)])
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["samples"] == 220
    for kind in ("phone", "id_card", "name", "address", "bank_card"):
        r = report["recall"].get(kind, {"hit": 0, "total": 0})
        assert r["total"] > 0, kind
        assert r["hit"] == r["total"], (kind, r)
    assert report["false_positives"] == {}
    assert report["clean_texts"]["touched"] == 0
    assert report["clean_texts"]["total"] == 70


def test_restore_roundtrip():
    text = "我叫张伟，手机 13800138000，住浙江省杭州市西湖区文三路 123 号 3 单元 401 室"
    masked, mapping = redact(text)
    assert "138" not in masked.replace("〔手机号_1〕", "") or "0013" not in masked
    assert "张伟" not in masked and "文三路" not in masked
    assert restore(masked, mapping) == text


def test_non_pii_numbers_untouched():
    for text in ["订单号 20251214000123", "客服热线 400-123-4567", "身份证号 330105199609165480"]:
        masked, mapping = redact(text)
        assert masked == text and mapping == {}, (text, masked)


def test_placeholders_are_numbered_per_type():
    masked, mapping = redact("电话 13800138000，备用 13900139000")
    assert "〔手机号_1〕" in masked and "〔手机号_2〕" in masked
    assert mapping["〔手机号_1〕"] == "13800138000"
