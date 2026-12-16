"""Evaluate the redaction library against redact/samples/samples.jsonl.

    python -m redact.eval [--samples PATH] [--json OUT]

Reports per-type recall (planted values that were removed), per-type false
positives (detections that match no planted value) and the share of clean
texts that were touched at all.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from .rules import TYPE_NAMES, redact

KIND_BY_LABEL = {v: k for k, v in TYPE_NAMES.items()}


def parse_detections(mapping: dict) -> list:
    out = []
    for placeholder, value in mapping.items():
        label = placeholder.strip("〔〕").rsplit("_", 1)[0]
        out.append((KIND_BY_LABEL.get(label, label), value))
    return out


def same(kind: str, expected: str, detected: str) -> bool:
    if kind == "phone":
        return expected[-11:] == detected[-11:]
    if kind == "bank_card":
        return expected.replace(" ", "") == detected.replace(" ", "")
    return expected == detected or expected in detected or detected in expected


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=str(Path(__file__).with_name("samples") / "samples.jsonl"))
    ap.add_argument("--json", default="")
    args = ap.parse_args(argv)

    samples = [json.loads(line) for line in Path(args.samples).read_text(encoding="utf-8").splitlines() if line.strip()]

    expected_total = defaultdict(int)
    expected_hits = defaultdict(int)
    fp = defaultdict(int)
    clean_total = 0
    clean_touched = 0
    misses = []

    for s in samples:
        masked, mapping = redact(s["text"])
        detected = parse_detections(mapping)
        used = [False] * len(detected)

        for exp in s["expect"]:
            kind = exp["type"]
            expected_total[kind] += 1
            hit = False
            for i, (k, v) in enumerate(detected):
                if used[i] or k != kind:
                    continue
                if same(kind, exp["value"], v):
                    used[i] = True
                    hit = True
                    break
            if hit:
                expected_hits[kind] += 1
            else:
                misses.append({"id": s["id"], "type": kind, "value": exp["value"]})

        for i, (k, v) in enumerate(detected):
            if not used[i]:
                fp[k] += 1

        if not s["expect"]:
            clean_total += 1
            if detected:
                clean_touched += 1

    lines = []
    for kind in ("phone", "id_card", "name", "address", "bank_card"):
        total = expected_total.get(kind, 0)
        hits = expected_hits.get(kind, 0)
        pct = (100.0 * hits / total) if total else 0.0
        lines.append(f"{TYPE_NAMES[kind]:<4} 召回 {pct:5.1f}% ({hits}/{total}) 误报 {fp.get(kind, 0)}")
    total_fp = sum(fp.values())
    total_expected = sum(expected_total.values())
    rate = (100.0 * total_fp / total_expected) if total_expected else 0.0
    lines.append(f"整体误报 {total_fp} 处，占应识别实例 {rate:.1f}%；干净文本被误标 {clean_touched}/{clean_total}")

    report = {
        "samples": len(samples),
        "recall": {k: {"hit": expected_hits.get(k, 0), "total": expected_total.get(k, 0)} for k in expected_total},
        "false_positives": dict(fp),
        "clean_texts": {"touched": clean_touched, "total": clean_total},
        "misses": misses,
    }
    print("\n".join(lines))
    if args.json:
        Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"report -> {args.json}")
    if misses:
        print(f"missed {len(misses)} instances, first 5: {misses[:5]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
