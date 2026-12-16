#!/usr/bin/env python
"""Repository hygiene scan: make sure no plaintext PII constants are committed.

Scans *.py / *.md / *.sql files (excluding tests, synthetic sample data and
this script) for things that look like real phone numbers or ID numbers.
Exit code 1 if anything is found.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"tests", "evidence", ".git", "__pycache__", "samples"}
PATTERNS = {
    "phone": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "id18": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
}

# documented synthetic fixtures that are allowed to appear in docs/tests
ALLOW = {"13800138000", "13900139000", "15000150000"}


def main() -> int:
    hits = []
    scanned = 0
    for path in sorted(ROOT.rglob("*")):
        if path.suffix not in {".py", ".md", ".sql", ".yml", ".yaml"} or not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore")
        for kind, rx in PATTERNS.items():
            for m in rx.finditer(text):
                if m.group() in ALLOW:
                    continue
                line = text[: m.start()].count("\n") + 1
                hits.append((str(path.relative_to(ROOT)), line, kind, m.group()[:6] + "***"))
    print(f"scanned {scanned} files, findings: {len(hits)}")
    for h in hits[:50]:
        print("  ", h)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
