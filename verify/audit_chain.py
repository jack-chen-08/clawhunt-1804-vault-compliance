#!/usr/bin/env python
"""Standalone audit-chain verifier.

    python verify/audit_chain.py <sqlite.db>

Exit 0 when the chain is intact, exit 1 on the first broken row (prints seq,
at, action, expected hash, actual hash and how many rows are affected).
Works against a read-only copy: it never writes to the database.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import audit  # noqa: E402
from app.db import connect  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="verify the audit_log hash chain")
    ap.add_argument("db", help="path to the sqlite database")
    ap.add_argument("--rows", action="store_true", help="print the last 5 rows as well")
    args = ap.parse_args(argv)

    conn = connect(args.db)
    total = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    ok, problems = audit.verify(conn)
    if ok:
        print(f"OK: {total} rows, chain intact, head={conn.execute('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1').fetchone()[0][:16]}...")
    else:
        print(f"FAIL: {total} rows, {len(problems)} problem(s)")
        for p in problems:
            print(
                f"  seq={p['seq']} at={p['at']} action={p['action']} kind={p.get('kind')} "
                f"expected={str(p.get('expected'))[:16]}... actual={str(p.get('actual'))[:16]}... "
                f"affected_rows={p.get('affected')}"
            )
    if args.rows:
        for r in reversed(audit.tail(conn, 5)):
            print(f"  #{r['seq']} {r['at']} {r['operator']} {r['action']} {r['target']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
