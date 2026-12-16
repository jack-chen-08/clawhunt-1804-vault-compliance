"""Build a small demo database so `make verify-audit` has something to verify."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import audit, authz, retention, vault  # noqa: E402
from app.clock import Clock, iso  # noqa: E402
from app.db import connect  # noqa: E402
from app.kms import FileKMS  # noqa: E402


def main(path: str = "demo.db") -> None:
    Path(path).unlink(missing_ok=True)
    conn = connect(path)
    authz.seed_operators(conn)
    kms = FileKMS(path + ".keys.json")
    clock = Clock()
    for i, (name, phone, station) in enumerate(
        [("张伟", "13800138000", "demo-01"), ("李娜", "13900139000", "demo-02"), ("王芳", "15000150000", "demo-01")]
    ):
        nt = vault.tokenize(conn, kms, name, "name", clock)
        pt = vault.tokenize(conn, kms, phone, "phone", clock)
        conn.execute(
            "INSERT INTO candidate(id, name_token, phone_token, area_text, job_type, station_id, city, status,"
            " consent_version, consent_at, consent_channel, retention_until, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"c{i + 1}", nt, pt, "杭州市西湖区", "全职", station, "杭州市", "new", "v1.2",
             clock.iso_now(), "wechat", iso(clock.now()), clock.iso_now(), clock.iso_now()),
        )
        audit.append(conn, at=clock.iso_now(), operator="E10086", action="candidate.create",
                     target=f"c{i + 1}", payload={"source": "demo"})
    retention.run(conn, kms, clock, operator="E10088")
    print(f"demo db written to {path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "demo.db")
