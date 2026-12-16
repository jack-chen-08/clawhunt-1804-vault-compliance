"""Entrypoint for container runs: python -m app.serve"""
from __future__ import annotations

import os

from .clock import Clock
from .kms import FileKMS, MockKMS
from .main import create_app


def build_app():
    db_path = os.getenv("DB_PATH", "/data/clawhunt.db")
    backend = os.getenv("KMS_BACKEND", "file").lower()
    kms = MockKMS() if backend == "mock" else FileKMS(os.getenv("KMS_FILE", db_path + ".keys.json"))
    return create_app(db_path=db_path, kms=kms, clock=Clock(), secret=os.getenv("APP_SECRET"))


app = build_app()


def main() -> None:
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8080")))


if __name__ == "__main__":
    main()
