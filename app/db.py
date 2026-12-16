"""SQLite storage layer (Postgres-compatible DDL comments in docs/schema.md).

The module keeps a tiny helper API so the rest of the code stays readable:
`connect()` returns a sqlite3.Connection with row_factory and foreign keys on.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS operator (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    city TEXT NOT NULL,
    stations TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS vault_entry (
    token TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS candidate (
    id TEXT PRIMARY KEY,
    name_token TEXT,
    phone_token TEXT,
    birth_ym TEXT,
    area_text TEXT,
    job_type TEXT,
    has_ebike INTEGER,
    start_text TEXT,
    experience_text TEXT,
    health_cert TEXT,
    source_channel TEXT,
    station_id TEXT,
    city TEXT,
    status TEXT NOT NULL DEFAULT 'new',
    consent_version TEXT,
    consent_at TEXT,
    consent_channel TEXT,
    retention_until TEXT,
    minor INTEGER NOT NULL DEFAULT 0,
    anonymous INTEGER NOT NULL DEFAULT 0,
    anonymized_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    operator TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deletion_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_table TEXT NOT NULL,
    target_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    reason TEXT NOT NULL,
    at TEXT NOT NULL,
    operator TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rights_request (
    id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL,
    type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    due_at TEXT NOT NULL,
    closed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approval (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    granted_by TEXT,
    granted_at TEXT,
    token TEXT,
    expires_at TEXT,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS export_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    operator TEXT NOT NULL,
    scope TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    format TEXT NOT NULL,
    file_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def connect(db_path: str | Path = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    return conn


_lock = threading.Lock()


def write_lock() -> threading.Lock:
    """Serialises audit chain appends inside one process (SQLite has one writer)."""
    return _lock
