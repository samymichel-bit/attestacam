"""Couche d'accès SQLite paramétrée pour AttestaCam."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS issuers (
    issuer_id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    accreditation_ref TEXT NOT NULL,
    academic_tutor TEXT NOT NULL,
    city TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    private_key_b64 TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS draft_credentials (
    credential_id TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL REFERENCES issuers(issuer_id),
    document_type TEXT NOT NULL,
    holder_name TEXT NOT NULL,
    birth_date TEXT NOT NULL,
    program TEXT NOT NULL,
    mention TEXT NOT NULL,
    graduation_year INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credential_audit (
    credential_id TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL REFERENCES issuers(issuer_id),
    key_id TEXT NOT NULL,
    document_type TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    revocation_reason TEXT,
    created_by TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_issuer ON credential_audit(issuer_id);
CREATE INDEX IF NOT EXISTS idx_audit_status ON credential_audit(status);
CREATE INDEX IF NOT EXISTS idx_drafts_issuer ON draft_credentials(issuer_id);
"""


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


@contextmanager
def get_conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
