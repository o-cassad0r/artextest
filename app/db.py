"""Camada de persistência SQLite (WAL) com migrações idempotentes e trilha de auditoria append-only."""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def get_db_path() -> Path:
    return Path(os.getenv("ARTEXTEST_DB_PATH", "/data/db/pentest_custody.sqlite3"))


@contextmanager
def get_db():
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, col_name: str, col_def: str) -> None:
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if col_name not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def record_audit(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    entity: str,
    entity_id: str | int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Registra evento imutável na trilha audit_log."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO audit_log (at_utc, actor, action, entity, entity_id, details_json) VALUES (?, ?, ?, ?, ?, ?)",
        (
            now_iso,
            actor,
            action,
            entity,
            str(entity_id) if entity_id is not None else None,
            json.dumps(details or {}, ensure_ascii=False),
        ),
    )


def init_db() -> None:
    """Inicializa schema base, executa migrações idempotentes e garante triggers append-only."""
    with get_db() as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                client TEXT DEFAULT '',
                description TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scope_policies (
                project_name TEXT PRIMARY KEY,
                allowed_cidrs_json TEXT NOT NULL,
                allowed_domains_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ingestions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_name TEXT NOT NULL,
                source_tool TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                pdf_report TEXT NOT NULL,
                docx_report TEXT DEFAULT '',
                out_of_scope_skipped INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ingestion_id INTEGER NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                target TEXT NOT NULL,
                cwe TEXT DEFAULT '',
                evidence_detail TEXT DEFAULT '',
                FOREIGN KEY (ingestion_id) REFERENCES ingestions(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS evidence_screenshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_name TEXT NOT NULL,
                finding_id INTEGER,
                raw_filename TEXT NOT NULL,
                raw_sha256 TEXT NOT NULL,
                redacted_filename TEXT NOT NULL,
                redacted_sha256 TEXT NOT NULL,
                caption TEXT DEFAULT '',
                boxes_json TEXT NOT NULL,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                created_at_utc TEXT NOT NULL,
                FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at_utc TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                entity TEXT NOT NULL,
                entity_id TEXT,
                details_json TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
            BEFORE UPDATE ON audit_log
            BEGIN
                SELECT RAISE(FAIL, 'audit_log is append-only: UPDATE is prohibited');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
            BEFORE DELETE ON audit_log
            BEGIN
                SELECT RAISE(FAIL, 'audit_log is append-only: DELETE is prohibited');
            END;
            """
        )

        # Migrações dinâmicas para bancos legados v0.3.0
        _ensure_column(conn, "ingestions", "docx_report", "TEXT DEFAULT ''")
        _ensure_column(conn, "ingestions", "out_of_scope_skipped", "INTEGER DEFAULT 0")
        _ensure_column(conn, "findings", "cwe", "TEXT DEFAULT ''")
        _ensure_column(conn, "findings", "evidence_detail", "TEXT DEFAULT ''")

        existing_default = conn.execute(
            "SELECT 1 FROM scope_policies WHERE project_name = 'default'"
        ).fetchone()
        if not existing_default:
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO scope_policies (project_name, allowed_cidrs_json, allowed_domains_json, updated_at) VALUES (?, ?, ?, ?)",
                ("default", json.dumps(["10.10.10.0/24"]), json.dumps([]), now_iso),
            )
