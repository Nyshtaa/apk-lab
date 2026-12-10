from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apks (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    original_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    package_name TEXT,
    app_label TEXT,
    version_name TEXT,
    version_code TEXT,
    min_sdk TEXT,
    target_sdk TEXT,
    permissions_json TEXT,
    signature_json TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_apks_sha ON apks(sha256);

CREATE TABLE IF NOT EXISTS experiments (
    id TEXT PRIMARY KEY,
    apk_id TEXT NOT NULL REFERENCES apks(id),
    name TEXT NOT NULL,
    description TEXT,
    profile TEXT NOT NULL,
    created_at TEXT NOT NULL,
    ground_truth_id TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL REFERENCES experiments(id),
    scanner TEXT NOT NULL,
    scanner_version TEXT,
    params_json TEXT,
    status TEXT NOT NULL,          -- queued|running|completed|completed_with_warnings|failed|cancelled|timeout
    stage TEXT,
    queued_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    duration_sec REAL,
    exit_code INTEGER,
    log_path TEXT,
    report_path TEXT,
    error_text TEXT,
    pid INTEGER,
    is_demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_runs_exp ON runs(experiment_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id),
    scanner TEXT NOT NULL,
    scanner_version TEXT,
    rule_id TEXT,
    title TEXT,
    description TEXT,
    severity_original TEXT,
    severity_normalized TEXT NOT NULL,   -- critical|high|medium|low|info|unknown
    finding_kind TEXT NOT NULL,          -- potential|confirmed|informational
    category TEXT,
    cwe TEXT,
    location TEXT,
    evidence TEXT,
    recommendation TEXT,
    raw_ref TEXT,
    group_id TEXT,
    verdict TEXT NOT NULL DEFAULT 'not_reviewed',
    verdict_comment TEXT,
    verdict_updated_at TEXT,
    ground_truth_case_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);

CREATE TABLE IF NOT EXISTS ground_truths (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    apk_sha256 TEXT,
    apk_version TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gt_cases (
    id TEXT PRIMARY KEY,
    ground_truth_id TEXT NOT NULL REFERENCES ground_truths(id),
    case_code TEXT NOT NULL,
    description TEXT,
    problem_class TEXT,
    location TEXT,
    evidence TEXT,
    confirmation_method TEXT,
    expected_state TEXT NOT NULL,        -- positive|safe_control
    applicability_json TEXT              -- {"mobsf": {"applicable": true, "reason": "..."}, ...}
);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path: Path) -> None:
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.commit()
    finally:
        conn.close()


@contextmanager
def session(db_path: Path):
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
