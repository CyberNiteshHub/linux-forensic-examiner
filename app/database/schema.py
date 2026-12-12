"""Normalized SQLite database schema for Linux Forensics Suite."""

from __future__ import annotations

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS investigators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT DEFAULT '',
    organization TEXT DEFAULT '',
    role TEXT DEFAULT 'Forensic Examiner',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    investigation_type TEXT DEFAULT 'Linux Digital Forensics',
    investigator_name TEXT DEFAULT '',
    investigator_org TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    source_path TEXT NOT NULL,
    working_path TEXT DEFAULT '',
    evidence_type TEXT NOT NULL DEFAULT 'File/Artifact',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT DEFAULT '',
    md5 TEXT DEFAULT '',
    sha1 TEXT DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    acquired_by TEXT DEFAULT '',
    acquired_at TEXT NOT NULL,
    tags TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_hashes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    digest TEXT NOT NULL,
    verified_match INTEGER DEFAULT 1,
    computed_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_acquisitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    method TEXT NOT NULL,
    source_device TEXT DEFAULT '',
    target_path TEXT NOT NULL,
    tool_used TEXT DEFAULT '',
    tool_version TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    completed_at TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Completed',
    errors TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    event_time TEXT NOT NULL,
    collected_by TEXT DEFAULT '',
    transfer_from TEXT DEFAULT '',
    transfer_to TEXT DEFAULT '',
    purpose TEXT DEFAULT '',
    action_performed TEXT NOT NULL,
    hash_sha256 TEXT DEFAULT '',
    verification_status TEXT DEFAULT 'Verified',
    notes TEXT DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS analysis_tasks (
    task_id TEXT PRIMARY KEY,
    case_id TEXT DEFAULT '',
    evidence_id TEXT DEFAULT '',
    module TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Queued',
    progress INTEGER NOT NULL DEFAULT 0,
    started_at TEXT DEFAULT '',
    completed_at TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    result_summary TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS analysis_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT DEFAULT '',
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    module TEXT NOT NULL,
    parser_version TEXT DEFAULT '1.0.0',
    tool_version TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Completed',
    summary TEXT DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    warnings TEXT DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    module TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    name TEXT NOT NULL,
    source_path TEXT DEFAULT '',
    timestamp TEXT DEFAULT '',
    details_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    module TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Info',
    confidence TEXT NOT NULL DEFAULT 'Observed',
    source_ref TEXT DEFAULT '',
    timestamp TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    timestamp_utc TEXT NOT NULL,
    original_timestamp TEXT DEFAULT '',
    timezone_info TEXT DEFAULT 'UTC',
    source_module TEXT NOT NULL,
    category TEXT NOT NULL,
    user TEXT DEFAULT '',
    summary TEXT NOT NULL,
    source_ref TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Info',
    notes TEXT DEFAULT '',
    marker TEXT DEFAULT '',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    username TEXT NOT NULL,
    uid INTEGER,
    gid INTEGER,
    home_dir TEXT DEFAULT '',
    shell TEXT DEFAULT '',
    gecos TEXT DEFAULT '',
    last_login TEXT DEFAULT '',
    groups_list TEXT DEFAULT '',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    author TEXT DEFAULT 'Investigator',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT DEFAULT '',
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT DEFAULT '',
    caption TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    title TEXT NOT NULL,
    format TEXT NOT NULL,
    output_path TEXT NOT NULL,
    report_sha256 TEXT DEFAULT '',
    investigator TEXT DEFAULT '',
    generated_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    case_id TEXT DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'Investigator',
    action TEXT NOT NULL,
    details TEXT DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_inventory (
    name TEXT PRIMARY KEY,
    binary TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    version TEXT DEFAULT '',
    path TEXT DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS application_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_items(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id, module);
CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id, module);
CREATE INDEX IF NOT EXISTS idx_timeline_case_ts ON timeline_events(case_id, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_logs(case_id);
"""
