"""SQLite database manager with case isolation, parameterized queries, and chained-hash audit log."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from app.core.logging_config import get_logger
from app.database.schema import SCHEMA_SQL
from app.models.forensic_models import (
    CaseModel,
    EvidenceItemModel,
    FindingModel,
    TimelineEventModel,
    utc_now_iso,
)

logger = get_logger("database")


class DatabaseManager:
    """Thread-safe SQLite repository manager for Linux Forensics Suite."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._transaction_conn: sqlite3.Connection | None = None
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._transaction_conn is not None:
                conn = self._transaction_conn
                conn.execute("SAVEPOINT nested_write")
                try:
                    yield conn
                except BaseException:
                    conn.execute("ROLLBACK TO nested_write")
                    raise
                finally:
                    conn.execute("RELEASE nested_write")
                return
            conn = self._connect()
            self._transaction_conn = conn
            try:
                conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                self._transaction_conn = None
                conn.close()

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)

    # ------------------------------------------------------------------
    # Tamper-evident chained-hash audit logging
    # ------------------------------------------------------------------
    def append_audit_log(
        self,
        action: str,
        details: str = "",
        case_id: str = "",
        actor: str = "Investigator",
    ) -> str:
        """Append a chained-hash entry to audit_logs."""
        ts = utc_now_iso()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else "0" * 64
            payload = f"{prev_hash}|{ts}|{case_id}|{actor}|{action}|{details}"
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, case_id, actor, action, details, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, case_id, actor, action, details, prev_hash, entry_hash),
            )
            return entry_hash

    def verify_audit_chain(self) -> tuple[bool, int, str]:
        """Verify the integrity of the chained-hash audit log."""
        with self.transaction() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, row["id"], f"Chain broken at audit ID {row['id']} (prev_hash mismatch)"
            payload = (
                f"{row['prev_hash']}|{row['timestamp']}|{row['case_id']}|"
                f"{row['actor']}|{row['action']}|{row['details']}"
            )
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if recomputed != row["entry_hash"]:
                return False, row["id"], f"Hash mismatch at audit ID {row['id']}"
            expected_prev = row["entry_hash"]
        return True, len(rows), "Audit chain verified"

    def get_audit_logs(self, case_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if case_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE case_id = ? ORDER BY id DESC LIMIT ?",
                    (case_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Case management
    # ------------------------------------------------------------------
    def create_case(self, case: CaseModel) -> CaseModel:
        now = utc_now_iso()
        case.created_at = case.created_at or now
        case.updated_at = now
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, title, description, investigation_type,
                    investigator_name, investigator_org, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.case_id,
                    case.title,
                    case.description,
                    case.investigation_type,
                    case.investigator_name,
                    case.investigator_org,
                    case.status,
                    case.created_at,
                    case.updated_at,
                ),
            )
        self.append_audit_log("CASE_CREATED", f"Created case '{case.title}'", case.case_id, case.investigator_name)
        return case

    def list_cases(self, include_archived: bool = True) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if include_archived:
                rows = conn.execute("SELECT * FROM cases ORDER BY updated_at DESC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cases WHERE status != 'Archived' ORDER BY updated_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        return dict(row) if row else None

    def update_case(self, case_id: str, **fields: Any) -> None:
        allowed = {"title", "description", "investigation_type", "investigator_name", "investigator_org", "status"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return
        updates["updated_at"] = utc_now_iso()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [case_id]
        with self.transaction() as conn:
            conn.execute(f"UPDATE cases SET {set_clause} WHERE case_id = ?", values)
        self.append_audit_log("CASE_UPDATED", f"Updated fields: {', '.join(updates.keys())}", case_id)

    def delete_case(self, case_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
        self.append_audit_log("CASE_DELETED", f"Deleted case {case_id}", case_id)

    # ------------------------------------------------------------------
    # Evidence & Chain of Custody
    # ------------------------------------------------------------------
    def register_evidence(self, item: EvidenceItemModel) -> EvidenceItemModel:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, case_id, name, description, source_path, working_path,
                    evidence_type, size_bytes, sha256, md5, sha1, verified,
                    acquired_by, acquired_at, tags, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.evidence_id,
                    item.case_id,
                    item.name,
                    item.description,
                    item.source_path,
                    item.working_path,
                    item.evidence_type,
                    item.size_bytes,
                    item.sha256,
                    item.md5,
                    item.sha1,
                    1 if item.verified else 0,
                    item.acquired_by,
                    item.acquired_at,
                    item.tags,
                    item.notes,
                ),
            )
            for algo, digest in (("sha256", item.sha256), ("md5", item.md5), ("sha1", item.sha1)):
                if digest:
                    conn.execute(
                        """
                        INSERT INTO evidence_hashes (evidence_id, case_id, algorithm, digest, verified_match, computed_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (item.evidence_id, item.case_id, algo, digest, 1 if item.verified else 0, item.acquired_at),
                    )
            conn.execute(
                """
                INSERT INTO chain_of_custody (
                    evidence_id, case_id, event_time, collected_by, transfer_from,
                    transfer_to, purpose, action_performed, hash_sha256, verification_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.evidence_id,
                    item.case_id,
                    item.acquired_at,
                    item.acquired_by or "Investigator",
                    item.source_path,
                    item.working_path or "Case Repository",
                    "Forensic Examination",
                    "Evidence Registered & Hashed",
                    item.sha256,
                    "Verified" if item.verified else "Recorded",
                    item.description,
                ),
            )
        self.append_audit_log(
            "EVIDENCE_REGISTERED",
            f"Registered {item.name} (ID={item.evidence_id}, SHA256={item.sha256[:16]}...)",
            item.case_id,
            item.acquired_by or "Investigator",
        )
        return item

    def list_evidence(self, case_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items WHERE case_id = ? ORDER BY acquired_at DESC",
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        return dict(row) if row else None

    def update_evidence_verification(self, evidence_id: str, verified: bool, sha256: str = "") -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE evidence_items SET verified = ? WHERE evidence_id = ?",
                (1 if verified else 0, evidence_id),
            )
            row = conn.execute("SELECT case_id FROM evidence_items WHERE evidence_id = ?", (evidence_id,)).fetchone()
        case_id = row["case_id"] if row else ""
        self.add_custody_entry(
            evidence_id=evidence_id,
            case_id=case_id,
            action_performed="Hash Verification",
            hash_sha256=sha256,
            verification_status="Verified" if verified else "Mismatch",
        )

    def add_custody_entry(
        self,
        evidence_id: str,
        case_id: str,
        action_performed: str,
        collected_by: str = "Investigator",
        transfer_from: str = "",
        transfer_to: str = "",
        purpose: str = "",
        hash_sha256: str = "",
        verification_status: str = "Verified",
        notes: str = "",
    ) -> None:
        ts = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO chain_of_custody (
                    evidence_id, case_id, event_time, collected_by, transfer_from,
                    transfer_to, purpose, action_performed, hash_sha256, verification_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    ts,
                    collected_by,
                    transfer_from,
                    transfer_to,
                    purpose,
                    action_performed,
                    hash_sha256,
                    verification_status,
                    notes,
                ),
            )
        self.append_audit_log("CHAIN_OF_CUSTODY", f"{evidence_id}: {action_performed} ({verification_status})", case_id, collected_by)

    def get_chain_of_custody(self, case_id: str, evidence_id: str | None = None) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if evidence_id:
                rows = conn.execute(
                    "SELECT * FROM chain_of_custody WHERE case_id = ? AND evidence_id = ? ORDER BY id ASC",
                    (case_id, evidence_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC",
                    (case_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Findings, Artifacts & Timeline
    # ------------------------------------------------------------------
    def add_finding(self, finding: FindingModel) -> int:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO findings (
                    case_id, evidence_id, module, category, title, description,
                    severity, confidence, source_ref, timestamp, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.case_id,
                    finding.evidence_id,
                    finding.module,
                    finding.category,
                    finding.title,
                    finding.description,
                    finding.severity,
                    finding.confidence,
                    finding.source_ref,
                    finding.timestamp,
                    json.dumps(finding.metadata, ensure_ascii=False),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_findings(self, case_id: str, module: str | None = None) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if module:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE case_id = ? AND module = ? ORDER BY id DESC",
                    (case_id, module),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE case_id = ? ORDER BY id DESC",
                    (case_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def add_artifact(
        self,
        case_id: str,
        module: str,
        artifact_type: str,
        name: str,
        details: dict[str, Any],
        evidence_id: str = "",
        source_path: str = "",
        timestamp: str = "",
    ) -> int:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO artifacts (
                    case_id, evidence_id, module, artifact_type, name,
                    source_path, timestamp, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    evidence_id,
                    module,
                    artifact_type,
                    name,
                    source_path,
                    timestamp,
                    json.dumps(details, ensure_ascii=False),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_artifacts(self, case_id: str, module: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            if module:
                rows = conn.execute(
                    "SELECT * FROM artifacts WHERE case_id = ? AND module = ? ORDER BY id DESC LIMIT ?",
                    (case_id, module, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM artifacts WHERE case_id = ? ORDER BY id DESC LIMIT ?",
                    (case_id, limit),
                ).fetchall()
        return [dict(r) for r in rows]

    def add_timeline_events(self, events: list[TimelineEventModel], *, deduplicate: bool = False) -> int:
        if not events:
            return 0
        sql = """
            INSERT INTO timeline_events (
                case_id, evidence_id, timestamp_utc, original_timestamp,
                timezone_info, source_module, category, user, summary,
                source_ref, severity, notes, marker
            )
            SELECT :case_id, :evidence_id, :timestamp_utc, :original_timestamp,
                   :timezone_info, :source_module, :category, :user, :summary,
                   :source_ref, :severity, :notes, :marker
        """
        if deduplicate:
            sql += """
                WHERE NOT EXISTS (
                    SELECT 1 FROM timeline_events
                    WHERE case_id = :case_id AND timestamp_utc = :timestamp_utc
                      AND original_timestamp = :original_timestamp AND evidence_id = :evidence_id
                      AND source_module = :source_module AND source_ref = :source_ref
                      AND category = :category AND user = :user AND summary = :summary
                )
            """
        rows = [dict(event.model_dump(), original_timestamp=event.original_timestamp or event.timestamp_utc)
                for event in events]
        with self.transaction(immediate=deduplicate) as conn:
            return conn.executemany(sql, rows).rowcount

    def query_timeline(
        self,
        case_id: str,
        module: str | None = None,
        category: str | None = None,
        user: str | None = None,
        keyword: str | None = None,
        limit: int = 2000,
        *,
        newest_first: bool = False,
        severity: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM timeline_events WHERE case_id = ?"
        params: list[Any] = [case_id]
        if module and module != "All":
            sql += " AND source_module = ?"
            params.append(module)
        if category and category != "All":
            sql += " AND category = ?"
            params.append(category)
        if user:
            sql += " AND user LIKE ?"
            params.append(f"%{user}%")
        if keyword:
            sql += " AND (instr(lower(summary), lower(?)) OR instr(lower(source_ref), lower(?)) OR instr(lower(notes), lower(?)) OR instr(lower(category), lower(?)) OR instr(lower(user), lower(?)))"
            params.extend([keyword] * 5)
        if severity and severity != "All":
            sql += " AND severity = ? COLLATE NOCASE"
            params.append(severity)
        if date_from:
            sql += " AND julianday(timestamp_utc) >= julianday(?)"
            params.append(date_from)
        if date_to:
            sql += " AND julianday(timestamp_utc) < julianday(?, '+1 day')"
            params.append(date_to)
        direction = "DESC" if newest_first else "ASC"
        sql += f" ORDER BY julianday(timestamp_utc) {direction}, id {direction} LIMIT ?"
        params.append(limit)
        with self.transaction() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def count_timeline_events(self, case_id: str) -> int:
        with self.transaction() as conn:
            return conn.execute("SELECT count(*) FROM timeline_events WHERE case_id = ?", (case_id,)).fetchone()[0]

    def update_timeline_note_marker(self, event_id: int, notes: str, marker: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE timeline_events SET notes = ?, marker = ? WHERE id = ?",
                (notes, marker, event_id),
            )

    # ------------------------------------------------------------------
    # Notes, Analysis Results, Tasks, Reports, Settings
    # ------------------------------------------------------------------
    def add_note(self, case_id: str, title: str, content: str, evidence_id: str = "", author: str = "Investigator") -> int:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO notes (case_id, evidence_id, author, title, content, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (case_id, evidence_id, author, title, content, now, now),
            )
            return int(cur.lastrowid)

    def list_notes(self, case_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM notes WHERE case_id = ? ORDER BY updated_at DESC",
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_analysis_result(
        self,
        case_id: str,
        module: str,
        summary: str,
        raw_data: Any,
        evidence_id: str = "",
        tool_version: str = "",
        warnings: list[str] | None = None,
        status: str = "Completed",
        recorded_at: str = "",
    ) -> int:
        now = recorded_at or utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO analysis_results (
                    case_id, evidence_id, module, tool_version, status,
                    summary, raw_json, warnings, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    evidence_id,
                    module,
                    tool_version,
                    status,
                    summary,
                    json.dumps(raw_data, ensure_ascii=False, default=str),
                    json.dumps(warnings or [], ensure_ascii=False),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_analysis_results(self, case_id: str) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM analysis_results WHERE case_id = ? ORDER BY id DESC", (case_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def record_report(
        self,
        case_id: str,
        title: str,
        fmt: str,
        output_path: str,
        report_sha256: str,
        investigator: str = "",
    ) -> int:
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO reports (case_id, title, format, output_path, report_sha256, investigator, generated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (case_id, title, fmt, output_path, report_sha256, investigator, now),
            )
            return int(cur.lastrowid)

    def list_reports(self, case_id: str | None) -> list[dict[str, Any]]:
        query = "SELECT * FROM reports"
        params = ()
        if case_id is not None:
            query += " WHERE case_id = ?"
            params = (case_id,)
        with self.transaction() as conn:
            rows = conn.execute(query + " ORDER BY generated_at DESC, id DESC", params).fetchall()
        return [dict(r) for r in rows]

    def upsert_task(
        self,
        task_id: str,
        module: str,
        title: str,
        status: str,
        progress: int = 0,
        case_id: str = "",
        evidence_id: str = "",
        error_message: str = "",
        result_summary: str = "",
    ) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            existing = conn.execute("SELECT task_id FROM analysis_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE analysis_tasks
                    SET status = ?, progress = ?, completed_at = ?, error_message = ?, result_summary = ?
                    WHERE task_id = ?
                    """,
                    (
                        status,
                        progress,
                        now if status in ("Completed", "Failed", "Cancelled") else "",
                        error_message,
                        result_summary,
                        task_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO analysis_tasks (
                        task_id, case_id, evidence_id, module, title, status, progress, started_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (task_id, case_id, evidence_id, module, title, status, progress, now),
                )

    def get_dashboard_metrics(self, case_id: str | None = None) -> dict[str, Any]:
        with self.transaction() as conn:
            total_cases = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            active_cases = conn.execute("SELECT COUNT(*) FROM cases WHERE status IN ('Open', 'In Progress')").fetchone()[0]
            if case_id:
                ev_count = conn.execute("SELECT COUNT(*) FROM evidence_items WHERE case_id = ?", (case_id,)).fetchone()[0]
                verified_count = conn.execute("SELECT COUNT(*) FROM evidence_items WHERE case_id = ? AND verified = 1", (case_id,)).fetchone()[0]
                art_count = conn.execute("SELECT COUNT(*) FROM artifacts WHERE case_id = ?", (case_id,)).fetchone()[0]
                find_count = conn.execute("SELECT COUNT(*) FROM findings WHERE case_id = ?", (case_id,)).fetchone()[0]
                tl_count = conn.execute("SELECT COUNT(*) FROM timeline_events WHERE case_id = ?", (case_id,)).fetchone()[0]
                completed_tasks = conn.execute("SELECT COUNT(*) FROM analysis_tasks WHERE case_id = ? AND status = 'Completed'", (case_id,)).fetchone()[0]
                pending_tasks = conn.execute("SELECT COUNT(*) FROM analysis_tasks WHERE case_id = ? AND status IN ('Queued', 'Running')", (case_id,)).fetchone()[0]
                recent_findings = [
                    dict(r) for r in conn.execute(
                        "SELECT module, category, title, severity, created_at FROM findings WHERE case_id = ? ORDER BY id DESC LIMIT 10",
                        (case_id,),
                    ).fetchall()
                ]
                recent_evidence = [
                    dict(r) for r in conn.execute(
                        "SELECT evidence_id, name, evidence_type, sha256, verified, acquired_at FROM evidence_items WHERE case_id = ? ORDER BY acquired_at DESC LIMIT 8",
                        (case_id,),
                    ).fetchall()
                ]
                module_counts = [
                    dict(r) for r in conn.execute(
                        "SELECT module, COUNT(*) as cnt FROM findings WHERE case_id = ? GROUP BY module ORDER BY cnt DESC",
                        (case_id,),
                    ).fetchall()
                ]
                data_modules = [
                    row["module"] for row in conn.execute(
                        """
                        SELECT module FROM findings WHERE case_id = ?
                        UNION SELECT module FROM analysis_results WHERE case_id = ?
                        UNION SELECT source_module FROM timeline_events WHERE case_id = ?
                        """,
                        (case_id, case_id, case_id),
                    )
                ]
            else:
                ev_count = conn.execute("SELECT COUNT(*) FROM evidence_items").fetchone()[0]
                verified_count = conn.execute("SELECT COUNT(*) FROM evidence_items WHERE verified = 1").fetchone()[0]
                art_count = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
                find_count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
                tl_count = conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
                completed_tasks = conn.execute("SELECT COUNT(*) FROM analysis_tasks WHERE status = 'Completed'").fetchone()[0]
                pending_tasks = conn.execute("SELECT COUNT(*) FROM analysis_tasks WHERE status IN ('Queued', 'Running')").fetchone()[0]
                recent_findings = [
                    dict(r) for r in conn.execute(
                        "SELECT module, category, title, severity, created_at FROM findings ORDER BY id DESC LIMIT 10"
                    ).fetchall()
                ]
                recent_evidence = [
                    dict(r) for r in conn.execute(
                        "SELECT evidence_id, name, evidence_type, sha256, verified, acquired_at FROM evidence_items ORDER BY acquired_at DESC LIMIT 8"
                    ).fetchall()
                ]
                module_counts = [
                    dict(r) for r in conn.execute(
                        "SELECT module, COUNT(*) as cnt FROM findings GROUP BY module ORDER BY cnt DESC"
                    ).fetchall()
                ]
                data_modules = [
                    row["module"] for row in conn.execute(
                        """
                        SELECT module FROM findings
                        UNION SELECT module FROM analysis_results
                        UNION SELECT source_module FROM timeline_events
                        """
                    )
                ]
        return {
            "total_cases": total_cases,
            "active_cases": active_cases,
            "evidence_count": ev_count,
            "verified_evidence_count": verified_count,
            "artifact_count": art_count,
            "finding_count": find_count,
            "timeline_count": tl_count,
            "completed_tasks": completed_tasks,
            "pending_tasks": pending_tasks,
            "recent_findings": recent_findings,
            "recent_evidence": recent_evidence,
            "module_counts": module_counts,
            "data_modules": data_modules,
        }

    def set_setting(self, key: str, value: str) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO application_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, now),
            )

    def get_setting(self, key: str, default: str = "") -> str:
        with self.transaction() as conn:
            row = conn.execute("SELECT value FROM application_settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def backup_database(self, dest_path: Path) -> Path:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            shutil.copy2(self.db_path, dest_path)
        self.append_audit_log("DB_BACKUP", f"Backed up database to {dest_path}")
        return dest_path

    def global_search(self, query: str, case_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Search across findings, artifacts, timeline events, and evidence items."""
        like = f"%{query}%"
        results: list[dict[str, Any]] = []
        with self.transaction() as conn:
            if case_id:
                f_rows = conn.execute(
                    "SELECT 'Finding' as kind, module, title, description as detail, created_at as ts FROM findings WHERE case_id = ? AND (title LIKE ? OR description LIKE ?) LIMIT ?",
                    (case_id, like, like, limit),
                ).fetchall()
                t_rows = conn.execute(
                    "SELECT 'Timeline' as kind, source_module as module, category as title, summary as detail, timestamp_utc as ts FROM timeline_events WHERE case_id = ? AND summary LIKE ? LIMIT ?",
                    (case_id, like, limit),
                ).fetchall()
            else:
                f_rows = conn.execute(
                    "SELECT 'Finding' as kind, module, title, description as detail, created_at as ts FROM findings WHERE title LIKE ? OR description LIKE ? LIMIT ?",
                    (like, like, limit),
                ).fetchall()
                t_rows = conn.execute(
                    "SELECT 'Timeline' as kind, source_module as module, category as title, summary as detail, timestamp_utc as ts FROM timeline_events WHERE summary LIKE ? LIMIT ?",
                    (like, limit),
                ).fetchall()
            results.extend(dict(r) for r in f_rows)
            results.extend(dict(r) for r in t_rows)
        return results[:limit]
