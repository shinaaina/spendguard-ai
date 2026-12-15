"""Local SQLite store for synthetic FinOps, SecOps, business calendar, and audit state."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from app.config.settings import get_settings


class TelemetryStore:
    """Thread-safe local SQLite repository for synthetic cloud telemetry and audit state."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or get_settings().data_db_path
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    billing_account_id TEXT NOT NULL,
                    environment_tier TEXT NOT NULL,
                    business_criticality TEXT NOT NULL,
                    monthly_baseline_usd REAL NOT NULL,
                    current_window_spend_usd REAL NOT NULL,
                    window_hours REAL NOT NULL,
                    is_after_hours INTEGER NOT NULL,
                    top_sku_driver TEXT NOT NULL,
                    telemetry_completeness TEXT NOT NULL DEFAULT 'complete',
                    compromise_confidence TEXT,
                    leaked_key_detected INTEGER,
                    credential_fingerprint TEXT,
                    anomalous_geo_regions_json TEXT,
                    suspicious_ips_json TEXT,
                    raw_security_notes TEXT,
                    api_error_spike_ratio REAL,
                    dependent_services_json TEXT,
                    approved_change_ticket TEXT,
                    approved_event_description TEXT,
                    owner_email TEXT,
                    owner_paged_minutes_ago INTEGER,
                    owner_acknowledged INTEGER NOT NULL DEFAULT 0,
                    preauthorized_emergency_policy TEXT
                );

                CREATE TABLE IF NOT EXISTS historical_incidents (
                    incident_id TEXT PRIMARY KEY,
                    pattern_title TEXT NOT NULL,
                    environment_tier TEXT NOT NULL,
                    leaked_key_detected INTEGER NOT NULL,
                    has_approved_change_event INTEGER NOT NULL,
                    root_cause_summary TEXT NOT NULL,
                    effective_action_taken TEXT NOT NULL,
                    false_positive_lesson TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS containment_audit_log (
                    execution_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    environment_tier TEXT NOT NULL,
                    action TEXT NOT NULL,
                    action_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    changes_applied INTEGER NOT NULL,
                    justification_redacted TEXT NOT NULL,
                    target_resource TEXT NOT NULL,
                    emergency_override INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def ensure_seeded(self) -> None:
        """Automatically populate synthetic seed rows if the database is empty."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM projects").fetchone()
            if row is None or int(row["cnt"]) == 0:
                from app.data.seed import seed_database

                seed_database(self.db_path)

    def list_valid_project_ids(self) -> list[str]:
        """Return sorted list of valid synthetic project IDs for guided error recovery."""
        self.ensure_seeded()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT project_id FROM projects ORDER BY project_id ASC"
            ).fetchall()
        return [str(r["project_id"]) for r in rows]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        """Fetch raw project telemetry record by ID, or None if not found."""
        self.ensure_seeded()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
        if row is None:
            return None
        record = dict(row)
        record["is_after_hours"] = bool(record["is_after_hours"])
        record["leaked_key_detected"] = (
            None
            if record["leaked_key_detected"] is None
            else bool(record["leaked_key_detected"])
        )
        record["owner_acknowledged"] = bool(record["owner_acknowledged"])
        record["anomalous_geo_regions"] = json.loads(
            record.get("anomalous_geo_regions_json") or "[]"
        )
        record["suspicious_ips"] = json.loads(record.get("suspicious_ips_json") or "[]")
        record["dependent_services"] = json.loads(
            record.get("dependent_services_json") or "[]"
        )
        return record

    def query_historical_incidents(
        self,
        *,
        environment_tier: str,
        leaked_key_detected: bool,
        has_approved_change_event: bool,
    ) -> list[dict[str, Any]]:
        """Retrieve matching synthetic historical incident patterns."""
        self.ensure_seeded()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM historical_incidents
                WHERE environment_tier = ?
                   OR (leaked_key_detected = ? AND has_approved_change_event = ?)
                ORDER BY
                    CASE WHEN environment_tier = ? THEN 0 ELSE 1 END,
                    incident_id ASC
                LIMIT 5
                """,
                (
                    environment_tier,
                    int(leaked_key_detected),
                    int(has_approved_change_event),
                    environment_tier,
                ),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_containment_audit(
        self,
        *,
        execution_id: str,
        timestamp_utc: str,
        project_id: str,
        environment_tier: str,
        action: str,
        action_tier: str,
        status: str,
        changes_applied: bool,
        justification_redacted: str,
        target_resource: str,
        emergency_override: bool,
    ) -> None:
        """Persist an immutable audit entry for executed, paused, or rejected containment."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO containment_audit_log (
                    execution_id,
                    timestamp_utc,
                    project_id,
                    environment_tier,
                    action,
                    action_tier,
                    status,
                    changes_applied,
                    justification_redacted,
                    target_resource,
                    emergency_override
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution_id,
                    timestamp_utc,
                    project_id,
                    environment_tier,
                    action,
                    action_tier,
                    status,
                    int(changes_applied),
                    justification_redacted,
                    target_resource,
                    int(emergency_override),
                ),
            )

    def list_containment_audits(self, project_id: str | None = None) -> list[dict[str, Any]]:
        """List recorded containment audit entries, optionally filtered by project_id."""
        with self._connect() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM containment_audit_log WHERE project_id = ? ORDER BY timestamp_utc DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM containment_audit_log ORDER BY timestamp_utc DESC"
                ).fetchall()
        return [dict(r) for r in rows]


_default_store: TelemetryStore | None = None


def get_telemetry_store(db_path: str | Path | None = None) -> TelemetryStore:
    """Return singleton TelemetryStore (or custom instance if explicit path passed)."""
    global _default_store
    if db_path is not None:
        return TelemetryStore(db_path=db_path)
    if _default_store is None:
        _default_store = TelemetryStore()
    return _default_store
