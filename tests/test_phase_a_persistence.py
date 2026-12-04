"""
Phase A Persistent SOAR State Tests (SQLite-backed & Mocked DB Outage).

Clearly labeled as SQLite-backed persistence tests (not live MySQL) to verify
restart recovery, transactional integrity, duplicate prevention, concurrency
guards, and explicit DB outage errors.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from backend.response_manager import ResponseManager
from backend.runbook_engine import RunbookEngine


def _init_sqlite_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE runbook_executions (
            id TEXT PRIMARY KEY,
            incident_id TEXT,
            runbook_id TEXT,
            runbook_version TEXT,
            status TEXT,
            selection_reason TEXT,
            selected_at TEXT,
            execution_data TEXT
        );
        CREATE TABLE runbook_step_executions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            execution_id TEXT NOT NULL,
            step_id TEXT NOT NULL,
            status TEXT,
            attempts INTEGER DEFAULT 0,
            started_at TEXT,
            completed_at TEXT,
            output_json TEXT,
            error TEXT,
            UNIQUE (execution_id, step_id)
        );
        CREATE TABLE response_actions (
            id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            action_type TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT,
            dry_run INTEGER DEFAULT 1,
            approval_status TEXT DEFAULT 'PENDING_APPROVAL',
            execution_status TEXT DEFAULT 'NOT_STARTED',
            execution_result TEXT,
            created_at TEXT,
            executed_at TEXT,
            UNIQUE (incident_id, action_type, target)
        );
        CREATE TABLE approval_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action_id TEXT NOT NULL UNIQUE,
            incident_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            approver TEXT NOT NULL,
            comment TEXT,
            decided_at TEXT NOT NULL
        );
        CREATE TABLE soar_audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            event_name TEXT NOT NULL,
            payload_json TEXT,
            created_at TEXT NOT NULL
        );
        """
    )
    return conn


class _MySQLToSQLiteCursor:
    """Adapts %s placeholders and ON DUPLICATE KEY UPDATE to SQLite for unit tests."""

    def __init__(self, cur: sqlite3.Cursor) -> None:
        self._cur = cur

    def execute(self, sql: str, params=()):
        q = sql.replace("%s", "?")
        if "ON DUPLICATE KEY UPDATE" in q:
            q = q.split("ON DUPLICATE KEY UPDATE")[0]
            q = q.replace("INSERT INTO", "INSERT OR REPLACE INTO", 1)
        return self._cur.execute(q, params)

    def fetchone(self):
        row = self._cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self):
        return [dict(r) for r in self._cur.fetchall()]


@contextmanager
def _sqlite_cursor_factory(conn: sqlite3.Connection, commit_on_success: bool = True):
    cur = _MySQLToSQLiteCursor(conn.cursor())
    try:
        yield cur
        if commit_on_success:
            conn.commit()
    except Exception:
        conn.rollback()
        raise


def test_1_and_2_runbook_and_steps_survive_restart():
    conn = _init_sqlite_db()
    factory = lambda commit_on_success=True: _sqlite_cursor_factory(conn, commit_on_success)

    with patch("backend.runbook_engine.get_db_cursor", side_effect=factory):
        eng1 = RunbookEngine(strict_db=True)
        ex = eng1.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.6})
        eng1.execute_runbook(ex["execution_id"])
        assert ex["persisted"] is True

        # Simulate backend restart with a fresh RunbookEngine instance
        eng2 = RunbookEngine(strict_db=True)
        recovered = eng2.get_execution(ex["execution_id"])
        assert recovered is not None
        assert recovered["status"] == "COMPLETED"
        assert len(recovered["steps"]) == 2
        assert all(s["status"] == "COMPLETED" for s in recovered["steps"])


def test_3_and_4_pending_approval_and_decisions_survive_restart():
    conn = _init_sqlite_db()
    factory = lambda commit_on_success=True: _sqlite_cursor_factory(conn, commit_on_success)

    with patch("backend.response_manager.get_db_cursor", side_effect=factory):
        rm1 = ResponseManager(strict_db=True)
        a1 = rm1.recommend_action("INC-1", "isolate_host", "WIN-01", "Containment", dry_run=True)
        a2 = rm1.recommend_action("INC-2", "terminate_process", "4242", "Kill evil", dry_run=True)

        # Simulate restart before approval
        rm2 = ResponseManager(strict_db=True)
        pending = rm2.list_pending_approvals()
        assert {a["action_id"] for a in pending} == {a1["action_id"], a2["action_id"]}

        rm2.approve_action(a1["action_id"], approver="soc_lead")
        rm2.reject_action(a2["action_id"], approver="soc_lead", reason="False positive")

        # Simulate another restart after approval/rejection
        rm3 = ResponseManager(strict_db=True)
        assert rm3.get_action(a1["action_id"])["approval_status"] == "APPROVED"
        assert rm3.get_action(a2["action_id"])["approval_status"] == "REJECTED"


def test_5_duplicate_action_creation_prevented():
    rm = ResponseManager(strict_db=False)
    rm.recommend_action("INC-DUP", "isolate_host", "WIN-01", "First")
    with pytest.raises(ValueError, match="Duplicate active action"):
        rm.recommend_action("INC-DUP", "isolate_host", "WIN-01", "Duplicate")


def test_6_concurrent_or_duplicate_approval_rejected():
    rm = ResponseManager(strict_db=False)
    a = rm.recommend_action("INC-CONC", "isolate_host", "WIN-01", "Test")
    rm.approve_action(a["action_id"], approver="alice")
    with pytest.raises(RuntimeError, match="concurrent/duplicate decision rejected"):
        rm.approve_action(a["action_id"], approver="bob")


def test_7_database_outage_produces_explicit_failure():
    with patch("backend.runbook_engine.get_db_cursor", side_effect=ConnectionError("MySQL offline")):
        eng = RunbookEngine(strict_db=True)
        with pytest.raises(ConnectionError, match="MySQL offline"):
            eng.select_runbook({"verdict": "suspicious_activity", "severity": "medium"})

    with patch("backend.response_manager.get_db_cursor", side_effect=ConnectionError("MySQL offline")):
        rm = ResponseManager(strict_db=True)
        with pytest.raises(ConnectionError, match="MySQL offline"):
            rm.recommend_action("INC-FAIL", "isolate_host", "WIN-01", "Outage test")
