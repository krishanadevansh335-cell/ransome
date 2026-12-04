import os
import sys
import sqlite3
import pytest

# Add parent directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.database import (
    get_db_config,
    hash_password,
    verify_password,
    init_db
)


def test_get_db_config():
    """Verify get_db_config returns required database keys."""
    config = get_db_config()
    assert "host" in config
    assert "port" in config
    assert "user" in config
    assert "password" in config
    assert "database" in config
    assert "charset" in config


def test_password_hashing():
    """Verify password hashing and verification safety."""
    password = "SuperSecretPassword123!"
    hashed = hash_password(password)

    # Must not store plaintext
    assert hashed != password
    assert hashed.startswith("scrypt:") or hashed.startswith("pbkdf2:")

    # Must verify correctly
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False
    assert verify_password("", hashed) is False


def test_password_hashing_empty():
    """Verify empty password raises ValueError."""
    with pytest.raises(ValueError):
        hash_password("")


def test_schema_sql_file_exists():
    """Verify database/schema.sql exists and is non-empty."""
    schema_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "database", "schema.sql")
    )
    assert os.path.exists(schema_path)
    with open(schema_path, "r", encoding="utf-8") as f:
        content = f.read()
    assert "CREATE TABLE IF NOT EXISTS users" in content
    assert "CREATE TABLE IF NOT EXISTS monitoring_logs" in content
    assert "CREATE TABLE IF NOT EXISTS predictions" in content
    assert "CREATE TABLE IF NOT EXISTS reports" in content


def test_schema_sqlite_compatibility():
    """Verify database tables and foreign keys structurally in SQLite environment."""
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()

    # Create tables adapted for SQLite test run
    cursor.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'analyst',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    cursor.execute("""
        CREATE TABLE monitoring_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            file_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            event_type TEXT NOT NULL,
            file_size INTEGER DEFAULT 0,
            risk_score INTEGER DEFAULT 0,
            layer TEXT DEFAULT 'layer2',
            status TEXT DEFAULT 'processed',
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );
    """)

    cursor.execute("""
        CREATE TABLE predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitoring_log_id INTEGER,
            prediction TEXT NOT NULL DEFAULT 'SAFE',
            confidence REAL NOT NULL DEFAULT 0.0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            model_name TEXT NOT NULL DEFAULT 'DEMO-MODEL',
            model_version TEXT NOT NULL DEFAULT 'demo-v1',
            evidence_json TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (monitoring_log_id) REFERENCES monitoring_logs(id) ON DELETE SET NULL
        );
    """)

    cursor.execute("""
        CREATE TABLE reports (
            id TEXT PRIMARY KEY,
            user_id INTEGER,
            prediction_id INTEGER,
            title TEXT NOT NULL,
            directory TEXT,
            tone TEXT DEFAULT 'low',
            event_count INTEGER DEFAULT 0,
            confidence REAL DEFAULT 0.0,
            status TEXT DEFAULT 'PASSED',
            report_data TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
            FOREIGN KEY (prediction_id) REFERENCES predictions(id) ON DELETE SET NULL
        );
    """)

    # Test insertions across tables
    password_hash = hash_password("analyst_pass")
    cursor.execute(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
        ("test_analyst", "analyst@example.com", password_hash)
    )
    user_id = cursor.lastrowid
    assert user_id == 1

    cursor.execute(
        "INSERT INTO monitoring_logs (user_id, file_name, file_path, event_type) VALUES (?, ?, ?, ?)",
        (user_id, "invoice.docx", "C:\\Users\\Demo\\Documents\\invoice.docx", "MODIFY")
    )
    log_id = cursor.lastrowid
    assert log_id == 1

    cursor.execute(
        "INSERT INTO predictions (monitoring_log_id, prediction, confidence, risk_score) VALUES (?, ?, ?, ?)",
        (log_id, "SAFE", 98.7, 12)
    )
    pred_id = cursor.lastrowid
    assert pred_id == 1

    cursor.execute(
        "INSERT INTO reports (id, user_id, prediction_id, title, directory) VALUES (?, ?, ?, ?, ?)",
        ("rpt-2026-test-01", user_id, pred_id, "Routine Test Scan", "C:\\Users\\Demo\\Documents")
    )

    # Verify query results
    cursor.execute("SELECT username, email FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    assert user == ("test_analyst", "analyst@example.com")

    cursor.execute("SELECT file_name, event_type FROM monitoring_logs WHERE id = ?", (log_id,))
    log = cursor.fetchone()
    assert log == ("invoice.docx", "MODIFY")

    cursor.execute("SELECT prediction, confidence FROM predictions WHERE id = ?", (pred_id,))
    pred = cursor.fetchone()
    assert pred == ("SAFE", 98.7)

    cursor.execute("SELECT title, status FROM reports WHERE id = ?", ("rpt-2026-test-01",))
    report = cursor.fetchone()
    assert report == ("Routine Test Scan", "PASSED")

    conn.close()
