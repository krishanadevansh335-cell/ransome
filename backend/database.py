"""
Database connection manager and helper utilities for MySQL backend integration.
"""

import os
import logging
import time
from contextlib import contextmanager
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import pymysql
    import pymysql.cursors
    HAS_PYMYSQL = True
except ImportError:
    HAS_PYMYSQL = False

try:
    import mysql.connector
    HAS_MYSQL_CONNECTOR = True
except ImportError:
    HAS_MYSQL_CONNECTOR = False

try:
    from dotenv import load_dotenv
    # Load .env from project root if present
    _root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    load_dotenv(os.path.join(_root_dir, ".env"))
except ImportError:
    pass

logger = logging.getLogger(__name__)


def get_db_config():
    """Retrieve MySQL database configuration parameters from environment variables."""
    return {
        "host": os.getenv("MYSQL_HOST", "127.0.0.1"),
        "port": int(os.getenv("MYSQL_PORT", 3306)),
        "user": os.getenv("MYSQL_USER", "root"),
        "password": os.getenv("MYSQL_PASSWORD", ""),
        "database": os.getenv("MYSQL_DATABASE", "ransomware_detection"),
        "charset": os.getenv("MYSQL_CHARSET", "utf8mb4"),
    }


_DB_DOWN_COOLDOWN_UNTIL = 0.0

def get_db_connection(config=None):
    """
    Establish and return a MySQL database connection.
    Attempts PyMySQL first, then mysql.connector.
    Raises ConnectionError if unable to connect.
    """
    global _DB_DOWN_COOLDOWN_UNTIL
    if config is None and time.time() < _DB_DOWN_COOLDOWN_UNTIL:
        raise ConnectionError("MySQL database connection temporarily cached as offline.")

    cfg = config or get_db_config()

    if HAS_PYMYSQL:
        try:
            connection = pymysql.connect(
                host=cfg["host"],
                port=cfg["port"],
                user=cfg["user"],
                password=cfg["password"],
                database=cfg["database"],
                charset=cfg["charset"],
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=False,
                connect_timeout=1
            )
            _DB_DOWN_COOLDOWN_UNTIL = 0.0
            return connection
        except Exception as err:
            logger.warning(f"PyMySQL connection failed to {cfg['host']}:{cfg['port']}: {err}")

    if HAS_MYSQL_CONNECTOR:
        try:
            connection = mysql.connector.connect(
                host=cfg["host"],
                port=cfg["port"],
                user=cfg["user"],
                password=cfg["password"],
                database=cfg["database"],
                connection_timeout=1
            )
            _DB_DOWN_COOLDOWN_UNTIL = 0.0
            return connection
        except Exception as err:
            logger.warning(f"mysql.connector connection failed: {err}")

    _DB_DOWN_COOLDOWN_UNTIL = time.time() + 2.0
    raise ConnectionError(
        f"Unable to connect to MySQL database at {cfg['host']}:{cfg['port']}/{cfg['database']}. "
        "Verify credentials and server state."
    )


def verify_db_connection(config=None) -> bool:
    """Fail-fast MySQL connectivity check for ARGUS_REQUIRE_DB=1 startup."""
    global _DB_DOWN_COOLDOWN_UNTIL
    _DB_DOWN_COOLDOWN_UNTIL = 0.0
    conn = get_db_connection(config=config)
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1")
        cur.close()
    finally:
        conn.close()
    return True


@contextmanager
def get_db_cursor(connection=None, commit_on_success=True):
    """
    Context manager for database connections and cursors.
    Handles automatic rollback on failure and clean connection closure.
    """
    conn = connection or get_db_connection()
    cursor = conn.cursor()
    try:
        yield cursor
        if commit_on_success:
            conn.commit()
    except Exception as exc:
        conn.rollback()
        logger.error(f"Database transaction error: {exc}")
        raise exc
    finally:
        cursor.close()
        if connection is None:
            conn.close()


def hash_password(plain_password: str) -> str:
    """Safely hash user plain text passwords using PBKDF2 / Werkzeug security."""
    if not plain_password:
        raise ValueError("Password cannot be empty")
    return generate_password_hash(plain_password, method="scrypt")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plain text password against a stored password hash."""
    if not plain_password or not password_hash:
        return False
    return check_password_hash(password_hash, plain_password)


def init_db(schema_path=None, connection=None):
    """
    Executes DDL statements from schema.sql against the MySQL database.
    """
    if schema_path is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        schema_path = os.path.join(base_dir, "database", "schema.sql")

    if not os.path.exists(schema_path):
        raise FileNotFoundError(f"Schema file not found at: {schema_path}")

    with open(schema_path, "r", encoding="utf-8") as f:
        sql_script = f.read()

    # Split script into individual DDL statements
    statements = [stmt.strip() for stmt in sql_script.split(";") if stmt.strip()]

    # Also check and apply migrate_layer5.sql for alerts table
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    alerts_schema = os.path.join(base_dir, "database", "migrate_layer5.sql")
    if os.path.exists(alerts_schema):
        with open(alerts_schema, "r", encoding="utf-8") as f:
            alerts_script = f.read()
        statements.extend([stmt.strip() for stmt in alerts_script.split(";") if stmt.strip()])

    conn = connection or get_db_connection()
    try:
        cursor = conn.cursor()
        for statement in statements:
            if statement:
                cursor.execute(statement)
        conn.commit()
        cursor.close()
        logger.info("Database schema initialized successfully.")
        return True
    except Exception as err:
        conn.rollback()
        logger.error(f"Failed to initialize database schema: {err}")
        raise err
    finally:
        if connection is None:
            conn.close()
