"""PostgreSQL (Supabase) database initialization and connection management."""

from __future__ import annotations

import os
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import psycopg2
import psycopg2.extras

# Line 16: UNGA_PASSWORD eduthuttu unga Supabase password podunga
SUPABASE_DB_URL = os.getenv(
    "DATABASE_URL",
   "postgresql://postgres.mxgoikpehwyazukblftk:Niviintrasocial2125@aws-0-ap-northeast-1.pooler.supabase.com:5432/postgres"
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT 'General',
    bio TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'member',
    password_hash TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    encrypted_private_key_b64 TEXT NOT NULL,
    key_salt_b64 TEXT NOT NULL,
    key_nonce_b64 TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    id SERIAL PRIMARY KEY,
    author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'General',
    source TEXT NOT NULL DEFAULT 'web',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS post_likes (
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS comments (
    id SERIAL PRIMARY KEY,
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id SERIAL PRIMARY KEY,
    sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    sender_pub_key_b64 TEXT NOT NULL,
    aad TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_posts_id_desc ON posts(id DESC);
CREATE INDEX IF NOT EXISTS idx_posts_category ON posts(category, id DESC);
CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, id ASC);
CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, id ASC);
CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(recipient_id, is_read);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email != '';
"""

def _convert_sql(sql: str) -> str:
    """Convert SQLite '?' placeholders to PostgreSQL '%s'."""
    sql = re.sub(r"INSERT\s+OR\s+IGNORE\s+INTO", "INSERT INTO", sql, flags=re.IGNORECASE)
    return sql.replace("?", "%s")

class PgCursorWrapper:
    def __init__(self, cursor: Any) -> None:
        self._cur = cursor
        self.lastrowid = None

    def execute(self, sql: str, params: Any = ()) -> "PgCursorWrapper":
        pg_sql = _convert_sql(sql)
        is_insert = pg_sql.strip().upper().startswith("INSERT")
        if is_insert and "RETURNING" not in pg_sql.upper():
            try:
                self._cur.execute(pg_sql.rstrip(";") + " RETURNING id", params)
                row = self._cur.fetchone()
                if row and "id" in row:
                    self.lastrowid = row["id"]
                return self
            except Exception:
                self._cur.connection.rollback()
        if "INSERT" in sql.upper() and "OR IGNORE" in sql.upper() and "ON CONFLICT" not in pg_sql.upper():
            pg_sql = pg_sql.rstrip(";") + " ON CONFLICT DO NOTHING"
        self._cur.execute(pg_sql, params)
        return self

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall()

class PgConnWrapper:
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def execute(self, sql: str, params: Any = ()) -> PgCursorWrapper:
        cur = PgCursorWrapper(self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor))
        return cur.execute(sql, params)

    def executescript(self, script: str) -> None:
        cur = self._conn.cursor()
        cur.execute(script)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

def get_connection(db_path: Path | None = None) -> PgConnWrapper:
    """Open a configured PostgreSQL connection."""
    conn = psycopg2.connect(SUPABASE_DB_URL)
    return PgConnWrapper(conn)

@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[PgConnWrapper]:
    """Context manager yielding a transactional PostgreSQL connection."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db(db_path: Path | None = None) -> None:
    """Create database tables and indexes if they do not exist."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
