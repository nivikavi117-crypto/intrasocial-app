"""SQLite persistence repositories returning OOP domain entities."""

from __future__ import annotations

from pathlib import Path
import hmac
import sqlite3
import time
from typing import Any
import uuid

from app.config import get_settings
from app.database import db_session
from app.models.domain import EMAIL_RE, Comment, Message, Post, User, utc_now_iso
from app.security.crypto import (
    generate_api_key,
    generate_identity_keypair,
    hash_api_key,
    hash_password,
    wrap_private_key,
)


class UserRepository:
    """Data access operations for User entities."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path

    def count_users(self) -> int:
        with db_session(self.db_path) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"])

    def register_user(
        self,
        username: str,
        password: str,
        display_name: str,
        email: str,
        invite_code: str,
        department: str = "General",
        bio: str = "",
        role: str | None = None,
    ) -> User:
        """Create a new college student account with domain, invite-code, and E2EE key checks."""
        settings = get_settings()
        clean_invite = (invite_code or "").strip()
        if not hmac.compare_digest(clean_invite, settings.college_invite_code):
            raise ValueError(
                "Invalid College Invite Code. Registration is restricted to authorized campus students."
            )

        clean_email = (email or "").strip().lower()
        if not EMAIL_RE.match(clean_email) or not clean_email.endswith(
            settings.allowed_email_domain
        ):
            raise ValueError(
                f"College Email must be a valid email address ending with {settings.allowed_email_domain}."
            )

        password_hash = hash_password(password)
        priv_bytes, pub_b64 = generate_identity_keypair()
        wrapped = wrap_private_key(priv_bytes, password)

        with db_session(self.db_path) as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username.strip().lower(),)
            ).fetchone()
            if existing is not None:
                raise ValueError(f"Username '{username}' is already taken.")

            existing_email = conn.execute(
                "SELECT id FROM users WHERE email = ?", (clean_email,)
            ).fetchone()
            if existing_email is not None:
                raise ValueError(
                    "An account with this College Email is already registered."
                )

            # First registered user receives admin role for zero-config LAN setup.
            if role is None:
                cnt = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
                assigned_role = "admin" if int(cnt) == 0 else "member"
            else:
                assigned_role = role

            user = User(
                id=uuid.uuid4().hex,
                username=username,
                email=clean_email,
                display_name=display_name,
                department=department,
                bio=bio,
                role=assigned_role,
                password_hash=password_hash,
                public_key_b64=pub_b64,
                encrypted_private_key_b64=wrapped["encrypted_private_key_b64"],
                key_salt_b64=wrapped["key_salt_b64"],
                key_nonce_b64=wrapped["key_nonce_b64"],
                is_active=True,
                created_at=utc_now_iso(),
            )
            conn.execute(
                """
                INSERT INTO users (
                    id, username, email, display_name, department, bio, role,
                    password_hash, public_key_b64, encrypted_private_key_b64,
                    key_salt_b64, key_nonce_b64, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user.id,
                    user.username,
                    user.email,
                    user.display_name,
                    user.department,
                    user.bio,
                    user.role,
                    user.password_hash,
                    user.public_key_b64,
                    user.encrypted_private_key_b64,
                    user.key_salt_b64,
                    user.key_nonce_b64,
                    1 if user.is_active else 0,
                    user.created_at,
                ),
            )
            return user

    def get_by_username(self, username: str) -> User | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username.strip().lower(),)
            ).fetchone()
            return User.from_row(row) if row else None

    def get_by_id(self, user_id: str) -> User | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return User.from_row(row) if row else None

    def list_users(self, query: str = "") -> list[User]:
        with db_session(self.db_path) as conn:
            if query.strip():
                like = f"%{query.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM users
                    WHERE is_active = 1
                      AND (username LIKE ? OR display_name LIKE ? OR department LIKE ?)
                    ORDER BY display_name ASC
                    """,
                    (like, like, like),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM users WHERE is_active = 1 ORDER BY display_name ASC"
                ).fetchall()
            return [User.from_row(row) for row in rows]

    def update_profile(
        self,
        user_id: str,
        display_name: str | None = None,
        department: str | None = None,
        bio: str | None = None,
    ) -> User:
        user = self.get_by_id(user_id)
        if user is None:
            raise ValueError("User not found.")
        updated = User(
            id=user.id,
            username=user.username,
            email=user.email,
            display_name=display_name if display_name is not None else user.display_name,
            department=department if department is not None else user.department,
            bio=bio if bio is not None else user.bio,
            role=user.role,
            password_hash=user.password_hash,
            public_key_b64=user.public_key_b64,
            encrypted_private_key_b64=user.encrypted_private_key_b64,
            key_salt_b64=user.key_salt_b64,
            key_nonce_b64=user.key_nonce_b64,
            is_active=user.is_active,
            created_at=user.created_at,
        )
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                UPDATE users
                SET display_name = ?, department = ?, bio = ?
                WHERE id = ?
                """,
                (updated.display_name, updated.department, updated.bio, updated.id),
            )
        return updated

    def update_role(self, username: str, new_role: str) -> User:
        if new_role not in User.VALID_ROLES:
            raise ValueError(f"Unsupported role '{new_role}'.")
        user = self.get_by_username(username)
        if user is None:
            raise ValueError("Target user not found.")
        with db_session(self.db_path) as conn:
            conn.execute(
                "UPDATE users SET role = ? WHERE id = ?", (new_role, user.id)
            )
        user.role = new_role
        return user


class PostRepository:
    """Data access operations for Post and Comment entities."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path

    def create_post(
        self,
        author: User,
        content: str,
        category: str = "General",
        source: str = "web",
    ) -> Post:
        post = Post(
            id=None,
            author_id=author.id,
            content=content,
            category=category,
            source=source,
            author_username=author.username,
            author_display_name=author.display_name,
            author_role=author.role,
            created_at=utc_now_iso(),
        )
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO posts (author_id, category, content, source, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (post.author_id, post.category, post.content, post.source, post.created_at),
            )
            post.id = int(cur.lastrowid)
        return post

    def get_post(self, post_id: int, viewer_id: str = "") -> Post | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT
                    p.*,
                    u.username AS author_username,
                    u.display_name AS author_display_name,
                    u.role AS author_role,
                    (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS like_count,
                    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
                    EXISTS(
                        SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?
                    ) AS liked_by_me
                FROM posts p
                JOIN users u ON u.id = p.author_id
                WHERE p.id = ?
                """,
                (viewer_id, post_id),
            ).fetchone()
            if row is None:
                return None
            post = Post.from_row(row)
            comment_rows = conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ?
                ORDER BY c.id ASC
                """,
                (post_id,),
            ).fetchall()
            for crow in comment_rows:
                post.add_comment(Comment.from_row(crow))
            return post

    def get_post_owner_id(self, post_id: int) -> str | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT author_id FROM posts WHERE id = ?", (post_id,)
            ).fetchone()
            return str(row["author_id"]) if row else None

    def delete_post(self, post_id: int) -> bool:
        with db_session(self.db_path) as conn:
            cur = conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cur.rowcount > 0

    def toggle_like(self, post_id: int, user_id: str) -> dict[str, Any]:
        with db_session(self.db_path) as conn:
            post_exists = conn.execute(
                "SELECT id FROM posts WHERE id = ?", (post_id,)
            ).fetchone()
            if post_exists is None:
                raise ValueError("Post not found.")
            existing = conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, user_id),
            ).fetchone()
            if existing:
                conn.execute(
                    "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                    (post_id, user_id),
                )
                liked = False
            else:
                conn.execute(
                    "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                    (post_id, user_id, utc_now_iso()),
                )
                liked = True
            cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?", (post_id,)
            ).fetchone()["cnt"]
            return {"post_id": post_id, "liked_by_me": liked, "like_count": int(cnt)}

    def add_comment(self, post_id: int, author: User, content: str) -> Comment:
        comment = Comment(
            id=None,
            post_id=post_id,
            author_id=author.id,
            content=content,
            author_username=author.username,
            author_display_name=author.display_name,
            created_at=utc_now_iso(),
        )
        with db_session(self.db_path) as conn:
            post_exists = conn.execute(
                "SELECT id FROM posts WHERE id = ?", (post_id,)
            ).fetchone()
            if post_exists is None:
                raise ValueError("Post not found.")
            cur = conn.execute(
                """
                INSERT INTO comments (post_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (comment.post_id, comment.author_id, comment.content, comment.created_at),
            )
            comment.id = int(cur.lastrowid)
        return comment


class MessageRepository:
    """Data access operations for E2EE Message envelopes."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path

    def create_message(
        self,
        sender: User,
        recipient: User,
        ciphertext_b64: str,
        nonce_b64: str,
        sender_pub_key_b64: str,
        recipient_pub_key_b64: str,
        aad: str,
    ) -> Message:
        msg = Message(
            id=None,
            sender_id=sender.id,
            recipient_id=recipient.id,
            ciphertext_b64=ciphertext_b64,
            nonce_b64=nonce_b64,
            sender_pub_key_b64=sender_pub_key_b64,
            recipient_pub_key_b64=recipient_pub_key_b64,
            aad=aad,
            is_read=False,
            sender_username=sender.username,
            recipient_username=recipient.username,
            created_at=utc_now_iso(),
        )
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO messages (
                    sender_id, recipient_id, ciphertext_b64, nonce_b64,
                    sender_pub_key_b64, recipient_pub_key_b64, aad, is_read, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg.sender_id,
                    msg.recipient_id,
                    msg.ciphertext_b64,
                    msg.nonce_b64,
                    msg.sender_pub_key_b64,
                    msg.recipient_pub_key_b64,
                    msg.aad,
                    0,
                    msg.created_at,
                ),
            )
            msg.id = int(cur.lastrowid)
        return msg

    def mark_conversation_read(self, viewer_id: str, peer_id: str) -> None:
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                UPDATE messages
                SET is_read = 1
                WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
                """,
                (peer_id, viewer_id),
            )

    def list_conversations(self, viewer_id: str) -> list[dict[str, Any]]:
        """List active peers with unread encrypted message counts and latest timestamps."""
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.display_name,
                    u.department,
                    u.role,
                    u.public_key_b64,
                    (
                        SELECT COUNT(*)
                        FROM messages m
                        WHERE m.sender_id = u.id AND m.recipient_id = ? AND m.is_read = 0
                    ) AS unread_count,
                    (
                        SELECT MAX(m2.created_at)
                        FROM messages m2
                        WHERE (m2.sender_id = u.id AND m2.recipient_id = ?)
                           OR (m2.sender_id = ? AND m2.recipient_id = u.id)
                    ) AS last_message_at
                FROM users u
                WHERE u.id != ? AND u.is_active = 1
                ORDER BY (last_message_at IS NULL) ASC, last_message_at DESC, u.display_name ASC
                """,
                (viewer_id, viewer_id, viewer_id, viewer_id),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "username": r["username"],
                    "display_name": r["display_name"],
                    "department": r["department"],
                    "role": r["role"],
                    "public_key_b64": r["public_key_b64"],
                    "unread_count": int(r["unread_count"]),
                    "last_message_at": r["last_message_at"],
                }
                for r in rows
            ]


class IntegrationRepository:
    """Data access operations for external integration API keys and audit logs."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path

    def create_api_key(self, name: str, created_by: User) -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 64:
            raise ValueError("API key name must be between 1 and 64 characters.")
        raw_key, key_hash = generate_api_key()
        record = {
            "id": uuid.uuid4().hex,
            "name": clean_name,
            "raw_key": raw_key,
            "created_by": created_by.id,
            "created_at": utc_now_iso(),
        }
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO api_keys (id, name, key_hash, created_by, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (record["id"], clean_name, key_hash, created_by.id, record["created_at"]),
            )
        return record

    def list_api_keys(self) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT k.id, k.name, k.is_active, k.created_at, u.username AS created_by_username
                FROM api_keys k
                JOIN users u ON u.id = k.created_by
                ORDER BY k.created_at DESC
                """
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "is_active": bool(r["is_active"]),
                    "created_at": r["created_at"],
                    "created_by_username": r["created_by_username"],
                }
                for r in rows
            ]

    def revoke_api_key(self, key_id: str) -> bool:
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                "UPDATE api_keys SET is_active = 0 WHERE id = ?", (key_id,)
            )
            return cur.rowcount > 0

    def verify_api_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key:
            return None
        key_hash = hash_api_key(raw_key.strip())
        with db_session(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT k.*, u.id AS owner_id, u.username AS owner_username
                FROM api_keys k
                JOIN users u ON u.id = k.created_by
                WHERE k.key_hash = ? AND k.is_active = 1 AND u.is_active = 1
                """,
                (key_hash,),
            ).fetchone()
            if row is None:
                return None
            return {
                "id": row["id"],
                "name": row["name"],
                "created_by": row["created_by"],
                "owner_username": row["owner_username"],
                "is_active": bool(row["is_active"]),
            }

    def list_integration_posts(self, limit: int = 15) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT p.*, u.username AS author_username, u.display_name AS author_display_name
                FROM posts p
                JOIN users u ON u.id = p.author_id
                WHERE p.source = 'integration'
                ORDER BY p.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [Post.from_row(r).to_dict() for r in rows]

    def list_audit_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT id, actor, action, target, status, detail, created_at
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]


class TokenRepository:
    """Tracks revoked session tokens."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path

    def revoke(self, jti: str, expires_at: int) -> None:
        now = int(time.time())
        with db_session(self.db_path) as conn:
            conn.execute(
                "DELETE FROM revoked_tokens WHERE expires_at < ?", (now,)
            )
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
                (jti, expires_at),
            )

    def is_revoked(self, jti: str) -> bool:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
            ).fetchone()
            return row is not None
