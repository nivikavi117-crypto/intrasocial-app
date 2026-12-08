"""Generator-based lazy pagination and streaming for feeds, comments, and messages."""

from __future__ import annotations

import sqlite3
from typing import Iterator

from app.models.domain import Comment, Message, Post


def iter_feed_posts(
    conn: sqlite3.Connection,
    viewer_id: str = "",
    cursor_id: int | None = None,
    batch_size: int = 10,
    category: str | None = None,
    author_username: str | None = None,
    search: str | None = None,
) -> Iterator[list[Post]]:
    """Lazily yield batches of hydrated Post objects using keyset pagination."""
    safe_batch = max(1, min(batch_size, 50))
    current_cursor = cursor_id

    while True:
        clauses: list[str] = []
        params: list[object] = [viewer_id]

        if current_cursor is not None:
            clauses.append("p.id < ?")
            params.append(current_cursor)
        if category and category != "All":
            clauses.append("p.category = ?")
            params.append(category)
        if author_username:
            clauses.append("u.username = ?")
            params.append(author_username.strip().lower())
        if search and search.strip():
            clauses.append("(p.content LIKE ? OR u.display_name LIKE ? OR u.username LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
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
            {where_sql}
            ORDER BY p.id DESC
            LIMIT ?
        """
        params.append(safe_batch)
        rows = conn.execute(sql, params).fetchall()
        if not rows:
            return

        posts = [Post.from_row(row) for row in rows]
        post_ids = [p.id for p in posts if p.id is not None]
        if post_ids:
            placeholders = ",".join("?" for _ in post_ids)
            comment_rows = conn.execute(
                f"""
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id IN ({placeholders})
                ORDER BY c.id ASC
                """,
                post_ids,
            ).fetchall()
            post_map = {p.id: p for p in posts}
            for crow in comment_rows:
                parent = post_map.get(crow["post_id"])
                if parent is not None:
                    parent.add_comment(Comment.from_row(crow))

        yield posts

        if len(posts) < safe_batch:
            return
        current_cursor = posts[-1].id


def stream_feed_posts(
    conn: sqlite3.Connection,
    viewer_id: str = "",
    cursor_id: int | None = None,
    batch_size: int = 10,
    category: str | None = None,
    author_username: str | None = None,
    search: str | None = None,
) -> Iterator[Post]:
    """Yield individual Post objects lazily across batches without full-table buffering."""
    for batch in iter_feed_posts(
        conn=conn,
        viewer_id=viewer_id,
        cursor_id=cursor_id,
        batch_size=batch_size,
        category=category,
        author_username=author_username,
        search=search,
    ):
        for post in batch:
            yield post


def iter_post_comments(
    conn: sqlite3.Connection,
    post_id: int,
    cursor_id: int | None = None,
    batch_size: int = 25,
) -> Iterator[list[Comment]]:
    """Lazily yield batches of comments for a post in chronological order."""
    safe_batch = max(1, min(batch_size, 100))
    current_cursor = cursor_id

    while True:
        if current_cursor is None:
            rows = conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ?
                ORDER BY c.id ASC
                LIMIT ?
                """,
                (post_id, safe_batch),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ? AND c.id > ?
                ORDER BY c.id ASC
                LIMIT ?
                """,
                (post_id, current_cursor, safe_batch),
            ).fetchall()

        if not rows:
            return
        batch = [Comment.from_row(r) for r in rows]
        yield batch
        if len(batch) < safe_batch:
            return
        current_cursor = batch[-1].id


def iter_conversation_messages(
    conn: sqlite3.Connection,
    user_a_id: str,
    user_b_id: str,
    before_id: int | None = None,
    batch_size: int = 30,
) -> Iterator[list[Message]]:
    """Lazily yield batches of E2EE messages between two users."""
    safe_batch = max(1, min(batch_size, 100))
    current_before = before_id

    while True:
        params: list[object] = [user_a_id, user_b_id, user_b_id, user_a_id]
        before_clause = ""
        if current_before is not None:
            before_clause = "AND m.id < ?"
            params.append(current_before)
        params.append(safe_batch)

        rows = conn.execute(
            f"""
            SELECT
                m.*,
                su.username AS sender_username,
                ru.username AS recipient_username
            FROM messages m
            JOIN users su ON su.id = m.sender_id
            JOIN users ru ON ru.id = m.recipient_id
            WHERE (
                (m.sender_id = ? AND m.recipient_id = ?)
                OR (m.sender_id = ? AND m.recipient_id = ?)
            )
            {before_clause}
            ORDER BY m.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

        if not rows:
            return
        batch = [Message.from_row(r) for r in rows]
        # Reverse each page so oldest appears first within the slice when displayed
        yield list(reversed(batch))
        if len(batch) < safe_batch:
            return
        current_before = rows[-1]["id"]
