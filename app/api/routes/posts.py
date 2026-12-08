"""Feed posts, comments, likes, and generator-backed pagination/streaming routes."""

from __future__ import annotations

import json
from typing import Iterator

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.api.deps import get_current_user, post_repo
from app.api.schemas import CommentCreateRequest, PostCreateRequest
from app.database import db_session
from app.models.domain import User
from app.security.decorators import (
    audit_log,
    require_auth,
    require_owner_or_admin,
)
from app.services.feed_generator import (
    iter_feed_posts,
    iter_post_comments,
    stream_feed_posts,
)


router = APIRouter(prefix="/api/v1/posts", tags=["posts"])


def _resolve_post_owner(kwargs: dict) -> str | None:
    post_id = kwargs.get("post_id")
    if post_id is None:
        return None
    owner_id = post_repo.get_post_owner_id(int(post_id))
    if owner_id is None:
        raise HTTPException(status_code=404, detail="Post not found.")
    return owner_id


@router.get("")
@require_auth
async def get_feed(
    cursor: int | None = Query(default=None, ge=1),
    limit: int = Query(default=10, ge=1, le=50),
    category: str = Query(default="All", max_length=32),
    author: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=64),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Load a paginated social feed batch using the lazy generator pipeline."""
    with db_session() as conn:
        gen = iter_feed_posts(
            conn=conn,
            viewer_id=current_user.id,
            cursor_id=cursor,
            batch_size=limit + 1,
            category=category,
            author_username=author,
            search=search,
        )
        batch = next(gen, [])
    has_more = len(batch) > limit
    items = batch[:limit]
    next_cursor = items[-1].id if has_more and items else None
    return {
        "posts": [p.to_dict() for p in items],
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


@router.get("/stream")
@require_auth
async def stream_feed(
    category: str = Query(default="All", max_length=32),
    batch_size: int = Query(default=10, ge=1, le=50),
    current_user: User = Depends(get_current_user),
) -> StreamingResponse:
    """Stream the feed as NDJSON using the lazy stream_feed_posts generator."""

    def _ndjson_stream() -> Iterator[str]:
        with db_session() as conn:
            for post in stream_feed_posts(
                conn=conn,
                viewer_id=current_user.id,
                batch_size=batch_size,
                category=category,
            ):
                yield json.dumps(post.to_dict()) + "\n"

    return StreamingResponse(_ndjson_stream(), media_type="application/x-ndjson")


@router.post("", status_code=201)
@audit_log("post.create")
@require_auth
async def create_post(
    payload: PostCreateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Create a new internal social feed post."""
    post = post_repo.create_post(
        author=current_user,
        content=payload.content,
        category=payload.category,
        source="web",
    )
    return {"post": post.to_dict()}


@router.get("/{post_id}")
@require_auth
async def get_post(
    post_id: int,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Fetch a single post and its comments."""
    post = post_repo.get_post(post_id=post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=404, detail="Post not found.")
    return {"post": post.to_dict()}


@router.delete("/{post_id}")
@audit_log("post.delete")
@require_owner_or_admin(_resolve_post_owner)
async def delete_post(
    post_id: int,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Delete a post (allowed for post author, moderators, or admins)."""
    deleted = post_repo.delete_post(post_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Post not found.")
    return {"deleted": True, "post_id": post_id, "deleted_by": current_user.username}


@router.post("/{post_id}/like")
@require_auth
async def toggle_like(
    post_id: int,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Toggle like status on a post."""
    return post_repo.toggle_like(post_id=post_id, user_id=current_user.id)


@router.get("/{post_id}/comments")
@require_auth
async def list_comments(
    post_id: int,
    cursor: int | None = Query(default=None, ge=1),
    limit: int = Query(default=25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Fetch comments for a post using generator-backed cursor pagination."""
    _ = current_user
    if post_repo.get_post_owner_id(post_id) is None:
        raise HTTPException(status_code=404, detail="Post not found.")
    with db_session() as conn:
        gen = iter_post_comments(
            conn=conn, post_id=post_id, cursor_id=cursor, batch_size=limit + 1
        )
        batch = next(gen, [])
    has_more = len(batch) > limit
    items = batch[:limit]
    return {
        "comments": [c.to_dict() for c in items],
        "next_cursor": items[-1].id if has_more and items else None,
        "has_more": has_more,
    }


@router.post("/{post_id}/comments", status_code=201)
@audit_log("post.comment")
@require_auth
async def add_comment(
    post_id: int,
    payload: CommentCreateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Add a comment to a post."""
    comment = post_repo.add_comment(
        post_id=post_id, author=current_user, content=payload.content
    )
    return {"comment": comment.to_dict()}
