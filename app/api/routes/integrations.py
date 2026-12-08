"""External integration webhooks, API keys, audit logs, and concurrent bootstrap."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import (
    get_api_key_record,
    get_current_user,
    integration_repo,
    message_repo,
    post_repo,
    user_repo,
)
from app.api.schemas import ApiKeyCreateRequest, LanProbeRequest, WebhookPostRequest
from app.config import get_settings
from app.database import db_session
from app.models.domain import User
from app.security.decorators import (
    audit_log,
    require_api_key,
    require_auth,
    require_role,
)
from app.services.async_client import IntraSocialAsyncClient
from app.services.feed_generator import iter_feed_posts


router = APIRouter(prefix="/api/v1", tags=["integrations"])


@router.get("/integrations/feed")
@require_auth
async def get_integration_feed(
    current_user: User = Depends(get_current_user),
) -> dict:
    """Return recent posts ingested from external LAN webhooks and tools."""
    _ = current_user
    items = integration_repo.list_integration_posts(limit=20)
    return {"count": len(items), "items": items}


@router.post("/integrations/webhooks", status_code=201)
@audit_log("integration.webhook_post")
@require_api_key
async def post_from_webhook(
    payload: WebhookPostRequest,
    api_key_record: dict = Depends(get_api_key_record),
) -> dict:
    """External LAN integration endpoint authenticated via X-API-Key."""
    owner = user_repo.get_by_id(api_key_record["created_by"])
    if owner is None:
        raise HTTPException(status_code=404, detail="API key owner no longer exists.")
    formatted = f"[{payload.source_system}] {payload.content.strip()}"
    post = post_repo.create_post(
        author=owner,
        content=formatted,
        category=payload.category,
        source="integration",
    )
    return {
        "status": "published",
        "integration_key_name": api_key_record["name"],
        "post": post.to_dict(),
    }


@router.get("/integrations/keys")
@require_role("admin")
async def list_api_keys(
    current_user: User = Depends(get_current_user),
) -> dict:
    """Admin-only: list issued external integration API keys."""
    _ = current_user
    return {"keys": integration_repo.list_api_keys()}


@router.post("/integrations/keys", status_code=201)
@audit_log("integration.create_key")
@require_role("admin")
async def create_api_key(
    payload: ApiKeyCreateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Admin-only: create a new external integration API key."""
    created = integration_repo.create_api_key(name=payload.name, created_by=current_user)
    return {"api_key": created}


@router.delete("/integrations/keys/{key_id}")
@audit_log("integration.revoke_key")
@require_role("admin")
async def revoke_api_key(
    key_id: str,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Admin-only: revoke an integration API key."""
    _ = current_user
    revoked = integration_repo.revoke_api_key(key_id)
    if not revoked:
        raise HTTPException(status_code=404, detail="API key not found.")
    return {"revoked": True, "key_id": key_id}


@router.get("/integrations/audit-logs")
@require_role("admin", "moderator")
async def get_audit_logs(
    current_user: User = Depends(get_current_user),
) -> dict:
    """Admin/Moderator-only: view recent security audit logs."""
    _ = current_user
    return {"logs": integration_repo.list_audit_logs(limit=40)}


@router.post("/integrations/probe")
@require_auth
async def probe_lan_services(
    payload: LanProbeRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Concurrently probe external LAN HTTP endpoints using async I/O."""
    _ = current_user
    client = IntraSocialAsyncClient(base_url=get_settings().api_base_url)
    results = await client.probe_lan_services(payload.urls)
    return {"results": results}


@router.get("/dashboard/bootstrap")
@require_auth
async def dashboard_bootstrap(
    current_user: User = Depends(get_current_user),
) -> dict:
    """Concurrently aggregate feed, directory, unread DMs, and integration items."""

    def _fetch_feed() -> list[dict]:
        with db_session() as conn:
            gen = iter_feed_posts(conn=conn, viewer_id=current_user.id, batch_size=10)
            return [p.to_dict() for p in next(gen, [])]

    posts, users, conversations, integrations = await asyncio.gather(
        asyncio.to_thread(_fetch_feed),
        asyncio.to_thread(lambda: [u.public_profile() for u in user_repo.list_users()]),
        asyncio.to_thread(lambda: message_repo.list_conversations(current_user.id)),
        asyncio.to_thread(lambda: integration_repo.list_integration_posts(15)),
    )
    return {
        "me": current_user.public_profile(),
        "posts": posts,
        "users": users,
        "conversations": conversations,
        "integrations": integrations,
    }
