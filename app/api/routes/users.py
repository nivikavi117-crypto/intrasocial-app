"""User directory, profile management, and RBAC routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_current_user, user_repo
from app.api.schemas import ProfileUpdateRequest, RoleUpdateRequest
from app.models.domain import User
from app.security.decorators import audit_log, require_auth, require_role


router = APIRouter(prefix="/api/v1/users", tags=["users"])


@router.get("")
@require_auth
async def list_users(
    q: str = Query(default="", max_length=64),
    current_user: User = Depends(get_current_user),
) -> dict:
    """List active internal users in the LAN directory."""
    users = user_repo.list_users(query=q)
    return {
        "viewer": current_user.username,
        "count": len(users),
        "users": [u.public_profile() for u in users],
    }


@router.patch("/me")
@audit_log("user.update_profile")
@require_auth
async def update_my_profile(
    payload: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Update the authenticated user's display name, department, or bio."""
    updated = user_repo.update_profile(
        user_id=current_user.id,
        display_name=payload.display_name,
        department=payload.department,
        bio=payload.bio,
    )
    return {"user": updated.public_profile()}


@router.get("/{username}")
@require_auth
async def get_user_profile(
    username: str,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Fetch a single user's public profile and E2EE public key."""
    target = user_repo.get_by_username(username)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return {"user": target.public_profile(), "requested_by": current_user.username}


@router.get("/{username}/public-key")
@require_auth
async def get_user_public_key(
    username: str,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Return a colleague's X25519 public key for E2EE direct messaging."""
    target = user_repo.get_by_username(username)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return {
        "id": target.id,
        "username": target.username,
        "public_key_b64": target.public_key_b64,
        "requested_by": current_user.username,
    }


@router.patch("/{username}/role")
@audit_log("user.update_role")
@require_role("admin")
async def update_user_role(
    username: str,
    payload: RoleUpdateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Admin-only endpoint to promote or demote user roles."""
    updated = user_repo.update_role(username=username, new_role=payload.role)
    return {"user": updated.public_profile(), "updated_by": current_user.username}
