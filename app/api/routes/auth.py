"""Authentication and session routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header

from app.api.deps import (
    get_current_user,
    get_token_claims,
    login_limiter,
    token_repo,
    user_repo,
)
from app.api.schemas import LoginRequest, RegisterRequest
from app.config import get_settings
from app.models.domain import User
from app.security.crypto import create_access_token, get_server_secret, verify_password
from app.security.decorators import AuthenticationError, audit_log, require_auth


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/register", status_code=201)
@audit_log("auth.register")
async def register(payload: RegisterRequest) -> dict:
    """Register a new LAN user with password hashing and an E2EE X25519 keypair."""
    user = user_repo.register_user(
        username=payload.username,
        password=payload.password,
        display_name=payload.display_name,
        email=payload.college_email,
        invite_code=payload.invite_code,
        department=payload.department,
        bio=payload.bio,
    )
    settings = get_settings()
    secret = get_server_secret(settings.server_secret_path)
    token, _, exp = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        ttl_seconds=settings.token_ttl_seconds,
        secret=secret,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "user": user.to_dict(include_secrets=True),
    }


@router.post("/login")
@audit_log("auth.login")
async def login(payload: LoginRequest) -> dict:
    """Authenticate a user, issue a signed bearer token, and return encrypted key bundle."""
    username_key = payload.username.strip().lower()
    login_limiter.check(username_key)

    user = user_repo.get_by_username(username_key)
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        login_limiter.record_failure(username_key)
        raise AuthenticationError("Invalid username or password.")

    settings = get_settings()
    if not user.email or not user.email.lower().endswith(settings.allowed_email_domain):
        raise AuthenticationError(
            f"Access denied. Login is restricted to verified {settings.allowed_email_domain} student accounts."
        )

    login_limiter.reset(username_key)
    secret = get_server_secret(settings.server_secret_path)
    token, _, exp = create_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        ttl_seconds=settings.token_ttl_seconds,
        secret=secret,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "user": user.to_dict(include_secrets=True),
    }


@router.post("/logout")
@audit_log("auth.logout")
@require_auth
async def logout(
    current_user: User = Depends(get_current_user),
    authorization: str | None = Header(default=None),
) -> dict:
    """Revoke the active bearer session token."""
    claims = get_token_claims(authorization)
    token_repo.revoke(str(claims["jti"]), int(claims["exp"]))
    return {"status": "logged_out", "username": current_user.username}


@router.get("/me")
@require_auth
async def me(current_user: User = Depends(get_current_user)) -> dict:
    """Return the authenticated user's profile."""
    return {"user": current_user.public_profile()}
