"""FastAPI dependency providers and shared service instances."""

from __future__ import annotations

from fastapi import Header

from app.config import get_settings
from app.models.domain import User
from app.security.crypto import get_server_secret, verify_access_token
from app.security.decorators import AuthenticationError, LoginRateLimiter
from app.services.repositories import (
    IntegrationRepository,
    MessageRepository,
    PostRepository,
    TokenRepository,
    UserRepository,
)


user_repo = UserRepository()
post_repo = PostRepository()
message_repo = MessageRepository()
integration_repo = IntegrationRepository()
token_repo = TokenRepository()
login_limiter = LoginRateLimiter()


def extract_bearer_token(authorization: str | None) -> str:
    """Parse Bearer token from Authorization header."""
    if not authorization:
        raise AuthenticationError("Missing Authorization header.")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("Authorization header must use Bearer scheme.")
    return parts[1].strip()


def get_token_claims(authorization: str | None = Header(default=None)) -> dict:
    """Validate Bearer token signature, expiration, and revocation status."""
    token = extract_bearer_token(authorization)
    settings = get_settings()
    secret = get_server_secret(settings.server_secret_path)
    try:
        claims = verify_access_token(token, secret)
    except ValueError as exc:
        raise AuthenticationError(str(exc)) from exc
    if token_repo.is_revoked(str(claims.get("jti", ""))):
        raise AuthenticationError("Session token has been revoked.")
    return claims


def get_current_user(authorization: str | None = Header(default=None)) -> User:
    """Resolve the active authenticated User from the Bearer token."""
    claims = get_token_claims(authorization)
    user = user_repo.get_by_id(str(claims.get("sub", "")))
    if user is None or not user.is_active:
        raise AuthenticationError("Authenticated user account not found or disabled.")
    return user


def get_api_key_record(x_api_key: str | None = Header(default=None)) -> dict:
    """Resolve an active external integration API key from X-API-Key header."""
    if not x_api_key:
        raise AuthenticationError("Missing X-API-Key header.")
    record = integration_repo.verify_api_key(x_api_key)
    if record is None:
        raise AuthenticationError("Invalid or revoked API key.")
    return record
