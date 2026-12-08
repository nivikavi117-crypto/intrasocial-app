"""Authentication, RBAC, API key, rate-limiting, and audit decorators."""

from __future__ import annotations

from collections import defaultdict, deque
import functools
import inspect
import threading
import time
from typing import Any, Callable

from app.database import db_session
from app.models.domain import User, utc_now_iso


class SecurityError(Exception):
    """Base exception for authentication and authorization failures."""

    status_code: int = 403


class AuthenticationError(SecurityError):
    """Raised when credentials or session tokens are missing/invalid."""

    status_code = 401


class AuthorizationError(SecurityError):
    """Raised when an authenticated user lacks required permissions."""

    status_code = 403


class RateLimitError(SecurityError):
    """Raised when too many authentication attempts occur in a window."""

    status_code = 429


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter for login attempts."""

    def __init__(self, max_attempts: int = 12, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        """Raise RateLimitError if the key exceeded allowed login attempts."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._attempts[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_attempts:
                raise RateLimitError(
                    "Too many failed login attempts. Please wait a few minutes and retry."
                )

    def record_failure(self, key: str) -> None:
        """Record a failed login attempt for the given key."""
        now = time.monotonic()
        with self._lock:
            self._attempts[key].append(now)

    def reset(self, key: str) -> None:
        """Clear failed attempts after a successful authentication."""
        with self._lock:
            self._attempts.pop(key, None)


def _extract_user(kwargs: dict[str, Any]) -> User | None:
    user = kwargs.get("current_user")
    return user if isinstance(user, User) else None


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator ensuring an active authenticated User is supplied as `current_user`."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _extract_user(kwargs)
        if user is None or not user.is_active:
            raise AuthenticationError("Authentication required.")
        return func(*args, **kwargs)

    return sync_wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing that `current_user` holds one of the allowed RBAC roles."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_user(kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                if user.role not in allowed_roles:
                    raise AuthorizationError(
                        f"Insufficient permissions. Required role: {', '.join(allowed_roles)}."
                    )
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            if user.role not in allowed_roles:
                raise AuthorizationError(
                    f"Insufficient permissions. Required role: {', '.join(allowed_roles)}."
                )
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def require_owner_or_admin(
    owner_resolver: Callable[[dict[str, Any]], str | None],
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator ensuring `current_user` owns the resource or can moderate."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_user(kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                owner_id = owner_resolver(kwargs)
                if owner_id is not None and not user.can_manage_resource(owner_id):
                    raise AuthorizationError(
                        "You do not have permission to modify this resource."
                    )
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            owner_id = owner_resolver(kwargs)
            if owner_id is not None and not user.can_manage_resource(owner_id):
                raise AuthorizationError(
                    "You do not have permission to modify this resource."
                )
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def require_api_key(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator verifying an active integration API key record is present."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            api_key_record = kwargs.get("api_key_record")
            if not api_key_record or not api_key_record.get("is_active"):
                raise AuthenticationError("Valid integration API key required.")
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        api_key_record = kwargs.get("api_key_record")
        if not api_key_record or not api_key_record.get("is_active"):
            raise AuthenticationError("Valid integration API key required.")
        return func(*args, **kwargs)

    return sync_wrapper


def write_audit_entry(
    actor: str,
    action: str,
    target: str = "",
    status: str = "ok",
    detail: str = "",
) -> None:
    """Persist an audit log entry safely without breaking the caller on DB lock."""
    try:
        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (actor, action, target, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (actor, action, target[:120], status, detail[:250], utc_now_iso()),
            )
    except Exception:
        pass


def audit_log(action_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security-relevant actions into the audit log table."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        def _actor_from_kwargs(kwargs: dict[str, Any]) -> str:
            user = _extract_user(kwargs)
            if user is not None:
                return user.username
            api_key_record = kwargs.get("api_key_record")
            if isinstance(api_key_record, dict) and api_key_record.get("name"):
                return f"api_key:{api_key_record['name']}"
            payload = kwargs.get("payload")
            if payload is not None and hasattr(payload, "username"):
                return str(getattr(payload, "username"))
            return "anonymous"

        def _target_from_kwargs(kwargs: dict[str, Any]) -> str:
            for key in ("post_id", "username", "peer_username", "user_id"):
                if key in kwargs and kwargs[key] is not None:
                    return f"{key}={kwargs[key]}"
            return ""

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                actor = _actor_from_kwargs(kwargs)
                target = _target_from_kwargs(kwargs)
                try:
                    result = await func(*args, **kwargs)
                    write_audit_entry(actor, action_name, target=target, status="ok")
                    return result
                except SecurityError as exc:
                    write_audit_entry(
                        actor,
                        action_name,
                        target=target,
                        status="denied",
                        detail=str(exc),
                    )
                    raise
                except Exception as exc:
                    write_audit_entry(
                        actor,
                        action_name,
                        target=target,
                        status="error",
                        detail=str(exc),
                    )
                    raise

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            actor = _actor_from_kwargs(kwargs)
            target = _target_from_kwargs(kwargs)
            try:
                result = func(*args, **kwargs)
                write_audit_entry(actor, action_name, target=target, status="ok")
                return result
            except SecurityError as exc:
                write_audit_entry(
                    actor,
                    action_name,
                    target=target,
                    status="denied",
                    detail=str(exc),
                )
                raise
            except Exception as exc:
                write_audit_entry(
                    actor,
                    action_name,
                    target=target,
                    status="error",
                    detail=str(exc),
                )
                raise

        return sync_wrapper

    return decorator
