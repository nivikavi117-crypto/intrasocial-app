"""Object-oriented domain classes: User, Post, Comment, Message."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any, ClassVar


USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class User:
    """Represents an internal LAN user account and its E2EE key bundle."""

    id: str
    username: str
    display_name: str
    email: str = ""
    department: str = "General"
    bio: str = ""
    role: str = "member"
    password_hash: str = ""
    public_key_b64: str = ""
    encrypted_private_key_b64: str = ""
    key_salt_b64: str = ""
    key_nonce_b64: str = ""
    is_active: bool = True
    created_at: str = field(default_factory=utc_now_iso)

    VALID_ROLES: ClassVar[tuple[str, ...]] = ("member", "moderator", "admin")

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        self.email = (self.email or "").strip().lower()
        self.display_name = self.display_name.strip()
        self.department = (self.department or "General").strip()[:64]
        self.bio = (self.bio or "").strip()[:300]
        if not USERNAME_RE.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
            )
        if self.email and not EMAIL_RE.match(self.email):
            raise ValueError("Invalid email address format.")
        if not self.display_name or len(self.display_name) > 80:
            raise ValueError("Display name must be between 1 and 80 characters.")
        if self.role not in self.VALID_ROLES:
            raise ValueError(f"Unsupported role '{self.role}'.")

    def is_admin(self) -> bool:
        """Return True when the user holds the admin role."""
        return self.role == "admin"

    def can_moderate(self) -> bool:
        """Return True when the user can moderate posts or comments."""
        return self.role in ("admin", "moderator")

    def can_manage_resource(self, owner_id: str) -> bool:
        """Return True when the user owns the resource or can moderate."""
        return self.id == owner_id or self.can_moderate()

    def public_profile(self) -> dict[str, Any]:
        """Serialize non-sensitive user profile fields safe for API responses."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "display_name": self.display_name,
            "department": self.department,
            "bio": self.bio,
            "role": self.role,
            "public_key_b64": self.public_key_b64,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }

    def to_dict(self, include_secrets: bool = False) -> dict[str, Any]:
        """Serialize user fields; omit key/password material unless requested."""
        data = self.public_profile()
        if include_secrets:
            data.update(
                {
                    "encrypted_private_key_b64": self.encrypted_private_key_b64,
                    "key_salt_b64": self.key_salt_b64,
                    "key_nonce_b64": self.key_nonce_b64,
                }
            )
        return data

    @classmethod
    def from_row(cls, row: Any) -> User:
        """Construct a User instance from a database row or mapping."""
        keys = row.keys() if hasattr(row, "keys") else row
        return cls(
            id=row["id"],
            username=row["username"],
            email=row["email"] if "email" in keys else "",
            display_name=row["display_name"],
            department=row["department"],
            bio=row["bio"],
            role=row["role"],
            password_hash=row["password_hash"],
            public_key_b64=row["public_key_b64"],
            encrypted_private_key_b64=row["encrypted_private_key_b64"],
            key_salt_b64=row["key_salt_b64"],
            key_nonce_b64=row["key_nonce_b64"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )


@dataclass
class Comment:
    """Represents a comment attached to an internal post."""

    id: int | None
    post_id: int
    author_id: str
    content: str
    author_username: str = ""
    author_display_name: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content or len(self.content) > 1000:
            raise ValueError("Comment content must be between 1 and 1000 characters.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize comment to JSON-safe dictionary."""
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "content": self.content,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> Comment:
        """Construct a Comment from a database row."""
        keys = row.keys() if hasattr(row, "keys") else row
        return cls(
            id=row["id"],
            post_id=row["post_id"],
            author_id=row["author_id"],
            content=row["content"],
            author_username=row["author_username"] if "author_username" in keys else "",
            author_display_name=(
                row["author_display_name"] if "author_display_name" in keys else ""
            ),
            created_at=row["created_at"],
        )


@dataclass
class Post:
    """Represents a LAN feed post with category, engagement, and comments."""

    id: int | None
    author_id: str
    content: str
    category: str = "General"
    source: str = "web"
    author_username: str = ""
    author_display_name: str = ""
    author_role: str = "member"
    like_count: int = 0
    comment_count: int = 0
    liked_by_me: bool = False
    comments: list[Comment] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    VALID_CATEGORIES: ClassVar[tuple[str, ...]] = (
        "General",
        "Engineering",
        "Operations",
        "Announcements",
        "Security",
        "Integration",
    )

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        self.category = (self.category or "General").strip()
        if not self.content or len(self.content) > 4000:
            raise ValueError("Post content must be between 1 and 4000 characters.")
        if self.category not in self.VALID_CATEGORIES:
            raise ValueError(
                f"Category must be one of: {', '.join(self.VALID_CATEGORIES)}."
            )
        if self.source not in ("web", "integration"):
            raise ValueError("Post source must be 'web' or 'integration'.")

    def add_comment(self, comment: Comment) -> None:
        """Attach a validated Comment to this Post instance."""
        if self.id is not None and comment.post_id != self.id:
            raise ValueError("Comment post_id does not match Post id.")
        self.comments.append(comment)
        self.comment_count = max(self.comment_count, len(self.comments))

    def summary(self, max_len: int = 120) -> str:
        """Return a single-line truncated preview of the post."""
        collapsed = " ".join(self.content.split())
        if len(collapsed) <= max_len:
            return collapsed
        return collapsed[: max_len - 3] + "..."

    def to_dict(self) -> dict[str, Any]:
        """Serialize post and any loaded comments to JSON-safe dictionary."""
        return {
            "id": self.id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "author_role": self.author_role,
            "category": self.category,
            "source": self.source,
            "content": self.content,
            "like_count": self.like_count,
            "comment_count": self.comment_count,
            "liked_by_me": self.liked_by_me,
            "comments": [c.to_dict() for c in self.comments],
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> Post:
        """Construct a Post from a database row."""
        keys = row.keys() if hasattr(row, "keys") else row
        return cls(
            id=row["id"],
            author_id=row["author_id"],
            content=row["content"],
            category=row["category"],
            source=row["source"],
            author_username=row["author_username"] if "author_username" in keys else "",
            author_display_name=(
                row["author_display_name"] if "author_display_name" in keys else ""
            ),
            author_role=row["author_role"] if "author_role" in keys else "member",
            like_count=int(row["like_count"]) if "like_count" in keys else 0,
            comment_count=int(row["comment_count"]) if "comment_count" in keys else 0,
            liked_by_me=bool(row["liked_by_me"]) if "liked_by_me" in keys else False,
            created_at=row["created_at"],
        )


@dataclass
class Message:
    """Represents an end-to-end encrypted direct message (ciphertext-only at rest)."""

    id: int | None
    sender_id: str
    recipient_id: str
    ciphertext_b64: str
    nonce_b64: str
    sender_pub_key_b64: str
    recipient_pub_key_b64: str
    aad: str
    is_read: bool = False
    sender_username: str = ""
    recipient_username: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if not self.sender_id or not self.recipient_id:
            raise ValueError("Sender and recipient IDs are required.")
        if self.sender_id == self.recipient_id:
            raise ValueError("Cannot send an encrypted direct message to yourself.")
        if not self.is_encrypted_payload():
            raise ValueError("Direct messages must contain complete E2EE ciphertext fields.")

    def is_encrypted_payload(self) -> bool:
        """Verify all required E2EE envelope fields are populated."""
        return all(
            bool(val and val.strip())
            for val in (
                self.ciphertext_b64,
                self.nonce_b64,
                self.sender_pub_key_b64,
                self.recipient_pub_key_b64,
                self.aad,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize E2EE message envelope to JSON-safe dictionary."""
        return {
            "id": self.id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "sender_username": self.sender_username,
            "recipient_username": self.recipient_username,
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "sender_pub_key_b64": self.sender_pub_key_b64,
            "recipient_pub_key_b64": self.recipient_pub_key_b64,
            "aad": self.aad,
            "is_read": self.is_read,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> Message:
        """Construct a Message from a database row."""
        keys = row.keys() if hasattr(row, "keys") else row
        return cls(
            id=row["id"],
            sender_id=row["sender_id"],
            recipient_id=row["recipient_id"],
            ciphertext_b64=row["ciphertext_b64"],
            nonce_b64=row["nonce_b64"],
            sender_pub_key_b64=row["sender_pub_key_b64"],
            recipient_pub_key_b64=row["recipient_pub_key_b64"],
            aad=row["aad"],
            is_read=bool(row["is_read"]),
            sender_username=row["sender_username"] if "sender_username" in keys else "",
            recipient_username=(
                row["recipient_username"] if "recipient_username" in keys else ""
            ),
            created_at=row["created_at"],
        )
