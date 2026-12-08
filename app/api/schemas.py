"""Pydantic schemas for IntraSocial REST API requests and responses."""

from __future__ import annotations

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    college_email: str = Field(..., min_length=6, max_length=120)
    invite_code: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(default="General", max_length=64)
    bio: str = Field(default="", max_length=300)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    department: str | None = Field(default=None, max_length=64)
    bio: str | None = Field(default=None, max_length=300)


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern="^(member|moderator|admin)$")


class PostCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)
    category: str = Field(default="General", max_length=32)


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1000)


class EncryptedMessageCreateRequest(BaseModel):
    recipient_username: str = Field(..., min_length=3, max_length=32)
    ciphertext_b64: str = Field(..., min_length=1)
    nonce_b64: str = Field(..., min_length=1)
    sender_pub_key_b64: str = Field(..., min_length=1)
    recipient_pub_key_b64: str = Field(..., min_length=1)
    aad: str = Field(..., min_length=1)


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)


class WebhookPostRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)
    category: str = Field(default="Integration", max_length=32)
    source_system: str = Field(default="LAN-Webhook", max_length=64)


class LanProbeRequest(BaseModel):
    urls: list[str] = Field(default_factory=list, max_length=10)
