"""Unit tests for OOP models, E2EE cryptography, decorators, and generators."""

from __future__ import annotations

from pathlib import Path
import time

import pytest

from app.database import db_session, init_db
from app.models.domain import Comment, Message, Post, User
from app.security.crypto import (
    conversation_fingerprint,
    create_access_token,
    decrypt_direct_message,
    encrypt_direct_message,
    generate_identity_keypair,
    hash_password,
    unwrap_private_key,
    verify_access_token,
    verify_password,
    wrap_private_key,
)
from app.security.decorators import (
    AuthenticationError,
    AuthorizationError,
    LoginRateLimiter,
    RateLimitError,
    require_api_key,
    require_auth,
    require_owner_or_admin,
    require_role,
)
from app.services.feed_generator import (
    iter_conversation_messages,
    iter_feed_posts,
    iter_post_comments,
    stream_feed_posts,
)
from app.services.repositories import MessageRepository, PostRepository, UserRepository


def test_oop_models_validation_and_serialization() -> None:
    user = User(
        id="u1",
        username="Alice.Dev",
        display_name="Alice Developer",
        department="Engineering",
        role="admin",
        password_hash="secret_hash",
        public_key_b64="pub123",
        encrypted_private_key_b64="encpriv123",
    )
    assert user.username == "alice.dev"
    assert user.is_admin()
    assert user.can_moderate()
    profile = user.public_profile()
    assert "password_hash" not in profile
    assert "encrypted_private_key_b64" not in profile

    post = Post(id=1, author_id="u1", content="Hello LAN team", category="Engineering")
    comment = Comment(id=10, post_id=1, author_id="u1", content="Confirmed")
    post.add_comment(comment)
    assert post.comment_count == 1
    assert post.summary(10) == "Hello L..."

    with pytest.raises(ValueError):
        User(id="u2", username="bad user!", display_name="Bad")
    with pytest.raises(ValueError):
        Message(
            id=1,
            sender_id="u1",
            recipient_id="u1",
            ciphertext_b64="c",
            nonce_b64="n",
            sender_pub_key_b64="sp",
            recipient_pub_key_b64="rp",
            aad="aad",
        )


def test_password_token_and_e2ee_roundtrip() -> None:
    pw_hash = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", pw_hash)
    assert not verify_password("WrongPass!", pw_hash)

    secret = b"0123456789abcdef0123456789abcdef"
    token, jti, exp = create_access_token("u1", "alice", "admin", 60, secret)
    assert jti and exp > int(time.time())
    claims = verify_access_token(token, secret)
    assert claims["sub"] == "u1"
    with pytest.raises(ValueError):
        verify_access_token(token + "tamper", secret)

    alice_priv, alice_pub = generate_identity_keypair()
    bob_priv, bob_pub = generate_identity_keypair()
    eve_priv, _ = generate_identity_keypair()

    wrapped = wrap_private_key(alice_priv, "AliceSecret99")
    unwrapped = unwrap_private_key(
        "AliceSecret99",
        wrapped["encrypted_private_key_b64"],
        wrapped["key_salt_b64"],
        wrapped["key_nonce_b64"],
    )
    assert unwrapped == alice_priv

    envelope = encrypt_direct_message(
        plaintext="Confidential LAN deployment key: 9942",
        sender_private_key_bytes=alice_priv,
        sender_public_key_b64=alice_pub,
        recipient_public_key_b64=bob_pub,
        sender_id="alice-id",
        recipient_id="bob-id",
    )
    assert "Confidential" not in envelope["ciphertext_b64"]

    decrypted = decrypt_direct_message(
        ciphertext_b64=envelope["ciphertext_b64"],
        nonce_b64=envelope["nonce_b64"],
        aad=envelope["aad"],
        my_private_key_bytes=bob_priv,
        peer_public_key_b64=alice_pub,
    )
    assert decrypted == "Confidential LAN deployment key: 9942"

    # Eve must not decrypt Alice->Bob message
    with pytest.raises(Exception):
        decrypt_direct_message(
            ciphertext_b64=envelope["ciphertext_b64"],
            nonce_b64=envelope["nonce_b64"],
            aad=envelope["aad"],
            my_private_key_bytes=eve_priv,
            peer_public_key_b64=alice_pub,
        )

    assert conversation_fingerprint(alice_pub, bob_pub) == conversation_fingerprint(
        bob_pub, alice_pub
    )


def test_decorators_and_rate_limiter() -> None:
    member = User(id="m1", username="member1", display_name="Member", role="member")
    admin = User(id="a1", username="admin1", display_name="Admin", role="admin")

    @require_auth
    def protected_op(current_user: User | None = None) -> str:
        assert current_user is not None
        return current_user.username

    @require_role("admin")
    def admin_op(current_user: User | None = None) -> str:
        assert current_user is not None
        return "ok"

    @require_owner_or_admin(lambda kw: kw["owner_id"])
    def edit_op(owner_id: str, current_user: User | None = None) -> str:
        _ = owner_id, current_user
        return "edited"

    @require_api_key
    def webhook_op(api_key_record: dict | None = None) -> str:
        assert api_key_record is not None
        return api_key_record["name"]

    with pytest.raises(AuthenticationError):
        protected_op(current_user=None)
    assert protected_op(current_user=member) == "member1"

    with pytest.raises(AuthorizationError):
        admin_op(current_user=member)
    assert admin_op(current_user=admin) == "ok"

    with pytest.raises(AuthorizationError):
        edit_op(owner_id="other", current_user=member)
    assert edit_op(owner_id="m1", current_user=member) == "edited"
    assert edit_op(owner_id="other", current_user=admin) == "edited"

    with pytest.raises(AuthenticationError):
        webhook_op(api_key_record=None)
    assert webhook_op(api_key_record={"name": "ci", "is_active": True}) == "ci"

    limiter = LoginRateLimiter(max_attempts=2, window_seconds=60)
    limiter.check("bob")
    limiter.record_failure("bob")
    limiter.record_failure("bob")
    with pytest.raises(RateLimitError):
        limiter.check("bob")
    limiter.reset("bob")
    limiter.check("bob")


def test_generators_lazy_pagination(tmp_path: Path) -> None:
    db_path = tmp_path / "gen_test.db"
    init_db(db_path)

    user_repo = UserRepository(db_path)
    post_repo = PostRepository(db_path)
    msg_repo = MessageRepository(db_path)

    u1 = user_repo.register_user(
        "alice",
        "Password123!",
        "Alice",
        email="alice@yourcollege.edu.in",
        invite_code="CAMPUS2026",
    )
    u2 = user_repo.register_user(
        "bob",
        "Password123!",
        "Bob",
        email="bob@yourcollege.edu.in",
        invite_code="CAMPUS2026",
    )

    with pytest.raises(ValueError, match="@yourcollege.edu.in"):
        user_repo.register_user(
            "outsider",
            "Password123!",
            "Outsider",
            email="outsider@gmail.com",
            invite_code="CAMPUS2026",
        )

    with pytest.raises(ValueError, match="Invite Code"):
        user_repo.register_user(
            "badcode",
            "Password123!",
            "Bad Code",
            email="badcode@yourcollege.edu.in",
            invite_code="WRONG999",
        )

    created_posts = [
        post_repo.create_post(u1, f"Post number {i}", category="Engineering")
        for i in range(7)
    ]
    for c_idx in range(5):
        post_repo.add_comment(created_posts[-1].id or 0, u2, f"Comment {c_idx}")

    for m_idx in range(5):
        msg_repo.create_message(
            sender=u1,
            recipient=u2,
            ciphertext_b64=f"cipher-{m_idx}",
            nonce_b64=f"nonce-{m_idx}",
            sender_pub_key_b64=u1.public_key_b64,
            recipient_pub_key_b64=u2.public_key_b64,
            aad=f"v1:{u1.id}:{u2.id}",
        )

    with db_session(db_path) as conn:
        batches = list(iter_feed_posts(conn, viewer_id=u1.id, batch_size=3))
        assert [len(b) for b in batches] == [3, 3, 1]
        streamed = list(stream_feed_posts(conn, viewer_id=u1.id, batch_size=2))
        assert len(streamed) == 7
        assert [p.content for p in streamed] == [f"Post number {i}" for i in range(6, -1, -1)]

        comment_batches = list(
            iter_post_comments(conn, post_id=created_posts[-1].id or 0, batch_size=2)
        )
        assert [len(b) for b in comment_batches] == [2, 2, 1]

        msg_batches = list(iter_conversation_messages(conn, u1.id, u2.id, batch_size=2))
        assert [len(b) for b in msg_batches] == [2, 2, 1]
