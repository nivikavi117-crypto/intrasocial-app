"""End-to-end async REST API tests covering auth, feed, RBAC, webhooks, and E2EE DMs."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from app.api.main import create_app
from app.database import db_session, init_db
from app.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    unwrap_private_key,
)


@pytest.mark.parametrize("feed_batch", [2])
def test_end_to_end_api_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, feed_batch: int
) -> None:
    db_path = tmp_path / "e2e.db"
    secret_path = tmp_path / "server.key"
    monkeypatch.setenv("INTRASOCIAL_DB_PATH", str(db_path))
    monkeypatch.setenv("INTRASOCIAL_SECRET_PATH", str(secret_path))

    init_db(db_path)
    app = create_app()

    async def _run_e2e() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            # 0. Reject non-college email and invalid invite code on signup
            bad_email = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "outsider",
                    "college_email": "outsider@gmail.com",
                    "invite_code": "CAMPUS2026",
                    "password": "StrongPassword1!",
                    "display_name": "Outsider",
                },
            )
            assert bad_email.status_code == 400
            assert "@yourcollege.edu.in" in bad_email.json()["detail"]

            bad_code = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "badcode",
                    "college_email": "badcode@yourcollege.edu.in",
                    "invite_code": "INVALID",
                    "password": "StrongPassword1!",
                    "display_name": "Bad Code",
                },
            )
            assert bad_code.status_code == 400
            assert "Invite Code" in bad_code.json()["detail"]

            # 1. Register first user (admin) and second user (member)
            r_alice = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "alice",
                    "college_email": "alice@yourcollege.edu.in",
                    "invite_code": "CAMPUS2026",
                    "password": "AlicePassword1!",
                    "display_name": "Alice Admin",
                    "department": "Platform",
                },
            )
            assert r_alice.status_code == 201, r_alice.text
            alice_data = r_alice.json()
            assert alice_data["user"]["role"] == "admin"
            assert alice_data["user"]["email"] == "alice@yourcollege.edu.in"
            alice_token = alice_data["access_token"]

            r_bob = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "bob",
                    "college_email": "bob@yourcollege.edu.in",
                    "invite_code": "CAMPUS2026",
                    "password": "BobPassword1!",
                    "display_name": "Bob Engineer",
                    "department": "Security",
                },
            )
            assert r_bob.status_code == 201, r_bob.text
            bob_data = r_bob.json()
            assert bob_data["user"]["role"] == "member"
            bob_token = bob_data["access_token"]

            # Reject duplicate college email
            dup_email = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "alice2",
                    "college_email": "alice@yourcollege.edu.in",
                    "invite_code": "CAMPUS2026",
                    "password": "AlicePassword2!",
                    "display_name": "Alice Duplicate",
                },
            )
            assert dup_email.status_code == 400

            # Legacy/non-college email accounts are blocked from logging in
            with db_session(db_path) as conn:
                conn.execute(
                    "UPDATE users SET email = 'legacy@gmail.com' WHERE username = 'bob'"
                )
            blocked_login = await client.post(
                "/api/v1/auth/login",
                json={"username": "bob", "password": "BobPassword1!"},
            )
            assert blocked_login.status_code == 401
            with db_session(db_path) as conn:
                conn.execute(
                    "UPDATE users SET email = 'bob@yourcollege.edu.in' WHERE username = 'bob'"
                )
            ok_login = await client.post(
                "/api/v1/auth/login",
                json={"username": "bob", "password": "BobPassword1!"},
            )
            assert ok_login.status_code == 200

            alice_hdr = {"Authorization": f"Bearer {alice_token}"}
            bob_hdr = {"Authorization": f"Bearer {bob_token}"}

            # 2. Publish 3 posts and test generator-backed cursor pagination + NDJSON stream
            post_ids: list[int] = []
            for idx in range(3):
                rp = await client.post(
                    "/api/v1/posts",
                    headers=alice_hdr,
                    json={"content": f"LAN announcement {idx}", "category": "Announcements"},
                )
                assert rp.status_code == 201
                post_ids.append(rp.json()["post"]["id"])

            page1 = await client.get(
                "/api/v1/posts", headers=bob_hdr, params={"limit": feed_batch}
            )
            assert page1.status_code == 200
            p1_json = page1.json()
            assert len(p1_json["posts"]) == feed_batch
            assert p1_json["has_more"] is True

            page2 = await client.get(
                "/api/v1/posts",
                headers=bob_hdr,
                params={"limit": feed_batch, "cursor": p1_json["next_cursor"]},
            )
            assert page2.status_code == 200
            assert len(page2.json()["posts"]) == 1
            assert page2.json()["has_more"] is False

            stream_resp = await client.get("/api/v1/posts/stream", headers=bob_hdr)
            assert stream_resp.status_code == 200
            assert len(stream_resp.text.strip().splitlines()) == 3

            # 3. Likes & Comments
            like_resp = await client.post(
                f"/api/v1/posts/{post_ids[0]}/like", headers=bob_hdr
            )
            assert like_resp.status_code == 200
            assert like_resp.json()["like_count"] == 1

            cmt_resp = await client.post(
                f"/api/v1/posts/{post_ids[0]}/comments",
                headers=bob_hdr,
                json={"content": "Acknowledged on LAN."},
            )
            assert cmt_resp.status_code == 201

            # 4. RBAC checks via decorators
            forbidden_del = await client.delete(
                f"/api/v1/posts/{post_ids[0]}", headers=bob_hdr
            )
            assert forbidden_del.status_code == 403

            forbidden_key = await client.post(
                "/api/v1/integrations/keys",
                headers=bob_hdr,
                json={"name": "Unauthorized"},
            )
            assert forbidden_key.status_code == 403

            # 5. Admin creates integration API key and external webhook posts
            key_resp = await client.post(
                "/api/v1/integrations/keys",
                headers=alice_hdr,
                json={"name": "CI-Pipeline"},
            )
            assert key_resp.status_code == 201
            raw_api_key = key_resp.json()["api_key"]["raw_key"]

            webhook_resp = await client.post(
                "/api/v1/integrations/webhooks",
                headers={"X-API-Key": raw_api_key},
                json={
                    "source_system": "BuildServer",
                    "category": "Integration",
                    "content": "Nightly build green.",
                },
            )
            assert webhook_resp.status_code == 201
            assert webhook_resp.json()["post"]["source"] == "integration"

            # 6. End-to-End Encrypted Direct Messaging
            alice_priv = unwrap_private_key(
                "AlicePassword1!",
                alice_data["user"]["encrypted_private_key_b64"],
                alice_data["user"]["key_salt_b64"],
                alice_data["user"]["key_nonce_b64"],
            )
            bob_pub_resp = await client.get(
                "/api/v1/users/bob/public-key", headers=alice_hdr
            )
            assert bob_pub_resp.status_code == 200
            bob_pub_b64 = bob_pub_resp.json()["public_key_b64"]

            secret_msg = "Rotate LAN gateway certificate at 18:00."
            envelope = encrypt_direct_message(
                plaintext=secret_msg,
                sender_private_key_bytes=alice_priv,
                sender_public_key_b64=alice_data["user"]["public_key_b64"],
                recipient_public_key_b64=bob_pub_b64,
                sender_id=alice_data["user"]["id"],
                recipient_id=bob_data["user"]["id"],
            )
            envelope["recipient_username"] = "bob"
            send_dm = await client.post(
                "/api/v1/messages", headers=alice_hdr, json=envelope
            )
            assert send_dm.status_code == 201

            # Verify zero plaintext in SQLite storage
            with db_session(db_path) as conn:
                row = conn.execute("SELECT ciphertext_b64 FROM messages").fetchone()
                assert row is not None
                assert "Rotate LAN" not in row["ciphertext_b64"]

            # Bob fetches and decrypts using his password-unlocked X25519 private key
            bob_thread = await client.get("/api/v1/messages/alice", headers=bob_hdr)
            assert bob_thread.status_code == 200
            msgs = bob_thread.json()["messages"]
            assert len(msgs) == 1

            bob_priv = unwrap_private_key(
                "BobPassword1!",
                bob_data["user"]["encrypted_private_key_b64"],
                bob_data["user"]["key_salt_b64"],
                bob_data["user"]["key_nonce_b64"],
            )
            decrypted = decrypt_direct_message(
                ciphertext_b64=msgs[0]["ciphertext_b64"],
                nonce_b64=msgs[0]["nonce_b64"],
                aad=msgs[0]["aad"],
                my_private_key_bytes=bob_priv,
                peer_public_key_b64=msgs[0]["sender_pub_key_b64"],
            )
            assert decrypted == secret_msg

            # 7. Concurrent dashboard bootstrap endpoint
            boot_resp = await client.get("/api/v1/dashboard/bootstrap", headers=alice_hdr)
            assert boot_resp.status_code == 200
            boot_json = boot_resp.json()
            assert len(boot_json["users"]) == 2
            assert len(boot_json["integrations"]) == 1

            # 8. Logout revokes token
            logout_resp = await client.post("/api/v1/auth/logout", headers=bob_hdr)
            assert logout_resp.status_code == 200
            after_logout = await client.get("/api/v1/auth/me", headers=bob_hdr)
            assert after_logout.status_code == 401

    asyncio.run(_run_e2e())
