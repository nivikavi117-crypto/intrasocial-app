"""End-to-end encrypted direct messaging routes (ciphertext-only server storage)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import get_current_user, message_repo, user_repo
from app.api.schemas import EncryptedMessageCreateRequest
from app.database import db_session
from app.models.domain import User
from app.security.crypto import conversation_fingerprint
from app.security.decorators import audit_log, require_auth
from app.services.feed_generator import iter_conversation_messages


router = APIRouter(prefix="/api/v1/messages", tags=["messages"])


@router.get("/conversations")
@require_auth
async def list_conversations(
    current_user: User = Depends(get_current_user),
) -> dict:
    """List LAN peers and unread E2EE message counts for the authenticated user."""
    conversations = message_repo.list_conversations(current_user.id)
    total_unread = sum(c["unread_count"] for c in conversations)
    return {"conversations": conversations, "total_unread": total_unread}


@router.get("/{peer_username}")
@require_auth
async def get_conversation(
    peer_username: str,
    before: int | None = Query(default=None, ge=1),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Fetch E2EE message envelopes with a peer and return shared safety fingerprint."""
    peer = user_repo.get_by_username(peer_username)
    if peer is None:
        raise HTTPException(status_code=404, detail="Recipient user not found.")
    if peer.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot open direct conversation with self.")

    with db_session() as conn:
        gen = iter_conversation_messages(
            conn=conn,
            user_a_id=current_user.id,
            user_b_id=peer.id,
            before_id=before,
            batch_size=limit + 1,
        )
        batch = next(gen, [])

    has_more = len(batch) > limit
    items = batch[-limit:] if has_more else batch
    message_repo.mark_conversation_read(viewer_id=current_user.id, peer_id=peer.id)

    fingerprint = conversation_fingerprint(
        current_user.public_key_b64, peer.public_key_b64
    )
    return {
        "peer": peer.public_profile(),
        "fingerprint": fingerprint,
        "messages": [m.to_dict() for m in items],
        "next_before": items[0].id if has_more and items else None,
        "has_more": has_more,
    }


@router.post("", status_code=201)
@audit_log("message.send_e2ee")
@require_auth
async def send_encrypted_message(
    payload: EncryptedMessageCreateRequest,
    current_user: User = Depends(get_current_user),
) -> dict:
    """Store an already client-encrypted E2EE message envelope."""
    peer = user_repo.get_by_username(payload.recipient_username)
    if peer is None:
        raise HTTPException(status_code=404, detail="Recipient user not found.")
    if peer.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot message yourself.")

    expected_aad = f"v1:{current_user.id}:{peer.id}"
    if payload.aad != expected_aad:
        raise HTTPException(status_code=400, detail="Invalid E2EE AAD binding.")

    msg = message_repo.create_message(
        sender=current_user,
        recipient=peer,
        ciphertext_b64=payload.ciphertext_b64,
        nonce_b64=payload.nonce_b64,
        sender_pub_key_b64=payload.sender_pub_key_b64,
        recipient_pub_key_b64=payload.recipient_pub_key_b64,
        aad=payload.aad,
    )
    return {"message": msg.to_dict()}
