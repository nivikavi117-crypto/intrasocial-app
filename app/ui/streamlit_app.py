"""Streamlit interactive web application for IntraSocial (zero-emoji, mobile-friendly)."""

from __future__ import annotations

from datetime import datetime
import html
from pathlib import Path
import sys

# Ensure project root is importable when launched via `streamlit run app/ui/streamlit_app.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
from streamlit_autorefresh import st_autorefresh
from app.config import get_settings
from app.models.domain import Post
from app.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    unwrap_private_key,
)
from app.services.async_client import IntraSocialAsyncClient, run_async
from app.ui.styles import CUSTOM_CSS


st.set_page_config(
    page_title="IntraSocial",
    layout="centered",
    initial_sidebar_state="collapsed",
)
st_autorefresh (interval=4000, key="live_sync")


def _client() -> IntraSocialAsyncClient:
    settings = get_settings()
    return IntraSocialAsyncClient(base_url=settings.api_base_url, timeout=10.0)


def _render_html(markup: str) -> None:
    """Render HTML via st.markdown with zero leading indentation to avoid code-block parsing."""
    cleaned = "\n".join(line.lstrip() for line in markup.strip().splitlines())
    st.markdown(cleaned, unsafe_allow_html=True)


def _escape_html_text(text: str) -> str:
    """Escape HTML and convert newlines to <br/> to keep CommonMark inside the HTML block."""
    return html.escape(text).replace("\r\n", "\n").replace("\n", "<br/>")


def _format_ts(iso_str: str | None) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return iso_str[:16]


def _init_session_state() -> None:
    defaults = {
        "token": None,
        "user": None,
        "private_key_bytes": None,
        "active_view": "Feed",
        "feed_limit": 10,
        "feed_category": "All",
        "feed_search": "",
        "selected_peer": None,
        "msg_limit": 30,
        "latest_api_key": None,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _clear_session() -> None:
    for key in (
        "token",
        "user",
        "private_key_bytes",
        "selected_peer",
        "latest_api_key",
    ):
        st.session_state[key] = None
    st.session_state["active_view"] = "Feed"
    st.session_state["feed_limit"] = 10


def _store_auth_session(auth_payload: dict, password: str) -> None:
    user_data = auth_payload["user"]
    priv_bytes = unwrap_private_key(
        password=password,
        encrypted_private_key_b64=user_data["encrypted_private_key_b64"],
        key_salt_b64=user_data["key_salt_b64"],
        key_nonce_b64=user_data["key_nonce_b64"],
    )
    st.session_state["token"] = auth_payload["access_token"]
    st.session_state["user"] = user_data
    st.session_state["private_key_bytes"] = priv_bytes


def _render_auth_screen() -> None:
    _render_html(
        """
        <div class="is-topbar">
            <div class="is-brand">IntraSocial</div>
            <div class="is-subtitle">LAN Internal Social Media &amp; End-to-End Encrypted Messaging</div>
        </div>
        """
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form"):
            st.caption("Access is restricted to verified @yourcollege.edu.in student accounts.")
            username = st.text_input("Username", placeholder="e.g. alex.rivera")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", use_container_width=True)
            if submitted:
                try:
                    resp = run_async(
                        _client().request(
                            "POST",
                            "/api/v1/auth/login",
                            json_body={"username": username, "password": password},
                        )
                    )
                    _store_auth_session(resp, password)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Sign in failed: {exc}")

    with tab_register:
        with st.form("register_form"):
            st.caption("Only students with an @yourcollege.edu.in email and valid campus invite code can register.")
            new_username = st.text_input(
                "Username", placeholder="3-32 chars: letters, numbers, ., _, -"
            )
            college_email = st.text_input(
                "College Email", placeholder="e.g. alex.rivera@yourcollege.edu.in"
            )
            invite_code = st.text_input(
                "College Invite Code",
                type="password",
                placeholder="Enter campus invite code",
            )
            display_name = st.text_input("Full Name", placeholder="e.g. Alex Rivera")
            department = st.text_input("Department", value="Engineering")
            bio = st.text_area("Short Bio (optional)", max_chars=300, height=70)
            new_password = st.text_input(
                "Password (minimum 8 characters)", type="password"
            )
            confirm_password = st.text_input("Confirm Password", type="password")
            reg_submitted = st.form_submit_button(
                "Create Account & Generate E2EE Keys", use_container_width=True
            )
            if reg_submitted:
                clean_email = college_email.strip().lower()
                if not clean_email.endswith("@yourcollege.edu.in"):
                    st.error(
                        "Registration restricted: College Email must end with @yourcollege.edu.in."
                    )
                elif not invite_code.strip():
                    st.error("College Invite Code is required.")
                elif new_password != confirm_password:
                    st.error("Passwords do not match.")
                else:
                    try:
                        resp = run_async(
                            _client().request(
                                "POST",
                                "/api/v1/auth/register",
                                json_body={
                                    "username": new_username,
                                    "college_email": clean_email,
                                    "invite_code": invite_code.strip(),
                                    "password": new_password,
                                    "display_name": display_name,
                                    "department": department,
                                    "bio": bio,
                                },
                            )
                        )
                        _store_auth_session(resp, new_password)
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Registration failed: {exc}")


def _render_feed_view(token: str, me: dict, feed_payload: dict) -> None:
    with st.expander("Create New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            category = st.selectbox(
                "Category",
                options=[c for c in Post.VALID_CATEGORIES if c != "Integration"],
            )
            content = st.text_area(
                "Update",
                placeholder="Share a status update, engineering note, or LAN announcement...",
                max_chars=4000,
                height=100,
            )
            post_btn = st.form_submit_button("Publish Post", use_container_width=True)
            if post_btn:
                try:
                    run_async(
                        _client().request(
                            "POST",
                            "/api/v1/posts",
                            token=token,
                            json_body={"content": content, "category": category},
                        )
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not publish post: {exc}")

    col_cat, col_search = st.columns([1, 2])
    with col_cat:
        categories = ["All", *Post.VALID_CATEGORIES]
        cat_idx = (
            categories.index(st.session_state["feed_category"])
            if st.session_state["feed_category"] in categories
            else 0
        )
        selected_cat = st.selectbox("Filter Category", options=categories, index=cat_idx)
        if selected_cat != st.session_state["feed_category"]:
            st.session_state["feed_category"] = selected_cat
            st.session_state["feed_limit"] = 10
            st.rerun()

    with col_search:
        search_val = st.text_input(
            "Search Posts",
            value=st.session_state["feed_search"],
            placeholder="Keyword, author, or @username",
        )
        if search_val != st.session_state["feed_search"]:
            st.session_state["feed_search"] = search_val
            st.session_state["feed_limit"] = 10
            st.rerun()

    posts = feed_payload.get("posts", [])
    if not posts:
        st.info("No posts match the current filter. Publish the first update above.")
        return

    for post in posts:
        author_name = html.escape(post.get("author_display_name", "Unknown"))
        author_user = html.escape(post.get("author_username", ""))
        category_esc = html.escape(post.get("category", "General"))
        source = post.get("source", "web")
        ts = html.escape(_format_ts(post.get("created_at")))
        body_esc = _escape_html_text(post.get("content", ""))

        source_badge = (
            '<span class="is-badge is-badge-accent">Integration</span>'
            if source == "integration"
            else ""
        )

        _render_html(
            f"""
            <div class="is-card">
                <div class="is-card-header">
                    <div>
                        <span class="is-author">{author_name}</span>
                        <span class="is-meta">@{author_user}</span>
                    </div>
                    <div>
                        <span class="is-badge">{category_esc}</span>
                        {source_badge}
                        <span class="is-meta"> {ts}</span>
                    </div>
                </div>
                <div class="is-post-body">{body_esc}</div>
            </div>
            """
        )

        can_delete = (
            post["author_id"] == me["id"] or me.get("role") in ("admin", "moderator")
        )
        like_label = (
            f"Unlike ({post['like_count']})"
            if post.get("liked_by_me")
            else f"Like ({post['like_count']})"
        )

        if can_delete:
            c1, c2 = st.columns([3, 1])
        else:
            c1 = st.container()
            c2 = None

        with c1:
            if st.button(like_label, key=f"like_{post['id']}", use_container_width=True):
                try:
                    run_async(
                        _client().request(
                            "POST", f"/api/v1/posts/{post['id']}/like", token=token
                        )
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        if c2 is not None:
            with c2:
                if st.button(
                    "Delete", key=f"del_{post['id']}", use_container_width=True
                ):
                    try:
                        run_async(
                            _client().request(
                                "DELETE", f"/api/v1/posts/{post['id']}", token=token
                            )
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

        comments = post.get("comments", [])
        with st.expander(f"Comments ({post.get('comment_count', len(comments))})"):
            for comment in comments:
                c_author = html.escape(comment.get("author_display_name", ""))
                c_user = html.escape(comment.get("author_username", ""))
                c_ts = html.escape(_format_ts(comment.get("created_at")))
                c_text = _escape_html_text(comment.get("content", ""))
                _render_html(
                    f"""
                    <div class="is-comment">
                        <strong>{c_author}</strong> <span class="is-meta">@{c_user} | {c_ts}</span><br/>
                        {c_text}
                    </div>
                    """
                )

            with st.form(f"comment_form_{post['id']}", clear_on_submit=True):
                comment_text = st.text_input(
                    "Add a comment",
                    key=f"comment_input_{post['id']}",
                    label_visibility="collapsed",
                    placeholder="Write a comment...",
                )
                c_sub = st.form_submit_button("Post Comment", use_container_width=True)
                if c_sub:
                    try:
                        run_async(
                            _client().request(
                                "POST",
                                f"/api/v1/posts/{post['id']}/comments",
                                token=token,
                                json_body={"content": comment_text},
                            )
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Comment failed: {exc}")

    if feed_payload.get("has_more"):
        if st.button("Load Older Posts", use_container_width=True):
            st.session_state["feed_limit"] += 10
            st.rerun()


def _render_messages_view(token: str, me: dict, conversations: list[dict]) -> None:
    if not conversations:
        st.info("No other LAN users registered yet. Direct messaging activates when a colleague joins.")
        return

    priv_bytes = st.session_state.get("private_key_bytes")
    if priv_bytes is None:
        st.warning("Your session encryption key is locked. Please sign out and sign in again to unlock E2EE messaging.")
        return

    peer_options = [c["username"] for c in conversations]
    labels = {
        c["username"]: (
            f"{c['display_name']} (@{c['username']})"
            + (f" - Unread: {c['unread_count']}" if c["unread_count"] > 0 else "")
        )
        for c in conversations
    }

    default_idx = 0
    if st.session_state.get("selected_peer") in peer_options:
        default_idx = peer_options.index(st.session_state["selected_peer"])

    selected_username = st.selectbox(
        "Colleague",
        options=peer_options,
        index=default_idx,
        format_func=lambda u: labels[u],
    )
    st.session_state["selected_peer"] = selected_username

    col_ref, col_inspect = st.columns([1, 2])
    with col_ref:
        if st.button("Refresh Conversation", use_container_width=True):
            st.rerun()
    with col_inspect:
        inspect_cipher = st.checkbox("Inspect raw E2EE ciphertext", value=False)

    try:
        thread = run_async(
            _client().request(
                "GET",
                f"/api/v1/messages/{selected_username}",
                token=token,
                params={"limit": st.session_state["msg_limit"]},
            )
        )
    except Exception as exc:
        st.error(f"Failed to load encrypted thread: {exc}")
        return

    peer = thread["peer"]
    fingerprint = html.escape(thread["fingerprint"])
    peer_name = html.escape(peer["display_name"])
    peer_user = html.escape(peer["username"])

    _render_html(
        f"""
        <div class="is-e2ee-banner">
            <strong>End-to-End Encrypted (X25519 + HKDF-SHA256 + AES-256-GCM)</strong><br/>
            Peer: {peer_name} (@{peer_user})<br/>
            Safety Fingerprint: <code>{fingerprint}</code>
        </div>
        """
    )

    if thread.get("has_more"):
        if st.button("Load Older Messages", use_container_width=True):
            st.session_state["msg_limit"] += 30
            st.rerun()

    messages = thread.get("messages", [])
    if not messages:
        st.info("No encrypted messages exchanged yet. Send a message below.")
    else:
        for msg in messages:
            is_mine = msg["sender_id"] == me["id"]
            peer_pub = (
                msg["recipient_pub_key_b64"] if is_mine else msg["sender_pub_key_b64"]
            )
            try:
                plaintext = decrypt_direct_message(
                    ciphertext_b64=msg["ciphertext_b64"],
                    nonce_b64=msg["nonce_b64"],
                    aad=msg["aad"],
                    my_private_key_bytes=priv_bytes,
                    peer_public_key_b64=peer_pub,
                )
            except Exception:
                plaintext = "[Unable to decrypt message with current key]"

            sender_label = "You" if is_mine else peer["display_name"]
            row_cls = "is-msg-row is-msg-mine" if is_mine else "is-msg-row"
            cipher_block = ""
            if inspect_cipher:
                c_preview = html.escape(msg["ciphertext_b64"][:48] + "...")
                n_preview = html.escape(msg["nonce_b64"])
                aad_esc = html.escape(msg["aad"])
                cipher_block = (
                    f"<div class='is-meta' style='margin-top:0.35rem;'>"
                    f"Ciphertext: <code>{c_preview}</code> | Nonce: <code>{n_preview}</code> | AAD: <code>{aad_esc}</code>"
                    f"</div>"
                )

            _render_html(
                f"""
                <div class="{row_cls}">
                    <div class="is-card-header">
                        <span class="is-author">{html.escape(sender_label)}</span>
                        <span class="is-meta">{html.escape(_format_ts(msg.get('created_at')))} [E2EE]</span>
                    </div>
                    <div class="is-post-body">{_escape_html_text(plaintext)}</div>
                    {cipher_block}
                </div>
                """
            )

    with st.form("send_e2ee_msg_form", clear_on_submit=True):
        draft = st.text_area(
            "Encrypted Message",
            placeholder=f"Write an end-to-end encrypted message to {peer['display_name']}...",
            max_chars=2000,
            height=80,
        )
        send_btn = st.form_submit_button("Encrypt & Send", use_container_width=True)
        if send_btn:
            try:
                envelope = encrypt_direct_message(
                    plaintext=draft,
                    sender_private_key_bytes=priv_bytes,
                    sender_public_key_b64=me["public_key_b64"],
                    recipient_public_key_b64=peer["public_key_b64"],
                    sender_id=me["id"],
                    recipient_id=peer["id"],
                )
                envelope["recipient_username"] = peer["username"]
                run_async(
                    _client().request(
                        "POST",
                        "/api/v1/messages",
                        token=token,
                        json_body=envelope,
                    )
                )
                st.rerun()
            except Exception as exc:
                st.error(f"Could not send encrypted message: {exc}")


def _render_directory_view(me: dict, users: list[dict]) -> None:
    query = st.text_input(
        "Filter Colleagues",
        placeholder="Search by name, username, or department",
    ).strip().lower()

    filtered = [
        u
        for u in users
        if not query
        or query in u["username"].lower()
        or query in u["display_name"].lower()
        or query in u["department"].lower()
    ]
    st.caption(f"Showing {len(filtered)} active LAN members")

    for u in filtered:
        name_esc = html.escape(u["display_name"])
        user_esc = html.escape(u["username"])
        dept_esc = html.escape(u["department"])
        role_esc = html.escape(u["role"])
        bio_esc = _escape_html_text(u.get("bio") or "No bio set.")
        pub_short = html.escape(u.get("public_key_b64", "")[:24] + "...")
        _render_html(
            f"""
            <div class="is-card">
                <div class="is-card-header">
                    <div>
                        <span class="is-author">{name_esc}</span>
                        <span class="is-meta">@{user_esc}</span>
                    </div>
                    <div>
                        <span class="is-badge">{dept_esc}</span>
                        <span class="is-badge is-badge-accent">{role_esc}</span>
                    </div>
                </div>
                <div class="is-post-body">{bio_esc}</div>
                <div class="is-meta">X25519 Public Key: <code>{pub_short}</code></div>
            </div>
            """
        )
        if u["id"] != me["id"]:
            if st.button(
                f"Message @{u['username']}",
                key=f"dir_msg_{u['id']}",
                use_container_width=True,
            ):
                st.session_state["selected_peer"] = u["username"]
                st.session_state["active_view"] = "Messages"
                st.rerun()


def _render_integrations_view(token: str, me: dict, integrations_payload: dict) -> None:
    st.subheader("External LAN Integrations")
    items = integrations_payload.get("items", [])
    if not items:
        st.info("No external webhook announcements received yet.")
    else:
        for item in items:
            _render_html(
                f"""
                <div class="is-card">
                    <div class="is-card-header">
                        <span class="is-badge is-badge-accent">{html.escape(item.get('category', 'Integration'))}</span>
                        <span class="is-meta">{html.escape(_format_ts(item.get('created_at')))}</span>
                    </div>
                    <div class="is-post-body">{_escape_html_text(item.get('content', ''))}</div>
                </div>
                """
            )

    st.subheader("Concurrent LAN Service Probe (Async I/O)")
    settings = get_settings()
    with st.form("probe_form"):
        urls_text = st.text_area(
            "Target HTTP URLs (one per line)",
            value=f"{settings.api_base_url}/health",
            height=70,
        )
        if st.form_submit_button("Probe Endpoints Concurrently", use_container_width=True):
            urls = [line.strip() for line in urls_text.splitlines() if line.strip()]
            try:
                res = run_async(
                    _client().request(
                        "POST",
                        "/api/v1/integrations/probe",
                        token=token,
                        json_body={"urls": urls},
                    )
                )
                for r in res.get("results", []):
                    status_label = (
                        f"Reachable (HTTP {r['status_code']})"
                        if r.get("reachable")
                        else f"Unreachable ({r.get('error', 'timeout')})"
                    )
                    st.write(f"- `{r['url']}`: {status_label}")
            except Exception as exc:
                st.error(f"Probe failed: {exc}")

    if me.get("role") == "admin":
        st.subheader("Admin: Webhook API Keys & Audit Logs")
        with st.form("create_key_form", clear_on_submit=True):
            key_name = st.text_input(
                "Integration Name", placeholder="e.g. CI-Build-Notifier"
            )
            if st.form_submit_button("Generate Integration API Key", use_container_width=True):
                try:
                    created = run_async(
                        _client().request(
                            "POST",
                            "/api/v1/integrations/keys",
                            token=token,
                            json_body={"name": key_name},
                        )
                    )
                    st.session_state["latest_api_key"] = created["api_key"]["raw_key"]
                    st.rerun()
                except Exception as exc:
                    st.error(f"Key generation failed: {exc}")

        if st.session_state.get("latest_api_key"):
            raw_key = st.session_state["latest_api_key"]
            st.success("API key created. Copy it now (it will not be shown again):")
            st.code(raw_key, language="text")
            st.code(
                f'curl -X POST "{settings.api_base_url}/api/v1/integrations/webhooks" '
                f'-H "X-API-Key: {raw_key}" '
                f'-H "Content-Type: application/json" '
                f'-d \'{{"source_system":"CI-Bot","category":"Integration","content":"Build #42 passed on LAN."}}\'',
                language="bash",
            )

        try:
            keys_data = run_async(
                _client().request("GET", "/api/v1/integrations/keys", token=token)
            )
            for k in keys_data.get("keys", []):
                status_text = "Active" if k["is_active"] else "Revoked"
                col_k, col_rev = st.columns([3, 1])
                with col_k:
                    st.write(f"**{k['name']}** ({status_text}) - Created by @{k['created_by_username']}")
                with col_rev:
                    if k["is_active"] and st.button(
                        "Revoke", key=f"rev_{k['id']}", use_container_width=True
                    ):
                        run_async(
                            _client().request(
                                "DELETE",
                                f"/api/v1/integrations/keys/{k['id']}",
                                token=token,
                            )
                        )
                        st.rerun()
        except Exception as exc:
            st.error(f"Could not load API keys: {exc}")

        with st.expander("Security Audit Log"):
            try:
                logs_resp = run_async(
                    _client().request(
                        "GET", "/api/v1/integrations/audit-logs", token=token
                    )
                )
                for entry in logs_resp.get("logs", []):
                    st.text(
                        f"{_format_ts(entry['created_at'])} | {entry['actor']} | {entry['action']} | {entry['status']} | {entry['target']}"
                    )
            except Exception as exc:
                st.error(f"Could not load audit logs: {exc}")


def _render_account_view(token: str, me: dict, users: list[dict]) -> None:
    st.subheader("Account & Profile Settings")
    with st.form("profile_form"):
        display_name = st.text_input("Display Name", value=me.get("display_name", ""))
        department = st.text_input("Department", value=me.get("department", "General"))
        bio = st.text_area("Bio", value=me.get("bio", ""), max_chars=300, height=80)
        if st.form_submit_button("Save Profile", use_container_width=True):
            try:
                updated = run_async(
                    _client().request(
                        "PATCH",
                        "/api/v1/users/me",
                        token=token,
                        json_body={
                            "display_name": display_name,
                            "department": department,
                            "bio": bio,
                        },
                    )
                )
                st.session_state["user"] = updated["user"]
                st.success("Profile updated.")
                st.rerun()
            except Exception as exc:
                st.error(f"Update failed: {exc}")

    _render_html(
        f"""
        <div class="is-card">
            <div class="is-author">Cryptographic Identity</div>
            <div class="is-meta" style="margin-top:0.4rem;">
                Username: @{html.escape(me['username'])} | Role: {html.escape(me['role'])}<br/>
                College Email: {html.escape(me.get('email') or 'Not set')}<br/>
                X25519 Public Key: <code>{html.escape(me['public_key_b64'])}</code>
            </div>
        </div>
        """
    )

    if me.get("role") == "admin":
        st.subheader("Admin: Member Role Management")
        other_users = [u for u in users if u["id"] != me["id"]]
        if not other_users:
            st.caption("No other users registered yet.")
        else:
            with st.form("role_mgmt_form"):
                target_user = st.selectbox(
                    "Select User", options=[u["username"] for u in other_users]
                )
                target_role = st.selectbox(
                    "Assign Role", options=["member", "moderator", "admin"]
                )
                if st.form_submit_button("Update Role", use_container_width=True):
                    try:
                        run_async(
                            _client().request(
                                "PATCH",
                                f"/api/v1/users/{target_user}/role",
                                token=token,
                                json_body={"role": target_role},
                            )
                        )
                        st.success(f"Updated @{target_user} to {target_role}.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Role update failed: {exc}")


def main() -> None:
    _init_session_state()

    token = st.session_state.get("token")
    if not token:
        _render_auth_screen()
        return

    try:
        workspace = run_async(
            _client().bootstrap_workspace(
                token=token,
                category=st.session_state["feed_category"],
                limit=st.session_state["feed_limit"],
                search=st.session_state["feed_search"],
            )
        )
    except Exception as exc:
        st.error(f"Session error: {exc}")
        if st.button("Return to Sign In", use_container_width=True):
            _clear_session()
            st.rerun()
        return

    me = workspace["me"]["user"]
    st.session_state["user"] = me
    convos = workspace["conversations"].get("conversations", [])
    total_unread = workspace["conversations"].get("total_unread", 0)
    users_list = workspace["users"].get("users", [])

    col_head, col_out = st.columns([4, 1])
    with col_head:
        _render_html(
            f"""
            <div class="is-topbar">
                <div class="is-brand">IntraSocial</div>
                <div class="is-subtitle">
                    Signed in as <strong>{html.escape(me['display_name'])}</strong>
                    (@{html.escape(me['username'])})
                    <span class="is-badge">{html.escape(me['role'])}</span>
                    <span class="is-badge is-badge-accent">E2EE Ready</span>
                </div>
            </div>
            """
        )
    with col_out:
        st.write("")
        if st.button("Sign Out", use_container_width=True):
            try:
                run_async(_client().request("POST", "/api/v1/auth/logout", token=token))
            except Exception:
                pass
            _clear_session()
            st.rerun()

    nav_options = ["Feed", "Messages", "Directory", "Integrations", "Account"]
    current_view = st.session_state.get("active_view", "Feed")
    if current_view not in nav_options:
        current_view = "Feed"

    def _nav_label(opt: str) -> str:
        if opt == "Messages" and total_unread > 0:
            return f"Messages ({total_unread})"
        return opt

    selected_view = st.radio(
        "Navigation",
        options=nav_options,
        index=nav_options.index(current_view),
        format_func=_nav_label,
        horizontal=True,
        label_visibility="collapsed",
    )
    if selected_view != st.session_state["active_view"]:
        st.session_state["active_view"] = selected_view
        st.rerun()

    if selected_view == "Feed":
        _render_feed_view(token, me, workspace["feed"])
    elif selected_view == "Messages":
        _render_messages_view(token, me, convos)
    elif selected_view == "Directory":
        _render_directory_view(me, users_list)
    elif selected_view == "Integrations":
        _render_integrations_view(token, me, workspace["integrations"])
    elif selected_view == "Account":
        _render_account_view(token, me, users_list)


if __name__ == "__main__":
    main()
