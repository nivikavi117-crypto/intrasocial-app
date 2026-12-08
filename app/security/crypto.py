"""Cryptographic primitives: password hashing, signed tokens, and X25519+AES-256-GCM E2EE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import time
from typing import Any
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


PBKDF2_ITERATIONS = 600_000
KEYWRAP_AAD = b"intrasocial-keywrap-v1"
DM_HKDF_INFO = b"intrasocial-e2ee-dm-v1"


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_b64encode(salt)}${_b64encode(digest)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, iter_str, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = _b64decode(salt_b64)
        expected = _b64decode(digest_b64)
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(candidate, expected)


def get_server_secret(secret_path: Path) -> bytes:
    """Load or generate a persistent 32-byte HMAC signing secret."""
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        raw = secret_path.read_bytes().strip()
        if len(raw) >= 32:
            return raw[:32]
    secret = secrets.token_bytes(32)
    secret_path.write_bytes(secret)
    return secret


def create_access_token(
    user_id: str,
    username: str,
    role: str,
    ttl_seconds: int,
    secret: bytes,
) -> tuple[str, str, int]:
    """Issue an HMAC-SHA256 signed session token and return (token, jti, exp)."""
    now = int(time.time())
    exp = now + ttl_seconds
    jti = uuid.uuid4().hex
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "jti": jti,
        "iat": now,
        "exp": exp,
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    payload_part = _b64url_encode(payload_bytes)
    sig = hmac.new(secret, payload_part.encode("ascii"), hashlib.sha256).digest()
    token = f"{payload_part}.{_b64url_encode(sig)}"
    return token, jti, exp


def verify_access_token(token: str, secret: bytes) -> dict[str, Any]:
    """Validate signature and expiry of a bearer token and return claims."""
    if not token or "." not in token:
        raise ValueError("Malformed authentication token.")
    payload_part, sig_part = token.split(".", 1)
    expected_sig = hmac.new(
        secret, payload_part.encode("ascii"), hashlib.sha256
    ).digest()
    try:
        actual_sig = _b64url_decode(sig_part)
    except Exception as exc:
        raise ValueError("Invalid token encoding.") from exc
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature.")
    try:
        claims = json.loads(_b64url_decode(payload_part).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid token payload.") from exc
    if int(claims.get("exp", 0)) <= int(time.time()):
        raise ValueError("Authentication token has expired.")
    return claims


def generate_api_key() -> tuple[str, str]:
    """Create a prefixed integration API key and its SHA-256 hash."""
    raw_key = f"is_lan_{secrets.token_urlsafe(32)}"
    return raw_key, hash_api_key(raw_key)


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an external integration API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_identity_keypair() -> tuple[bytes, str]:
    """Generate an X25519 keypair and return (private_bytes, public_key_b64)."""
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_bytes, _b64encode(pub_bytes)


def _derive_keywrap_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def wrap_private_key(private_key_bytes: bytes, password: str) -> dict[str, str]:
    """Encrypt an X25519 private key using a password-derived AES-256-GCM key."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    kek = _derive_keywrap_key(password, salt)
    ciphertext = AESGCM(kek).encrypt(nonce, private_key_bytes, KEYWRAP_AAD)
    return {
        "encrypted_private_key_b64": _b64encode(ciphertext),
        "key_salt_b64": _b64encode(salt),
        "key_nonce_b64": _b64encode(nonce),
    }


def unwrap_private_key(
    password: str,
    encrypted_private_key_b64: str,
    key_salt_b64: str,
    key_nonce_b64: str,
) -> bytes:
    """Decrypt the user's X25519 private key using their password."""
    salt = _b64decode(key_salt_b64)
    nonce = _b64decode(key_nonce_b64)
    ciphertext = _b64decode(encrypted_private_key_b64)
    kek = _derive_keywrap_key(password, salt)
    return AESGCM(kek).decrypt(nonce, ciphertext, KEYWRAP_AAD)


def derive_shared_aes_key(my_private_key_bytes: bytes, peer_public_key_b64: str) -> bytes:
    """Perform X25519 ECDH and derive an AES-256 key via HKDF-SHA256."""
    my_priv = x25519.X25519PrivateKey.from_private_bytes(my_private_key_bytes)
    peer_pub = x25519.X25519PublicKey.from_public_bytes(_b64decode(peer_public_key_b64))
    shared_secret = my_priv.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=DM_HKDF_INFO,
    ).derive(shared_secret)


def encrypt_direct_message(
    plaintext: str,
    sender_private_key_bytes: bytes,
    sender_public_key_b64: str,
    recipient_public_key_b64: str,
    sender_id: str,
    recipient_id: str,
) -> dict[str, str]:
    """Encrypt a direct message with X25519 + HKDF-SHA256 + AES-256-GCM."""
    if not plaintext or not plaintext.strip():
        raise ValueError("Message text cannot be empty.")
    aes_key = derive_shared_aes_key(sender_private_key_bytes, recipient_public_key_b64)
    nonce = secrets.token_bytes(12)
    aad = f"v1:{sender_id}:{recipient_id}"
    ciphertext = AESGCM(aes_key).encrypt(
        nonce, plaintext.encode("utf-8"), aad.encode("utf-8")
    )
    return {
        "ciphertext_b64": _b64encode(ciphertext),
        "nonce_b64": _b64encode(nonce),
        "sender_pub_key_b64": sender_public_key_b64,
        "recipient_pub_key_b64": recipient_public_key_b64,
        "aad": aad,
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    aad: str,
    my_private_key_bytes: bytes,
    peer_public_key_b64: str,
) -> str:
    """Decrypt an AES-256-GCM direct message using the peer's X25519 public key."""
    aes_key = derive_shared_aes_key(my_private_key_bytes, peer_public_key_b64)
    plaintext_bytes = AESGCM(aes_key).decrypt(
        _b64decode(nonce_b64),
        _b64decode(ciphertext_b64),
        aad.encode("utf-8"),
    )
    return plaintext_bytes.decode("utf-8")


def conversation_fingerprint(pub_key_a_b64: str, pub_key_b_b64: str) -> str:
    """Compute a deterministic SHA-256 verification fingerprint for two public keys."""
    pair = sorted((_b64decode(pub_key_a_b64), _b64decode(pub_key_b_b64)))
    digest = hashlib.sha256(pair[0] + pair[1]).hexdigest().upper()
    groups = [digest[i : i + 4] for i in range(0, 32, 4)]
    return "-".join(groups)
