"""
CryptoLogin V3 protocol: shared constants, encodings and signed messages.

This module is the single source of truth for what the client signs and what
the server verifies. The same rules are written down in docs/protocol_v3.md so
that other clients (JavaScript, mobile) can implement them.

Summary
-------
- The client derives an Ed25519 key pair from its master secret:
  ``seed = PBKDF2-HMAC-SHA256(master_secret, "cryptologin-v3|" || salt, 600000, 32)``
  where ``salt`` is 16 random bytes chosen by the client at registration.
- The server stores only ``user_id``, the public key and the salt.
- Login: the server issues a random single-use challenge; the client signs
  ``login_message(...)``; the server verifies the signature with the stored
  public key and returns an opaque session token.

A leaked database therefore contains no value that allows logging in.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

PROTOCOL_VERSION = "v3"

KDF_ITERATIONS = 600_000
KDF_SALT_BYTES = 16
KDF_DOMAIN = b"cryptologin-v3|"

PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
CHALLENGE_BYTES = 32

_REGISTER_DOMAIN = "cryptologin-v3/register"
_LOGIN_DOMAIN = "cryptologin-v3/login"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_SALT = re.compile(r"^[0-9a-f]{%d}$" % (KDF_SALT_BYTES * 2))
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


def b64url_encode(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode base64url with or without padding. Raises ValueError on bad input."""
    if not isinstance(text, str) or not _B64URL.match(text.rstrip("=")):
        raise ValueError("Invalid base64url value")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64url value") from exc


def validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str) or not _HEX64.match(user_id):
        raise ValueError("user_id must be 64 lowercase hexadecimal characters")
    return user_id


def validate_kdf_salt(kdf_salt: str) -> str:
    if not isinstance(kdf_salt, str) or not _HEX_SALT.match(kdf_salt):
        raise ValueError(f"kdf_salt must be {KDF_SALT_BYTES * 2} lowercase hexadecimal characters")
    return kdf_salt


def decode_public_key(public_key: str) -> bytes:
    raw = b64url_decode(public_key)
    if len(raw) != PUBLIC_KEY_BYTES:
        raise ValueError("public_key must encode 32 bytes (Ed25519)")
    return raw


def decode_signature(signature: str) -> bytes:
    raw = b64url_decode(signature)
    if len(raw) != SIGNATURE_BYTES:
        raise ValueError("signature must encode 64 bytes (Ed25519)")
    return raw


def registration_message(user_id: str, public_key: str, kdf_salt: str) -> bytes:
    """Bytes signed at registration (proof of possession of the private key)."""
    return "\n".join([_REGISTER_DOMAIN, user_id, public_key, kdf_salt]).encode("ascii")


def login_message(user_id: str, challenge_id: str, challenge: str) -> bytes:
    """Bytes signed at login."""
    return "\n".join([_LOGIN_DOMAIN, user_id, challenge_id, challenge]).encode("ascii")


def kdf_seed(master_secret: str, kdf_salt: str, iterations: int = KDF_ITERATIONS) -> bytes:
    """Derive the 32-byte Ed25519 seed from the master secret (client side)."""
    validate_kdf_salt(kdf_salt)
    return hashlib.pbkdf2_hmac(
        "sha256",
        master_secret.encode("utf-8"),
        KDF_DOMAIN + bytes.fromhex(kdf_salt),
        iterations,
        dklen=32,
    )


def hash_token(token: str) -> str:
    """Server-side storage form of an opaque session token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
