"""
CryptoLogin V3 authentication manager (server side).

Fixes the design flaw of V2, where the login proof was an HMAC keyed with the
``user_id``: a value the server stores and returns, so anyone who knew it could
log in. In V3:

- the server stores only the user's Ed25519 *public* key;
- the client proves possession of the private key by signing a random,
  single-use, short-lived challenge;
- sessions are opaque random tokens; the server keeps only their SHA-256 hash.

V1 and V2 keep working unchanged; V3 is added next to them.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import protocol_v3 as proto
from .exceptions import AuthenticationError, UserAlreadyExistsError, UserNotFoundError
from ..storage.keystore_v3 import ChallengeV3, CredentialV3, KeyStoreV3, SessionV3

logger = logging.getLogger(__name__)

# One message for every login failure, so responses do not reveal whether an
# account exists, a challenge expired or a signature was wrong.
GENERIC_LOGIN_ERROR = "Authentication failed"


@dataclass(frozen=True)
class LoginChallengeV3:
    challenge_id: str
    challenge: str
    kdf_salt: str
    expires_at: datetime


@dataclass(frozen=True)
class IssuedSessionV3:
    user_id: str
    access_token: str  # returned once to the client, never stored in clear
    expires_at: datetime


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuthManagerV3:
    """Signature-based login with opaque sessions."""

    def __init__(
        self,
        store: KeyStoreV3,
        server_secret: Union[str, bytes],
        session_duration_hours: int = 24,
        challenge_ttl_seconds: int = 60,
    ) -> None:
        if isinstance(server_secret, str):
            server_secret = server_secret.encode("utf-8")
        if len(server_secret) < 32:
            raise ValueError("server_secret must be at least 32 bytes")
        self.store = store
        self._server_secret = server_secret
        self.session_duration = timedelta(hours=session_duration_hours)
        self.challenge_ttl = timedelta(seconds=challenge_ttl_seconds)

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------
    def register(self, user_id: str, public_key: str, kdf_salt: str, signature: str) -> CredentialV3:
        """Register a public key. ``signature`` proves possession of the private key."""
        proto.validate_user_id(user_id)
        proto.validate_kdf_salt(kdf_salt)
        raw_key = proto.decode_public_key(public_key)
        raw_sig = proto.decode_signature(signature)

        message = proto.registration_message(user_id, public_key, kdf_salt)
        if not self._verify(raw_key, raw_sig, message):
            raise AuthenticationError("Invalid registration signature")

        credential = CredentialV3(user_id, public_key, kdf_salt, _utcnow())
        if not self.store.add_credential(credential):
            raise UserAlreadyExistsError("User already exists")
        logger.info("V3 user registered: %s...", user_id[:8])
        return credential

    # ------------------------------------------------------------------
    # Login
    # ------------------------------------------------------------------
    def initiate_login(self, user_id: str) -> LoginChallengeV3:
        """Issue a single-use challenge.

        For an unknown user a challenge and a deterministic decoy salt are
        returned too (nothing is stored), so this endpoint cannot be used to
        test whether an account exists.
        """
        proto.validate_user_id(user_id)
        self.store.purge_expired()

        challenge_id = secrets.token_urlsafe(16)
        challenge = secrets.token_hex(proto.CHALLENGE_BYTES)
        expires_at = _utcnow() + self.challenge_ttl

        credential = self.store.get_credential(user_id)
        if credential is None:
            return LoginChallengeV3(challenge_id, challenge, self._decoy_salt(user_id), expires_at)

        self.store.put_challenge(ChallengeV3(challenge_id, user_id, challenge, expires_at))
        return LoginChallengeV3(challenge_id, challenge, credential.kdf_salt, expires_at)

    def complete_login(self, user_id: str, challenge_id: str, signature: str) -> IssuedSessionV3:
        """Verify the signed challenge and issue an opaque session token."""
        try:
            proto.validate_user_id(user_id)
            raw_sig = proto.decode_signature(signature)
        except ValueError:
            raise AuthenticationError(GENERIC_LOGIN_ERROR)

        # Consume the challenge first: it can be used once, even if this attempt fails.
        challenge = self.store.pop_challenge(challenge_id) if isinstance(challenge_id, str) else None
        if challenge is None or challenge.user_id != user_id or challenge.expires_at <= _utcnow():
            raise AuthenticationError(GENERIC_LOGIN_ERROR)

        credential = self.store.get_credential(user_id)
        if credential is None:
            raise AuthenticationError(GENERIC_LOGIN_ERROR)

        message = proto.login_message(user_id, challenge.challenge_id, challenge.challenge)
        if not self._verify(proto.decode_public_key(credential.public_key), raw_sig, message):
            logger.warning("V3 login: invalid signature for %s...", user_id[:8])
            raise AuthenticationError(GENERIC_LOGIN_ERROR)

        token = secrets.token_urlsafe(32)
        now = _utcnow()
        session = SessionV3(proto.hash_token(token), user_id, now, now + self.session_duration)
        self.store.put_session(session)
        logger.info("V3 user authenticated: %s...", user_id[:8])
        return IssuedSessionV3(user_id, token, session.expires_at)

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------
    def validate_token(self, token: str) -> Optional[str]:
        """Return the user_id for a valid token, else None."""
        if not token or not isinstance(token, str) or len(token) > 512:
            return None
        token_hash = proto.hash_token(token)
        session = self.store.get_session(token_hash)
        if session is None:
            return None
        if session.expires_at <= _utcnow():
            self.store.delete_session(token_hash)
            return None
        return session.user_id

    def revoke_token(self, token: str) -> bool:
        if not token or not isinstance(token, str):
            return False
        return self.store.delete_session(proto.hash_token(token))

    def revoke_all_sessions(self, user_id: str) -> int:
        return self.store.delete_user_sessions(user_id)

    def delete_user(self, user_id: str) -> bool:
        self.store.delete_user_sessions(user_id)
        if not self.store.delete_credential(user_id):
            raise UserNotFoundError("User not found")
        return True

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    @staticmethod
    def _verify(raw_public_key: bytes, raw_signature: bytes, message: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(raw_public_key).verify(raw_signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False

    def _decoy_salt(self, user_id: str) -> str:
        digest = hmac.new(self._server_secret, b"v3-decoy-salt|" + user_id.encode(), hashlib.sha256)
        return digest.hexdigest()[: proto.KDF_SALT_BYTES * 2]

