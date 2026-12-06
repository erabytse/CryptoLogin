"""
Tests for the V3 flow (Ed25519 signatures + opaque sessions).

The "attack" tests encode the guarantees V3 adds over V2:
- a full copy of the database does not allow logging in;
- a challenge can be used once, by the user it was issued to, before it expires;
- session tokens are random, stored hashed and revocable.
"""
import hashlib
import hmac
from datetime import timedelta

import pytest

from cryptologin.client.crypto_client import CryptoClient
from cryptologin.core import protocol_v3 as proto
from cryptologin.core.auth_v3 import AuthManagerV3, GENERIC_LOGIN_ERROR
from cryptologin.core.exceptions import AuthenticationError, UserAlreadyExistsError
from cryptologin.storage.keystore_v3 import MemoryKeyStoreV3, SQLiteKeyStoreV3

MASTER_SECRET = "correct-horse-battery-staple-0123456789-abcdef"
OTHER_SECRET = "an-entirely-different-master-secret-9876543210"
SERVER_SECRET = "s" * 48


@pytest.fixture(scope="module")
def alice():
    """Registration payload + private key, derived once (PBKDF2 600k is slow on purpose)."""
    payload = CryptoClient.registration_payload_v3(MASTER_SECRET)
    key = CryptoClient.derive_signing_key_v3(MASTER_SECRET, payload["kdf_salt"])
    return payload, key


@pytest.fixture(scope="module")
def mallory():
    payload = CryptoClient.registration_payload_v3(OTHER_SECRET)
    key = CryptoClient.derive_signing_key_v3(OTHER_SECRET, payload["kdf_salt"])
    return payload, key


@pytest.fixture(params=["memory", "sqlite"])
def manager(request, tmp_path):
    store = MemoryKeyStoreV3() if request.param == "memory" else SQLiteKeyStoreV3(str(tmp_path / "v3.db"))
    return AuthManagerV3(store, SERVER_SECRET, session_duration_hours=1, challenge_ttl_seconds=60)


def _sign(key, user_id, challenge):
    message = proto.login_message(user_id, challenge.challenge_id, challenge.challenge)
    return proto.b64url_encode(key.sign(message))


def _login(manager, payload, key):
    challenge = manager.initiate_login(payload["user_id"])
    return manager.complete_login(payload["user_id"], challenge.challenge_id, _sign(key, payload["user_id"], challenge))


# ----------------------------------------------------------------------
# Happy path
# ----------------------------------------------------------------------
class TestFlow:
    def test_register_login_validate(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        session = _login(manager, payload, key)
        assert manager.validate_token(session.access_token) == payload["user_id"]

    def test_client_end_to_end_with_real_derivation(self, manager):
        payload = CryptoClient.registration_payload_v3(MASTER_SECRET)
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        assert challenge.kdf_salt == payload["kdf_salt"]
        signature = CryptoClient.sign_login_v3(
            MASTER_SECRET, challenge.kdf_salt, payload["user_id"], challenge.challenge_id, challenge.challenge
        )
        session = manager.complete_login(payload["user_id"], challenge.challenge_id, signature)
        assert manager.validate_token(session.access_token) == payload["user_id"]

    def test_user_id_is_compatible_with_v2(self, alice):
        payload, _ = alice
        assert payload["user_id"] == CryptoClient.derive_user_id(MASTER_SECRET)

    def test_payload_never_contains_the_secret(self, alice):
        payload, _ = alice
        assert MASTER_SECRET not in repr(payload)


# ----------------------------------------------------------------------
# Attacks
# ----------------------------------------------------------------------
class TestAttacks:
    def test_database_leak_does_not_allow_login(self, manager, alice):
        """Everything the server stores is public: none of it produces a valid signature."""
        payload, _ = alice
        manager.register(**payload)
        leaked = manager.store.get_credential(payload["user_id"])

        challenge = manager.initiate_login(payload["user_id"])
        # V2-style forgery: HMAC keyed with the user_id (this is what broke V2).
        forged = hmac.new(payload["user_id"].encode(), challenge.challenge.encode(), hashlib.sha256).digest()
        forged_sig = proto.b64url_encode(forged + forged)  # right length, wrong content
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id, forged_sig)

        # Reusing the stored public key or salt as a "signature" fails too.
        challenge = manager.initiate_login(payload["user_id"])
        junk = proto.b64url_encode(proto.decode_public_key(leaked.public_key) * 2)
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id, junk)

    def test_other_users_key_is_rejected(self, manager, alice, mallory):
        payload, _ = alice
        _, mallory_key = mallory
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id,
                                   _sign(mallory_key, payload["user_id"], challenge))

    def test_challenge_is_single_use(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        signature = _sign(key, payload["user_id"], challenge)
        manager.complete_login(payload["user_id"], challenge.challenge_id, signature)
        with pytest.raises(AuthenticationError):  # replay
            manager.complete_login(payload["user_id"], challenge.challenge_id, signature)

    def test_failed_attempt_burns_the_challenge(self, manager, alice, mallory):
        payload, key = alice
        _, mallory_key = mallory
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id,
                                   _sign(mallory_key, payload["user_id"], challenge))
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id,
                                   _sign(key, payload["user_id"], challenge))

    def test_expired_challenge_is_rejected(self, alice):
        payload, key = alice
        manager = AuthManagerV3(MemoryKeyStoreV3(), SERVER_SECRET, challenge_ttl_seconds=-1)
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        with pytest.raises(AuthenticationError):
            manager.complete_login(payload["user_id"], challenge.challenge_id,
                                   _sign(key, payload["user_id"], challenge))

    def test_challenge_bound_to_its_user(self, manager, alice, mallory):
        alice_payload, _ = alice
        mallory_payload, mallory_key = mallory
        manager.register(**alice_payload)
        manager.register(**mallory_payload)
        challenge = manager.initiate_login(alice_payload["user_id"])
        # Mallory signs Alice's challenge with her own identity: rejected.
        with pytest.raises(AuthenticationError):
            manager.complete_login(mallory_payload["user_id"], challenge.challenge_id,
                                   _sign(mallory_key, mallory_payload["user_id"], challenge))

    def test_unknown_user_gets_decoy_and_generic_error(self, manager, alice):
        payload, key = alice  # not registered
        first = manager.initiate_login(payload["user_id"])
        second = manager.initiate_login(payload["user_id"])
        assert first.kdf_salt == second.kdf_salt  # stable decoy
        assert len(first.kdf_salt) == proto.KDF_SALT_BYTES * 2
        with pytest.raises(AuthenticationError, match=GENERIC_LOGIN_ERROR):
            manager.complete_login(payload["user_id"], first.challenge_id, _sign(key, payload["user_id"], first))

    @pytest.mark.parametrize("signature", ["", "!!!", "AAAA", "A" * 200])
    def test_malformed_signature_is_a_clean_failure(self, manager, alice, signature):
        payload, _ = alice
        manager.register(**payload)
        challenge = manager.initiate_login(payload["user_id"])
        with pytest.raises(AuthenticationError, match=GENERIC_LOGIN_ERROR):
            manager.complete_login(payload["user_id"], challenge.challenge_id, signature)


# ----------------------------------------------------------------------
# Registration
# ----------------------------------------------------------------------
class TestRegistration:
    def test_duplicate_is_rejected(self, manager, alice):
        payload, _ = alice
        manager.register(**payload)
        with pytest.raises(UserAlreadyExistsError):
            manager.register(**payload)

    def test_proof_of_possession_required(self, manager, alice, mallory):
        payload, _ = alice
        _, mallory_key = mallory
        bad = dict(payload)
        message = proto.registration_message(payload["user_id"], payload["public_key"], payload["kdf_salt"])
        bad["signature"] = proto.b64url_encode(mallory_key.sign(message))
        with pytest.raises(AuthenticationError):
            manager.register(**bad)

    @pytest.mark.parametrize("field,value", [
        ("user_id", "XYZ"),
        ("kdf_salt", "00"),
        ("public_key", "AAAA"),
    ])
    def test_invalid_formats_are_rejected(self, manager, alice, field, value):
        payload, _ = alice
        bad = dict(payload)
        bad[field] = value
        with pytest.raises(ValueError):
            manager.register(**bad)


# ----------------------------------------------------------------------
# Sessions
# ----------------------------------------------------------------------
class TestSessions:
    def test_token_is_stored_hashed(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        session = _login(manager, payload, key)
        assert manager.store.get_session(session.access_token) is None
        assert manager.store.get_session(proto.hash_token(session.access_token)) is not None

    def test_token_is_not_the_user_id(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        session = _login(manager, payload, key)
        assert session.access_token != payload["user_id"]
        assert manager.validate_token(payload["user_id"]) is None

    def test_revoke(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        session = _login(manager, payload, key)
        assert manager.revoke_token(session.access_token)
        assert manager.validate_token(session.access_token) is None

    def test_revoke_all(self, manager, alice):
        payload, key = alice
        manager.register(**payload)
        tokens = [_login(manager, payload, key).access_token for _ in range(3)]
        assert manager.revoke_all_sessions(payload["user_id"]) == 3
        assert all(manager.validate_token(t) is None for t in tokens)

    def test_expired_session_is_rejected(self, alice):
        payload, key = alice
        manager = AuthManagerV3(MemoryKeyStoreV3(), SERVER_SECRET, session_duration_hours=0)
        manager.register(**payload)
        session = _login(manager, payload, key)
        assert manager.validate_token(session.access_token) is None

    @pytest.mark.parametrize("token", ["", None, "x" * 1000, "é"])
    def test_garbage_tokens(self, manager, token):
        assert manager.validate_token(token) is None

    def test_purge_expired(self, alice):
        payload, key = alice
        store = MemoryKeyStoreV3()
        manager = AuthManagerV3(store, SERVER_SECRET, session_duration_hours=0)
        manager.register(**payload)
        _login(manager, payload, key)
        assert store.purge_expired() >= 1


def test_server_secret_must_be_long_enough():
    with pytest.raises(ValueError):
        AuthManagerV3(MemoryKeyStoreV3(), "short")


def test_timedelta_config(alice):
    manager = AuthManagerV3(MemoryKeyStoreV3(), SERVER_SECRET, session_duration_hours=2, challenge_ttl_seconds=30)
    assert manager.session_duration == timedelta(hours=2)
    assert manager.challenge_ttl == timedelta(seconds=30)
