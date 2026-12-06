"""
Pinned test vectors for the V3 protocol (see docs/protocol_v3.md, section 5).

If one of these values changes, every existing V3 account stops working:
treat a failure here as a breaking protocol change, not as a test to update.
Other clients (JavaScript, mobile) must reproduce the same values.
"""
from cryptologin.client.crypto_client import CryptoClient
from cryptologin.core import protocol_v3 as proto

SECRET = "test-vector-master-secret-0123456789abcdef"
SALT = "000102030405060708090a0b0c0d0e0f"

EXPECTED_USER_ID = "b4462513d4e892b3a4bf68d291cba3fd46c2ef054138be4737612f4f3fdd1957"
EXPECTED_SEED = "60257e73658d6e3198a44cf2d2ac63f51e5a99ce3e2b8ff33e45b170fb829e20"
EXPECTED_PUBLIC_KEY = "9ik1VkpMJPT22qh7greHW3EP9i0lEBaqwFQvV4SmiUA"
EXPECTED_LOGIN_SIGNATURE = (
    "Rj9-4MBpQMum49IFrCd4UHOlPu7UkNWHyBtkUWv-eAeTRcfLBjh0JUzIBNIHGPSSpEuRFak6e8iEvmvqk1rFDA"
)


def test_user_id():
    assert CryptoClient.derive_user_id(SECRET) == EXPECTED_USER_ID


def test_seed_and_public_key():
    assert proto.kdf_seed(SECRET, SALT).hex() == EXPECTED_SEED
    key = CryptoClient.derive_signing_key_v3(SECRET, SALT)
    assert CryptoClient.public_key_v3(key) == EXPECTED_PUBLIC_KEY


def test_login_signature_is_deterministic():
    signature = CryptoClient.sign_login_v3(SECRET, SALT, EXPECTED_USER_ID, "challenge-id-0001", "00" * 32)
    assert signature == EXPECTED_LOGIN_SIGNATURE


def test_message_formats():
    assert proto.registration_message("u", "k", "s") == b"cryptologin-v3/register\nu\nk\ns"
    assert proto.login_message("u", "c", "x") == b"cryptologin-v3/login\nu\nc\nx"
