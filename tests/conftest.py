"""
Test configuration shared by the whole test suite.

flash512-vanguard (>= 3.0) refuses to encrypt or decrypt unless the
FLASH512_VANGUARD_CORE environment variable is set (at least 64 characters).
CI runners and fresh clones do not have it, so tests provide a test-only value.

``setdefault`` keeps any value already defined in the environment (for example
in a local ``.env`` or a CI secret). Never use this value outside tests.
"""
import os

os.environ.setdefault(
    "FLASH512_VANGUARD_CORE",
    "test-only-flash512-core-secret-for-cryptologin-test-suite-0123456789abcdef",
)
os.environ.setdefault(
    "CRYPTOLOGIN_SECRET_KEY",
    "test-only-cryptologin-secret-key-0123456789abcdef",
)
