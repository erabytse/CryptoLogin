"""
API tests for the V3 routes (/api/v1/auth/v3/...).

They need FastAPI's TestClient (httpx, installed with `pip install -e .[dev]`).
"""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from cryptologin.client.crypto_client import CryptoClient  # noqa: E402

MASTER_SECRET = "api-test-master-secret-0123456789-abcdefghijkl"


@pytest.fixture(scope="module")
def registration():
    return CryptoClient.registration_payload_v3(MASTER_SECRET)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'api_v3.db'}")
    monkeypatch.setenv("CRYPTOLOGIN_SECRET_KEY", "api-test-server-secret-key-0123456789-abcdef")
    from cryptologin.api import dependencies
    from cryptologin.main import app

    dependencies.reset_singletons()
    try:  # start each test with fresh rate-limit counters
        dependencies.limiter.reset()
    except Exception:
        pass
    with TestClient(app) as test_client:
        yield test_client
    dependencies.reset_singletons()


def _login(client, registration):
    init = client.post("/api/v1/auth/v3/login/init", json={"user_id": registration["user_id"]})
    assert init.status_code == 200, init.text
    c = init.json()
    signature = CryptoClient.sign_login_v3(
        MASTER_SECRET, c["kdf_salt"], registration["user_id"], c["challenge_id"], c["challenge"]
    )
    return client.post(
        "/api/v1/auth/v3/login/verify",
        json={"user_id": registration["user_id"], "challenge_id": c["challenge_id"], "signature": signature},
    )


def test_register_login_logout(client, registration):
    r = client.post("/api/v1/auth/v3/register", json=registration)
    assert r.status_code == 201, r.text

    r = _login(client, registration)
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    assert token != registration["user_id"]

    headers = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/v1/auth/v3/logout", headers=headers)
    assert r.status_code == 200, r.text

    r = client.post("/api/v1/auth/v3/logout", headers=headers)
    assert r.status_code == 401


def test_duplicate_registration(client, registration):
    assert client.post("/api/v1/auth/v3/register", json=registration).status_code == 201
    assert client.post("/api/v1/auth/v3/register", json=registration).status_code == 409


def test_bad_signature_is_401_with_generic_message(client, registration):
    client.post("/api/v1/auth/v3/register", json=registration)
    c = client.post("/api/v1/auth/v3/login/init", json={"user_id": registration["user_id"]}).json()
    r = client.post(
        "/api/v1/auth/v3/login/verify",
        json={"user_id": registration["user_id"], "challenge_id": c["challenge_id"], "signature": "A" * 86},
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "Authentication failed"


def test_user_id_is_not_a_valid_bearer_for_v3(client, registration):
    client.post("/api/v1/auth/v3/register", json=registration)
    r = client.post("/api/v1/auth/v3/logout", headers={"Authorization": f"Bearer {registration['user_id']}"})
    assert r.status_code == 401


def test_invalid_user_id_format_is_400(client):
    r = client.post("/api/v1/auth/v3/login/init", json={"user_id": "not-hex"})
    assert r.status_code == 400
