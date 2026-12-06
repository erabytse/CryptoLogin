# CryptoLogin protocol V3

Status: implemented in `cryptologin` 2.2.0. Reference code: `cryptologin/core/protocol_v3.py`
(messages and encodings), `cryptologin/core/auth_v3.py` (server), `CryptoClient.*_v3`
(Python client). Any other client must reproduce the byte-exact messages below.

## Notation

- `hex(x)`: lowercase hexadecimal.
- `b64url(x)`: base64url **without padding** (RFC 4648 §5).
- `||`: byte concatenation. `"\n"` is a single line feed byte (0x0A).
- All messages are ASCII.

## 1. Identifiers and key derivation (client side)

| Value         | Definition |
| ------------- | ---------- |
| `master_secret` | User secret, at least 32 characters, UTF-8. Never sent to the server. |
| `user_id`     | `hex(PBKDF2-HMAC-SHA512(master_secret, salt = "cryptologin-v2-salt", 100000, 32))` — 64 hex chars. Same value as V2, so existing clients can locate their account. It is an **identifier, not a credential**. |
| `kdf_salt`    | 16 random bytes chosen by the client at registration, sent as `hex` (32 chars). |
| `seed`        | `PBKDF2-HMAC-SHA256(master_secret, salt = "cryptologin-v3|" || bytes(kdf_salt), 600000, 32)` |
| Key pair      | Ed25519 private key from the 32-byte `seed` (RFC 8032). `public_key = b64url(raw 32-byte public key)`. |

PBKDF2 and Ed25519 are both available in the browser Web Crypto API, so a JavaScript client needs no
WebAssembly. A leaked public key allows offline guessing of the master secret, each guess costing
600,000 PBKDF2 iterations: use long random master secrets (a password manager can generate them).

## 2. Registration

`POST /api/v1/auth/v3/register`

```json
{ "user_id": "<64 hex>", "public_key": "<b64url, 32 bytes>", "kdf_salt": "<32 hex>", "signature": "<b64url, 64 bytes>" }
```

Signed message (proof of possession of the private key):

```text
cryptologin-v3/register\n<user_id>\n<public_key>\n<kdf_salt>
```

Responses: `201` created · `400` invalid format or signature · `409` user already exists.

## 3. Login

### 3.1 Challenge

`POST /api/v1/auth/v3/login/init` with `{ "user_id": "<64 hex>" }` returns:

```json
{ "challenge_id": "<opaque>", "challenge": "<64 hex>", "kdf_salt": "<32 hex>", "expires_at": "<ISO 8601>", "protocol": "v3" }
```

- The challenge is random (32 bytes), single-use, and expires after 60 seconds.
- For an unknown `user_id` the server answers the same way, with a stable decoy `kdf_salt`
  (HMAC of the `user_id` under the server secret). Nothing is stored, and the next step fails.
  This prevents account enumeration.

### 3.2 Signature

The client re-derives its key pair with the returned `kdf_salt` and signs:

```text
cryptologin-v3/login\n<user_id>\n<challenge_id>\n<challenge>
```

`POST /api/v1/auth/v3/login/verify`

```json
{ "user_id": "<64 hex>", "challenge_id": "<opaque>", "signature": "<b64url, 64 bytes>" }
```

The server:

1. removes the challenge from storage (it can never be used again, even if this attempt fails);
2. checks that it belongs to `user_id` and has not expired;
3. verifies the Ed25519 signature with the stored public key.

Success returns:

```json
{ "access_token": "<opaque>", "token_type": "bearer", "user_id": "<64 hex>", "expires_at": "<ISO 8601>" }
```

Every failure returns `401` with the same body (`"Authentication failed"`).

## 4. Sessions

- `access_token` is 32 random bytes (base64url). The server stores only `hex(SHA-256(access_token))`.
- Send it as `Authorization: Bearer <access_token>`.
- `POST /api/v1/auth/v3/logout` revokes the token used for the request.
- Default lifetime: `SESSION_DURATION_HOURS` (24 h).

## 5. Test vector

The values below let other implementations check their derivation and encodings.
Generate them with:

```python
from cryptologin.client.crypto_client import CryptoClient
secret = "test-vector-master-secret-0123456789abcdef"
salt = "000102030405060708090a0b0c0d0e0f"
key = CryptoClient.derive_signing_key_v3(secret, salt)
print(CryptoClient.derive_user_id(secret))
print(CryptoClient.public_key_v3(key))
```

The expected outputs are pinned in `tests/unit/core/test_protocol_v3_vectors.py`.
