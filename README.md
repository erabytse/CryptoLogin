<div align="center">

# ![CryptoLogin](https://raw.githubusercontent.com/erabytse/CryptoLogin/main/logo.png)

[![CI](https://github.com/erabytse/CryptoLogin/actions/workflows/ci.yaml/badge.svg)](https://github.com/erabytse/CryptoLogin/actions/workflows/ci.yaml)
[![PyPI version](https://img.shields.io/pypi/v/cryptologin.svg)](https://pypi.org/project/cryptologin/)
[![Python](https://img.shields.io/pypi/pyversions/cryptologin.svg)](https://pypi.org/project/cryptologin/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Passwordless authentication for FastAPI, without stored passwords.**
The server keeps public keys only: a copy of its database does not let anyone log in.

</div>

> [!WARNING]
> **Security notice for versions ≤ 2.1.9.** The V2 login flow can be bypassed by anyone who knows a
> user's `user_id`, which the server stores and uses as the session value. Version 2.2.0 adds the
> **V3 flow** (Ed25519 signatures, opaque sessions), which fixes this. Migrate to V3; V1 and V2 are
> deprecated and will be removed in 3.0. Details: [SECURITY.md](SECURITY.md).

> [!NOTE]
> **Status: Beta, not independently audited.** Read the [threat model](docs/threat_model.md) before
> using CryptoLogin in production.

**[▶ Try the live demo](https://erabytse.github.io/cryptologin-website/#demo)**: it shows every request
your browser sends, so you can check that the secret never leaves it.

---

## Why CryptoLogin

Most login systems store something an attacker can reuse: password hashes that get cracked offline,
email addresses that leak, reset tokens that get phished. CryptoLogin stores **public keys**.

| If your database leaks… | Password + email login | CryptoLogin (V3) |
| ----------------------- | ---------------------- | ---------------- |
| Can attackers log in?   | Yes, once hashes are cracked | No: public keys cannot sign |
| Personal data exposed   | Emails, often more     | None             |
| Sessions reusable       | Depends                | No: only SHA-256 hashes of tokens are stored |

**Good fit:** developer tools, internal apps, privacy-focused products, communities of users who already
use a password manager or hardware key.
**Poor fit:** consumer apps that need "Forgot password": a lost master secret cannot be recovered.

---

## How it works (V3)

1. The client derives an **Ed25519 key pair** from the user's master secret
   (PBKDF2-HMAC-SHA256, 600,000 iterations, per-user salt). The secret never leaves the device.
2. At registration the server stores the `user_id`, the **public key** and the salt. Nothing else.
3. At login the server issues a **random, single-use challenge** valid for 60 seconds.
4. The client signs it. The server verifies the signature and returns an **opaque bearer token**,
   of which it stores only a SHA-256 hash.

```mermaid
sequenceDiagram
    participant Client
    participant Server
    Client->>Client: Derive Ed25519 key pair from master_secret
    Client->>Server: POST /auth/v3/login/init {user_id}
    Server-->>Client: {challenge_id, challenge, kdf_salt}
    Client->>Client: Sign challenge with private key
    Client->>Server: POST /auth/v3/login/verify {user_id, challenge_id, signature}
    Server->>Server: Verify with stored public key, consume challenge
    Server-->>Client: {access_token} (opaque, revocable)
```

The full specification, with the exact signed messages, is in [docs/protocol_v3.md](docs/protocol_v3.md).

### What the server stores (V3)

| Table            | Content                                            | Lets an attacker log in? |
| ---------------- | -------------------------------------------------- | ------------------------ |
| `v3_credentials` | `user_id`, Ed25519 public key, KDF salt            | No                       |
| `v3_challenges`  | Random challenges, deleted on use or expiry        | No                       |
| `v3_sessions`    | SHA-256 hashes of session tokens                   | No                       |

### Cryptographic primitives

| Component         | Algorithm                                  | Library                 |
| ----------------- | ------------------------------------------ | ----------------------- |
| Key derivation    | PBKDF2-HMAC-SHA256, 600,000 iterations     | `hashlib` / Web Crypto  |
| Login proof       | Ed25519 signature                          | `cryptography` / Web Crypto |
| Session tokens    | 256-bit random, stored as SHA-256          | `secrets`, `hashlib`    |
| Data at rest      | AES-256-GCM + Argon2id                     | [flash512-vanguard](https://github.com/erabytse/flash512-vanguard) |

No custom cryptography.

---

## Installation

```bash
pip install cryptologin
# PostgreSQL driver (optional)
pip install "cryptologin[postgres]"
```

---

## Quick start

**Run the API**

```bash
cryptologin init          # writes .env with random CRYPTOLOGIN_SECRET_KEY and FLASH512_VANGUARD_CORE
cryptologin run --port 8000
# OpenAPI docs: http://localhost:8000/docs
```

**Use the V3 flow from Python**

```python
from cryptologin.client.crypto_client import CryptoClient
from cryptologin.core.auth_v3 import AuthManagerV3
from cryptologin.storage.keystore_v3 import SQLiteKeyStoreV3

server = AuthManagerV3(SQLiteKeyStoreV3("auth.db"), server_secret="a-long-random-server-secret-value-123")

# Client: registration payload (the master secret is not part of it)
secret = "my-master-secret-at-least-32-characters"
payload = CryptoClient.registration_payload_v3(secret)
server.register(**payload)

# Login
c = server.initiate_login(payload["user_id"])
signature = CryptoClient.sign_login_v3(secret, c.kdf_salt, payload["user_id"], c.challenge_id, c.challenge)
session = server.complete_login(payload["user_id"], c.challenge_id, signature)

assert server.validate_token(session.access_token) == payload["user_id"]
```

**HTTP endpoints (V3)**

| Method | Path                           | Purpose                                 |
| ------ | ------------------------------ | --------------------------------------- |
| POST   | `/api/v1/auth/v3/register`     | Register a public key                   |
| POST   | `/api/v1/auth/v3/login/init`   | Get a single-use challenge              |
| POST   | `/api/v1/auth/v3/login/verify` | Exchange a signature for a bearer token |
| POST   | `/api/v1/auth/v3/logout`       | Revoke the current token                |

### Client (JavaScript)

[`cryptologin-client`](https://www.npmjs.com/package/cryptologin-client) 1.3.0+ implements V3 in the browser
with the Web Crypto API. It produces exactly the same keys and signatures as the Python client
(shared test vectors in [docs/protocol_v3.md](docs/protocol_v3.md)).

```javascript
import { createClient } from "cryptologin-client";

const auth = createClient({ baseURL: "http://localhost:8000/api/v1" });
await auth.registerV3(secret);
const session = await auth.loginV3(secret);   // session.sessionId is the bearer token
await auth.logoutV3();
```

---

### CLI Usage

```bash
# Initialize a project
cryptologin init

# Start the API server
cryptologin run --port 8000 --debug

# Register a user
cryptologin register --secret "my-master-secret-min-32-chars" \
                     --data '{"name": "Alice", "role": "admin"}'

# Login
cryptologin login --secret "my-master-secret-min-32-chars"

# List all users
cryptologin users --json

# Get user data
cryptologin get-data --user-id 892e3cac5f8d...

# Delete a user
cryptologin delete --user-id 892e3cac5f8d... --secret "master-secret" --yes

# Show system status
cryptologin status

# Show version
cryptologin --version
```

---

---

## Trade-offs

**Use it if:**

- your users can keep a master secret safe (password manager, hardware key);
- you want an authentication database that is useless to an attacker;
- you want to store as little personal data as possible.

**Don't use it if:**

- you need "Forgot password" or email recovery (impossible by design: a lost master secret means a lost account);
- your users are likely to lose their credentials.

CryptoLogin reduces the data you hold; it does not make an application compliant with GDPR or any
other framework by itself.

---

## Project layout

```text
cryptologin/
├── client/crypto_client.py   # Client-side derivation and signing (V2 + V3)
├── core/
│   ├── protocol_v3.py        # V3 messages, encodings, KDF (single source of truth)
│   ├── auth_v3.py            # V3 server logic (recommended)
│   ├── user_manager_v2.py    # V2 (deprecated)
│   └── user_manager.py       # V1 (deprecated)
├── storage/
│   ├── keystore_v3.py        # V3 storage (memory, SQLite)
│   ├── sqlite_v2.py          # V2 storage
│   └── sqlite.py             # V1 storage
├── api/                      # FastAPI routes and models
├── main.py                   # FastAPI application
└── cli.py                    # Command-line interface
```

---

## Live demo

- [Demo website](https://erabytse.github.io/cryptologin-website/#demo): V3 flow, with a live network log
- [Hosted API documentation](https://api.docudeeper.com/docs)

---

## Documentation

- [V3 protocol specification](docs/protocol_v3.md)
- [Threat model](docs/threat_model.md)
- [Architecture](docs/architecture.md) · [API reference](docs/api_reference.md)
- [Examples](examples/)
- [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

---

## Roadmap

- [x] V3 flow: Ed25519 signatures, single-use challenges, opaque revocable sessions
- [x] JavaScript SDK support for V3 (`cryptologin-client` 1.3.0)
- [ ] 3.0: remove V1 and V2, single storage schema with migrations
- [ ] PostgreSQL and Redis storage adapters
- [ ] Passkeys (WebAuthn) as an alternative to the master secret
- [ ] Independent security review

---

## Ecosystem

| Package | Role | Install |
| ------- | ---- | ------- |
| **cryptologin** | Login server for FastAPI (this package) | `pip install cryptologin` |
| [cryptologin-client](https://github.com/erabytse/cryptologin-client) | Browser SDK: derives keys and signs challenges | `npm install cryptologin-client` |
| [flash512-vanguard](https://github.com/erabytse/flash512-vanguard) | Password-based encryption of data at rest, used by the data vault | `pip install flash512-vanguard` |

---

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Please do not open
public issues for security problems.

CryptoLogin has not been audited by independent security experts yet.

---

## License

MIT © [erabytse](https://github.com/erabytse)
