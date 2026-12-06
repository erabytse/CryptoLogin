# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.2.1] - 2026-12-06

### Fixed

- `cryptologin init` now also writes a random `FLASH512_VANGUARD_CORE` to `.env`. Without it, a fresh
  project failed on the first data-vault encryption.

### Documentation

- README: why CryptoLogin, ecosystem, JavaScript V3 example, link to the new live demo.

## [2.2.0] - 2026-12-06

### Security

- **New V3 authentication flow** (`/api/v1/auth/v3/*`) fixing the V2 login bypass: in V2 the login proof
  could be computed from the `user_id`, which the server stores and uses as the session value.
  V3 verifies an Ed25519 signature against a stored public key, uses random single-use challenges
  (60 s), and issues opaque session tokens stored as SHA-256 hashes. See `docs/protocol_v3.md`.
- Internal error details are no longer returned in HTTP 500 responses (they are logged instead).
- `/info` no longer exposes the database path or the Python version.
- CORS: the development default no longer combines a wildcard origin with credentials; any
  `localhost` / `127.0.0.1` port stays allowed in development.

### Added

- `CryptoClient.registration_payload_v3()`, `sign_login_v3()`, `derive_signing_key_v3()`.
- `AuthManagerV3`, `MemoryKeyStoreV3`, `SQLiteKeyStoreV3` (tables prefixed `v3_`, same database file).
- Attack tests (database leak, replay, expiry, wrong key), pinned protocol test vectors, API tests.
- `docs/protocol_v3.md`, `docs/threat_model.md`, `mkdocs.yml`.

### Changed

- The bearer dependency accepts V3 tokens first, then V1/V2 sessions (unchanged).
- `/auth/logout` also revokes a V3 token.
- Version now comes from the package metadata (`APP_VERSION` reported 1.0.0).
- Docs workflow: builds on changes, deploys to GitHub Pages only on manual run.
- CI also runs on Python 3.12.
- README, API description and `SECURITY.md` rewritten: no more "breach-resistant" claim for V2.

### Fixed

- `routes/user.py` imported the `fastapi.logger` module instead of a logger: error handlers raised
  `AttributeError`.
- Several modules used asyncio's logger instead of their own.
- Broken `Issues`, `Changelog` and `Documentation` URLs in the package metadata.
- Test suite failed on CI and fresh clones since 2.1.7 (`FLASH512_VANGUARD_CORE` not set):
  `tests/conftest.py` now provides a test-only value when none is defined.

### Deprecated

- V1 and V2 flows. They keep working in 2.x and will be removed in 3.0.

## [2.1.9] - 2026-07-16

- Last release before this changelog was introduced. See the Git history for earlier changes.
