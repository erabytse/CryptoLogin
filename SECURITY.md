# Security Policy

## Supported versions

| Version | Supported | Notes |
| :------ | :-------- | :---- |
| 2.2.x   | ✅        | Use the **V3** flow. V1 and V2 are deprecated. |
| ≤ 2.1.9 | ❌        | Affected by the V2 login bypass below. Upgrade. |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report privately through GitHub: *Security* tab → *Report a vulnerability*
(<https://github.com/erabytse/CryptoLogin/security/advisories/new>).
If you cannot use GitHub, write to contact@fbfconsulting.org with "SECURITY" in the subject.

Please include a description, steps to reproduce and the potential impact.
You will get an acknowledgement within 72 hours and an assessment within 7 days.
Fixes are released as soon as possible and disclosed in coordination with the reporter.

## Known issues in deprecated flows

### V2 login bypass (versions ≤ 2.1.9, still present in the deprecated V2 routes)

The V2 login proof is `HMAC-SHA256(key = user_id, challenge)`. The `user_id` is stored in clear by the
server, returned by the API and used as the bearer session value. Anyone who learns a `user_id`
(database copy, logs, a captured session value) can compute the proof and log in as that user.

**Fix:** use the V3 flow (`/api/v1/auth/v3/*`), added in 2.2.0. V3 verifies an Ed25519 signature
against a stored public key and issues opaque, revocable session tokens. V2 will be removed in 3.0.

### V1 sends the master secret to the server

V1 routes (`/auth/register`, `/auth/login/*`, `/user/*?master_secret=`) transmit the master secret,
including in a URL query string on `GET /user/data`. Do not use V1.

### Other V1/V2 limitations

- V1/V2 sessions are kept in process memory: lost on restart, not shared between workers.
- `update_user_data_v2` keeps a clear-text copy of user data next to the encrypted vault (V1 compatibility).

## Security model (V3)

See [docs/threat_model.md](docs/threat_model.md) and [docs/protocol_v3.md](docs/protocol_v3.md).

## Audits

CryptoLogin has not been audited by independent security experts. Reviews are welcome through the
private reporting channel above.

## Deployment checklist

- Set `CRYPTOLOGIN_SECRET_KEY` to a long random value (at least 32 characters).
- Set `ENVIRONMENT=production` and list your front-end origins in `ALLOWED_ORIGINS`.
- Serve the API over HTTPS only.
- Keep rate limiting enabled.
- Keep dependencies up to date (`pip install -U cryptologin flash512-vanguard`).
