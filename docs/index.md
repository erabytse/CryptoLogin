# CryptoLogin

Passwordless authentication for FastAPI, without stored passwords.

The server keeps public keys only: a copy of its database does not let anyone log in.

- [Protocol V3](protocol_v3.md): what the client signs and what the server verifies.
- [Threat model](threat_model.md): what is protected, and what is not.
- [Architecture](architecture.md) and [API reference](api_reference.md).

!!! warning "Status"
    Beta, not independently audited. Versions ≤ 2.1.9 are affected by a V2 login bypass:
    use the V3 flow (2.2.0 and later).
