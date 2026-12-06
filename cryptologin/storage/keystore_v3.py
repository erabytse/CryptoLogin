"""
Storage for the V3 authentication flow.

V3 keeps its own tables (prefixed ``v3_``) so it can live in the same SQLite
file as V1/V2 without touching their schema:

- ``v3_credentials``: user_id -> Ed25519 public key + KDF salt
- ``v3_challenges``: single-use login challenges with an expiry
- ``v3_sessions``: SHA-256 hashes of opaque session tokens

Nothing stored here lets anyone log in: the server keeps public keys and token
hashes only.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterator, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class CredentialV3:
    user_id: str
    public_key: str  # base64url, 32 raw bytes (Ed25519)
    kdf_salt: str  # hex, chosen by the client at registration
    created_at: datetime


@dataclass(frozen=True)
class ChallengeV3:
    challenge_id: str
    user_id: str
    challenge: str  # hex
    expires_at: datetime


@dataclass(frozen=True)
class SessionV3:
    token_hash: str  # hex SHA-256 of the opaque token
    user_id: str
    created_at: datetime
    expires_at: datetime


class KeyStoreV3(ABC):
    """Persistence interface for the V3 flow."""

    @abstractmethod
    def add_credential(self, credential: CredentialV3) -> bool:
        """Store a credential. Return False if the user_id already exists."""

    @abstractmethod
    def get_credential(self, user_id: str) -> Optional[CredentialV3]:
        ...

    @abstractmethod
    def delete_credential(self, user_id: str) -> bool:
        ...

    @abstractmethod
    def put_challenge(self, challenge: ChallengeV3) -> None:
        ...

    @abstractmethod
    def pop_challenge(self, challenge_id: str) -> Optional[ChallengeV3]:
        """Return and delete a challenge atomically (single use)."""

    @abstractmethod
    def put_session(self, session: SessionV3) -> None:
        ...

    @abstractmethod
    def get_session(self, token_hash: str) -> Optional[SessionV3]:
        ...

    @abstractmethod
    def delete_session(self, token_hash: str) -> bool:
        ...

    @abstractmethod
    def delete_user_sessions(self, user_id: str) -> int:
        ...

    @abstractmethod
    def purge_expired(self, now: Optional[datetime] = None) -> int:
        """Delete expired challenges and sessions. Return how many were removed."""


class MemoryKeyStoreV3(KeyStoreV3):
    """In-memory store, for tests and single-process demos."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._credentials: Dict[str, CredentialV3] = {}
        self._challenges: Dict[str, ChallengeV3] = {}
        self._sessions: Dict[str, SessionV3] = {}

    def add_credential(self, credential: CredentialV3) -> bool:
        with self._lock:
            if credential.user_id in self._credentials:
                return False
            self._credentials[credential.user_id] = credential
            return True

    def get_credential(self, user_id: str) -> Optional[CredentialV3]:
        return self._credentials.get(user_id)

    def delete_credential(self, user_id: str) -> bool:
        with self._lock:
            return self._credentials.pop(user_id, None) is not None

    def put_challenge(self, challenge: ChallengeV3) -> None:
        with self._lock:
            self._challenges[challenge.challenge_id] = challenge

    def pop_challenge(self, challenge_id: str) -> Optional[ChallengeV3]:
        with self._lock:
            return self._challenges.pop(challenge_id, None)

    def put_session(self, session: SessionV3) -> None:
        with self._lock:
            self._sessions[session.token_hash] = session

    def get_session(self, token_hash: str) -> Optional[SessionV3]:
        return self._sessions.get(token_hash)

    def delete_session(self, token_hash: str) -> bool:
        with self._lock:
            return self._sessions.pop(token_hash, None) is not None

    def delete_user_sessions(self, user_id: str) -> int:
        with self._lock:
            hashes = [h for h, s in self._sessions.items() if s.user_id == user_id]
            for h in hashes:
                del self._sessions[h]
            return len(hashes)

    def purge_expired(self, now: Optional[datetime] = None) -> int:
        now = now or utcnow()
        with self._lock:
            old_c = [k for k, c in self._challenges.items() if c.expires_at <= now]
            old_s = [k for k, s in self._sessions.items() if s.expires_at <= now]
            for k in old_c:
                del self._challenges[k]
            for k in old_s:
                del self._sessions[k]
            return len(old_c) + len(old_s)


class SQLiteKeyStoreV3(KeyStoreV3):
    """SQLite store. Safe to share the database file with V1/V2 storage."""

    _SCHEMA = (
        """CREATE TABLE IF NOT EXISTS v3_credentials (
            user_id TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            kdf_salt TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS v3_challenges (
            challenge_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            challenge TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS v3_sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_v3_sessions_user ON v3_sessions(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_v3_challenges_exp ON v3_challenges(expires_at)",
    )

    def __init__(self, db_path: str = "cryptologin.db") -> None:
        self.db_path = db_path
        db_dir = os.path.dirname(db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        with self._conn() as conn:
            for statement in self._SCHEMA:
                conn.execute(statement)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    def _ts(value: datetime) -> str:
        # Fixed-width format so that string comparison in SQL matches time order.
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")

    @staticmethod
    def _dt(value: str) -> datetime:
        return datetime.fromisoformat(value)

    def add_credential(self, credential: CredentialV3) -> bool:
        with self._conn() as conn:
            try:
                conn.execute(
                    "INSERT INTO v3_credentials (user_id, public_key, kdf_salt, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (credential.user_id, credential.public_key, credential.kdf_salt,
                     self._ts(credential.created_at)),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def get_credential(self, user_id: str) -> Optional[CredentialV3]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM v3_credentials WHERE user_id = ?", (user_id,)
            ).fetchone()
        if row is None:
            return None
        return CredentialV3(row["user_id"], row["public_key"], row["kdf_salt"],
                            self._dt(row["created_at"]))

    def delete_credential(self, user_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM v3_credentials WHERE user_id = ?", (user_id,))
            return cur.rowcount > 0

    def put_challenge(self, challenge: ChallengeV3) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO v3_challenges (challenge_id, user_id, challenge, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (challenge.challenge_id, challenge.user_id, challenge.challenge,
                 self._ts(challenge.expires_at)),
            )

    def pop_challenge(self, challenge_id: str) -> Optional[ChallengeV3]:
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM v3_challenges WHERE challenge_id = ?", (challenge_id,)
                ).fetchone()
                if row is not None:
                    conn.execute("DELETE FROM v3_challenges WHERE challenge_id = ?", (challenge_id,))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        if row is None:
            return None
        return ChallengeV3(row["challenge_id"], row["user_id"], row["challenge"],
                           self._dt(row["expires_at"]))

    def put_session(self, session: SessionV3) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO v3_sessions (token_hash, user_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (session.token_hash, session.user_id, self._ts(session.created_at),
                 self._ts(session.expires_at)),
            )

    def get_session(self, token_hash: str) -> Optional[SessionV3]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM v3_sessions WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        if row is None:
            return None
        return SessionV3(row["token_hash"], row["user_id"], self._dt(row["created_at"]),
                         self._dt(row["expires_at"]))

    def delete_session(self, token_hash: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM v3_sessions WHERE token_hash = ?", (token_hash,))
            return cur.rowcount > 0

    def delete_user_sessions(self, user_id: str) -> int:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM v3_sessions WHERE user_id = ?", (user_id,))
            return cur.rowcount

    def purge_expired(self, now: Optional[datetime] = None) -> int:
        now_s = self._ts(now or utcnow())
        with self._conn() as conn:
            a = conn.execute("DELETE FROM v3_challenges WHERE expires_at <= ?", (now_s,)).rowcount
            b = conn.execute("DELETE FROM v3_sessions WHERE expires_at <= ?", (now_s,)).rowcount
            return a + b
