"""SQLite storage adapter for single-host applications.

Warning: SQLite is NOT a distributed store across multiple independent servers.
Supports single-host multi-process concurrency via WAL mode and ``BEGIN IMMEDIATE``.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from ..config import SecretValue
from ..exceptions import StateConflictError, StateError, StorageError
from ..models.common import utcnow
from ..models.registration import RegistrationState
from ..models.session import AuthorizationRequest, LocalSession
from .crypto import StorageCipher
from .interfaces import RotationClaim, RotationRecord, refresh_token_digest

SCHEMA_VERSION = 1

_DDL = """
CREATE TABLE IF NOT EXISTS lybkov_auth_schema (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS lybkov_auth_credentials (
    namespace TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    payload TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS lybkov_auth_sessions (
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    sid TEXT NOT NULL,
    version INTEGER NOT NULL,
    refresh_digest TEXT,
    expires_at REAL NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (namespace, session_id)
);
CREATE INDEX IF NOT EXISTS ix_lybkov_sess_exp ON lybkov_auth_sessions (expires_at);
CREATE INDEX IF NOT EXISTS ix_lybkov_sess_sub ON lybkov_auth_sessions (namespace, subject);
CREATE INDEX IF NOT EXISTS ix_lybkov_sess_sid ON lybkov_auth_sessions (namespace, sid);
CREATE TABLE IF NOT EXISTS lybkov_auth_rotations (
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    old_refresh_digest TEXT NOT NULL,
    started_at REAL NOT NULL,
    lease_expires_at REAL NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    completed_version INTEGER,
    PRIMARY KEY (namespace, session_id)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_pending (
    namespace TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at REAL NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (namespace, state)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_backchannel (
    namespace TEXT NOT NULL,
    jti TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (namespace, jti)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_deletion_jti (
    namespace TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (namespace, jti)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_deletion_receipts (
    namespace TEXT NOT NULL,
    request_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (namespace, request_id)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_locks (
    namespace TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    owner TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (namespace, lock_key)
);
"""


class SQLiteStorage:
    """Transactional SQLite adapter implementing all sync Core storage protocols."""

    def __init__(
        self,
        path: str | Path,
        *,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        wal: bool = True,
        timeout: float = 5.0,
    ) -> None:
        self.path = Path(path)
        self.namespace = namespace
        self._cipher = StorageCipher(encryption_key)
        self._wal = wal
        self._timeout = timeout
        self._lock = threading.RLock()
        if str(self.path) != ":memory:":
            if self.path.is_symlink():
                raise StorageError("SQLite storage path must not be a symlink")
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _tx(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(
                str(self.path),
                timeout=self._timeout,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            try:
                if self._wal and str(self.path) != ":memory:":
                    conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=5000")
                conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._tx(immediate=True) as conn:
            conn.executescript(_DDL)
            conn.execute(
                "INSERT OR IGNORE INTO lybkov_auth_schema (id, version) VALUES (1, ?)",
                (SCHEMA_VERSION,),
            )
        if str(self.path) != ":memory:" and self.path.exists():
            os.chmod(self.path, 0o600)

    def schema_version(self) -> int:
        with self._tx() as conn:
            row = conn.execute("SELECT version FROM lybkov_auth_schema WHERE id = 1").fetchone()
            return int(row["version"]) if row else 0

    def purge_expired(self) -> int:
        now_ts = utcnow().timestamp()
        with self._tx(immediate=True) as conn:
            total = 0
            for table in (
                "lybkov_auth_sessions",
                "lybkov_auth_pending",
                "lybkov_auth_backchannel",
                "lybkov_auth_deletion_jti",
                "lybkov_auth_locks",
            ):
                cur = conn.execute(
                    f"DELETE FROM {table} WHERE namespace = ? AND expires_at <= ?",  # noqa: S608
                    (self.namespace, now_ts),
                )
                total += cur.rowcount
            return total

    # --- CredentialsStore ---
    def load(self) -> RegistrationState | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_credentials WHERE namespace = ?",
                (self.namespace,),
            ).fetchone()
            if row is None:
                return None
            raw = self._cipher.decrypt_text(str(row["payload"]), aad=f"cred:{self.namespace}")
            return RegistrationState.from_storage_dict(json.loads(raw))

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT version FROM lybkov_auth_credentials WHERE namespace = ?",
                (self.namespace,),
            ).fetchone()
            prev_ver = int(row["version"]) if row is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(state.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            conn.execute(
                """
                INSERT INTO lybkov_auth_credentials (namespace, version, payload, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(namespace) DO UPDATE SET
                    version = excluded.version,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (self.namespace, state.version, encoded, utcnow().timestamp()),
            )

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT version, payload FROM lybkov_auth_credentials WHERE namespace = ?",
                (self.namespace,),
            ).fetchone()
            current: RegistrationState | None = None
            prev_ver = 0
            if row is not None:
                prev_ver = int(row["version"])
                raw = self._cipher.decrypt_text(str(row["payload"]), aad=f"cred:{self.namespace}")
                current = RegistrationState.from_storage_dict(json.loads(raw))
            updated = updater(current)
            updated.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(updated.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            conn.execute(
                """
                INSERT INTO lybkov_auth_credentials (namespace, version, payload, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(namespace) DO UPDATE SET
                    version = excluded.version,
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (self.namespace, updated.version, encoded, utcnow().timestamp()),
            )
            return updated

    # --- SessionStore ---
    def _encode_session(self, session: LocalSession) -> str:
        return self._cipher.encrypt_text(
            json.dumps(session.to_dict(), separators=(",", ":")),
            aad=f"sess:{self.namespace}:{session.id}",
        )

    def _decode_session(self, session_id: str, payload: str) -> LocalSession:
        raw = self._cipher.decrypt_text(payload, aad=f"sess:{self.namespace}:{session_id}")
        return LocalSession.from_dict(json.loads(raw))

    def list_session_ids(self) -> list[str]:
        now_ts = utcnow().timestamp()
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT session_id FROM lybkov_auth_sessions WHERE namespace = ? AND expires_at > ?",
                (self.namespace, now_ts),
            ).fetchall()
            return [str(r["session_id"]) for r in rows]

    def create(self, session: LocalSession) -> None:
        now_ts = utcnow().timestamp()
        exp_ts = session.expires_at.timestamp()
        if exp_ts <= now_ts:
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._tx(immediate=True) as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND expires_at <= ?",
                (self.namespace, now_ts),
            )
            try:
                conn.execute(
                    """
                    INSERT INTO lybkov_auth_sessions
                        (namespace, session_id, subject, sid, version, refresh_digest, expires_at, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.namespace,
                        session.id,
                        session.user.subject,
                        session.user.session_id or "",
                        session.version,
                        digest,
                        exp_ts,
                        self._encode_session(session),
                    ),
                )
            except sqlite3.IntegrityError:
                raise StateError("session id collision") from None

    def get(self, session_id: str) -> LocalSession | None:
        now_ts = utcnow().timestamp()
        with self._tx() as conn:
            row = conn.execute(
                """
                SELECT payload, expires_at FROM lybkov_auth_sessions
                WHERE namespace = ? AND session_id = ?
                """,
                (self.namespace, session_id),
            ).fetchone()
            if row is None or float(row["expires_at"]) <= now_ts:
                return None
            sess = self._decode_session(session_id, str(row["payload"]))
            return None if sess.is_expired() else sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._tx(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = ?, refresh_digest = ?, expires_at = ?, payload = ?
                WHERE namespace = ? AND session_id = ? AND version = ?
                """,
                (
                    session.version,
                    digest,
                    session.expires_at.timestamp(),
                    self._encode_session(session),
                    self.namespace,
                    session.id,
                    expected_version,
                ),
            )
            return cur.rowcount == 1

    def delete(self, session_id: str) -> None:
        with self._tx(immediate=True) as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND session_id = ?",
                (self.namespace, session_id),
            )
            conn.execute(
                "DELETE FROM lybkov_auth_rotations WHERE namespace = ? AND session_id = ?",
                (self.namespace, session_id),
            )

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        with self._tx(immediate=True) as conn:
            if subject and sid:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND subject = ? AND sid = ?",
                    (self.namespace, subject, sid),
                )
            elif subject:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND subject = ?",
                    (self.namespace, subject),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND sid = ?",
                    (self.namespace, sid),
                )
            return cur.rowcount

    def begin_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        lease_ttl_seconds: float,
    ) -> RotationClaim:
        now = utcnow()
        now_ts = now.timestamp()
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT payload, refresh_digest, expires_at FROM lybkov_auth_sessions WHERE namespace = ? AND session_id = ?",
                (self.namespace, session_id),
            ).fetchone()
            if row is None or float(row["expires_at"]) <= now_ts:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(row["payload"]))
            if row["refresh_digest"] != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)
            rot = conn.execute(
                "SELECT * FROM lybkov_auth_rotations WHERE namespace = ? AND session_id = ?",
                (self.namespace, session_id),
            ).fetchone()
            if rot is not None:
                if bool(rot["completed"]) and rot["old_refresh_digest"] == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess)
                if not bool(rot["completed"]) and float(rot["lease_expires_at"]) > now_ts:
                    return RotationClaim(status="in_progress", session=sess)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
            conn.execute(
                """
                INSERT INTO lybkov_auth_rotations
                    (namespace, session_id, owner, old_refresh_digest, started_at, lease_expires_at, completed, completed_version)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL)
                ON CONFLICT(namespace, session_id) DO UPDATE SET
                    owner = excluded.owner,
                    old_refresh_digest = excluded.old_refresh_digest,
                    started_at = excluded.started_at,
                    lease_expires_at = excluded.lease_expires_at,
                    completed = 0,
                    completed_version = NULL
                """,
                (
                    self.namespace,
                    session_id,
                    owner,
                    old_refresh_digest,
                    now_ts,
                    lease_exp.timestamp(),
                ),
            )
            return RotationClaim(
                status="acquired",
                session=sess,
                record=RotationRecord(
                    owner=owner,
                    old_refresh_digest=old_refresh_digest,
                    started_at=now,
                    lease_expires_at=lease_exp,
                ),
            )

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        now_ts = utcnow().timestamp()
        new_digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        with self._tx(immediate=True) as conn:
            rot = conn.execute(
                "SELECT * FROM lybkov_auth_rotations WHERE namespace = ? AND session_id = ?",
                (self.namespace, session_id),
            ).fetchone()
            if (
                rot is None
                or bool(rot["completed"])
                or rot["owner"] != owner
                or rot["old_refresh_digest"] != old_refresh_digest
                or float(rot["lease_expires_at"]) <= now_ts
            ):
                return False
            cur = conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = ?, refresh_digest = ?, expires_at = ?, payload = ?
                WHERE namespace = ? AND session_id = ? AND refresh_digest = ?
                """,
                (
                    updated.version,
                    new_digest,
                    updated.expires_at.timestamp(),
                    self._encode_session(updated),
                    self.namespace,
                    session_id,
                    old_refresh_digest,
                ),
            )
            if cur.rowcount != 1:
                return False
            conn.execute(
                """
                UPDATE lybkov_auth_rotations
                SET completed = 1, completed_version = ?
                WHERE namespace = ? AND session_id = ?
                """,
                (updated.version, self.namespace, session_id),
            )
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        with self._tx(immediate=True) as conn:
            conn.execute(
                """
                DELETE FROM lybkov_auth_rotations
                WHERE namespace = ? AND session_id = ? AND owner = ? AND completed = 0
                """,
                (self.namespace, session_id, owner),
            )

    # --- PendingAuthorizationStore ---
    def put(self, request: AuthorizationRequest) -> None:
        with self._tx(immediate=True) as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO lybkov_auth_pending (namespace, state, expires_at, payload)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        self.namespace,
                        request.state,
                        request.expires_at.timestamp(),
                        json.dumps(request.to_dict()),
                    ),
                )
            except sqlite3.IntegrityError:
                raise StateError("authorization state collision") from None

    def consume(self, state: str) -> AuthorizationRequest | None:
        now_ts = utcnow().timestamp()
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT payload, expires_at FROM lybkov_auth_pending WHERE namespace = ? AND state = ?",
                (self.namespace, state),
            ).fetchone()
            conn.execute(
                "DELETE FROM lybkov_auth_pending WHERE namespace = ? AND state = ?",
                (self.namespace, state),
            )
            if row is None or float(row["expires_at"]) <= now_ts:
                return None
            return AuthorizationRequest.from_dict(json.loads(str(row["payload"])))

    # --- BackChannelOperationStore ---
    def begin(self, jti: str, expires_at: datetime) -> str:
        now_ts = utcnow().timestamp()
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT status, expires_at FROM lybkov_auth_backchannel WHERE namespace = ? AND jti = ?",
                (self.namespace, jti),
            ).fetchone()
            if row is not None and float(row["expires_at"]) > now_ts:
                return str(row["status"])
            conn.execute(
                """
                INSERT INTO lybkov_auth_backchannel (namespace, jti, status, expires_at)
                VALUES (?, ?, 'in_progress', ?)
                ON CONFLICT(namespace, jti) DO UPDATE SET
                    status = 'in_progress',
                    expires_at = excluded.expires_at
                """,
                (self.namespace, jti, expires_at.timestamp()),
            )
            return "started"

    def complete(self, jti: str) -> None:
        with self._tx(immediate=True) as conn:
            conn.execute(
                "UPDATE lybkov_auth_backchannel SET status = 'completed' WHERE namespace = ? AND jti = ?",
                (self.namespace, jti),
            )

    def abandon(self, jti: str) -> None:
        with self._tx(immediate=True) as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_backchannel WHERE namespace = ? AND jti = ? AND status = 'in_progress'",
                (self.namespace, jti),
            )

    # --- DataDeletionStore ---
    def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        now_ts = utcnow().timestamp()
        with self._tx(immediate=True) as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_deletion_jti WHERE namespace = ? AND expires_at <= ?",
                (self.namespace, now_ts),
            )
            try:
                conn.execute(
                    "INSERT INTO lybkov_auth_deletion_jti (namespace, jti, expires_at) VALUES (?, ?, ?)",
                    (self.namespace, jti, expires_at.timestamp()),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def get_receipt(self, request_id: str) -> dict[str, object] | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_deletion_receipts WHERE namespace = ? AND request_id = ?",
                (self.namespace, request_id),
            ).fetchone()
            if row is None:
                return None
            data = json.loads(str(row["payload"]))
            return dict(data) if isinstance(data, dict) else None

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        with self._tx(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO lybkov_auth_deletion_receipts (namespace, request_id, payload, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(namespace, request_id) DO UPDATE SET payload = excluded.payload
                """,
                (self.namespace, request_id, json.dumps(receipt), utcnow().timestamp()),
            )

    # --- DistributedLock ---
    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        now_ts = utcnow().timestamp()
        exp_ts = now_ts + ttl_seconds
        with self._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT owner, expires_at FROM lybkov_auth_locks WHERE namespace = ? AND lock_key = ?",
                (self.namespace, key),
            ).fetchone()
            if row is not None and float(row["expires_at"]) > now_ts and row["owner"] != owner:
                return False
            conn.execute(
                """
                INSERT INTO lybkov_auth_locks (namespace, lock_key, owner, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(namespace, lock_key) DO UPDATE SET
                    owner = excluded.owner,
                    expires_at = excluded.expires_at
                """,
                (self.namespace, key, owner, exp_ts),
            )
            return True

    def release(self, key: str, owner: str) -> bool:
        with self._tx(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM lybkov_auth_locks WHERE namespace = ? AND lock_key = ? AND owner = ?",
                (self.namespace, key, owner),
            )
            return cur.rowcount == 1
