"""Safe, atomic, idempotent migration utilities from legacy auth-sdk."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import AuthConfig, SecretValue
from ..exceptions import ConfigurationError, StorageError
from ..models.common import utcnow
from ..models.session import LocalSession
from ._redis_client import SyncRedisClient
from .file import FileCredentialsStore
from .redis import (
    _decrypt_session,
    _encrypt_session,
    _RedisKeyspace,
    _ttl_ms,
    derive_aead,
    derive_namespace,
)

_LOCK_TTL_SEC = 30
_MIG_LOCK_SUFFIX = "mig:sessions_lock"
_MIG_DONE_SUFFIX = "mig:sessions_done"

_LUA_LOCK_RENEW = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return 0
"""

_LUA_LOCK_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""

_LUA_ATOMIC_MOVE = """
if redis.call('GET', KEYS[5]) ~= ARGV[5] then
  return -1
end
local ttl = tonumber(ARGV[2])
if redis.call('EXISTS', KEYS[2]) == 1 then
  redis.call('DEL', KEYS[1])
  return 0
end
if ttl <= 0 then
  return 0
end
redis.call('SET', KEYS[2], ARGV[1], 'PX', ttl)
if ARGV[3] ~= '' then
  redis.call('SADD', KEYS[3], ARGV[3])
  local cur = redis.call('PTTL', KEYS[3])
  if cur < ttl then
    redis.call('PEXPIRE', KEYS[3], ttl)
  end
end
if ARGV[4] ~= '' then
  redis.call('SADD', KEYS[4], ARGV[4])
  local cur = redis.call('PTTL', KEYS[4])
  if cur < ttl then
    redis.call('PEXPIRE', KEYS[4], ttl)
  end
end
redis.call('DEL', KEYS[1])
return 1
"""

_LUA_SET_DONE = """
if redis.call('GET', KEYS[2]) ~= ARGV[1] then
  return -1
end
redis.call('SET', KEYS[1], '1')
return 1
"""

_LUA_DEL_SOURCE_OWNED = """
if redis.call('GET', KEYS[2]) ~= ARGV[1] then
  return -1
end
return redis.call('DEL', KEYS[1])
"""


@dataclass(frozen=True, slots=True)
class CredentialsMigrationResult:
    status: str  # "migrated" | "already_migrated" | "empty"
    source_path: Path
    target_path: Path
    app_id: str | None = None
    client_id: str | None = None


@dataclass(frozen=True, slots=True)
class StorageMigrationResult:
    dry_run: bool
    credentials_status: str  # "migrated" | "already_migrated" | "empty" | "would_migrate"
    migrated_sessions: int
    skipped_sessions: int
    failed_sessions: int
    verified: bool


def migrate_storage(
    source: Any,
    target: Any,
    *,
    dry_run: bool = False,
    session_ids: list[str] | None = None,
    verify: bool = True,
) -> StorageMigrationResult:
    """Universal, idempotent, verifiable migration between any supported SDK stores.

    Never deletes source data. Prevents dual-use by tracking migrated refresh digests.
    """
    cred_status = "empty"
    if hasattr(source, "load") and hasattr(target, "load") and hasattr(target, "save"):
        src_cred = source.load()
        if src_cred is not None:
            dst_cred = target.load()
            if (
                dst_cred is not None
                and dst_cred.app_id == src_cred.app_id
                and dst_cred.client_id == src_cred.client_id
            ):
                cred_status = "already_migrated"
            elif dry_run:
                cred_status = "would_migrate"
            else:
                target.save(src_cred)
                if verify:
                    check = target.load()
                    if (
                        check is None
                        or check.app_id != src_cred.app_id
                        or check.client_id != src_cred.client_id
                    ):
                        raise StorageError("migrated credentials verification failed")
                cred_status = "migrated"

    ids = session_ids
    if ids is None and hasattr(source, "list_session_ids"):
        ids = list(source.list_session_ids())

    migrated = 0
    skipped = 0
    failed = 0
    if ids and hasattr(source, "get") and hasattr(target, "get") and hasattr(target, "create"):
        seen_refresh_digests: set[str] = set()
        from .interfaces import refresh_token_digest

        for sid in ids:
            sess = source.get(sid)
            if sess is None or sess.is_expired():
                failed += 1
                continue
            if target.get(sid) is not None:
                skipped += 1
                continue
            if sess.tokens.refresh_token:
                dig = refresh_token_digest(sess.tokens.refresh_token)
                if dig in seen_refresh_digests:
                    skipped += 1
                    continue
                seen_refresh_digests.add(dig)
            if not dry_run:
                target.create(sess)
                if verify and target.get(sid) is None:
                    raise StorageError(f"migrated session verification failed: {sid}")
            migrated += 1

    return StorageMigrationResult(
        dry_run=dry_run,
        credentials_status=cred_status,
        migrated_sessions=migrated,
        skipped_sessions=skipped,
        failed_sessions=failed,
        verified=verify and not dry_run,
    )


@dataclass(frozen=True, slots=True)
class RedisMigrationResult:
    migrated_sessions: int
    skipped_sessions: int
    failed_sessions: int
    lock_busy: bool = False
    lock_lost: bool = False
    already_done: bool = False
    undecryptable_sessions: int = 0


def migrate_credentials_file(
    source_path: str | Path,
    target_path: str | Path,
    *,
    encryption_key: SecretValue | bytes,
    namespace: str = "default",
    source_encryption_key: SecretValue | bytes | None = None,
    source_namespace: str = "default",
    overwrite: bool = False,
) -> CredentialsMigrationResult:
    """Copy legacy credentials into encrypted storage, preserving the source."""
    src = Path(source_path)
    dst = Path(target_path)
    if src.resolve() == dst.resolve():
        raise StorageError("Credentials migration requires a separate target file")
    src_store = FileCredentialsStore(
        src, encryption_key=source_encryption_key or encryption_key, namespace=source_namespace
    )
    dst_store = FileCredentialsStore(dst, encryption_key=encryption_key, namespace=namespace)
    with src_store._locked():
        state = src_store._read_unlocked(migration=source_encryption_key is None)
    if state is None:
        return CredentialsMigrationResult(status="empty", source_path=src, target_path=dst)

    with dst_store._locked():
        existing = dst_store._read_unlocked()
        if existing is not None and not overwrite:
            if existing.app_id != state.app_id or existing.client_id != state.client_id:
                raise StorageError("Credentials migration target belongs to another application")
            status = "already_migrated"
            verified = existing
        else:
            dst_store._write_unlocked(state)
            written = dst_store._read_unlocked()
            if written is None or written.to_storage_dict() != state.to_storage_dict():
                raise StorageError("migrated credentials verification failed")
            verified = written
            status = "migrated"

    return CredentialsMigrationResult(
        status=status,
        source_path=src,
        target_path=dst,
        app_id=verified.app_id,
        client_id=verified.client_id,
    )


def _as_str(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _mig_lock_key(target_prefix: str, namespace: str) -> str:
    return f"{target_prefix.rstrip(':')}:{namespace}:{_MIG_LOCK_SUFFIX}"


def _mig_done_key(target_prefix: str, namespace: str) -> str:
    return f"{target_prefix.rstrip(':')}:{namespace}:{_MIG_DONE_SUFFIX}"


def _persist_done_marker(client: SyncRedisClient, done_key: str) -> bool:
    if client.execute("EXISTS", done_key) != 1:
        return False
    ttl = int(client.execute("TTL", done_key) or -2)
    if ttl >= 0:
        client.execute("PERSIST", done_key)
    return True


def _try_acquire(client: SyncRedisClient, lock_key: str, owner: str, lock_ttl_sec: int) -> bool:
    locked = client.execute("SET", lock_key, owner, "EX", lock_ttl_sec, "NX")
    return locked is not None and locked is not False and locked != 0


def _renew_lock(client: SyncRedisClient, lock_key: str, owner: str, lock_ttl_sec: int) -> bool:
    return int(client.execute("EVAL", _LUA_LOCK_RENEW, 1, lock_key, owner, lock_ttl_sec) or 0) == 1


def _release_lock(client: SyncRedisClient, lock_key: str, owner: str) -> None:
    client.execute("EVAL", _LUA_LOCK_RELEASE, 1, lock_key, owner)


def _legacy_key_count(client: SyncRedisClient, pattern: str) -> int:
    count = 0
    cursor = "0"
    while True:
        reply = client.execute("SCAN", cursor, "MATCH", pattern, "COUNT", 100)
        if not isinstance(reply, list) or len(reply) != 2:
            break
        cursor = _as_str(reply[0])
        keys = reply[1]
        if isinstance(keys, list):
            count += len(keys)
        if cursor == "0":
            break
    return count


class _LockWatchdog:
    def __init__(
        self,
        client: SyncRedisClient,
        lock_key: str,
        owner: str,
        lock_ttl_sec: int,
    ) -> None:
        self._client = client
        self._lock_key = lock_key
        self._owner = owner
        self._lock_ttl_sec = lock_ttl_sec
        self._stop = threading.Event()
        self.lost = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        interval = max(1, int(self._lock_ttl_sec // 3) or 1)

        def _run() -> None:
            while not self._stop.wait(interval):
                if not _renew_lock(self._client, self._lock_key, self._owner, self._lock_ttl_sec):
                    self.lost.set()
                    return

        self._thread = threading.Thread(target=_run, name="lybkov-auth-mig-lock", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def _resolve_legacy_aead(
    client: SyncRedisClient,
    *,
    source_config: AuthConfig,
    src_base: str,
    src_aead: AESGCM,
    encryption_key: SecretValue | bytes | None,
) -> AESGCM | None:
    raw_session_key = client.execute("GET", f"{src_base}:session-key")
    if raw_session_key is None:
        return None
    try:
        key_doc = json.loads(
            raw_session_key.decode("utf-8")
            if isinstance(raw_session_key, bytes)
            else str(raw_session_key)
        )
        secret_bytes: bytes | None = None
        if encryption_key is not None:
            secret_bytes = (
                encryption_key.get_secret_value().encode("utf-8")
                if isinstance(encryption_key, SecretValue)
                else bytes(encryption_key)
            )
        elif source_config.client_secret is not None:
            secret_bytes = source_config.client_secret.get_secret_value().encode("utf-8")
        if secret_bytes is None:
            return None
        fp = hashlib.sha256(b"auth-sdk-wrap-id-v1:" + secret_bytes).hexdigest()
        blob = base64.b64decode(key_doc["wraps"][fp], validate=True)
        kek = hashlib.sha256(b"auth-sdk-session-wrap-v1:" + secret_bytes).digest()
        aad = (f"{src_base}:session-key:" + fp).encode("utf-8")
        dek = AESGCM(kek).decrypt(blob[:12], blob[12:], aad)
        return AESGCM(dek)
    except Exception:
        return None


def _decode_source_session(
    *,
    key: str,
    session_id: str,
    doc_str: str,
    src_aead: AESGCM,
    legacy_aead: AESGCM | None,
) -> LocalSession | None:
    session = _decrypt_session(src_aead, session_id, doc_str)
    if session is not None:
        return session
    try:
        data = json.loads(doc_str)
        if isinstance(data, dict) and "p" in data:
            active_aead = legacy_aead or src_aead
            blob = base64.b64decode(data["p"], validate=True)
            pt = active_aead.decrypt(blob[:12], blob[12:], key.encode("utf-8"))
            return LocalSession.from_dict(json.loads(pt.decode("utf-8")))
        if isinstance(data, dict) and "id" in data and "tokens" in data:
            return LocalSession.from_dict(data)
    except Exception:
        return None
    return None


def migrate_redis_sessions(
    redis_url: str,
    *,
    source_config: AuthConfig,
    target_config: AuthConfig | None = None,
    source_prefix: str = "auth_sdk:v1",
    target_prefix: str = "lybkov_auth:v1",
    source_namespace: str | None = None,
    target_namespace: str | None = None,
    encryption_key: SecretValue | bytes | None = None,
    lock_ttl_sec: int = _LOCK_TTL_SEC,
    decode_session: Callable[[str, str, str], LocalSession | None] | None = None,
) -> RedisMigrationResult:
    """Idempotently move active AEAD-encrypted sessions under an owner-renewed Redis lock.

    Writes are lock-owned via atomic Lua. Source keys are deleted after a successful move so
    deleted/revoked target sessions are not re-imported. Optional ``decode_session(key, id, doc)``
    converts app-specific legacy envelopes after built-in decoders fail.
    """
    dst_cfg = target_config or source_config
    src_ns = derive_namespace(source_config, source_namespace)
    dst_ns = derive_namespace(dst_cfg, target_namespace)
    src_aead = derive_aead(source_config, encryption_key)
    dst_aead = derive_aead(dst_cfg, encryption_key)
    keyspace = _RedisKeyspace(target_prefix.rstrip(":"), dst_ns)
    client = SyncRedisClient(redis_url)
    lock_key = _mig_lock_key(target_prefix, dst_ns)
    done_key = _mig_done_key(target_prefix, dst_ns)
    owner = f"{uuid.uuid4().hex}:{datetime.now(UTC).timestamp()}"
    src_base = f"{source_prefix.rstrip(':')}:{src_ns}"
    pattern = f"{src_base}:sess:*"
    prefix_len = len(f"{src_base}:sess:")
    watchdog: _LockWatchdog | None = None
    acquired = False

    migrated = 0
    skipped = 0
    failed = 0
    undecryptable = 0
    lock_lost = False

    try:
        if _persist_done_marker(client, done_key):
            return RedisMigrationResult(0, 0, 0, already_done=True)

        if not _try_acquire(client, lock_key, owner, lock_ttl_sec):
            return RedisMigrationResult(0, 0, 0, lock_busy=True)
        acquired = True

        if _persist_done_marker(client, done_key):
            return RedisMigrationResult(0, 0, 0, already_done=True)

        watchdog = _LockWatchdog(client, lock_key, owner, lock_ttl_sec)
        watchdog.start()

        legacy_aead = _resolve_legacy_aead(
            client,
            source_config=source_config,
            src_base=src_base,
            src_aead=src_aead,
            encryption_key=encryption_key,
        )

        cursor = "0"
        while True:
            if watchdog.lost.is_set():
                lock_lost = True
                break
            reply = client.execute("SCAN", cursor, "MATCH", pattern, "COUNT", 100)
            if not isinstance(reply, list) or len(reply) != 2:
                break
            next_cursor_raw, keys = reply
            cursor = (
                next_cursor_raw.decode("utf-8")
                if isinstance(next_cursor_raw, bytes)
                else str(next_cursor_raw)
            )
            if isinstance(keys, list):
                for raw_key in keys:
                    if watchdog.lost.is_set():
                        lock_lost = True
                        break
                    key = raw_key.decode("utf-8") if isinstance(raw_key, bytes) else str(raw_key)
                    session_id = key[prefix_len:]
                    raw_doc = client.execute("GET", key)
                    if raw_doc is None:
                        skipped += 1
                        continue
                    doc_str = (
                        raw_doc.decode("utf-8") if isinstance(raw_doc, bytes) else str(raw_doc)
                    )
                    session = _decode_source_session(
                        key=key,
                        session_id=session_id,
                        doc_str=doc_str,
                        src_aead=src_aead,
                        legacy_aead=legacy_aead,
                    )
                    if session is None and decode_session is not None:
                        try:
                            session = decode_session(key, session_id, doc_str)
                        except Exception:
                            session = None
                    if session is None:
                        undecryptable += 1
                        continue

                    if session.is_expired() or _ttl_ms(session.expires_at) <= 0:
                        del_res = client.execute(
                            "EVAL",
                            _LUA_DEL_SOURCE_OWNED,
                            2,
                            key,
                            lock_key,
                            owner,
                        )
                        if int(del_res or 0) == -1:
                            lock_lost = True
                            break
                        skipped += 1
                        continue

                    ttl = _ttl_ms(session.expires_at)

                    doc = _encrypt_session(dst_aead, session)
                    sub_key = (
                        keyspace.sub(session.user.subject)
                        if session.user.subject
                        else f"{keyspace.base}:noop:sub"
                    )
                    sid_key = (
                        keyspace.sid(session.user.session_id)
                        if session.user.session_id
                        else f"{keyspace.base}:noop:sid"
                    )
                    move = client.execute(
                        "EVAL",
                        _LUA_ATOMIC_MOVE,
                        5,
                        key,
                        keyspace.sess(session_id),
                        sub_key,
                        sid_key,
                        lock_key,
                        doc,
                        ttl,
                        session.id if session.user.subject else "",
                        session.id if session.user.session_id else "",
                        owner,
                    )
                    code = int(move or 0)
                    if code == -1:
                        lock_lost = True
                        break
                    if code == 1:
                        migrated += 1
                    else:
                        skipped += 1
            if lock_lost or cursor == "0":
                break

        if not lock_lost and not watchdog.lost.is_set():
            remaining = _legacy_key_count(client, pattern)
            if remaining == 0 and undecryptable == 0:
                set_ok = client.execute("EVAL", _LUA_SET_DONE, 2, done_key, lock_key, owner)
                if int(set_ok or 0) == -1:
                    lock_lost = True
                elif int(set_ok or 0) == 1:
                    client.execute("PERSIST", done_key)
                    return RedisMigrationResult(
                        migrated,
                        skipped,
                        failed,
                        lock_lost=False,
                        already_done=True,
                        undecryptable_sessions=undecryptable,
                    )
        elif watchdog.lost.is_set():
            lock_lost = True
    finally:
        if watchdog is not None:
            watchdog.stop()
        if acquired:
            _release_lock(client, lock_key, owner)
        client.close()

    return RedisMigrationResult(
        migrated_sessions=migrated,
        skipped_sessions=skipped,
        failed_sessions=failed,
        lock_lost=lock_lost,
        undecryptable_sessions=undecryptable,
    )


@dataclass(frozen=True, slots=True)
class EncryptionMigrationResult:
    credentials_migrated: int = 0
    sessions_migrated: int = 0
    pending_migrated: int = 0
    already_encrypted: int = 0
    skipped_expired: int = 0
    errors: int = 0
    verified: bool = False


def _reencrypt_value(
    cipher: Any,
    raw_value: str,
    *,
    aad: str,
    allow_plaintext: bool,
    legacy_keys: Sequence[SecretValue | bytes],
) -> tuple[str | None, bool]:
    """Return (new_ciphertext_or_None_if_already_current, migrated_flag)."""
    if not cipher.needs_reencryption(raw_value):
        return None, False
    plaintext, _fmt = cipher.decrypt_for_migration(
        raw_value,
        aad=aad,
        allow_plaintext=allow_plaintext,
        legacy_keys=legacy_keys,
    )
    return cipher.encrypt_text(plaintext, aad=aad), True


def migrate_storage_encryption(
    storage: Any,
    *,
    legacy_keys: Sequence[SecretValue | bytes] = (),
    allow_plaintext: bool = True,
) -> EncryptionMigrationResult:
    """Idempotently migrate plaintext, v1, or rotated-key records to the primary v2 key."""
    cipher = getattr(storage, "_cipher", None)
    if cipher is None or not cipher.enabled:
        raise ConfigurationError("Target storage must have an active encryption key")

    cred_mig = sess_mig = pend_mig = already = expired = errors = 0
    now = utcnow()
    ns = getattr(storage, "namespace", "default")

    # 1. FileCredentialsStore / FileSessionStore
    if hasattr(storage, "path") and hasattr(storage, "_aad") and not hasattr(storage, "_tx"):
        with storage._locked():
            if not storage.path.exists():
                return EncryptionMigrationResult(verified=True)
            text = storage.path.read_text(encoding="utf-8")
            new_text, changed = _reencrypt_value(
                cipher,
                text,
                aad=storage._aad,
                allow_plaintext=allow_plaintext,
                legacy_keys=legacy_keys,
            )
            if changed and new_text is not None:
                storage._write_raw_unlocked(new_text) if hasattr(
                    storage, "_write_raw_unlocked"
                ) else storage.path.write_text(new_text, encoding="utf-8")
                return EncryptionMigrationResult(
                    credentials_migrated=1 if "file-credentials" in storage._aad else 0,
                    sessions_migrated=1 if "file-sessions" in storage._aad else 0,
                    verified=True,
                )
            return EncryptionMigrationResult(already_encrypted=1, verified=True)

    # 2. SQLiteStorage
    if hasattr(storage, "_tx") and hasattr(storage, "path"):
        now_ts = now.timestamp()
        with storage._tx(immediate=True) as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_credentials WHERE namespace = ?", (ns,)
            ).fetchone()
            if row is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row["payload"]),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_credentials SET payload = ? WHERE namespace = ?",
                        (new_val, ns),
                    )
                    cred_mig += 1
                else:
                    already += 1

            for row in conn.execute(
                "SELECT session_id, payload, expires_at FROM lybkov_auth_sessions "
                "WHERE namespace = ?",
                (ns,),
            ).fetchall():
                sid = str(row["session_id"])
                if float(row["expires_at"]) <= now_ts:
                    conn.execute(
                        "DELETE FROM lybkov_auth_sessions WHERE namespace = ? AND session_id = ?",
                        (ns, sid),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row["payload"]),
                    aad=f"sess:{ns}:{sid}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_sessions SET payload = ? "
                        "WHERE namespace = ? AND session_id = ?",
                        (new_val, ns, sid),
                    )
                    sess_mig += 1
                else:
                    already += 1

            for row in conn.execute(
                "SELECT state, payload, expires_at FROM lybkov_auth_pending WHERE namespace = ?",
                (ns,),
            ).fetchall():
                st = str(row["state"])
                if float(row["expires_at"]) <= now_ts:
                    conn.execute(
                        "DELETE FROM lybkov_auth_pending WHERE namespace = ? AND state = ?",
                        (ns, st),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row["payload"]),
                    aad=f"pending:{ns}:{st}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_pending SET payload = ? "
                        "WHERE namespace = ? AND state = ?",
                        (new_val, ns, st),
                    )
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        with storage._tx(immediate=False) as conn:
            for tbl, col in (
                ("lybkov_auth_credentials", "payload"),
                ("lybkov_auth_sessions", "payload"),
                ("lybkov_auth_pending", "payload"),
            ):
                for r in conn.execute(
                    f"SELECT {col} FROM {tbl} WHERE namespace = ?", (ns,)  # noqa: S608
                ).fetchall():
                    if cipher.needs_reencryption(str(r[0])):
                        verified = False
                        break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    # 3. PostgreSQLStorage
    if hasattr(storage, "_tx") and hasattr(storage, "_pool"):
        with storage._tx() as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_credentials WHERE namespace = %s FOR UPDATE",
                (ns,),
            ).fetchone()
            if row is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row[0]),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_credentials SET payload = %s WHERE namespace = %s",
                        (new_val, ns),
                    )
                    cred_mig += 1
                else:
                    already += 1

            for sid, payload, exp in conn.execute(
                "SELECT session_id, payload, expires_at FROM lybkov_auth_sessions "
                "WHERE namespace = %s FOR UPDATE",
                (ns,),
            ).fetchall():
                if exp <= now:
                    conn.execute(
                        "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                        (ns, sid),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"sess:{ns}:{sid}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_sessions SET payload = %s "
                        "WHERE namespace = %s AND session_id = %s",
                        (new_val, ns, sid),
                    )
                    sess_mig += 1
                else:
                    already += 1

            for st, payload, exp in conn.execute(
                "SELECT state, payload, expires_at FROM lybkov_auth_pending "
                "WHERE namespace = %s FOR UPDATE",
                (ns,),
            ).fetchall():
                if exp <= now:
                    conn.execute(
                        "DELETE FROM lybkov_auth_pending WHERE namespace = %s AND state = %s",
                        (ns, st),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"pending:{ns}:{st}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    conn.execute(
                        "UPDATE lybkov_auth_pending SET payload = %s "
                        "WHERE namespace = %s AND state = %s",
                        (new_val, ns, st),
                    )
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        with storage._tx() as conn:
            for tbl in ("lybkov_auth_credentials", "lybkov_auth_sessions", "lybkov_auth_pending"):
                for (val,) in conn.execute(
                    f"SELECT payload FROM {tbl} WHERE namespace = %s", (ns,)  # noqa: S608
                ).fetchall():
                    if cipher.needs_reencryption(str(val)):
                        verified = False
                        break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    # 4. SQLAlchemyStorage
    if hasattr(storage, "_session") and hasattr(storage, "_tables"):
        sa = storage._sa
        t_cred = storage._tables["credentials"]
        t_sess = storage._tables["sessions"]
        t_pend = storage._tables["pending_auth"]
        with storage._session() as db:
            row = db.execute(sa.select(t_cred.c.payload).where(t_cred.c.namespace == ns)).first()
            if row is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row[0]),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    db.execute(
                        t_cred.update().where(t_cred.c.namespace == ns).values(payload=new_val)
                    )
                    cred_mig += 1
                else:
                    already += 1

            for sid, payload, exp in db.execute(
                sa.select(t_sess.c.session_id, t_sess.c.payload, t_sess.c.expires_at).where(
                    t_sess.c.namespace == ns
                )
            ).all():
                exp_dt = exp.replace(tzinfo=UTC) if exp.tzinfo is None else exp
                if exp_dt <= now:
                    db.execute(
                        t_sess.delete().where(
                            t_sess.c.namespace == ns, t_sess.c.session_id == sid
                        )
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"sess:{ns}:{sid}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    db.execute(
                        t_sess.update()
                        .where(t_sess.c.namespace == ns, t_sess.c.session_id == sid)
                        .values(payload=new_val)
                    )
                    sess_mig += 1
                else:
                    already += 1

            for st, payload, exp in db.execute(
                sa.select(t_pend.c.state, t_pend.c.payload, t_pend.c.expires_at).where(
                    t_pend.c.namespace == ns
                )
            ).all():
                exp_dt = exp.replace(tzinfo=UTC) if exp.tzinfo is None else exp
                if exp_dt <= now:
                    db.execute(
                        t_pend.delete().where(t_pend.c.namespace == ns, t_pend.c.state == st)
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"pending:{ns}:{st}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    db.execute(
                        t_pend.update()
                        .where(t_pend.c.namespace == ns, t_pend.c.state == st)
                        .values(payload=new_val)
                    )
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        with storage._session() as db:
            for tbl in (t_cred, t_sess, t_pend):
                for (val,) in db.execute(
                    sa.select(tbl.c.payload).where(tbl.c.namespace == ns)
                ).all():
                    if cipher.needs_reencryption(str(val)):
                        verified = False
                        break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    # 5. DjangoORMStorage
    if hasattr(storage, "_models") and hasattr(storage, "_atomic"):
        m = storage._models()
        with storage._atomic():
            cred = (
                m.AuthCredentialRecord.objects.using(storage.using)
                .filter(namespace=ns)
                .first()
            )
            if cred is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(cred.payload),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    cred.payload = new_val
                    cred.save(using=storage.using, update_fields=["payload"])
                    cred_mig += 1
                else:
                    already += 1

            for rec in list(
                m.AuthSessionRecord.objects.using(storage.using).filter(namespace=ns)
            ):
                if rec.expires_at <= now:
                    rec.delete(using=storage.using)
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(rec.payload),
                    aad=f"sess:{ns}:{rec.session_id}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    rec.payload = new_val
                    rec.save(using=storage.using, update_fields=["payload"])
                    sess_mig += 1
                else:
                    already += 1

            for rec in list(
                m.AuthPendingAuthRecord.objects.using(storage.using).filter(namespace=ns)
            ):
                if rec.expires_at <= now:
                    rec.delete(using=storage.using)
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(rec.payload),
                    aad=f"pending:{ns}:{rec.state}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    rec.payload = new_val
                    rec.save(using=storage.using, update_fields=["payload"])
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        for model in (m.AuthCredentialRecord, m.AuthSessionRecord, m.AuthPendingAuthRecord):
            for rec in model.objects.using(storage.using).filter(namespace=ns):
                if cipher.needs_reencryption(str(rec.payload)):
                    verified = False
                    break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    raise StorageError(
        f"Unsupported storage type for encryption migration: {type(storage).__name__}"
    )


async def async_migrate_storage_encryption(
    storage: Any,
    *,
    legacy_keys: Sequence[SecretValue | bytes] = (),
    allow_plaintext: bool = True,
) -> EncryptionMigrationResult:
    """Async equivalent of migrate_storage_encryption for AsyncPostgreSQL/AsyncSQLAlchemy."""
    cipher = getattr(storage, "_cipher", None)
    if cipher is None or not cipher.enabled:
        raise ConfigurationError("Target storage must have an active encryption key")

    cred_mig = sess_mig = pend_mig = already = expired = errors = 0
    now = utcnow()
    ns = getattr(storage, "namespace", "default")

    if hasattr(storage, "_tx") and hasattr(storage, "_pool"):
        async with storage._tx() as conn:
            cur = await conn.execute(
                "SELECT payload FROM lybkov_auth_credentials WHERE namespace = %s FOR UPDATE",
                (ns,),
            )
            row = await cur.fetchone()
            if row is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row[0]),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await conn.execute(
                        "UPDATE lybkov_auth_credentials SET payload = %s WHERE namespace = %s",
                        (new_val, ns),
                    )
                    cred_mig += 1
                else:
                    already += 1

            cur = await conn.execute(
                "SELECT session_id, payload, expires_at FROM lybkov_auth_sessions "
                "WHERE namespace = %s FOR UPDATE",
                (ns,),
            )
            for sid, payload, exp in await cur.fetchall():
                if exp <= now:
                    await conn.execute(
                        "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                        (ns, sid),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"sess:{ns}:{sid}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await conn.execute(
                        "UPDATE lybkov_auth_sessions SET payload = %s "
                        "WHERE namespace = %s AND session_id = %s",
                        (new_val, ns, sid),
                    )
                    sess_mig += 1
                else:
                    already += 1

            cur = await conn.execute(
                "SELECT state, payload, expires_at FROM lybkov_auth_pending "
                "WHERE namespace = %s FOR UPDATE",
                (ns,),
            )
            for st, payload, exp in await cur.fetchall():
                if exp <= now:
                    await conn.execute(
                        "DELETE FROM lybkov_auth_pending WHERE namespace = %s AND state = %s",
                        (ns, st),
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"pending:{ns}:{st}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await conn.execute(
                        "UPDATE lybkov_auth_pending SET payload = %s "
                        "WHERE namespace = %s AND state = %s",
                        (new_val, ns, st),
                    )
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        async with storage._tx() as conn:
            for tbl in ("lybkov_auth_credentials", "lybkov_auth_sessions", "lybkov_auth_pending"):
                cur = await conn.execute(
                    f"SELECT payload FROM {tbl} WHERE namespace = %s", (ns,)  # noqa: S608
                )
                for (val,) in await cur.fetchall():
                    if cipher.needs_reencryption(str(val)):
                        verified = False
                        break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    if hasattr(storage, "_session") and hasattr(storage, "_tables"):
        sa = storage._sa
        t_cred = storage._tables["credentials"]
        t_sess = storage._tables["sessions"]
        t_pend = storage._tables["pending_auth"]
        async with storage._session() as db:
            row = (
                await db.execute(sa.select(t_cred.c.payload).where(t_cred.c.namespace == ns))
            ).first()
            if row is not None:
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(row[0]),
                    aad=f"cred:{ns}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await db.execute(
                        t_cred.update().where(t_cred.c.namespace == ns).values(payload=new_val)
                    )
                    cred_mig += 1
                else:
                    already += 1

            for sid, payload, exp in (
                await db.execute(
                    sa.select(t_sess.c.session_id, t_sess.c.payload, t_sess.c.expires_at).where(
                        t_sess.c.namespace == ns
                    )
                )
            ).all():
                exp_dt = exp.replace(tzinfo=UTC) if exp.tzinfo is None else exp
                if exp_dt <= now:
                    await db.execute(
                        t_sess.delete().where(
                            t_sess.c.namespace == ns, t_sess.c.session_id == sid
                        )
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"sess:{ns}:{sid}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await db.execute(
                        t_sess.update()
                        .where(t_sess.c.namespace == ns, t_sess.c.session_id == sid)
                        .values(payload=new_val)
                    )
                    sess_mig += 1
                else:
                    already += 1

            for st, payload, exp in (
                await db.execute(
                    sa.select(t_pend.c.state, t_pend.c.payload, t_pend.c.expires_at).where(
                        t_pend.c.namespace == ns
                    )
                )
            ).all():
                exp_dt = exp.replace(tzinfo=UTC) if exp.tzinfo is None else exp
                if exp_dt <= now:
                    await db.execute(
                        t_pend.delete().where(t_pend.c.namespace == ns, t_pend.c.state == st)
                    )
                    expired += 1
                    continue
                new_val, changed = _reencrypt_value(
                    cipher,
                    str(payload),
                    aad=f"pending:{ns}:{st}",
                    allow_plaintext=allow_plaintext,
                    legacy_keys=legacy_keys,
                )
                if changed and new_val is not None:
                    await db.execute(
                        t_pend.update()
                        .where(t_pend.c.namespace == ns, t_pend.c.state == st)
                        .values(payload=new_val)
                    )
                    pend_mig += 1
                else:
                    already += 1

        verified = True
        async with storage._session() as db:
            for tbl in (t_cred, t_sess, t_pend):
                for (val,) in (
                    await db.execute(sa.select(tbl.c.payload).where(tbl.c.namespace == ns))
                ).all():
                    if cipher.needs_reencryption(str(val)):
                        verified = False
                        break
        return EncryptionMigrationResult(
            cred_mig, sess_mig, pend_mig, already, expired, errors, verified
        )

    raise StorageError(
        f"Unsupported async storage type for encryption migration: {type(storage).__name__}"
    )
