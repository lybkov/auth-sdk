"""Safe, atomic, idempotent migration utilities from legacy auth-sdk."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..config import AuthConfig, SecretValue
from ..exceptions import StorageError
from ._redis_client import SyncRedisClient
from .file import FileCredentialsStore
from .redis import (
    RedisSessionStore,
    _decrypt_session,
    derive_aead,
    derive_namespace,
)


@dataclass(frozen=True, slots=True)
class CredentialsMigrationResult:
    status: str  # "migrated" | "already_migrated" | "empty"
    source_path: Path
    target_path: Path
    app_id: str | None = None
    client_id: str | None = None


@dataclass(frozen=True, slots=True)
class RedisMigrationResult:
    migrated_sessions: int
    skipped_sessions: int
    failed_sessions: int


def migrate_credentials_file(
    source_path: str | Path,
    target_path: str | Path,
    *,
    overwrite: bool = False,
) -> CredentialsMigrationResult:
    """Atomically and idempotently migrate auth-sdk FileRegistrationStore to FileCredentialsStore.

    Never deletes ``source_path``. Verifies the written ``target_path`` before returning.
    """
    src = Path(source_path)
    dst = Path(target_path)
    src_store = FileCredentialsStore(src)
    state = src_store.load()
    if state is None:
        return CredentialsMigrationResult(
            status="empty",
            source_path=src,
            target_path=dst,
        )

    dst_store = FileCredentialsStore(dst)
    existing = dst_store.load()
    if (
        existing is not None
        and not overwrite
        and existing.app_id == state.app_id
        and existing.client_id == state.client_id
    ):
        return CredentialsMigrationResult(
            status="already_migrated",
            source_path=src,
            target_path=dst,
            app_id=existing.app_id,
            client_id=existing.client_id,
        )

    dst_store.save(state)
    verified = dst_store.load()
    if verified is None or verified.app_id != state.app_id or verified.client_id != state.client_id:
        raise StorageError("migrated credentials verification failed")

    return CredentialsMigrationResult(
        status="migrated",
        source_path=src,
        target_path=dst,
        app_id=verified.app_id,
        client_id=verified.client_id,
    )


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
) -> RedisMigrationResult:
    """Idempotently copy active AEAD-encrypted sessions from auth-sdk Redis keyspace.

    Never deletes source keys. Preserves session IDs, CSRF tokens, and OAuth tokens.
    """
    dst_cfg = target_config or source_config
    src_ns = derive_namespace(source_config, source_namespace)
    src_aead = derive_aead(source_config, encryption_key)
    client = SyncRedisClient(redis_url)
    target_store = RedisSessionStore(
        redis_url,
        config=dst_cfg,
        encryption_key=encryption_key,
        namespace=target_namespace,
        key_prefix=target_prefix,
    )

    migrated = 0
    skipped = 0
    failed = 0
    pattern = f"{source_prefix}:{src_ns}:sess:*"
    prefix_len = len(f"{source_prefix}:{src_ns}:sess:")

    try:
        cursor = "0"
        while True:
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
                    key = raw_key.decode("utf-8") if isinstance(raw_key, bytes) else str(raw_key)
                    session_id = key[prefix_len:]
                    if target_store.get(session_id) is not None:
                        skipped += 1
                        continue
                    raw_doc = client.execute("GET", key)
                    if raw_doc is None:
                        skipped += 1
                        continue
                    doc_str = (
                        raw_doc.decode("utf-8") if isinstance(raw_doc, bytes) else str(raw_doc)
                    )
                    session = _decrypt_session(src_aead, session_id, doc_str)
                    if session is None:
                        # Fallback if plaintext JSON was stored in a custom adapter
                        try:
                            data = json.loads(doc_str)
                            if isinstance(data, dict) and "id" in data and "tokens" in data:
                                from ..models.session import LocalSession

                                session = LocalSession.from_dict(data)
                        except Exception:
                            session = None
                    if session is None or session.is_expired():
                        failed += 1
                        continue
                    target_store.create(session)
                    if target_store.get(session_id) is None:
                        raise StorageError("migrated Redis session verification failed")
                    migrated += 1
            if cursor == "0":
                break
    finally:
        client.close()
        target_store.close()

    return RedisMigrationResult(
        migrated_sessions=migrated,
        skipped_sessions=skipped,
        failed_sessions=failed,
    )
