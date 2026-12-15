"""Safe, atomic, idempotent migration utilities from legacy auth-sdk."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import AuthConfig, SecretValue
from ..exceptions import StorageError
from ..models.session import LocalSession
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

    legacy_aead: AESGCM | None = None
    src_base = f"{source_prefix.rstrip(':')}:{src_ns}"
    raw_session_key = client.execute("GET", f"{src_base}:session-key")
    if raw_session_key is not None:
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
            if secret_bytes is not None:
                fp = hashlib.sha256(b"auth-sdk-wrap-id-v1:" + secret_bytes).hexdigest()
                blob = base64.b64decode(key_doc["wraps"][fp], validate=True)
                kek = hashlib.sha256(b"auth-sdk-session-wrap-v1:" + secret_bytes).digest()
                aad = (f"{src_base}:session-key:" + fp).encode("utf-8")
                dek = AESGCM(kek).decrypt(blob[:12], blob[12:], aad)
                legacy_aead = AESGCM(dek)
        except Exception:
            legacy_aead = None

    migrated = 0
    skipped = 0
    failed = 0
    pattern = f"{src_base}:sess:*"
    prefix_len = len(f"{src_base}:sess:")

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
                        try:
                            data = json.loads(doc_str)
                            if isinstance(data, dict) and "p" in data:
                                active_aead = legacy_aead or src_aead
                                blob = base64.b64decode(data["p"], validate=True)
                                pt = active_aead.decrypt(
                                    blob[:12], blob[12:], key.encode("utf-8")
                                )
                                session = LocalSession.from_dict(json.loads(pt.decode("utf-8")))
                            elif isinstance(data, dict) and "id" in data and "tokens" in data:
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
