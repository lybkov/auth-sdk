"""Django ORM storage adapter with configurable database alias."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import datetime, timedelta
from typing import Any

from .._optional import require_optional
from ..config import SecretValue
from ..exceptions import StateConflictError, StateError
from ..models.common import utcnow
from ..models.registration import RegistrationState
from ..models.session import AuthorizationRequest, LocalSession
from .crypto import StorageCipher, StorageKeyRing
from .interfaces import (
    RotationClaim,
    RotationRecord,
    refresh_token_digest,
    resolve_rotation_operation,
)


class DjangoORMStorage:
    """Django ORM adapter implementing sync Core storage protocols with configurable db alias."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        *,
        using: str = "default",
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        require_optional("django", "django")
        self.using = using
        self.namespace = namespace
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )

    def _models(self) -> Any:
        from ..adapters.django import models as dj_models

        return dj_models

    def _atomic(self) -> Any:
        from django.db import transaction

        return transaction.atomic(using=self.using)

    def purge_expired(self) -> int:
        m = self._models()
        now = utcnow()
        total = 0
        with self._atomic():
            for model in (
                m.AuthSessionRecord,
                m.AuthPendingAuthRecord,
                m.AuthBackChannelRecord,
                m.AuthDeletionRecord,
                m.AuthLockRecord,
            ):
                deleted, _ = (
                    model.objects.using(self.using)
                    .filter(namespace=self.namespace, expires_at__lte=now)
                    .delete()
                )
                total += int(deleted)
        return total

    # --- CredentialsStore ---
    def load(self) -> RegistrationState | None:
        m = self._models()
        row = (
            m.AuthCredentialRecord.objects.using(self.using)
            .filter(namespace=self.namespace)
            .first()
        )
        if row is None:
            return None
        raw = self._cipher.decrypt_text(str(row.payload), aad=f"cred:{self.namespace}")
        return RegistrationState.from_storage_dict(json.loads(raw))

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        m = self._models()
        with self._atomic():
            row = (
                m.AuthCredentialRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace)
                .first()
            )
            prev_ver = int(row.version) if row is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(state.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            m.AuthCredentialRecord.objects.using(self.using).update_or_create(
                namespace=self.namespace,
                defaults={"version": state.version, "payload": encoded},
            )

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        m = self._models()
        with self._atomic():
            row = (
                m.AuthCredentialRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace)
                .first()
            )
            current: RegistrationState | None = None
            prev_ver = 0
            if row is not None:
                prev_ver = int(row.version)
                raw = self._cipher.decrypt_text(str(row.payload), aad=f"cred:{self.namespace}")
                current = RegistrationState.from_storage_dict(json.loads(raw))
            updated = updater(current)
            updated.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(updated.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            m.AuthCredentialRecord.objects.using(self.using).update_or_create(
                namespace=self.namespace,
                defaults={"version": updated.version, "payload": encoded},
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
        m = self._models()
        return list(
            m.AuthSessionRecord.objects.using(self.using)
            .filter(namespace=self.namespace, expires_at__gt=utcnow())
            .values_list("session_id", flat=True)
        )

    def create(self, session: LocalSession) -> None:
        m = self._models()
        if session.expires_at <= utcnow():
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        from django.db import IntegrityError

        with self._atomic():
            try:
                m.AuthSessionRecord.objects.using(self.using).create(
                    namespace=self.namespace,
                    session_id=session.id,
                    subject=session.user.subject,
                    sid=session.user.session_id or "",
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            except IntegrityError:
                raise StateError("session id collision") from None

    def get(self, session_id: str) -> LocalSession | None:
        m = self._models()
        row = (
            m.AuthSessionRecord.objects.using(self.using)
            .filter(namespace=self.namespace, session_id=session_id, expires_at__gt=utcnow())
            .first()
        )
        if row is None:
            return None
        sess = self._decode_session(session_id, str(row.payload))
        return None if sess.is_expired() else sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        m = self._models()
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._atomic():
            count = (
                m.AuthSessionRecord.objects.using(self.using)
                .filter(namespace=self.namespace, session_id=session.id, version=expected_version)
                .update(
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            )
            return int(count) == 1

    def delete(self, session_id: str) -> None:
        m = self._models()
        with self._atomic():
            m.AuthSessionRecord.objects.using(self.using).filter(
                namespace=self.namespace, session_id=session_id
            ).delete()

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        m = self._models()
        qs = m.AuthSessionRecord.objects.using(self.using).filter(namespace=self.namespace)
        if subject:
            qs = qs.filter(subject=subject)
        if sid:
            qs = qs.filter(sid=sid)
        with self._atomic():
            deleted, _ = qs.delete()
            return int(deleted)

    def begin_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        lease_ttl_seconds: float,
        operation_id: str | None = None,
        source_generation: int = 1,
        protocol_version: str = "1.0",
        binding_key_id: str | None = None,
    ) -> RotationClaim:
        m = self._models()
        now = utcnow()
        lease_exp = now + timedelta(seconds=max(0.1, lease_ttl_seconds))
        rot_key = f"rot:{session_id}"
        with self._atomic():
            srow = (
                m.AuthSessionRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, session_id=session_id, expires_at__gt=now)
                .first()
            )
            if srow is None:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(srow.payload))
            if sess.is_expired():
                return RotationClaim(status="missing")
            cur_digest = (
                refresh_token_digest(sess.tokens.refresh_token)
                if sess.tokens.refresh_token
                else None
            )
            if cur_digest != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)

            rrow = (
                m.AuthLockRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, lock_key=rot_key)
                .first()
            )
            existing_rec: RotationRecord | None = None
            if rrow is not None:
                with suppress(ValueError, TypeError):
                    meta = json.loads(str(rrow.owner))
                    meta_lease_raw = meta.get("lease_expires_at")
                    meta_lease = (
                        datetime.fromisoformat(str(meta_lease_raw))
                        if meta_lease_raw is not None
                        else rrow.expires_at
                    )
                    existing_rec = RotationRecord(
                        owner=str(meta.get("owner", "")),
                        old_refresh_digest=str(meta.get("digest", "")),
                        started_at=now,
                        lease_expires_at=meta_lease,
                        completed=bool(meta.get("completed", False)),
                        operation_id=meta.get("operation_id"),
                        source_generation=int(meta.get("source_generation", 1)),
                        protocol_version=str(meta.get("protocol_version", "1.0")),
                        binding_key_id=meta.get("binding_key_id"),
                        operation_status=str(meta.get("operation_status", "pending")),
                        attempts=int(meta.get("attempts", 0)),
                    )
                    if (
                        existing_rec.completed
                        and existing_rec.old_refresh_digest == old_refresh_digest
                    ):
                        return RotationClaim(status="completed", session=sess, record=existing_rec)
                    if not existing_rec.completed and meta_lease > now:
                        return RotationClaim(
                            status="in_progress", session=sess, record=existing_rec
                        )

            rec = resolve_rotation_operation(
                existing_rec,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                started_at=now,
                lease_expires_at=lease_exp,
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )
            payload = json.dumps(
                {
                    "owner": rec.owner,
                    "digest": rec.old_refresh_digest,
                    "completed": False,
                    "lease_expires_at": lease_exp.isoformat(),
                    "operation_id": rec.operation_id,
                    "source_generation": rec.source_generation,
                    "protocol_version": rec.protocol_version,
                    "binding_key_id": rec.binding_key_id,
                    "operation_status": rec.operation_status,
                    "attempts": rec.attempts,
                }
            )
            # Keep rotation record across purge_expired() until session expiry.
            record_retention = max(lease_exp, srow.expires_at)
            if rrow is None:
                m.AuthLockRecord.objects.using(self.using).create(
                    namespace=self.namespace,
                    lock_key=rot_key,
                    owner=payload,
                    expires_at=record_retention,
                )
            else:
                rrow.owner = payload
                rrow.expires_at = record_retention
                rrow.save(using=self.using)
            return RotationClaim(status="acquired", session=sess, record=rec)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        m = self._models()
        now = utcnow()
        rot_key = f"rot:{session_id}"
        digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        with self._atomic():
            srow = (
                m.AuthSessionRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, session_id=session_id)
                .first()
            )
            if (
                srow is None
                or int(srow.version) >= updated.version
                or srow.refresh_digest != old_refresh_digest
            ):
                return False

            rrow = (
                m.AuthLockRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, lock_key=rot_key)
                .first()
            )
            if rrow is None:
                return False
            try:
                meta = json.loads(str(rrow.owner))
                meta_lease_raw = meta.get("lease_expires_at")
                meta_lease = (
                    datetime.fromisoformat(str(meta_lease_raw))
                    if meta_lease_raw is not None
                    else rrow.expires_at
                )
                if (
                    bool(meta.get("completed", False))
                    or meta.get("owner") != owner
                    or meta.get("digest") != old_refresh_digest
                    or meta_lease <= now
                ):
                    return False
            except Exception:
                return False

            srow.version = updated.version
            srow.refresh_digest = digest
            srow.expires_at = updated.expires_at
            srow.payload = self._encode_session(updated)
            srow.save(using=self.using)

            rrow.owner = json.dumps(
                {
                    "owner": owner,
                    "digest": old_refresh_digest,
                    "completed": True,
                    "operation_id": meta.get("operation_id"),
                }
            )
            rrow.expires_at = now + timedelta(seconds=30)
            rrow.save(using=self.using)
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        m = self._models()
        rot_key = f"rot:{session_id}"
        with self._atomic():
            rrow = (
                m.AuthLockRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, lock_key=rot_key)
                .first()
            )
            if rrow is not None:
                with suppress(ValueError, TypeError):
                    meta = json.loads(str(rrow.owner))
                    if meta.get("owner") == owner and not meta.get("completed"):
                        rrow.delete()

    # --- PendingAuthorizationStore ---
    def put(self, request: AuthorizationRequest) -> None:
        m = self._models()
        from django.db import IntegrityError

        with self._atomic():
            try:
                m.AuthPendingAuthRecord.objects.using(self.using).create(
                    namespace=self.namespace,
                    state=request.state,
                    expires_at=request.expires_at,
                    payload=self._cipher.encrypt_text(
                        json.dumps(request.to_dict()),
                        aad=f"pending:{self.namespace}:{request.state}",
                    ),
                )
            except IntegrityError:
                raise StateError("authorization state collision") from None

    def consume(self, state: str) -> AuthorizationRequest | None:
        m = self._models()
        now = utcnow()
        with self._atomic():
            row = (
                m.AuthPendingAuthRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, state=state)
                .first()
            )
            if row is None:
                return None
            m.AuthPendingAuthRecord.objects.using(self.using).filter(
                namespace=self.namespace, state=state
            ).delete()
            if row.expires_at <= now:
                return None
            raw = self._cipher.decrypt_text(
                str(row.payload), aad=f"pending:{self.namespace}:{state}"
            )
            request = AuthorizationRequest.from_dict(json.loads(raw))
            return None if request.is_expired() else request

    # --- BackChannelOperationStore ---
    def begin(self, jti: str, expires_at: datetime) -> str:
        m = self._models()
        now = utcnow()
        with self._atomic():
            row = (
                m.AuthBackChannelRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, jti=jti)
                .first()
            )
            if row is not None and row.expires_at > now:
                return str(row.status)
            m.AuthBackChannelRecord.objects.using(self.using).update_or_create(
                namespace=self.namespace,
                jti=jti,
                defaults={"status": "in_progress", "expires_at": expires_at},
            )
            return "started"

    def complete(self, jti: str) -> None:
        m = self._models()
        m.AuthBackChannelRecord.objects.using(self.using).filter(
            namespace=self.namespace, jti=jti
        ).update(status="completed")

    def abandon(self, jti: str) -> None:
        m = self._models()
        m.AuthBackChannelRecord.objects.using(self.using).filter(
            namespace=self.namespace, jti=jti, status="in_progress"
        ).delete()

    # --- DataDeletionStore ---
    def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        m = self._models()
        from django.db import IntegrityError

        with self._atomic():
            m.AuthDeletionRecord.objects.using(self.using).filter(
                namespace=self.namespace, expires_at__lte=utcnow()
            ).delete()
            try:
                m.AuthDeletionRecord.objects.using(self.using).create(
                    namespace=self.namespace, jti=jti, expires_at=expires_at
                )
                return True
            except IntegrityError:
                return False

    def get_receipt(self, request_id: str) -> dict[str, object] | None:
        m = self._models()
        row = (
            m.AuthDeletionReceiptRecord.objects.using(self.using)
            .filter(namespace=self.namespace, request_id=request_id)
            .first()
        )
        if row is None:
            return None
        data = json.loads(str(row.payload))
        return dict(data) if isinstance(data, dict) else None

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        m = self._models()
        m.AuthDeletionReceiptRecord.objects.using(self.using).update_or_create(
            namespace=self.namespace,
            request_id=request_id,
            defaults={"payload": json.dumps(receipt)},
        )

    # --- DistributedLock ---
    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        m = self._models()
        now = utcnow()
        exp = now + timedelta(seconds=ttl_seconds)
        with self._atomic():
            row = (
                m.AuthLockRecord.objects.using(self.using)
                .select_for_update()
                .filter(namespace=self.namespace, lock_key=key)
                .first()
            )
            if row is not None and row.expires_at > now and row.owner != owner:
                return False
            m.AuthLockRecord.objects.using(self.using).update_or_create(
                namespace=self.namespace,
                lock_key=key,
                defaults={"owner": owner, "expires_at": exp},
            )
            return True

    def release(self, key: str, owner: str) -> bool:
        m = self._models()
        with self._atomic():
            deleted, _ = (
                m.AuthLockRecord.objects.using(self.using)
                .filter(namespace=self.namespace, lock_key=key, owner=owner)
                .delete()
            )
            return int(deleted) > 0
