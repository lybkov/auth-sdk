"""Secure file-backed credentials and registration state store."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..config import SecretValue
from ..exceptions import ConfigurationError, StateConflictError, StateError, StorageError
from ..models.common import utcnow
from ..models.registration import RegistrationState
from ..models.session import LocalSession
from .crypto import StorageCipher, StorageKeyRing
from .interfaces import (
    RotationClaim,
    RotationRecord,
    refresh_token_digest,
    resolve_rotation_operation,
)

_STORE_LOCKS_GUARD = threading.Lock()
_STORE_LOCKS: dict[Path, threading.RLock] = {}


def _process_lock_for(path: Path) -> threading.RLock:
    resolved = path.resolve(strict=False)
    with _STORE_LOCKS_GUARD:
        lock = _STORE_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _STORE_LOCKS[resolved] = lock
        return lock


def _fsync_dir(directory: Path) -> None:
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    try:
        dfd = os.open(directory, dir_flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


class FileCredentialsStore:
    """Atomic, symlink-safe, flock-protected file store for registration & credentials."""

    def __init__(
        self,
        path: str | Path,
        *,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
        namespace: str = "default",
    ) -> None:
        self.path = Path(path)
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self._aad = json.dumps(["file-credentials", namespace, str(self.path.absolute())])
        self._lock_path = Path(f"{self.path}.lock")
        self._thread_lock = _process_lock_for(self.path)

    def _reject_symlink(self, target: Path) -> None:
        if target.is_symlink():
            raise StorageError("credentials store path must not be a symlink")

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self._thread_lock.acquire()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._reject_symlink(self.path)
            self._reject_symlink(self._lock_path)
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                lock_fd = os.open(self._lock_path, flags, 0o600)
            except OSError as exc:
                raise StorageError("credentials store lock unavailable") from exc
            try:
                os.chmod(self._lock_path, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        finally:
            self._thread_lock.release()

    def _read_unlocked(self, *, migration: bool = False) -> RegistrationState | None:
        self._reject_symlink(self.path)
        if not self.path.exists():
            return None
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags)
        except OSError:
            raise StorageError("credentials store path cannot be opened safely") from None
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError):
            raise StorageError("invalid credentials state file") from None
        if not migration or text.startswith("enc:"):
            text = self._cipher.decrypt_text(text, aad=self._aad)
        try:
            raw = json.loads(text)
        except ValueError:
            raise StorageError("invalid credentials state file") from None
        if not isinstance(raw, Mapping):
            raise StorageError("invalid credentials state file")
        try:
            return RegistrationState.from_storage_dict(raw)
        except ConfigurationError:
            raise StorageError("invalid credentials state file") from None

    def _write_unlocked(self, state: RegistrationState) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._reject_symlink(self.path)
        fd, tmp_name = tempfile.mkstemp(
            dir=self.path.parent,
            prefix=f".{self.path.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                text = json.dumps(state.to_storage_dict(), sort_keys=True)
                handle.write(self._cipher.encrypt_text(text, aad=self._aad))
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
            _fsync_dir(self.path.parent)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def load(self) -> RegistrationState | None:
        with self._locked():
            return self._read_unlocked()

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        with self._locked():
            current = self._read_unlocked()
            prev_ver = current.version if current is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            self._write_unlocked(state)

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        with self._locked():
            current = self._read_unlocked()
            prev_ver = current.version if current is not None else 0
            updated = updater(current)
            updated.version = prev_ver + 1
            self._write_unlocked(updated)
            return updated


FileRegistrationStore = FileCredentialsStore


class FileSessionStore:
    """Atomic, encrypted, inter-process safe file-backed SessionStore with Refresh Recovery."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        path: str | Path,
        *,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
        namespace: str = "default",
    ) -> None:
        self.path = Path(path)
        if not self.path.name:
            raise ConfigurationError("session store path must point to a file")
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self._aad = json.dumps(["file-sessions", namespace, str(self.path.absolute())])
        self._lock_path = self.path.with_name(f"{self.path.name}.lock")

    def _validate_target(self, target: Path) -> None:
        for candidate in (target, *target.parents):
            if candidate.is_symlink():
                raise StorageError(f"Refusing to access symlinked path: {candidate}")

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self._validate_target(self.path)
        self._validate_target(self._lock_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _process_lock_for(self.path):
            fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(self._lock_path, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read_db(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        if not self.path.exists():
            return {}, {}
        encrypted = self.path.read_text(encoding="utf-8")
        return self._parse_db(self._cipher.decrypt_text(encrypted, aad=self._aad))

    @staticmethod
    def _parse_db(raw: str) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError):
            raise StorageError("Corrupted session store file") from None
        if not isinstance(data, dict):
            raise StorageError("Corrupted session store file")
        sessions, rotations = data.get("sessions"), data.get("rotations", {})
        if not isinstance(sessions, dict) or not isinstance(rotations, dict):
            raise StorageError("Corrupted session store file")
        if any(not isinstance(value, dict) for value in sessions.values()):
            raise StorageError("Corrupted session store file")
        if any(not isinstance(value, dict) for value in rotations.values()):
            raise StorageError("Corrupted session store file")
        return sessions, rotations

    def migrate_legacy(self, *, legacy_encryption_key: SecretValue | bytes | None = None) -> bool:
        """Explicitly convert an old file while retaining sessions and rotation records."""
        with self._locked():
            if not self.path.exists():
                return False
            text = self.path.read_text(encoding="utf-8")
            if text.startswith("enc:"):
                self._cipher.decrypt_text(text, aad=self._aad)
                return False
            sessions, rotations = self._parse_db(text)
            legacy_cipher = (
                StorageCipher(legacy_encryption_key, require_key=False)
                if legacy_encryption_key is not None
                else StorageCipher(require_key=False)
            )
            for session_id, payload in sessions.items():
                if "enc" in payload:
                    decoded = legacy_cipher.decrypt_text(str(payload["enc"]), aad=session_id)
                    try:
                        payload = json.loads(decoded)
                    except ValueError:
                        raise StorageError("Corrupted legacy session record") from None
                    if not isinstance(payload, dict):
                        raise StorageError("Corrupted legacy session record")
                    sessions[session_id] = payload
                if self._decode_session(session_id, payload).id != session_id:
                    raise StorageError("Legacy session identity mismatch")
            self._write_db(sessions, rotations)
            return True

    def _write_db(
        self,
        sessions: dict[str, dict[str, Any]],
        rotations: dict[str, dict[str, Any]],
    ) -> None:
        payload = json.dumps(
            {"sessions": sessions, "rotations": rotations},
            separators=(",", ":"),
        )
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.tmp.",
            dir=str(self.path.parent),
        )
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(self._cipher.encrypt_text(payload, aad=self._aad))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
            _fsync_dir(self.path.parent)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise

    def _decode_session(self, session_id: str, payload: Mapping[str, Any]) -> LocalSession:
        try:
            session = LocalSession.from_dict(payload)
        except (KeyError, TypeError, ValueError):
            raise StorageError("Corrupted session record") from None
        if session.id != session_id:
            raise StorageError("Session record identity mismatch")
        return session

    def create(self, session: LocalSession) -> None:
        with self._locked():
            sessions, rotations = self._read_db()
            if session.id in sessions:
                raise StateError("session id collision")
            sessions[session.id] = session.to_dict()
            self._write_db(sessions, rotations)

    def get(self, session_id: str) -> LocalSession | None:
        with self._locked():
            sessions, rotations = self._read_db()
            raw = sessions.get(session_id)
            if raw is None:
                return None
            sess = self._decode_session(session_id, raw)
            if sess.is_expired():
                sessions.pop(session_id, None)
                rotations.pop(session_id, None)
                self._write_db(sessions, rotations)
                return None
            return sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        with self._locked():
            sessions, rotations = self._read_db()
            raw = sessions.get(session.id)
            if raw is None:
                return False
            current = self._decode_session(session.id, raw)
            if current.version != expected_version:
                return False
            sessions[session.id] = session.to_dict()
            self._write_db(sessions, rotations)
            return True

    def delete(self, session_id: str) -> None:
        with self._locked():
            sessions, rotations = self._read_db()
            if session_id in sessions or session_id in rotations:
                sessions.pop(session_id, None)
                rotations.pop(session_id, None)
                self._write_db(sessions, rotations)

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        with self._locked():
            sessions, rotations = self._read_db()
            targets: list[str] = []
            for key, raw in list(sessions.items()):
                sess = self._decode_session(key, raw)
                if subject and sess.user.subject != subject:
                    continue
                if sid and sess.user.session_id != sid:
                    continue
                targets.append(key)
            for key in targets:
                sessions.pop(key, None)
                rotations.pop(key, None)
            if targets:
                self._write_db(sessions, rotations)
            return len(targets)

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
        with self._locked():
            now = utcnow()
            sessions, rotations = self._read_db()
            raw_sess = sessions.get(session_id)
            if raw_sess is None:
                return RotationClaim(status="missing")
            current = self._decode_session(session_id, raw_sess)
            if current.is_expired():
                sessions.pop(session_id, None)
                rotations.pop(session_id, None)
                self._write_db(sessions, rotations)
                return RotationClaim(status="missing")
            cur_digest = (
                refresh_token_digest(current.tokens.refresh_token)
                if current.tokens.refresh_token
                else None
            )
            if cur_digest != old_refresh_digest:
                return RotationClaim(status="stale", session=current)
            raw_rot = rotations.get(session_id)
            existing_rec: RotationRecord | None = None
            if raw_rot is not None:
                existing_rec = RotationRecord(
                    owner=str(raw_rot["owner"]),
                    old_refresh_digest=str(raw_rot["old_refresh_digest"]),
                    started_at=datetime.fromisoformat(str(raw_rot["started_at"])).astimezone(UTC),
                    lease_expires_at=datetime.fromisoformat(
                        str(raw_rot["lease_expires_at"])
                    ).astimezone(UTC),
                    completed=bool(raw_rot.get("completed", False)),
                    completed_version=(
                        int(raw_rot["completed_version"])
                        if raw_rot.get("completed_version") is not None
                        else None
                    ),
                    operation_id=raw_rot.get("operation_id"),
                    source_generation=int(raw_rot.get("source_generation", 1)),
                    protocol_version=str(raw_rot.get("protocol_version", "1.0")),
                    binding_key_id=raw_rot.get("binding_key_id"),
                    operation_status=str(raw_rot.get("operation_status", "pending")),
                    attempts=int(raw_rot.get("attempts", 0)),
                )
                if existing_rec.completed and existing_rec.old_refresh_digest == old_refresh_digest:
                    return RotationClaim(status="completed", session=current, record=existing_rec)
                if not existing_rec.completed and existing_rec.lease_expires_at > now:
                    return RotationClaim(status="in_progress", session=current, record=existing_rec)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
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
            rotations[session_id] = {
                "owner": rec.owner,
                "old_refresh_digest": rec.old_refresh_digest,
                "started_at": rec.started_at.isoformat(),
                "lease_expires_at": rec.lease_expires_at.isoformat(),
                "completed": False,
                "completed_version": None,
                "operation_id": rec.operation_id,
                "source_generation": rec.source_generation,
                "protocol_version": rec.protocol_version,
                "binding_key_id": rec.binding_key_id,
                "operation_status": rec.operation_status,
                "attempts": rec.attempts,
            }
            self._write_db(sessions, rotations)
            return RotationClaim(status="acquired", session=current, record=rec)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        with self._locked():
            now = utcnow()
            sessions, rotations = self._read_db()
            raw_rot = rotations.get(session_id)
            raw_sess = sessions.get(session_id)
            if raw_rot is None or raw_sess is None:
                return False
            if (
                str(raw_rot.get("owner")) != owner
                or bool(raw_rot.get("completed", False))
                or datetime.fromisoformat(str(raw_rot["lease_expires_at"])).astimezone(UTC) <= now
                or str(raw_rot.get("old_refresh_digest")) != old_refresh_digest
            ):
                return False
            current = self._decode_session(session_id, raw_sess)
            cur_digest = (
                refresh_token_digest(current.tokens.refresh_token)
                if current.tokens.refresh_token
                else None
            )
            if cur_digest != old_refresh_digest:
                return False
            sessions[session_id] = updated.to_dict()
            raw_rot["completed"] = True
            raw_rot["completed_version"] = updated.version
            raw_rot["operation_status"] = "completed"
            rotations[session_id] = raw_rot
            self._write_db(sessions, rotations)
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        with self._locked():
            sessions, rotations = self._read_db()
            raw_rot = rotations.get(session_id)
            if (
                raw_rot is not None
                and str(raw_rot.get("owner")) == owner
                and not bool(raw_rot.get("completed", False))
            ):
                rotations.pop(session_id, None)
                self._write_db(sessions, rotations)
