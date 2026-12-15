"""Working Custom Storage adapter implementing durable SessionStore + Refresh Recovery."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
import threading
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from lybkov_auth.config import SecretValue
from lybkov_auth.exceptions import StateError, StorageError
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import LocalSession
from lybkov_auth.storage.crypto import StorageCipher
from lybkov_auth.storage.interfaces import (
    RotationClaim,
    RotationRecord,
    refresh_token_digest,
    resolve_rotation_operation,
)

_DIR_LOCKS_GUARD = threading.Lock()
_DIR_LOCKS: dict[Path, threading.RLock] = {}


def _thread_lock_for(path: Path) -> threading.RLock:
    resolved = path.resolve(strict=False)
    with _DIR_LOCKS_GUARD:
        lock = _DIR_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _DIR_LOCKS[resolved] = lock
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


class CustomDirectorySessionStore:
    """Example custom durable SessionStore backed by encrypted atomic per-session files."""

    supports_durable_refresh_recovery: bool = True

    def __init__(self, root: str | Path, encryption_key: SecretValue | bytes) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._cipher = StorageCipher(encryption_key)

    def _file_stem(self, session_id: str) -> str:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in session_id)[:40]
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]
        return f"{safe}_{digest}"

    def _state_path(self, session_id: str) -> Path:
        return self.root / f"{self._file_stem(session_id)}.json"

    def _lock_path(self, session_id: str) -> Path:
        return self.root / f"{self._file_stem(session_id)}.lock"

    def _reject_symlink(self, target: Path) -> None:
        if target.is_symlink():
            raise StorageError(f"Refusing to access symlinked path: {target}")

    @contextlib.contextmanager
    def _locked(self, session_id: str) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        self._reject_symlink(self.root)
        state_path = self._state_path(session_id)
        lock_path = self._lock_path(session_id)
        with _thread_lock_for(state_path):
            self._reject_symlink(state_path)
            self._reject_symlink(lock_path)
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                lock_fd = os.open(lock_path, flags, 0o600)
            except OSError as exc:
                raise StorageError("session lock unavailable") from exc
            try:
                os.chmod(lock_path, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)

    def _read_state_unlocked(
        self, path: Path
    ) -> tuple[LocalSession | None, dict[str, Any] | None]:
        self._reject_symlink(path)
        if not path.exists():
            return None, None
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise StorageError("session file cannot be opened safely") from exc
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                raw_text = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            raise StorageError("corrupted session state file") from exc
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            raise StorageError("corrupted session state file") from exc
        if not isinstance(data, Mapping) or "session_enc" not in data:
            raise StorageError("corrupted session state file")
        sess_id_hint = str(data.get("session_id") or "")
        decrypted = self._cipher.decrypt_text(str(data["session_enc"]), aad=sess_id_hint)
        sess = LocalSession.from_dict(json.loads(decrypted))
        if sess.id != sess_id_hint:
            raise StorageError("session identifier mismatch")
        rot = data.get("rotation")
        if rot is not None and not isinstance(rot, Mapping):
            raise StorageError("corrupted rotation state")
        return sess, dict(rot) if rot is not None else None

    def _write_state_unlocked(
        self,
        path: Path,
        session: LocalSession,
        rotation: dict[str, Any] | None,
    ) -> None:
        raw_session = json.dumps(session.to_dict(), separators=(",", ":"))
        payload = {
            "session_id": session.id,
            "session_enc": self._cipher.encrypt_text(raw_session, aad=session.id),
            "rotation": rotation,
        }
        serialized = json.dumps(payload, separators=(",", ":"))
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
            _fsync_dir(path.parent)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise

    def _unlink_unlocked(self, path: Path) -> None:
        if path.exists() or path.is_symlink():
            path.unlink(missing_ok=True)
            _fsync_dir(path.parent)

    @staticmethod
    def _record_from_dict(raw: Mapping[str, Any]) -> RotationRecord:
        return RotationRecord(
            owner=str(raw["owner"]),
            old_refresh_digest=str(raw["old_refresh_digest"]),
            started_at=datetime.fromisoformat(str(raw["started_at"])).astimezone(UTC),
            lease_expires_at=datetime.fromisoformat(str(raw["lease_expires_at"])).astimezone(UTC),
            completed=bool(raw.get("completed", False)),
            completed_version=(
                int(raw["completed_version"])
                if raw.get("completed_version") is not None
                else None
            ),
            operation_id=raw.get("operation_id"),
            source_generation=int(raw.get("source_generation", 1)),
            protocol_version=str(raw.get("protocol_version", "1.0")),
            binding_key_id=raw.get("binding_key_id"),
            operation_status=str(raw.get("operation_status", "pending")),
            attempts=int(raw.get("attempts", 0)),
        )

    @staticmethod
    def _record_to_dict(rec: RotationRecord) -> dict[str, Any]:
        return {
            "owner": rec.owner,
            "old_refresh_digest": rec.old_refresh_digest,
            "started_at": rec.started_at.isoformat(),
            "lease_expires_at": rec.lease_expires_at.isoformat(),
            "completed": rec.completed,
            "completed_version": rec.completed_version,
            "operation_id": rec.operation_id,
            "source_generation": rec.source_generation,
            "protocol_version": rec.protocol_version,
            "binding_key_id": rec.binding_key_id,
            "operation_status": rec.operation_status,
            "attempts": rec.attempts,
        }

    def create(self, session: LocalSession) -> None:
        path = self._state_path(session.id)
        with self._locked(session.id):
            if path.exists():
                raise StateError("session id collision")
            self._write_state_unlocked(path, session, None)

    def get(self, session_id: str) -> LocalSession | None:
        path = self._state_path(session_id)
        with self._locked(session_id):
            sess, _ = self._read_state_unlocked(path)
            if sess is None:
                return None
            if sess.is_expired():
                self._unlink_unlocked(path)
                return None
            return sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        path = self._state_path(session.id)
        with self._locked(session.id):
            cur, rot = self._read_state_unlocked(path)
            if cur is None or cur.version != expected_version:
                return False
            self._write_state_unlocked(path, session, rot)
            return True

    def delete(self, session_id: str) -> None:
        path = self._state_path(session_id)
        with self._locked(session_id):
            self._unlink_unlocked(path)

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        count = 0
        for p in list(self.root.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                session_id = str(data.get("session_id") or "")
            except Exception:
                continue
            if not session_id:
                continue
            with self._locked(session_id):
                path = self._state_path(session_id)
                sess, _ = self._read_state_unlocked(path)
                if sess is None:
                    continue
                if subject and sess.user.subject != subject:
                    continue
                if sid and sess.user.session_id != sid:
                    continue
                self._unlink_unlocked(path)
                count += 1
        return count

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
        path = self._state_path(session_id)
        with self._locked(session_id):
            now = utcnow()
            sess, raw_rot = self._read_state_unlocked(path)
            if sess is None:
                return RotationClaim(status="missing")
            if sess.is_expired():
                self._unlink_unlocked(path)
                return RotationClaim(status="missing")
            cur_digest = (
                refresh_token_digest(sess.tokens.refresh_token)
                if sess.tokens.refresh_token
                else None
            )
            if cur_digest != old_refresh_digest:
                return RotationClaim(status="stale", session=sess)
            existing_rec: RotationRecord | None = None
            if raw_rot is not None:
                existing_rec = self._record_from_dict(raw_rot)
                if existing_rec.completed and existing_rec.old_refresh_digest == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess, record=existing_rec)
                if not existing_rec.completed and existing_rec.lease_expires_at > now:
                    return RotationClaim(status="in_progress", session=sess, record=existing_rec)
            rec = resolve_rotation_operation(
                existing_rec,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                started_at=now,
                lease_expires_at=now + timedelta(seconds=lease_ttl_seconds),
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )
            self._write_state_unlocked(path, sess, self._record_to_dict(rec))
            return RotationClaim(status="acquired", session=sess, record=rec)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        path = self._state_path(session_id)
        with self._locked(session_id):
            now = utcnow()
            sess, raw_rot = self._read_state_unlocked(path)
            if sess is None or raw_rot is None:
                return False
            rec = self._record_from_dict(raw_rot)
            if (
                rec.owner != owner
                or rec.completed
                or rec.lease_expires_at <= now
                or rec.old_refresh_digest != old_refresh_digest
            ):
                return False
            cur_digest = (
                refresh_token_digest(sess.tokens.refresh_token)
                if sess.tokens.refresh_token
                else None
            )
            if cur_digest != old_refresh_digest:
                return False
            completed_rec = RotationRecord(
                owner=rec.owner,
                old_refresh_digest=rec.old_refresh_digest,
                started_at=rec.started_at,
                lease_expires_at=rec.lease_expires_at,
                completed=True,
                completed_version=updated.version,
                operation_id=rec.operation_id,
                source_generation=rec.source_generation,
                protocol_version=rec.protocol_version,
                binding_key_id=rec.binding_key_id,
                operation_status="completed",
                attempts=rec.attempts,
            )
            self._write_state_unlocked(path, updated, self._record_to_dict(completed_rec))
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        path = self._state_path(session_id)
        with self._locked(session_id):
            sess, raw_rot = self._read_state_unlocked(path)
            if sess is None or raw_rot is None:
                return
            rec = self._record_from_dict(raw_rot)
            if rec.owner == owner and not rec.completed:
                self._write_state_unlocked(path, sess, None)
