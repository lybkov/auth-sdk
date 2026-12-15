"""Secure file-backed credentials and registration state store."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from ..exceptions import ConfigurationError, StateConflictError, StorageError
from ..models.registration import RegistrationState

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

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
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

    def _read_unlocked(self) -> RegistrationState | None:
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
        try:
            raw = json.loads(text)
        except ValueError:
            raise StorageError("invalid credentials state file") from None
        if not isinstance(raw, Mapping):
            raise StorageError("invalid credentials state file")
        try:
            return RegistrationState.from_storage_dict(raw)
        except ConfigurationError as exc:
            raise StorageError(str(exc)) from exc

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
                json.dump(state.to_storage_dict(), handle, sort_keys=True)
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
