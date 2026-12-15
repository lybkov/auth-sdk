"""Working Custom Storage adapter implementing durable SessionStore + Refresh Recovery."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import LocalSession
from lybkov_auth.storage.interfaces import RotationClaim, RotationRecord


class CustomDirectorySessionStore:
    """Example custom durable SessionStore backed by atomic per-session JSON files."""

    supports_durable_refresh_recovery: bool = True

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _sess_path(self, session_id: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in session_id)
        return self.root / f"{safe}.json"

    def _rot_path(self, session_id: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in session_id)
        return self.root / f"{safe}.rot.json"

    @contextlib.contextmanager
    def _locked(self, session_id: str) -> Iterator[None]:
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in session_id)
        lock_path = self.root / f"{safe}.lock"
        with lock_path.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _atomic_write(self, path: Path, payload: dict[str, Any]) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def create(self, session: LocalSession) -> None:
        self._atomic_write(self._sess_path(session.id), session.to_dict())

    def get(self, session_id: str) -> LocalSession | None:
        p = self._sess_path(session_id)
        if not p.is_file():
            return None
        return LocalSession.from_dict(json.loads(p.read_text(encoding="utf-8")))

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        with self._locked(session.id):
            cur = self.get(session.id)
            if cur is None or cur.version != expected_version:
                return False
            self._atomic_write(self._sess_path(session.id), session.to_dict())
            return True

    def delete(self, session_id: str) -> None:
        self._sess_path(session_id).unlink(missing_ok=True)
        self._rot_path(session_id).unlink(missing_ok=True)

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        count = 0
        for p in list(self.root.glob("*.json")):
            if p.name.endswith(".rot.json"):
                continue
            sess = LocalSession.from_dict(json.loads(p.read_text(encoding="utf-8")))
            if (subject and sess.user.subject == subject) or (sid and sess.user.session_id == sid):
                self.delete(sess.id)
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
        with self._locked(session_id):
            return self._begin_rotation_locked(
                session_id,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                lease_ttl_seconds=lease_ttl_seconds,
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )

    def _begin_rotation_locked(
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
        sess = self.get(session_id)
        if sess is None:
            return RotationClaim(status="missing")
        now = utcnow()
        now_ts = now.timestamp()
        rp = self._rot_path(session_id)
        if rp.is_file():
            rec_data = json.loads(rp.read_text(encoding="utf-8"))
            if rec_data["old_refresh_digest"] == old_refresh_digest:
                if rec_data["lease_until"] > now_ts and rec_data["owner"] != owner:
                    return RotationClaim(status="in_progress", session=sess)
                eff_op = rec_data.get("operation_id") or operation_id
                rec = RotationRecord(
                    owner=owner,
                    old_refresh_digest=old_refresh_digest,
                    started_at=now,
                    lease_expires_at=now + timedelta(seconds=lease_ttl_seconds),
                    operation_id=eff_op,
                    source_generation=rec_data.get("source_generation", source_generation),
                    protocol_version=rec_data.get("protocol_version", protocol_version),
                    binding_key_id=rec_data.get("binding_key_id", binding_key_id),
                )
                self._atomic_write(rp, {
                    "owner": rec.owner,
                    "old_refresh_digest": rec.old_refresh_digest,
                    "lease_until": now_ts + lease_ttl_seconds,
                    "operation_id": rec.operation_id,
                    "source_generation": rec.source_generation,
                    "protocol_version": rec.protocol_version,
                    "binding_key_id": rec.binding_key_id,
                })
                return RotationClaim(status="acquired", session=sess, record=rec)
        rec = RotationRecord(
            owner=owner,
            old_refresh_digest=old_refresh_digest,
            started_at=now,
            lease_expires_at=now + timedelta(seconds=lease_ttl_seconds),
            operation_id=operation_id,
            source_generation=source_generation,
            protocol_version=protocol_version,
            binding_key_id=binding_key_id,
        )
        self._atomic_write(rp, {
            "owner": rec.owner,
            "old_refresh_digest": rec.old_refresh_digest,
            "lease_until": now_ts + lease_ttl_seconds,
            "operation_id": rec.operation_id,
            "source_generation": rec.source_generation,
            "protocol_version": rec.protocol_version,
            "binding_key_id": rec.binding_key_id,
        })
        return RotationClaim(status="acquired", session=sess, record=rec)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        with self._locked(session_id):
            rp = self._rot_path(session_id)
            if not rp.is_file():
                return False
            rec_data = json.loads(rp.read_text(encoding="utf-8"))
            if rec_data["owner"] != owner or rec_data["old_refresh_digest"] != old_refresh_digest:
                return False
            self._atomic_write(self._sess_path(session_id), updated.to_dict())
            rp.unlink(missing_ok=True)
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        with self._locked(session_id):
            rp = self._rot_path(session_id)
            if rp.is_file():
                rec_data = json.loads(rp.read_text(encoding="utf-8"))
                if rec_data.get("owner") == owner:
                    rp.unlink(missing_ok=True)
