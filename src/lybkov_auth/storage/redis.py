"""Redis-backed distributed session, lock, replay, OAuth state, and deletion stores."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import ssl
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, cast

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import AuthConfig, SecretValue
from ..exceptions import ConfigurationError, StateError
from ..models.common import utcnow
from ..models.session import AuthorizationRequest, LocalSession
from ._redis_client import AsyncRedisClient, SyncRedisClient
from .crypto import StorageCipher, StorageKeyRing, require_storage_key
from .interfaces import RotationClaim, RotationRecord, refresh_token_digest

_LUA_CREATE = """
if redis.call('EXISTS', KEYS[1]) == 1 then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2]))
local ttl = tonumber(ARGV[2])
if ARGV[3] ~= '' then
  redis.call('SADD', KEYS[2], ARGV[3])
  local cur = redis.call('PTTL', KEYS[2])
  if cur < ttl then
    redis.call('PEXPIRE', KEYS[2], ttl)
  end
end
if ARGV[4] ~= '' then
  redis.call('SADD', KEYS[3], ARGV[4])
  local cur = redis.call('PTTL', KEYS[3])
  if cur < ttl then
    redis.call('PEXPIRE', KEYS[3], ttl)
  end
end
return 1
"""

_LUA_REPLACE = """
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local doc = cjson.decode(raw)
if tonumber(doc['v']) ~= tonumber(ARGV[1]) then
  return 0
end
local ttl = redis.call('PTTL', KEYS[1])
local new_ttl = tonumber(ARGV[3])
if ttl > 0 and ttl < new_ttl then
  new_ttl = ttl
end
if new_ttl <= 0 then
  redis.call('DEL', KEYS[1], KEYS[2])
  return 0
end
redis.call('SET', KEYS[1], ARGV[2], 'PX', new_ttl)
return 1
"""

_LUA_DELETE = """
local raw = redis.call('GET', KEYS[1])
if (raw or '') ~= ARGV[1] then
  return 0
end
for i = 3, #KEYS do
  local kind = redis.call('TYPE', KEYS[i])['ok']
  if kind ~= 'none' and kind ~= 'set' then
    return -1
  end
end
redis.call('DEL', KEYS[1], KEYS[2])
for i = 3, #KEYS do
  redis.call('SREM', KEYS[i], ARGV[2])
end
return 1
"""

_LUA_REVOKE_MATCHING = """
local ids = {}
if ARGV[1] == 'both' then
  ids = redis.call('SINTER', KEYS[1], KEYS[2])
elseif ARGV[1] == 'sub' then
  ids = redis.call('SMEMBERS', KEYS[1])
elseif ARGV[1] == 'sid' then
  ids = redis.call('SMEMBERS', KEYS[2])
end
local count = 0
for _, id in ipairs(ids) do
  local sess_key = ARGV[2] .. id
  local rot_key = ARGV[3] .. id
  if redis.call('EXISTS', sess_key) == 1 then
    redis.call('DEL', sess_key, rot_key)
    count = count + 1
  else
    redis.call('DEL', rot_key)
  end
  if KEYS[1] ~= '' then
    redis.call('SREM', KEYS[1], id)
  end
  if KEYS[2] ~= '' then
    redis.call('SREM', KEYS[2], id)
  end
end
return count
"""

_LUA_BEGIN_ROTATION = """
local raw_sess = redis.call('GET', KEYS[1])
if not raw_sess then
  return 'missing'
end
local sess = cjson.decode(raw_sess)
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local raw_rot = redis.call('GET', KEYS[2])
local prev_op_id = nil
local prev_src_gen = tonumber(ARGV[6])
local prev_proto = ARGV[7]
local prev_binding = ARGV[8]
local prev_attempts = 0
if raw_rot then
  local rot = cjson.decode(raw_rot)
  if rot['completed'] then
    if tonumber(rot['completed_version']) == tonumber(sess['v']) then
      redis.call('DEL', KEYS[2])
    elseif tonumber(rot['lease_expires_at']) > now_ms then
      return 'already_rotated'
    else
      return 'stale'
    end
  elseif tonumber(rot['lease_expires_at']) > now_ms then
    return 'busy'
  else
    if (
      rot['old_refresh_digest'] == ARGV[3]
      and rot['operation_id'] ~= nil
      and rot['operation_id'] ~= cjson.null
      and rot['operation_id'] ~= ''
    ) then
      prev_op_id = rot['operation_id']
      if rot['source_generation'] ~= nil and rot['source_generation'] ~= cjson.null then
        prev_src_gen = tonumber(rot['source_generation'])
      end
      if (
        rot['protocol_version'] ~= nil
        and rot['protocol_version'] ~= cjson.null
        and rot['protocol_version'] ~= ''
      ) then
        prev_proto = rot['protocol_version']
      end
      if (
        (prev_binding == nil or prev_binding == '')
        and rot['binding_key_id'] ~= nil
        and rot['binding_key_id'] ~= cjson.null
      ) then
        prev_binding = rot['binding_key_id']
      end
      prev_attempts = tonumber(rot['attempts'] or 1)
    end
    redis.call('DEL', KEYS[2])
  end
end
if sess['d'] == cjson.null or sess['d'] ~= ARGV[1] then
  return 'already_rotated'
end
local lease_ms = tonumber(ARGV[4])
local op_id_val = prev_op_id
if op_id_val == nil then
  if ARGV[5] ~= nil and ARGV[5] ~= '' then
    op_id_val = ARGV[5]
  else
    op_id_val = cjson.null
  end
end
local binding_val = cjson.null
if prev_binding ~= nil and prev_binding ~= '' then
  binding_val = prev_binding
end
local record = {
  owner = ARGV[2],
  old_refresh_digest = ARGV[3],
  started_at = now_ms,
  lease_expires_at = now_ms + lease_ms,
  completed = false,
  completed_version = cjson.null,
  operation_id = op_id_val,
  source_generation = prev_src_gen,
  protocol_version = prev_proto,
  binding_key_id = binding_val,
  operation_status = (op_id_val ~= cjson.null) and 'in_flight' or 'pending',
  attempts = prev_attempts + 1
}
local sess_ttl = redis.call('PTTL', KEYS[1])
local rot_ttl = math.max(lease_ms + 300000, 300000)
if sess_ttl > 0 and sess_ttl > rot_ttl then
  rot_ttl = sess_ttl
end
redis.call('SET', KEYS[2], cjson.encode(record), 'PX', rot_ttl)
return 'started'
"""

_LUA_COMPLETE_ROTATION = """
local raw_rot = redis.call('GET', KEYS[2])
local raw_sess = redis.call('GET', KEYS[1])
if not raw_rot or not raw_sess then
  return 0
end
local rot = cjson.decode(raw_rot)
local sess = cjson.decode(raw_sess)
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
if rot['completed'] then
  return 0
end
if rot['owner'] ~= ARGV[1] or rot['old_refresh_digest'] ~= ARGV[2] then
  return 0
end
if tonumber(rot['lease_expires_at']) <= now_ms then
  return 0
end
if sess['d'] == cjson.null or sess['d'] ~= ARGV[2] then
  return 0
end
local ttl = tonumber(ARGV[4])
if ttl <= 0 then
  return 0
end
redis.call('SET', KEYS[1], ARGV[3], 'PX', ttl)
local completed_rot = {
  owner = rot['owner'],
  old_refresh_digest = rot['old_refresh_digest'],
  started_at = rot['started_at'],
  lease_expires_at = now_ms + 5000,
  completed = true,
  completed_version = tonumber(ARGV[5])
}
redis.call('SET', KEYS[2], cjson.encode(completed_rot), 'PX', 5000)
return 1
"""

_LUA_ABANDON_ROTATION = """
local raw_rot = redis.call('GET', KEYS[1])
if not raw_rot then
  return 0
end
local rot = cjson.decode(raw_rot)
if rot['owner'] == ARGV[1] and not rot['completed'] then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
"""

_LUA_BCL_BEGIN = """
local current = redis.call('GET', KEYS[1])
if current then
  return current
end
redis.call('SET', KEYS[1], 'in_progress', 'PX', tonumber(ARGV[1]))
return 'started'
"""

_LUA_BCL_COMPLETE = """
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then
  ttl = tonumber(ARGV[1])
end
redis.call('SET', KEYS[1], 'completed', 'PX', ttl)
return 1
"""

_LUA_LOCK_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


def _decode_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _ttl_ms(expires_at: datetime, now: datetime | None = None) -> int:
    moment = now or utcnow()
    return max(0, math.ceil((expires_at - moment).total_seconds() * 1000))


def derive_namespace(config: AuthConfig | None, namespace: str | None) -> str:
    if namespace:
        return namespace
    if config is not None:
        raw = f"{config.issuer}|{config.effective_client_id}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]
    raise ConfigurationError("Redis store requires config or explicit namespace")


def derive_aead(
    config: AuthConfig | None,
    encryption_key: SecretValue | bytes | None,
) -> AESGCM:
    # Retain the explicit-key wire format without deriving keys from OAuth secrets.
    key = require_storage_key(encryption_key)
    return AESGCM(hashlib.sha256(key).digest())


def _encrypt_session(aead: AESGCM, session: LocalSession) -> str:
    plaintext = json.dumps(session.to_dict(), separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(12)
    ciphertext = aead.encrypt(nonce, plaintext, session.id.encode("utf-8"))
    digest = (
        refresh_token_digest(session.tokens.refresh_token) if session.tokens.refresh_token else None
    )
    envelope = {
        "v": session.version,
        "d": digest,
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":"))


def _decrypt_session(aead: AESGCM, session_id: str, raw: str) -> LocalSession | None:
    try:
        envelope = json.loads(raw)
        nonce = base64.b64decode(envelope["n"])
        ciphertext = base64.b64decode(envelope["c"])
        plaintext = aead.decrypt(nonce, ciphertext, session_id.encode("utf-8"))
        return LocalSession.from_dict(json.loads(plaintext.decode("utf-8")))
    except Exception:
        return None


def _parse_rotation_record(raw: str) -> RotationRecord | None:
    try:
        data = json.loads(raw)
        return RotationRecord(
            owner=str(data["owner"]),
            old_refresh_digest=str(data["old_refresh_digest"]),
            started_at=datetime.fromtimestamp(int(data["started_at"]) / 1000.0, tz=UTC),
            lease_expires_at=datetime.fromtimestamp(int(data["lease_expires_at"]) / 1000.0, tz=UTC),
            completed=bool(data.get("completed", False)),
            completed_version=(
                int(data["completed_version"])
                if data.get("completed_version") is not None
                else None
            ),
            operation_id=(
                str(data["operation_id"]) if data.get("operation_id") is not None else None
            ),
            source_generation=int(data.get("source_generation", 1)),
            protocol_version=str(data.get("protocol_version", "1.0")),
            binding_key_id=(
                str(data["binding_key_id"]) if data.get("binding_key_id") is not None else None
            ),
            operation_status=str(data.get("operation_status", "pending")),
            attempts=int(data.get("attempts", 0)),
        )
    except Exception:
        return None


class _RedisKeyspace:
    def __init__(self, prefix: str, namespace: str) -> None:
        self.base = f"{prefix}:{namespace}"

    def sess(self, session_id: str) -> str:
        return f"{self.base}:sess:{session_id}"

    def rot(self, session_id: str) -> str:
        return f"{self.base}:rot:{session_id}"

    def sub(self, subject: str) -> str:
        return f"{self.base}:sub:{subject}"

    def sid(self, sid: str) -> str:
        return f"{self.base}:sid:{sid}"

    def bcl(self, jti: str) -> str:
        return f"{self.base}:bcl:{hashlib.sha256(jti.encode('utf-8')).hexdigest()}"

    def replay(self, jti: str) -> str:
        return f"{self.base}:replay:{hashlib.sha256(jti.encode('utf-8')).hexdigest()}"

    def pending(self, state: str) -> str:
        return f"{self.base}:pending:{hashlib.sha256(state.encode('utf-8')).hexdigest()}"

    def lock(self, key: str) -> str:
        return f"{self.base}:lock:{key}"

    def deletion_jti(self, jti: str) -> str:
        return f"{self.base}:deljti:{hashlib.sha256(jti.encode('utf-8')).hexdigest()}"

    def deletion_receipt(self, request_id: str) -> str:
        return f"{self.base}:delrcpt:{request_id}"


def _index_patterns(base: str) -> tuple[str, str]:
    for char in "\\*?[]":
        base = base.replace(char, "\\" + char)
    return f"{base}:sub:*", f"{base}:sid:*"


def _deletion_keys(
    aead: AESGCM,
    keys: _RedisKeyspace,
    session_id: str,
    raw: str | None,
) -> tuple[str, ...]:
    result: tuple[str, ...] = (keys.sess(session_id), keys.rot(session_id))
    if raw is None:
        return result
    session = _decrypt_session(aead, session_id, raw)
    if session is None:
        raise StateError("Cannot remove indexes of an unreadable session")
    if session.user.subject:
        result += (keys.sub(session.user.subject),)
    if session.user.session_id:
        result += (keys.sid(session.user.session_id),)
    return result


class RedisSessionStore:
    """Synchronous AEAD-encrypted Redis session store with atomic Lua rotation."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        encryption_key: SecretValue | bytes | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._client = SyncRedisClient(
            redis_url, socket_timeout=socket_timeout, ssl_context=ssl_context
        )
        self._aead = derive_aead(config, encryption_key)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    def close(self) -> None:
        self._client.close()

    def create(self, session: LocalSession) -> None:
        ttl = _ttl_ms(session.expires_at)
        if ttl <= 0:
            raise StateError("cannot create already expired session")
        doc = _encrypt_session(self._aead, session)
        sub_key = self._keys.sub(session.user.subject) if session.user.subject else ""
        sid_key = self._keys.sid(session.user.session_id) if session.user.session_id else ""
        res = self._client.execute(
            "EVAL",
            _LUA_CREATE,
            3,
            self._keys.sess(session.id),
            sub_key or f"{self._keys.base}:noop:sub",
            sid_key or f"{self._keys.base}:noop:sid",
            doc,
            ttl,
            session.id if sub_key else "",
            session.id if sid_key else "",
        )
        if int(res) != 1:
            raise StateError("session id collision")

    def get(self, session_id: str) -> LocalSession | None:
        raw = _decode_str(self._client.execute("GET", self._keys.sess(session_id)))
        if raw is None:
            return None
        session = _decrypt_session(self._aead, session_id, raw)
        if session is None or session.is_expired():
            return None
        return session

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        ttl = _ttl_ms(session.expires_at)
        if ttl <= 0:
            self.delete(session.id)
            return False
        doc = _encrypt_session(self._aead, session)
        res = self._client.execute(
            "EVAL",
            _LUA_REPLACE,
            2,
            self._keys.sess(session.id),
            self._keys.rot(session.id),
            expected_version,
            doc,
            ttl,
        )
        return int(res) == 1

    def delete(self, session_id: str) -> None:
        for _ in range(16):
            raw = _decode_str(self._client.execute("GET", self._keys.sess(session_id)))
            keys = _deletion_keys(self._aead, self._keys, session_id, raw)
            if raw is None:
                for pattern in _index_patterns(self._keys.base):
                    cursor = 0
                    while True:
                        reply = self._client.execute("SCAN", cursor, "MATCH", pattern, "COUNT", 100)
                        cursor = int(reply[0])
                        keys += tuple(str(_decode_str(key)) for key in reply[1])
                        if cursor == 0:
                            break
            result = int(
                self._client.execute("EVAL", _LUA_DELETE, len(keys), *keys, raw or "", session_id)
            )
            if result == 1:
                return
            if result < 0:
                raise StateError("Session index has an invalid type")
        raise StateError("Concurrent session updates prevented deletion")

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if subject and sid:
            mode = "both"
            k1, k2 = self._keys.sub(subject), self._keys.sid(sid)
        elif subject:
            mode = "sub"
            k1, k2 = self._keys.sub(subject), ""
        elif sid:
            mode = "sid"
            k1, k2 = "", self._keys.sid(sid)
        else:
            return 0
        res = self._client.execute(
            "EVAL",
            _LUA_REVOKE_MATCHING,
            2,
            k1,
            k2,
            mode,
            f"{self._keys.base}:sess:",
            f"{self._keys.base}:rot:",
        )
        return int(res)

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
        lease_ms = max(1, math.ceil(lease_ttl_seconds * 1000))
        status = _decode_str(
            self._client.execute(
                "EVAL",
                _LUA_BEGIN_ROTATION,
                2,
                self._keys.sess(session_id),
                self._keys.rot(session_id),
                old_refresh_digest,
                owner,
                old_refresh_digest,
                lease_ms,
                operation_id or "",
                source_generation,
                protocol_version,
                binding_key_id or "",
            )
        )
        if status == "missing":
            return RotationClaim(status="missing")
        session = self.get(session_id)
        raw_rot = _decode_str(self._client.execute("GET", self._keys.rot(session_id)))
        record = _parse_rotation_record(raw_rot) if raw_rot else None
        if status == "started":
            return RotationClaim(status="acquired", session=session, record=record)
        if status == "busy":
            return RotationClaim(status="in_progress", session=session, record=record)
        if status == "already_rotated":
            return RotationClaim(status="completed", session=session, record=record)
        return RotationClaim(status="stale", session=session, record=record)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        ttl = _ttl_ms(updated.expires_at)
        doc = _encrypt_session(self._aead, updated)
        res = self._client.execute(
            "EVAL",
            _LUA_COMPLETE_ROTATION,
            2,
            self._keys.sess(session_id),
            self._keys.rot(session_id),
            owner,
            old_refresh_digest,
            doc,
            ttl,
            updated.version,
        )
        return int(res) == 1

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        self._client.execute("EVAL", _LUA_ABANDON_ROTATION, 1, self._keys.rot(session_id), owner)


class AsyncRedisSessionStore:
    """Asynchronous AEAD-encrypted Redis session store with atomic Lua rotation."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        encryption_key: SecretValue | bytes | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._client = AsyncRedisClient(
            redis_url, socket_timeout=socket_timeout, ssl_context=ssl_context
        )
        self._aead = derive_aead(config, encryption_key)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    async def aclose(self) -> None:
        await self._client.aclose()

    async def create(self, session: LocalSession) -> None:
        ttl = _ttl_ms(session.expires_at)
        if ttl <= 0:
            raise StateError("cannot create already expired session")
        doc = _encrypt_session(self._aead, session)
        sub_key = self._keys.sub(session.user.subject) if session.user.subject else ""
        sid_key = self._keys.sid(session.user.session_id) if session.user.session_id else ""
        res = await self._client.execute(
            "EVAL",
            _LUA_CREATE,
            3,
            self._keys.sess(session.id),
            sub_key or f"{self._keys.base}:noop:sub",
            sid_key or f"{self._keys.base}:noop:sid",
            doc,
            ttl,
            session.id if sub_key else "",
            session.id if sid_key else "",
        )
        if int(res) != 1:
            raise StateError("session id collision")

    async def get(self, session_id: str) -> LocalSession | None:
        raw = _decode_str(await self._client.execute("GET", self._keys.sess(session_id)))
        if raw is None:
            return None
        session = _decrypt_session(self._aead, session_id, raw)
        if session is None or session.is_expired():
            return None
        return session

    async def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        ttl = _ttl_ms(session.expires_at)
        if ttl <= 0:
            await self.delete(session.id)
            return False
        doc = _encrypt_session(self._aead, session)
        res = await self._client.execute(
            "EVAL",
            _LUA_REPLACE,
            2,
            self._keys.sess(session.id),
            self._keys.rot(session.id),
            expected_version,
            doc,
            ttl,
        )
        return int(res) == 1

    async def delete(self, session_id: str) -> None:
        for _ in range(16):
            raw = _decode_str(await self._client.execute("GET", self._keys.sess(session_id)))
            keys = _deletion_keys(self._aead, self._keys, session_id, raw)
            if raw is None:
                for pattern in _index_patterns(self._keys.base):
                    cursor = 0
                    while True:
                        reply = await self._client.execute(
                            "SCAN", cursor, "MATCH", pattern, "COUNT", 100
                        )
                        cursor = int(reply[0])
                        keys += tuple(str(_decode_str(key)) for key in reply[1])
                        if cursor == 0:
                            break
            result = int(
                await self._client.execute(
                    "EVAL", _LUA_DELETE, len(keys), *keys, raw or "", session_id
                )
            )
            if result == 1:
                return
            if result < 0:
                raise StateError("Session index has an invalid type")
        raise StateError("Concurrent session updates prevented deletion")

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if subject and sid:
            mode = "both"
            k1, k2 = self._keys.sub(subject), self._keys.sid(sid)
        elif subject:
            mode = "sub"
            k1, k2 = self._keys.sub(subject), ""
        elif sid:
            mode = "sid"
            k1, k2 = "", self._keys.sid(sid)
        else:
            return 0
        res = await self._client.execute(
            "EVAL",
            _LUA_REVOKE_MATCHING,
            2,
            k1,
            k2,
            mode,
            f"{self._keys.base}:sess:",
            f"{self._keys.base}:rot:",
        )
        return int(res)

    async def begin_rotation(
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
        lease_ms = max(1, math.ceil(lease_ttl_seconds * 1000))
        status = _decode_str(
            await self._client.execute(
                "EVAL",
                _LUA_BEGIN_ROTATION,
                2,
                self._keys.sess(session_id),
                self._keys.rot(session_id),
                old_refresh_digest,
                owner,
                old_refresh_digest,
                lease_ms,
                operation_id or "",
                source_generation,
                protocol_version,
                binding_key_id or "",
            )
        )
        if status == "missing":
            return RotationClaim(status="missing")
        session = await self.get(session_id)
        raw_rot = _decode_str(await self._client.execute("GET", self._keys.rot(session_id)))
        record = _parse_rotation_record(raw_rot) if raw_rot else None
        if status == "started":
            return RotationClaim(status="acquired", session=session, record=record)
        if status == "busy":
            return RotationClaim(status="in_progress", session=session, record=record)
        if status == "already_rotated":
            return RotationClaim(status="completed", session=session, record=record)
        return RotationClaim(status="stale", session=session, record=record)

    async def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        ttl = _ttl_ms(updated.expires_at)
        doc = _encrypt_session(self._aead, updated)
        res = await self._client.execute(
            "EVAL",
            _LUA_COMPLETE_ROTATION,
            2,
            self._keys.sess(session_id),
            self._keys.rot(session_id),
            owner,
            old_refresh_digest,
            doc,
            ttl,
            updated.version,
        )
        return int(res) == 1

    async def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        await self._client.execute(
            "EVAL", _LUA_ABANDON_ROTATION, 1, self._keys.rot(session_id), owner
        )


class RedisBackChannelStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._client = SyncRedisClient(
            redis_url, socket_timeout=socket_timeout, ssl_context=ssl_context
        )
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    def close(self) -> None:
        self._client.close()

    def begin(self, jti: str, expires_at: datetime) -> str:
        ttl = max(1000, _ttl_ms(expires_at))
        return cast(
            str,
            _decode_str(self._client.execute("EVAL", _LUA_BCL_BEGIN, 1, self._keys.bcl(jti), ttl)),
        )

    def complete(self, jti: str) -> None:
        self._client.execute("EVAL", _LUA_BCL_COMPLETE, 1, self._keys.bcl(jti), 86400000)

    def abandon(self, jti: str) -> None:
        self._client.execute("DEL", self._keys.bcl(jti))


class AsyncRedisBackChannelStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._client = AsyncRedisClient(
            redis_url, socket_timeout=socket_timeout, ssl_context=ssl_context
        )
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    async def aclose(self) -> None:
        await self._client.aclose()

    async def begin(self, jti: str, expires_at: datetime) -> str:
        ttl = max(1000, _ttl_ms(expires_at))
        res = await self._client.execute("EVAL", _LUA_BCL_BEGIN, 1, self._keys.bcl(jti), ttl)
        return cast(str, _decode_str(res))

    async def complete(self, jti: str) -> None:
        await self._client.execute("EVAL", _LUA_BCL_COMPLETE, 1, self._keys.bcl(jti), 86400000)

    async def abandon(self, jti: str) -> None:
        await self._client.execute("DEL", self._keys.bcl(jti))


class RedisReplayGuard:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = SyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    def close(self) -> None:
        self._client.close()

    def consume(self, jti: str, expires_at: datetime) -> bool:
        ttl = max(1000, _ttl_ms(expires_at))
        res = self._client.execute("SET", self._keys.replay(jti), "1", "NX", "PX", ttl)
        return res is not None


class AsyncRedisReplayGuard:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = AsyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    async def aclose(self) -> None:
        await self._client.aclose()

    async def consume(self, jti: str, expires_at: datetime) -> bool:
        ttl = max(1000, _ttl_ms(expires_at))
        res = await self._client.execute("SET", self._keys.replay(jti), "1", "NX", "PX", ttl)
        return res is not None


class RedisPendingAuthorizationStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self._client = SyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    def close(self) -> None:
        self._client.close()

    def put(self, request: AuthorizationRequest) -> None:
        ttl = max(1000, _ttl_ms(request.expires_at))
        key = self._keys.pending(request.state)
        raw = self._cipher.encrypt_text(
            json.dumps(request.to_dict(), separators=(",", ":")), aad=key
        )
        res = self._client.execute("SET", key, raw, "NX", "PX", ttl)
        if res is None:
            raise StateError("authorization state collision")

    def consume(self, state: str) -> AuthorizationRequest | None:
        key = self._keys.pending(state)
        raw = _decode_str(self._client.execute("GETDEL", key))
        if raw is None:
            return None
        req = AuthorizationRequest.from_dict(json.loads(self._cipher.decrypt_text(raw, aad=key)))
        return None if req.is_expired() else req


class AsyncRedisPendingAuthorizationStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self._client = AsyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    async def aclose(self) -> None:
        await self._client.aclose()

    async def put(self, request: AuthorizationRequest) -> None:
        ttl = max(1000, _ttl_ms(request.expires_at))
        key = self._keys.pending(request.state)
        raw = self._cipher.encrypt_text(
            json.dumps(request.to_dict(), separators=(",", ":")), aad=key
        )
        res = await self._client.execute("SET", key, raw, "NX", "PX", ttl)
        if res is None:
            raise StateError("authorization state collision")

    async def consume(self, state: str) -> AuthorizationRequest | None:
        key = self._keys.pending(state)
        raw = _decode_str(await self._client.execute("GETDEL", key))
        if raw is None:
            return None
        req = AuthorizationRequest.from_dict(json.loads(self._cipher.decrypt_text(raw, aad=key)))
        return None if req.is_expired() else req


class RedisDistributedLock:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = SyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    def close(self) -> None:
        self._client.close()

    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        ttl_ms = max(100, math.ceil(ttl_seconds * 1000))
        res = self._client.execute("SET", self._keys.lock(key), owner, "NX", "PX", ttl_ms)
        return res is not None

    def release(self, key: str, owner: str) -> bool:
        res = self._client.execute("EVAL", _LUA_LOCK_RELEASE, 1, self._keys.lock(key), owner)
        return int(res) == 1


class AsyncRedisDistributedLock:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = AsyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))

    async def aclose(self) -> None:
        await self._client.aclose()

    async def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        ttl_ms = max(100, math.ceil(ttl_seconds * 1000))
        res = await self._client.execute("SET", self._keys.lock(key), owner, "NX", "PX", ttl_ms)
        return res is not None

    async def release(self, key: str, owner: str) -> bool:
        res = await self._client.execute("EVAL", _LUA_LOCK_RELEASE, 1, self._keys.lock(key), owner)
        return int(res) == 1


class RedisDataDeletionStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        receipt_ttl_seconds: int = 86400 * 30,
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = SyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))
        self._receipt_ttl = receipt_ttl_seconds

    def close(self) -> None:
        self._client.close()

    def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        ttl = max(1000, _ttl_ms(expires_at))
        res = self._client.execute("SET", self._keys.deletion_jti(jti), "1", "NX", "PX", ttl)
        return res is not None

    def get_receipt(self, request_id: str) -> dict[str, object] | None:
        raw = _decode_str(self._client.execute("GET", self._keys.deletion_receipt(request_id)))
        if raw is None:
            return None
        data = json.loads(raw)
        return dict(data) if isinstance(data, dict) else None

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        raw = json.dumps(receipt, separators=(",", ":"))
        self._client.execute(
            "SET", self._keys.deletion_receipt(request_id), raw, "EX", self._receipt_ttl
        )


class AsyncRedisDataDeletionStore:
    def __init__(
        self,
        redis_url: str,
        *,
        config: AuthConfig | None = None,
        namespace: str | None = None,
        key_prefix: str = "lybkov_auth:v1",
        receipt_ttl_seconds: int = 86400 * 30,
        socket_timeout: float = 2.0,
    ) -> None:
        self._client = AsyncRedisClient(redis_url, socket_timeout=socket_timeout)
        self._keys = _RedisKeyspace(key_prefix, derive_namespace(config, namespace))
        self._receipt_ttl = receipt_ttl_seconds

    async def aclose(self) -> None:
        await self._client.aclose()

    async def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        ttl = max(1000, _ttl_ms(expires_at))
        res = await self._client.execute("SET", self._keys.deletion_jti(jti), "1", "NX", "PX", ttl)
        return res is not None

    async def get_receipt(self, request_id: str) -> dict[str, object] | None:
        raw = _decode_str(
            await self._client.execute("GET", self._keys.deletion_receipt(request_id))
        )
        if raw is None:
            return None
        data = json.loads(raw)
        return dict(data) if isinstance(data, dict) else None

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        raw = json.dumps(receipt, separators=(",", ":"))
        await self._client.execute(
            "SET", self._keys.deletion_receipt(request_id), raw, "EX", self._receipt_ttl
        )
