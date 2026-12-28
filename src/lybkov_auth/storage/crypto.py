"""Application-level AEAD encryption, key management, and key rotation for storage adapters."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from collections.abc import Iterable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..config import SecretValue
from ..exceptions import ConfigurationError, StorageError

_ENC_V1_PREFIX = "enc:v1:"
_ENC_V2_PREFIX = "enc:v2:"

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1***"),
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1***"),
    (
        re.compile(
            r"(?i)(client_secret|refresh_token|access_token|id_token|code_verifier|password|encryption_key|secret_key)"
            r"([\"']?\s*[:=]\s*[\"']?)([^\s,\"'&}]+)"
        ),
        r"\1\2***",
    ),
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S), "***PEM***"),
)


def redact_secrets(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Mask tokens, credentials, and explicit secret values in log/diagnostic strings."""
    masked = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            masked = masked.replace(secret, "***")
    for pattern, repl in _SECRET_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def _decode_base64_32(raw_b64: str) -> bytes | None:
    candidate = raw_b64.strip()
    if not candidate:
        return None
    try:
        if "-" in candidate or "_" in candidate:
            padded = candidate + "=" * (-len(candidate) % 4)
            decoded = base64.urlsafe_b64decode(padded)
            # Ensure canonical encoding (no non-base64 garbage)
            if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != candidate.rstrip(
                "="
            ):
                return None
            return decoded
        return base64.b64decode(candidate, validate=True)
    except (ValueError, binascii.Error):
        return None


def require_storage_key(key: SecretValue | bytes | None) -> bytes:
    """Accept 32 raw bytes or a Base64/URL-safe-Base64-encoded 32-byte key."""
    if isinstance(key, SecretValue):
        decoded = _decode_base64_32(key.get_secret_value())
        if decoded is None:
            raise ConfigurationError("Storage encryption key must be valid Base64")
        key = decoded
    if not isinstance(key, bytes) or len(key) != 32:
        raise ConfigurationError("Storage encryption requires a 32-byte key")
    return key


def derive_storage_key(
    secret: SecretValue | str | bytes,
    *,
    context: bytes = b"lybkov-auth-storage-v1",
) -> SecretValue:
    """Derive a domain-separated 32-byte storage key from a master secret (>=16 bytes)."""
    if isinstance(secret, SecretValue):
        raw = secret.get_secret_value().encode("utf-8")
    elif isinstance(secret, str):
        raw = secret.encode("utf-8")
    elif isinstance(secret, bytes):
        raw = secret
    else:
        raise ConfigurationError("Master secret must be SecretValue, str, or bytes")
    if len(raw) < 16:
        raise ConfigurationError("Master secret must be at least 16 bytes for key derivation")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"lybkov-auth-hkdf-salt-v1",
        info=context,
    )
    derived = hkdf.derive(raw)
    return SecretValue(base64.b64encode(derived).decode("ascii"))


def generate_storage_key() -> SecretValue:
    """Generate an independent 256-bit key for storage in a secret manager.

    Callers must persist the result separately from encrypted data. The SDK
    never installs or saves this key automatically.
    """
    return SecretValue(base64.b64encode(os.urandom(32)).decode("ascii"))


def compute_key_id(key_bytes: bytes) -> str:
    """Return a non-secret 12-char hex identifier for key rotation tracking."""
    return hashlib.sha256(b"lybkov-auth-kid:" + key_bytes).hexdigest()[:12]


def _legacy_v1_aead(key: SecretValue | bytes) -> AESGCM:
    raw = key.get_secret_value().encode("utf-8") if isinstance(key, SecretValue) else key
    return AESGCM(hashlib.sha256(raw).digest())


class StorageKeyRing:
    """Centralized key ring supporting primary encryption and previous-key decryption/rotation."""

    __slots__ = ("_keys", "_legacy_v1_aeads", "_primary_id", "_primary_key")

    def __init__(
        self,
        primary_key: SecretValue | bytes,
        *,
        previous_keys: Sequence[SecretValue | bytes] = (),
        legacy_v1_keys: Sequence[SecretValue | bytes] = (),
    ) -> None:
        primary_bytes = require_storage_key(primary_key)
        self._primary_key = primary_bytes
        self._primary_id = compute_key_id(primary_bytes)
        keys: dict[str, bytes] = {self._primary_id: primary_bytes}
        v1_aeads: list[AESGCM] = [_legacy_v1_aead(primary_key), _legacy_v1_aead(primary_bytes)]
        for prev in previous_keys:
            prev_bytes = require_storage_key(prev)
            keys.setdefault(compute_key_id(prev_bytes), prev_bytes)
            v1_aeads.append(_legacy_v1_aead(prev))
            v1_aeads.append(_legacy_v1_aead(prev_bytes))
        for leg in legacy_v1_keys:
            if isinstance(leg, SecretValue) or (isinstance(leg, bytes) and leg):
                v1_aeads.append(_legacy_v1_aead(leg))
        self._keys = keys
        self._legacy_v1_aeads = tuple(v1_aeads)

    @property
    def primary_key_id(self) -> str:
        return self._primary_id

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._keys.keys())

    def aead_for(self, key_id: str) -> AESGCM | None:
        raw = self._keys.get(key_id)
        return AESGCM(raw) if raw is not None else None

    def all_v2_aeads(self) -> tuple[tuple[str, AESGCM], ...]:
        return tuple((kid, AESGCM(raw)) for kid, raw in self._keys.items())

    def legacy_v1_aeads(self) -> tuple[AESGCM, ...]:
        return self._legacy_v1_aeads

    def __repr__(self) -> str:
        return f"StorageKeyRing(primary_key_id={self._primary_id!r}, keys={len(self._keys)})"

    def __str__(self) -> str:
        return self.__repr__()


class StorageCipher:
    """AES-256-GCM cipher with mandatory-key enforcement and key-rotation support."""

    def __init__(
        self,
        key: SecretValue | bytes | None = None,
        *,
        keyring: StorageKeyRing | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        legacy_v1_keys: Sequence[SecretValue | bytes] = (),
        require_key: bool = True,
    ) -> None:
        if keyring is not None:
            self._ring: StorageKeyRing | None = keyring
        elif key is not None:
            self._ring = StorageKeyRing(
                key,
                previous_keys=previous_keys,
                legacy_v1_keys=legacy_v1_keys,
            )
        elif require_key:
            raise ConfigurationError("Storage encryption requires a 32-byte key")
        else:
            self._ring = None

    @property
    def enabled(self) -> bool:
        return self._ring is not None

    @property
    def primary_key_id(self) -> str | None:
        return self._ring.primary_key_id if self._ring is not None else None

    def encrypt_text(self, plaintext: str, *, aad: str = "") -> str:
        if self._ring is None:
            raise StorageError("Storage encryption key is not configured")
        aead = self._ring.aead_for(self._ring.primary_key_id)
        assert aead is not None
        nonce = os.urandom(12)
        ct = aead.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        encoded = base64.b64encode(nonce + ct).decode("ascii")
        return f"{_ENC_V2_PREFIX}{self._ring.primary_key_id}:{encoded}"

    def _decrypt_v2(self, payload: str, *, aad: str) -> str:
        assert self._ring is not None
        rest = payload[len(_ENC_V2_PREFIX) :]
        if ":" not in rest:
            raise StorageError("Malformed v2 encrypted storage record")
        kid, b64_data = rest.split(":", 1)
        try:
            raw = base64.b64decode(b64_data, validate=True)
        except (binascii.Error, ValueError):
            raise StorageError("Failed to decrypt storage record") from None
        if len(raw) < 28:
            raise StorageError("Failed to decrypt storage record")
        nonce, ct = raw[:12], raw[12:]
        aad_bytes = aad.encode("utf-8")

        preferred = self._ring.aead_for(kid)
        if preferred is not None:
            try:
                return preferred.decrypt(nonce, ct, aad_bytes).decode("utf-8")
            except (InvalidTag, UnicodeDecodeError):
                pass
        for candidate_id, aead in self._ring.all_v2_aeads():
            if candidate_id == kid:
                continue
            try:
                return aead.decrypt(nonce, ct, aad_bytes).decode("utf-8")
            except (InvalidTag, UnicodeDecodeError):
                continue
        raise StorageError("Failed to decrypt storage record")

    def _decrypt_v1(self, payload: str, *, aad: str) -> str:
        assert self._ring is not None
        try:
            raw = base64.b64decode(payload[len(_ENC_V1_PREFIX) :], validate=True)
        except (binascii.Error, ValueError):
            raise StorageError("Failed to decrypt storage record") from None
        if len(raw) < 28:
            raise StorageError("Failed to decrypt storage record")
        nonce, ct = raw[:12], raw[12:]
        aad_bytes = aad.encode("utf-8")
        for aead in self._ring.legacy_v1_aeads():
            try:
                return aead.decrypt(nonce, ct, aad_bytes).decode("utf-8")
            except (InvalidTag, UnicodeDecodeError):
                continue
        raise StorageError("Failed to decrypt storage record")

    def decrypt_text(self, payload: str, *, aad: str = "") -> str:
        if self._ring is None:
            raise StorageError("Encrypted storage record requires an encryption key")
        if payload.startswith(_ENC_V2_PREFIX):
            return self._decrypt_v2(payload, aad=aad)
        if payload.startswith(_ENC_V1_PREFIX):
            return self._decrypt_v1(payload, aad=aad)
        raise StorageError("Storage record has no supported encrypted format")

    def needs_reencryption(self, payload: str) -> bool:
        """Return True if payload is plaintext, v1, or encrypted with a non-primary key."""
        if self._ring is None:
            return True
        expected_prefix = f"{_ENC_V2_PREFIX}{self._ring.primary_key_id}:"
        return not payload.startswith(expected_prefix)

    def detect_format(self, payload: str) -> str:
        if payload.startswith(_ENC_V2_PREFIX):
            return "v2"
        if payload.startswith(_ENC_V1_PREFIX):
            return "v1"
        return "plaintext"

    def decrypt_for_migration(
        self,
        payload: str,
        *,
        aad: str = "",
        allow_plaintext: bool = True,
        legacy_keys: Sequence[SecretValue | bytes] = (),
    ) -> tuple[str, str]:
        """Decrypt v2/v1/legacy or read plaintext during explicit migration."""
        fmt = self.detect_format(payload)
        if fmt == "plaintext":
            if not allow_plaintext:
                raise StorageError("Plaintext storage records are not permitted")
            return payload, "plaintext"
        if not legacy_keys:
            return self.decrypt_text(payload, aad=aad), fmt
        try:
            return self.decrypt_text(payload, aad=aad), fmt
        except StorageError:
            assert self._ring is not None
            temp_cipher = StorageCipher(
                SecretValue(base64.b64encode(os.urandom(32)).decode("ascii")),
                previous_keys=tuple(k for k in legacy_keys if _is_32_byte_key(k)),
                legacy_v1_keys=legacy_keys,
            )
            return temp_cipher.decrypt_text(payload, aad=aad), f"{fmt}_legacy"


def _is_32_byte_key(key: SecretValue | bytes) -> bool:
    try:
        require_storage_key(key)
        return True
    except ConfigurationError:
        return False
