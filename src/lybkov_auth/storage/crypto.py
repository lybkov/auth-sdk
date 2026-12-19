"""Application-level AEAD encryption helper for storage adapters."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import SecretValue
from ..exceptions import ConfigurationError, StorageError


def require_storage_key(key: SecretValue | bytes | None) -> bytes:
    """Accept 32 raw bytes or a Base64-encoded key from secret configuration."""
    if isinstance(key, SecretValue):
        try:
            key = base64.b64decode(key.get_secret_value(), validate=True)
        except (ValueError, binascii.Error):
            raise ConfigurationError("Storage encryption key must be valid Base64") from None
    if not isinstance(key, bytes) or len(key) != 32:
        raise ConfigurationError("Storage encryption requires a 32-byte key")
    return key


def generate_storage_key() -> SecretValue:
    """Generate an independent 256-bit key for storage in a secret manager.

    Callers must persist the result separately from encrypted data. The SDK
    never installs or saves this key automatically.
    """
    return SecretValue(base64.b64encode(os.urandom(32)).decode("ascii"))


class StorageCipher:
    """Optional AES-256-GCM cipher for credentials and session payloads at rest."""

    def __init__(self, key: SecretValue | bytes | None = None) -> None:
        if key is None:
            self._aead: AESGCM | None = None
        else:
            raw = key.get_secret_value().encode("utf-8") if isinstance(key, SecretValue) else key
            if not raw:
                raise ConfigurationError("Storage encryption key must not be empty")
            self._aead = AESGCM(hashlib.sha256(raw).digest())

    @property
    def enabled(self) -> bool:
        return self._aead is not None

    def encrypt_text(self, plaintext: str, *, aad: str = "") -> str:
        if self._aead is None:
            return plaintext
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        return "enc:v1:" + base64.b64encode(nonce + ct).decode("ascii")

    def decrypt_text(self, payload: str, *, aad: str = "") -> str:
        if self._aead is None:
            if payload.startswith("enc:"):
                raise StorageError("Encrypted storage record requires an encryption key")
            return payload
        if not payload.startswith("enc:v1:"):
            raise StorageError("Storage record has no supported encrypted format")
        try:
            raw = base64.b64decode(payload[7:], validate=True)
            nonce, ct = raw[:12], raw[12:]
            return self._aead.decrypt(nonce, ct, aad.encode("utf-8")).decode("utf-8")
        except (binascii.Error, InvalidTag, ValueError):
            raise StorageError("Failed to decrypt storage record") from None
