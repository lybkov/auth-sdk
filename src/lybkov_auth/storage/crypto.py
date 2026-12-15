"""Application-level AEAD encryption helper for storage adapters."""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import SecretValue
from ..exceptions import ConfigurationError, StorageError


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
        if not payload.startswith("enc:v1:"):
            return payload
        if self._aead is None:
            raise StorageError("Encrypted storage record requires an encryption key")
        raw = base64.b64decode(payload[7:])
        nonce, ct = raw[:12], raw[12:]
        try:
            return self._aead.decrypt(nonce, ct, aad.encode("utf-8")).decode("utf-8")
        except Exception as exc:
            raise StorageError("Failed to decrypt storage record") from exc
