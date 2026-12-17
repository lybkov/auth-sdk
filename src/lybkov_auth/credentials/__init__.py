"""Application credentials and Proof-of-Possession (PoP) management."""

from .manager import AsyncCredentialsManager, CredentialsManager, apply_state_to_config
from .pop import (
    INTENT_POP_AUDIENCE,
    POP_ALG,
    POP_AUDIENCE,
    POP_TTL_SECONDS,
    compute_registration_request_hash,
    generate_instance_keypair,
    jwk_thumbprint,
    public_jwk_from_private,
    sign_intent_pop_assertion,
    sign_pop_assertion,
)

__all__ = [
    "INTENT_POP_AUDIENCE",
    "POP_ALG",
    "POP_AUDIENCE",
    "POP_TTL_SECONDS",
    "AsyncCredentialsManager",
    "CredentialsManager",
    "apply_state_to_config",
    "compute_registration_request_hash",
    "generate_instance_keypair",
    "jwk_thumbprint",
    "public_jwk_from_private",
    "sign_intent_pop_assertion",
    "sign_pop_assertion",
]
