"""Tests for Diagnostic Contract 1.0 (T50-T52) and Data Deletion Contract 1.0 (T53-T58)."""

from __future__ import annotations

import json
import time
from uuid import uuid4

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    DataDeletionError,
    DeletionRequest,
    DeletionResult,
    ReplayDetectedError,
)
from tests.unit.conftest import (
    TEST_ISSUER,
    KeyRing,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
)


def test_diagnostics_send_rate_limit_and_unavailability_t50_t51_t52() -> None:
    calls = {"count": 0, "fail": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/applications/diagnostics/report":
            calls["count"] += 1
            if calls["fail"]:
                return json_response(503, {"error": "diag_down"})
            body = json.loads(request.content)
            assert body["contract_version"] == "1.0"
            assert body["sdk"]["name"] == "lybkov-auth"
            return json_response(
                201,
                {
                    "accepted": True,
                    "sequence": body["sequence"],
                    "received_at": "2026-12-15T00:00:00Z",
                },
            )
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        res1 = auth.diagnostics.send_report()
        assert res1 is not None and res1.accepted is True
        # Client-side rate limit respects 30s interval
        res2 = auth.diagnostics.send_report(respect_rate_limit=True)
        assert res2 is None
        assert calls["count"] == 1

        # Diagnostics outage with fail_silently=True does not break app
        calls["fail"] = True
        res3 = auth.diagnostics.send_report(respect_rate_limit=False, fail_silently=True)
        assert res3 is None


def test_data_deletion_probe_signature_replay_idempotency_and_retry_t53_to_t58(
    keyring: KeyRing,
) -> None:
    handler_calls: list[str] = []
    status_attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path.endswith("/status"):
            status_attempts["n"] += 1
            if status_attempts["n"] == 1:
                return json_response(503, {"error": "temporary"})
            return json_response(200, {"ok": True})
        return json_response(404, {})

    def delete_user(req: DeletionRequest) -> DeletionResult:
        handler_calls.append(req.user_id)
        return DeletionResult(
            personal_data_deleted=True,
            sessions_revoked=True,
            backup_restore_protected=True,
        )

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        auth.data_deletion.register_handler(delete_user)

        # T58: Readiness probe does NOT invoke deletion handler
        now = int(time.time())
        probe_jwt = keyring.sign(
            {
                "iss": TEST_ISSUER,
                "aud": "client-123",
                "iat": now,
                "exp": now + 120,
                "jti": str(uuid4()),
                "event": "user.data_deletion_probe",
                "contract_version": "1.0",
                "application_id": "app-uuid-1",
            },
            typ="data-deletion+jwt",
        )
        probe_res = auth.data_deletion.handle_request({"request": probe_jwt})
        assert probe_res == {"ready": True, "contract_version": "1.0"}
        assert handler_calls == []

        # T54: Wrong audience rejected
        bad_jwt = keyring.sign(
            {
                "iss": TEST_ISSUER,
                "aud": "other-client",
                "iat": now,
                "exp": now + 120,
                "jti": str(uuid4()),
                "event": "user.data_deletion_probe",
                "contract_version": "1.0",
                "application_id": "app-uuid-1",
            },
            typ="data-deletion+jwt",
        )
        with pytest.raises(DataDeletionError):
            auth.data_deletion.handle_request({"request": bad_jwt})

        # T53, T56, T57: Real deletion request + retry on 503 + idempotency
        req_id = str(uuid4())
        jti_1 = str(uuid4())
        del_claims = {
            "iss": TEST_ISSUER,
            "aud": "client-123",
            "iat": now,
            "exp": now + 120,
            "jti": jti_1,
            "event": "user.data_deletion_requested",
            "contract_version": "1.0",
            "application_id": "app-uuid-1",
            "request_id": req_id,
            "user_id": "user-42",
            "idempotency_key": str(uuid4()),
            "generation": 1,
            "requested_at": "2026-12-15T00:00:00Z",
        }
        del_jwt = keyring.sign(del_claims, typ="data-deletion+jwt")
        receipt1 = auth.data_deletion.handle_request({"request": del_jwt})
        assert receipt1["request_id"] == req_id
        assert receipt1["outcome"] == "completed"
        assert handler_calls == ["user-42"]
        assert status_attempts["n"] == 2  # retried once after 503

        # Idempotent repeat of same request_id returns cached receipt without re-running handler
        receipt2 = auth.data_deletion.handle_request({"request": del_jwt})
        assert receipt2 == receipt1
        assert handler_calls == ["user-42"]

        # T55: Replay of same jti with different request_id is rejected
        del_claims_replay = {**del_claims, "request_id": str(uuid4())}
        replay_jwt = keyring.sign(del_claims_replay, typ="data-deletion+jwt")
        with pytest.raises(ReplayDetectedError):
            auth.data_deletion.handle_request({"request": replay_jwt})
