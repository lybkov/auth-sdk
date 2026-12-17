"""Diagnostic Contract 1.0 models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class SdkInfo:
    name: str
    version: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version}


@dataclass(frozen=True, slots=True)
class DiagnosticCapabilities:
    credential_recovery: bool = False
    credential_rotation: bool = False
    registration_recovery: bool = False
    data_deletion: bool = False
    diagnostics_endpoint: bool = False

    def to_dict(self) -> dict[str, bool]:
        return {
            "credential_recovery": self.credential_recovery,
            "credential_rotation": self.credential_rotation,
            "registration_recovery": self.registration_recovery,
            "data_deletion": self.data_deletion,
            "diagnostics_endpoint": self.diagnostics_endpoint,
        }


@dataclass(frozen=True, slots=True)
class DiagnosticReport:
    contract_version: str
    report_id: str
    sequence: int
    reported_at: datetime
    application_version: str | None = None
    sdk: SdkInfo | None = None
    auth_api_version: str | None = None
    integration_contract_version: str | None = None
    registration_contract_version: str | None = None
    registration_recovery_contract_version: str | None = None
    data_deletion_contract_version: str | None = None
    capabilities: DiagnosticCapabilities = field(default_factory=DiagnosticCapabilities)
    registration_diagnostics: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_version": self.contract_version,
            "report_id": self.report_id,
            "sequence": self.sequence,
            "reported_at": self.reported_at.isoformat(),
            "capabilities": self.capabilities.to_dict(),
        }
        if self.application_version is not None:
            payload["application_version"] = self.application_version
        if self.sdk is not None:
            payload["sdk"] = self.sdk.to_dict()
        if self.auth_api_version is not None:
            payload["auth_api_version"] = self.auth_api_version
        if self.integration_contract_version is not None:
            payload["integration_contract_version"] = self.integration_contract_version
        if self.registration_contract_version is not None:
            payload["registration_contract_version"] = self.registration_contract_version
        if self.registration_recovery_contract_version is not None:
            payload["registration_recovery_contract_version"] = (
                self.registration_recovery_contract_version
            )
        if self.data_deletion_contract_version is not None:
            payload["data_deletion_contract_version"] = self.data_deletion_contract_version
        if self.registration_diagnostics is not None:
            payload["registration_diagnostics"] = dict(self.registration_diagnostics)
        return payload


@dataclass(frozen=True, slots=True)
class DiagnosticResult:
    accepted: bool
    sequence: int
    received_at: datetime | None = None
