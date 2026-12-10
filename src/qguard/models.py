"""Core data models aligned with CycloneDX 1.6 CBOM concepts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class AssetType(StrEnum):
    """Type of cryptographic asset discovered."""

    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    KEY = "key"
    PROTOCOL = "protocol"
    RANDOMNESS = "randomness"


class RiskLevel(StrEnum):
    """Quantum & cryptographic risk severity."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ContextType(StrEnum):
    """Execution/location context used to calibrate severity and reduce false positives."""

    PRODUCTION = "production"
    TEST = "test"
    CONFIG = "config"
    DOCS = "docs"
    NETWORK = "network"


class QuantumThreatType(StrEnum):
    """Underlying quantum or classical threat model."""

    SHOR = "Shor (Asymmetric Break)"
    GROVER = "Grover (Quadratic Speedup)"
    WEAK_ENTROPY = "Predictable PRNG / Low Entropy"
    CLASSICAL_BROKEN = "Classically Broken"
    NONE = "Quantum-Resistant / Safe"


class RawFinding(BaseModel):
    """Unscored finding emitted by an individual scanner."""

    scanner: str
    asset_type: AssetType
    algorithm: str
    key_size: int | None = None
    location: str
    line: int | None = None
    context: ContextType = ContextType.PRODUCTION
    summary: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvaluatedFinding(RawFinding):
    """Finding enriched with quantum threat analysis and remediation."""

    risk_level: RiskLevel
    threat_type: QuantumThreatType
    quantum_note: str
    remediation: str
    cbom_ref: str


class ScanReport(BaseModel):
    """Top-level CBOM-aligned scan report."""

    tool: str = "qguard"
    tool_version: str = "0.1.0"
    schema_standard: str = "CycloneDX-1.6-CBOM-inspired"
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    target: str
    pqc_readiness_score: int = Field(ge=0, le=100)
    summary_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[EvaluatedFinding] = Field(default_factory=list)
