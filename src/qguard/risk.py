"""Quantum risk evaluation engine grounded in Shor/Grover resource models."""

from __future__ import annotations

import hashlib

from qguard.models import (
    ContextType,
    EvaluatedFinding,
    QuantumThreatType,
    RawFinding,
    RiskLevel,
)

_RISK_PENALTY: dict[RiskLevel, int] = {
    RiskLevel.CRITICAL: 25,
    RiskLevel.HIGH: 15,
    RiskLevel.MEDIUM: 7,
    RiskLevel.LOW: 2,
    RiskLevel.INFO: 0,
}

_SEVERITY_ORDER: dict[RiskLevel, int] = {
    RiskLevel.CRITICAL: 4,
    RiskLevel.HIGH: 3,
    RiskLevel.MEDIUM: 2,
    RiskLevel.LOW: 1,
    RiskLevel.INFO: 0,
}


def _make_cbom_ref(finding: RawFinding) -> str:
    seed = f"{finding.scanner}:{finding.asset_type}:{finding.algorithm}:{finding.location}:{finding.line}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"cbom:{finding.asset_type.value}:{digest}"


def _downgrade_for_test(level: RiskLevel) -> RiskLevel:
    if level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        return RiskLevel.LOW
    if level == RiskLevel.MEDIUM:
        return RiskLevel.INFO
    return level


def _evaluate_asymmetric(
    algo_upper: str, key_size: int | None, finding: RawFinding
) -> tuple[RiskLevel, QuantumThreatType, str, str] | None:
    if any(k in algo_upper for k in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM")):
        return (
            RiskLevel.INFO,
            QuantumThreatType.NONE,
            "NIST-standardized post-quantum or hybrid scheme resistant to Shor's algorithm.",
            "No migration required; continue monitoring NIST parameter guidance.",
        )

    if "RSA" in algo_upper:
        is_small = key_size is not None and key_size < 2048
        level = RiskLevel.CRITICAL if is_small else RiskLevel.HIGH
        note = (
            f"RSA-{key_size or '?'} is broken in polynomial time by Shor's algorithm "
            "(~4,098 logical qubits / ~20M noisy physical qubits for RSA-2048). "
            "Vulnerable to Harvest Now, Decrypt Later (HNDL)."
        )
        return (
            level,
            QuantumThreatType.SHOR,
            note,
            "Migrate key exchange to ML-KEM-768 / X25519MLKEM768 (FIPS 203) "
            "and signatures to ML-DSA-65 (FIPS 204).",
        )

    elliptic_curves = ("EC", "EDDSA", "ED25519", "ED448", "XDH", "X25519", "X448", "SECP", "P-256", "P-384")
    if any(k in algo_upper for k in elliptic_curves):
        note = (
            f"{finding.algorithm} relies on the Elliptic Curve Discrete Logarithm Problem, "
            "broken by Shor's algorithm (~2,330 logical qubits for 256-bit curves). "
            "Vulnerable to HNDL for long-lived secrets."
        )
        return (
            RiskLevel.HIGH,
            QuantumThreatType.SHOR,
            note,
            "Adopt hybrid key exchange (X25519MLKEM768) for TLS and plan migration to ML-DSA (FIPS 204).",
        )

    if "DSA" in algo_upper or algo_upper == "DH":
        return (
            RiskLevel.CRITICAL,
            QuantumThreatType.SHOR,
            f"{finding.algorithm} is vulnerable to Shor's algorithm and often uses legacy parameter sizes.",
            "Deprecate immediately; migrate to ML-KEM / ML-DSA or hybrid TLS 1.3.",
        )

    return None


def _evaluate_symmetric_or_hash(
    algo_upper: str, key_size: int | None
) -> tuple[RiskLevel, QuantumThreatType, str, str] | None:
    if any(k in algo_upper for k in ("MD5", "SHA1", "SHA-1", "DES", "RC4")):
        return (
            RiskLevel.CRITICAL,
            QuantumThreatType.CLASSICAL_BROKEN,
            f"{algo_upper} is already broken classically and offers no meaningful post-quantum margin.",
            "Replace immediately with AES-256-GCM or SHA-256/SHA-384.",
        )

    if "AES" in algo_upper:
        if key_size is not None and key_size < 256:
            return (
                RiskLevel.MEDIUM,
                QuantumThreatType.GROVER,
                f"AES-{key_size} effective security halves to ~{key_size // 2} bits under Grover's algorithm.",
                "Upgrade to AES-256-GCM to maintain >=128-bit post-quantum security margin.",
            )
        return (
            RiskLevel.INFO,
            QuantumThreatType.NONE,
            "AES-256 retains ~128-bit security against Grover's algorithm.",
            "No migration required.",
        )

    if "SHA-256" in algo_upper or "SHA256" in algo_upper:
        return (
            RiskLevel.INFO,
            QuantumThreatType.NONE,
            "SHA-256 remains acceptable for most integrity/signature uses (Grover preimage ~128-bit).",
            "Consider SHA-384/SHA-512 for high-assurance collision resistance.",
        )

    return None


def evaluate_finding(finding: RawFinding) -> EvaluatedFinding:
    """Evaluate a raw finding and assign quantum risk, threat model, and remediation."""
    algo_upper = finding.algorithm.upper()

    if finding.asset_type.value == "randomness":
        level = RiskLevel.HIGH
        threat = QuantumThreatType.WEAK_ENTROPY
        note = (
            f"{finding.algorithm} is a deterministic/non-cryptographic PRNG; "
            "outputs are predictable from a small internal state regardless of quantum hardware."
        )
        if finding.scanner == "java_ast_scanner":
            remediation = "Use `java.security.SecureRandom` to generate security-sensitive values."
        else:
            remediation = "Replace with OS-backed CSPRNG (`secrets` in Python, `crypto.randomBytes` in Node.js)."
    elif finding.asset_type.value == "protocol" and finding.metadata.get("pqc_hybrid_supported") is False:
        level = RiskLevel.HIGH
        threat = QuantumThreatType.SHOR
        note = (
            "TLS endpoint did not negotiate a PQC hybrid key exchange group (e.g., X25519MLKEM768). "
            "Recorded traffic is exposed to Harvest Now, Decrypt Later."
        )
        remediation = (
            "Enable TLS 1.3 with X25519MLKEM768 hybrid key exchange (OpenSSL 3.5+, BoringSSL, or Cloudflare/nginx PQC)."
        )
    elif finding.asset_type.value == "protocol" and finding.metadata.get("pqc_hybrid_supported") is True:
        level = RiskLevel.INFO
        threat = QuantumThreatType.NONE
        note = f"TLS endpoint negotiated PQC hybrid group {finding.algorithm}."
        remediation = "No action required; keep TLS 1.3 PQC hybrid groups enabled."
    else:
        result = _evaluate_asymmetric(algo_upper, finding.key_size, finding)
        if result is None:
            result = _evaluate_symmetric_or_hash(algo_upper, finding.key_size)
        if result is None:
            result = (
                RiskLevel.LOW,
                QuantumThreatType.NONE,
                f"Algorithm {finding.algorithm} requires manual review for PQC impact.",
                "Verify algorithm usage against NIST FIPS 203/204/205 migration guidance.",
            )
        level, threat, note, remediation = result

    if finding.context == ContextType.TEST:
        level = _downgrade_for_test(level)

    return EvaluatedFinding(
        **finding.model_dump(),
        risk_level=level,
        threat_type=threat,
        quantum_note=note,
        remediation=remediation,
        cbom_ref=_make_cbom_ref(finding),
    )


def evaluate_all(findings: list[RawFinding]) -> list[EvaluatedFinding]:
    """Evaluate and sort findings from highest to lowest risk."""
    evaluated = [evaluate_finding(f) for f in findings]
    evaluated.sort(key=lambda f: _SEVERITY_ORDER[f.risk_level], reverse=True)
    return evaluated


def compute_readiness_score(findings: list[EvaluatedFinding]) -> int:
    """Compute a 0–100 score from the severities of findings outside test code."""
    penalty = sum(_RISK_PENALTY[f.risk_level] for f in findings if f.context != ContextType.TEST)
    return max(0, 100 - penalty)


def count_by_severity(findings: list[EvaluatedFinding]) -> dict[str, int]:
    """Return finding counts keyed by RiskLevel."""
    counts = {level.value: 0 for level in RiskLevel}
    for f in findings:
        counts[f.risk_level.value] += 1
    return counts
