"""Tests for the quantum risk evaluation engine."""

from qguard.models import AssetType, ContextType, QuantumThreatType, RawFinding, RiskLevel
from qguard.risk import compute_readiness_score, count_by_severity, evaluate_all, evaluate_finding


def test_rsa_2048_is_high_shor_and_downgraded_in_tests() -> None:
    prod = RawFinding(
        scanner="cert_scanner",
        asset_type=AssetType.CERTIFICATE,
        algorithm="RSA",
        key_size=2048,
        location="certs/prod.pem",
        context=ContextType.PRODUCTION,
        summary="RSA-2048 cert",
    )
    evaluated_prod = evaluate_finding(prod)
    assert evaluated_prod.risk_level == RiskLevel.HIGH
    assert evaluated_prod.threat_type == QuantumThreatType.SHOR

    test_ctx = prod.model_copy(update={"context": ContextType.TEST})
    evaluated_test = evaluate_finding(test_ctx)
    assert evaluated_test.risk_level == RiskLevel.LOW
    assert compute_readiness_score([evaluated_test]) == 100
    assert compute_readiness_score([evaluated_prod, evaluated_test]) == 85
    assert count_by_severity([evaluated_prod, evaluated_test])["LOW"] == 1


def test_ml_kem_and_aes_256_are_info() -> None:
    ml_kem = RawFinding(
        scanner="tls_scanner",
        asset_type=AssetType.PROTOCOL,
        algorithm="X25519MLKEM768",
        location="cloudflare.com:443",
        context=ContextType.NETWORK,
        summary="Hybrid PQC negotiated",
        metadata={"pqc_hybrid_supported": True},
    )
    aes_256 = RawFinding(
        scanner="code_scanner",
        asset_type=AssetType.ALGORITHM,
        algorithm="AES",
        key_size=256,
        location="src/crypto.py",
        summary="AES-256-GCM",
    )
    results = evaluate_all([ml_kem, aes_256])
    assert all(r.risk_level == RiskLevel.INFO for r in results)
    assert compute_readiness_score(results) == 100


def test_weak_prng_is_high_risk() -> None:
    prng = RawFinding(
        scanner="entropy_scanner",
        asset_type=AssetType.RANDOMNESS,
        algorithm="MT19937",
        location="src/auth.py",
        line=42,
        summary="random.randint used for token generation",
    )
    evaluated = evaluate_finding(prng)
    assert evaluated.risk_level == RiskLevel.HIGH
    assert evaluated.threat_type == QuantumThreatType.WEAK_ENTROPY
