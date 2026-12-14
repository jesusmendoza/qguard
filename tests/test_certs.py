"""Tests for local certificate and private key scanning."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from qguard.models import AssetType, ContextType
from qguard.scanners.certs import scan_certificates


def _generate_self_signed_cert(key: object, cn: str) -> bytes:
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())  # type: ignore[arg-type]
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_scan_rsa_cert_and_ec_key(tmp_path: Path) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert_pem = _generate_self_signed_cert(rsa_key, "example.internal")
    (tmp_path / "server.pem").write_bytes(cert_pem)

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_pem = ec_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (tmp_path / "ec.key").write_bytes(ec_pem)

    findings = scan_certificates(tmp_path)
    assert len(findings) == 2

    cert_f = next(f for f in findings if f.asset_type == AssetType.CERTIFICATE)
    assert cert_f.algorithm == "RSA"
    assert cert_f.key_size == 2048
    assert cert_f.context == ContextType.PRODUCTION

    key_f = next(f for f in findings if f.asset_type == AssetType.KEY)
    assert key_f.algorithm == "ECDSA-secp256r1"
    assert key_f.key_size == 256


def test_infer_context_handles_testdata_and_non_test_words(tmp_path: Path) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert_pem = _generate_self_signed_cert(rsa_key, "fixture.internal")

    for rel in (
        "testdata/certificate/cert.pem",
        "caddytest/leaf.pem",
        "httptest/server.pem",
        "latest/prod.pem",
        "attest/prod.pem",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(cert_pem)

    findings = {
        str(Path(f.location).relative_to(tmp_path)): f.context
        for f in scan_certificates(tmp_path)
    }
    assert findings == {
        "testdata/certificate/cert.pem": ContextType.TEST,
        "caddytest/leaf.pem": ContextType.TEST,
        "httptest/server.pem": ContextType.TEST,
        "latest/prod.pem": ContextType.PRODUCTION,
        "attest/prod.pem": ContextType.PRODUCTION,
    }
