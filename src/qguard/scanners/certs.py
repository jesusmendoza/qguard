"""Scanner for local X.509 certificates and private keys."""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from qguard.models import AssetType, ContextType, RawFinding

CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".key"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}


def _infer_context(path: Path) -> ContextType:
    lower_parts = {p.lower() for p in path.parts}
    if lower_parts & {"test", "tests", "fixture", "fixtures", "example", "examples"}:
        return ContextType.TEST
    return ContextType.PRODUCTION


def _describe_public_key(pub_key: object) -> tuple[str, int | None]:
    if isinstance(pub_key, rsa.RSAPublicKey):
        return "RSA", pub_key.key_size
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub_key.curve.name}", pub_key.curve.key_size
    if isinstance(pub_key, dsa.DSAPublicKey):
        return "DSA", pub_key.key_size
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub_key, x25519.X25519PublicKey):
        return "X25519", 256
    if isinstance(pub_key, x448.X448PublicKey):
        return "X448", 448
    return type(pub_key).__name__, None


def _parse_certificate(data: bytes, path: Path, context: ContextType) -> list[RawFinding]:
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        # Handle PEM bundles with multiple certificates
        marker = b"-----END CERTIFICATE-----"
        chunks = data.split(marker)
        for chunk in chunks[:-1]:
            pem_block = chunk + marker
            try:
                certs.append(x509.load_pem_x509_certificate(pem_block))
            except ValueError:
                continue
    elif path.suffix.lower() in {".der", ".cer", ".crt"}:
        try:
            certs.append(x509.load_der_x509_certificate(data))
        except ValueError:
            return []

    findings: list[RawFinding] = []
    for cert in certs:
        algo, key_size = _describe_public_key(cert.public_key())
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
        findings.append(
            RawFinding(
                scanner="cert_scanner",
                asset_type=AssetType.CERTIFICATE,
                algorithm=algo,
                key_size=key_size,
                location=str(path),
                context=context,
                summary=f"X.509 certificate using {algo} ({key_size or '?'} bits), sig={sig_hash}",
                metadata={
                    "subject": cert.subject.rfc4514_string(),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                    "signature_hash": sig_hash,
                },
            )
        )
    return findings


def _parse_private_key(data: bytes, path: Path, context: ContextType) -> list[RawFinding]:
    if b"PRIVATE KEY-----" not in data:
        return []
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except TypeError:
        return [
            RawFinding(
                scanner="cert_scanner",
                asset_type=AssetType.KEY,
                algorithm="EncryptedPrivateKey",
                location=str(path),
                context=context,
                summary="Password-protected private key (algorithm not inspected without passphrase).",
            )
        ]
    except ValueError:
        return []

    algo, key_size = _describe_public_key(key.public_key())
    return [
        RawFinding(
            scanner="cert_scanner",
            asset_type=AssetType.KEY,
            algorithm=algo,
            key_size=key_size,
            location=str(path),
            context=context,
            summary=f"Unencrypted private key using {algo} ({key_size or '?'} bits)",
        )
    ]


def scan_certificates(target: Path) -> list[RawFinding]:
    """Scan a file or directory for X.509 certificates and private keys."""
    if not target.exists():
        return []

    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for path in target.rglob("*"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in CERT_EXTENSIONS:
                files.append(path)

    findings: list[RawFinding] = []
    for file_path in sorted(files):
        try:
            data = file_path.read_bytes()
        except OSError:
            continue
        context = _infer_context(file_path)
        findings.extend(_parse_certificate(data, file_path, context))
        findings.extend(_parse_private_key(data, file_path, context))
    return findings
