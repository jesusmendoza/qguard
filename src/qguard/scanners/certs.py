"""Scanner for local X.509 certificates and private keys."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from qguard.models import AssetType, ContextType, RawFinding

CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der", ".key"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".cache", "target"}


def iter_scannable_files(target: Path, extensions: set[str] | None = None) -> Iterator[Path]:
    """Yield files under target, pruning SKIP_DIRS before descending into them."""
    if target.is_file():
        if extensions is None or target.suffix.lower() in extensions:
            yield target
        return

    for root, dirs, files in os.walk(target):
        root_path = Path(root)
        dirs[:] = sorted(
            d for d in dirs if d not in SKIP_DIRS and not (root_path / d / "pyvenv.cfg").exists()
        )
        for name in sorted(files):
            file_path = root_path / name
            if extensions is None or file_path.suffix.lower() in extensions:
                yield file_path


_TEST_DIR_EXACT = {
    "test",
    "tests",
    "testdata",
    "testing",
    "__tests__",
    "spec",
    "specs",
    "fixture",
    "fixtures",
    "example",
    "examples",
    "mock",
    "mocks",
}
_NON_TEST_WORDS = {
    "latest",
    "attest",
    "contest",
    "protest",
    "detest",
    "greatest",
    "fastest",
    "shortest",
    "smartest",
    "brightest",
    "strictest",
    "softest",
    "fittest",
    "hottest",
    "wettest",
    "flattest",
    "slightest",
    "tightest",
    "lightest",
    "quietest",
    "sweetest",
    "neatest",
}


def _is_test_dir_name(name: str) -> bool:
    low = name.lower()
    if low in _TEST_DIR_EXACT:
        return True
    if low.endswith(("_test", "-test", "_tests", "-tests")):
        return True
    return low.endswith(("test", "tests")) and low not in _NON_TEST_WORDS


def _infer_context(path: Path, root: Path | None = None) -> ContextType:
    if root is not None and root.is_dir():
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
    else:
        rel = path
    for part in rel.parts[:-1]:
        if _is_test_dir_name(part):
            return ContextType.TEST
    stem = rel.stem.lower()
    if stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec")):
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


def _is_excluded(path: Path, exclude: tuple[str, ...] = ()) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    path_str = path.as_posix()
    return any(pattern in path_str for pattern in exclude)


def scan_certificates(target: Path, exclude: tuple[str, ...] = ()) -> list[RawFinding]:
    """Scan a file or directory for X.509 certificates and private keys."""
    if not target.exists():
        return []

    findings: list[RawFinding] = []
    for file_path in iter_scannable_files(target, CERT_EXTENSIONS):
        if _is_excluded(file_path, exclude):
            continue
        try:
            data = file_path.read_bytes()
        except OSError:
            continue
        context = _infer_context(file_path, root=target)
        findings.extend(_parse_certificate(data, file_path, context))
        findings.extend(_parse_private_key(data, file_path, context))
    return findings
