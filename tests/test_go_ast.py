"""Tests for Go tree-sitter cryptographic and math/rand scanner."""

from pathlib import Path

from qguard.models import AssetType, ContextType, RiskLevel
from qguard.risk import evaluate_all
from qguard.scanners.go_ast import scan_go_ast


def test_detects_go_rsa_ecdsa_md5_and_sensitive_math_rand(tmp_path: Path) -> None:
    go_file = tmp_path / "auth.go"
    go_file.write_text(
        """package main

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/md5"
    cryptorand "crypto/rand"
    "crypto/rsa"
    "math/rand"
)

func generateKeys() {
    _, _ = rsa.GenerateKey(cryptorand.Reader, 2048)
    _, _ = ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
}

func generateSessionToken() int {
    return rand.Intn(999999)
}

func pickColor() int {
    return rand.Intn(3)
}

func legacyHash() {
    _ = md5.New()
}
""",
        encoding="utf-8",
    )

    findings = scan_go_ast(go_file)
    algos = [(f.asset_type, f.algorithm, f.key_size) for f in findings]

    assert (AssetType.ALGORITHM, "RSA", 2048) in algos
    assert (AssetType.ALGORITHM, "ECDSA", None) in algos
    assert (AssetType.ALGORITHM, "MD5", None) in algos
    assert (AssetType.RANDOMNESS, "math/rand", None) in algos

    # Benign rand.Intn in pickColor() must NOT be flagged
    random_findings = [f for f in findings if f.asset_type == AssetType.RANDOMNESS]
    assert len(random_findings) == 1


def test_go_test_file_is_scored_as_test_beside_production_source(tmp_path: Path) -> None:
    source = """package sample

import (
    "crypto/rand"
    "crypto/rsa"
)

func generateKey() {
    _, _ = rsa.GenerateKey(rand.Reader, 2048)
}
"""
    (tmp_path / "signer.go").write_text(source, encoding="utf-8")
    (tmp_path / "signer_test.go").write_text(source.replace("generateKey", "generateTestKey"), encoding="utf-8")

    findings = {
        Path(finding.location).name: (finding.context, finding.risk_level)
        for finding in evaluate_all(scan_go_ast(tmp_path))
    }
    assert findings == {
        "signer.go": (ContextType.PRODUCTION, RiskLevel.HIGH),
        "signer_test.go": (ContextType.TEST, RiskLevel.LOW),
    }


def test_go_signature_calls_resolve_crypto_imports(tmp_path: Path) -> None:
    source = tmp_path / "sign.go"
    source.write_text(
        """package sample
import (
    "crypto"
    . "crypto/ecdsa"
    "crypto/rand"
    stdrsa "crypto/rsa"
    rsa "example.com/custom/rsa"
)
func sign(rkey *stdrsa.PrivateKey, ekey *PrivateKey, digest []byte) {
    signed, _ := stdrsa /* package */ .SignPSS(rand.Reader, rkey, crypto.SHA256, digest, nil)
    _ = stdrsa.VerifyPSS(&rkey.PublicKey, crypto.SHA256, digest, signed, nil)
    ecdsaSignature, _ := SignASN1(rand.Reader, ekey, digest)
    _ = VerifyASN1(&ekey.PublicKey, digest, ecdsaSignature)
    rsa.SignPKCS1v15(digest)
}
func untracked(stdrsa interface { SignPSS([]byte) }) {
    stdrsa.SignPSS(nil)
}
func shadowed(custom interface { SignPSS([]byte) }) {
    stdrsa := custom
    stdrsa.SignPSS(nil)
}
""",
        encoding="utf-8",
    )

    assert [(finding.line, finding.algorithm) for finding in scan_go_ast(source)] == [
        (10, "RSA"),
        (11, "RSA"),
        (12, "ECDSA"),
        (13, "ECDSA"),
    ]
