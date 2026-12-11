"""Tests for Go tree-sitter cryptographic and math/rand scanner."""

from pathlib import Path

from qguard.models import AssetType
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
