"""Tests for JS/TS tree-sitter cryptographic and PRNG scanner."""

from pathlib import Path

from qguard.models import AssetType
from qguard.scanners.js_ast import scan_js_ast


def test_detects_js_rsa_jwt_and_sensitive_math_random(tmp_path: Path) -> None:
    js_file = tmp_path / "server.ts"
    js_file.write_text(
        """
import crypto from "crypto";
import jwt from "jsonwebtoken";

function createRsaKeys() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}

function signAuthToken(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "RS256" });
}

function generateSessionOtp() {
  return Math.floor(Math.random() * 1000000);
}

function pickRandomTheme() {
  return ["light", "dark"][Math.floor(Math.random() * 2)];
}

function legacyHash(input: string) {
  return crypto.createHash("sha1").update(input).digest("hex");
}
""",
        encoding="utf-8",
    )

    findings = scan_js_ast(js_file)
    algos = [(f.asset_type, f.algorithm, f.key_size) for f in findings]

    assert (AssetType.ALGORITHM, "RSA", 2048) in algos
    assert (AssetType.ALGORITHM, "RSA", None) in algos  # jwt RS256
    assert (AssetType.ALGORITHM, "SHA1", None) in algos
    assert (AssetType.RANDOMNESS, "Math.random", None) in algos

    # Benign Math.random in pickRandomTheme should NOT be flagged
    random_findings = [f for f in findings if f.asset_type == AssetType.RANDOMNESS]
    assert len(random_findings) == 1
