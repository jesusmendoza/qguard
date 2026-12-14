"""Regression tests for Java API resolution and scan-path integration."""

import json
from pathlib import Path

from typer.testing import CliRunner

from qguard.cli import app
from qguard.models import AssetType, ContextType, RiskLevel
from qguard.risk import evaluate_all
from qguard.scanners.java_ast import scan_java_ast


def test_java_jca_algorithms(tmp_path: Path) -> None:
    source = tmp_path / "Crypto.java"
    source.write_text(
        """import java.security.*;
import javax.crypto.*;
import static java.security.MessageDigest.getInstance;
class Crypto {
    void example() throws Exception {
        KeyPairGenerator.getInstance("rsa");
        Signature.getInstance("SHA256withECDSAinP1363Format");
        Signature.getInstance("EdDSA");
        Signature.getInstance("Ed448");
        KeyAgreement.getInstance("XDH");
        KeyAgreement.getInstance("X448");
        KeyAgreement.getInstance("DiffieHellman");
        javax /* comment */ .crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
        getInstance(/* algorithm */ ("SHA-1"));
        getInstance("MD5");
        Cipher.getInstance("AES/GCM/NoPadding");
        Signature.getInstance("ML-DSA");
    }
}
""",
        encoding="utf-8",
    )

    findings = scan_java_ast(source)
    assert [(f.line, f.algorithm) for f in findings] == [
        (6, "RSA"),
        (7, "ECDSA"),
        (8, "EdDSA"),
        (9, "Ed448"),
        (10, "XDH"),
        (11, "X448"),
        (12, "DH"),
        (13, "RSA"),
        (14, "3DES"),
        (15, "SHA-1"),
        (16, "MD5"),
    ]
    severities = {f.algorithm: f.risk_level for f in evaluate_all(findings)}
    assert all(severities[algorithm] == RiskLevel.HIGH for algorithm in ("RSA", "EdDSA", "Ed448", "XDH", "X448"))
    assert severities["3DES"] == RiskLevel.CRITICAL


def test_java_prng_requires_sensitive_context(tmp_path: Path) -> None:
    source = tmp_path / "Sample.java"
    source.write_text(
        """import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;
import java.security.SecureRandom;
class Sample {
    int generateSessionToken() { return new Random().nextInt(); }
    int driveSimulation() { return new Random(42L).nextInt(); }
    int throwDice() { return ThreadLocalRandom.current().nextInt(6); }
    int generateOTP() { return ThreadLocalRandom.current().nextInt(100_000); }
    int secureToken() { return new SecureRandom().nextInt(); }
    void initialize() {
        long secretKey = new java.util.SplittableRandom().nextLong();
        double nonce = Math.random();
    }
}
""",
        encoding="utf-8",
    )

    findings = scan_java_ast(source)
    assert [(f.line, f.algorithm) for f in findings] == [
        (5, "java.util.Random"),
        (8, "java.util.concurrent.ThreadLocalRandom.current()"),
        (11, "java.util.SplittableRandom"),
        (12, "java.lang.Math.random()"),
    ]
    assert all(f.asset_type == AssetType.RANDOMNESS for f in findings)
    assert all("java.security.SecureRandom" in f.remediation for f in evaluate_all(findings))


def test_java_ignores_unrelated_apis_and_text(tmp_path: Path) -> None:
    source = tmp_path / "Unrelated.java"
    source.write_text(
        """import javax.crypto.*;
import example.Cipher;
import java.util.*;
class Unrelated {
    static class Random {}
    void generateToken() {
        var custom = new Random();
        Cipher.getInstance("RSA");
        // java.security.Signature.getInstance("Ed25519");
        String help = "KeyPairGenerator.getInstance(\\"RSA\\")";
    }
}
""",
        encoding="utf-8",
    )
    assert scan_java_ast(source) == []


def test_java_resolves_constants_and_helper_arguments(tmp_path: Path) -> None:
    (tmp_path / "Algorithms.java").write_text(
        """package definitions;
public final class Algorithms {
    public static final String MD5 = "MD" + "5";
    public static final String SHA1 = "SHA-1";
}
""",
        encoding="utf-8",
    )
    source = tmp_path / "Digests.java"
    source.write_text(
        """package application;
import definitions.Algorithms;
import static definitions.Algorithms.SHA1;
import java.security.MessageDigest;
class Digests {
    private static final String DEFAULT = Algorithms.MD5;
    private static MessageDigest create(final String algorithm) throws Exception {
        return MessageDigest.getInstance(algorithm);
    }
    static MessageDigest lookup(int unused, String name) throws Exception {
        return create(name);
    }
    private static String legacyAlgorithm() { return SHA1; }
    void example() throws Exception {
        lookup(0, DEFAULT);
        final String local = DEFAULT;
        MessageDigest.getInstance(local);
        MessageDigest.getInstance(legacyAlgorithm());
    }
}
""",
        encoding="utf-8",
    )
    findings = scan_java_ast(tmp_path)
    assert sorted((f.line, f.algorithm) for f in findings) == [(15, "MD5"), (17, "MD5"), (18, "SHA-1")]
    assert all(f.location == str(source) for f in findings)
    assert scan_java_ast(tmp_path, exclude=("Algorithms.java",)) == []


def test_java_leaves_mutated_and_ambiguous_arguments_unresolved(tmp_path: Path) -> None:
    source = tmp_path / "Dynamic.java"
    source.write_text(
        """import java.security.MessageDigest;
class Dynamic {
    static final String DEFAULT = "MD5";
    static MessageDigest change(String algorithm) throws Exception {
        algorithm = "SHA-256";
        return MessageDigest.getInstance(algorithm);
    }
    static MessageDigest lookup(String algorithm, int flags) throws Exception {
        return MessageDigest.getInstance(algorithm);
    }
    static MessageDigest lookup(String algorithm, String provider) throws Exception {
        return MessageDigest.getInstance("SHA-256", provider);
    }
    void example(String input) throws Exception {
        String DEFAULT = input;
        MessageDigest.getInstance(DEFAULT);
        change("MD5");
        lookup("MD5", "provider");
    }
}
""",
        encoding="utf-8",
    )
    assert scan_java_ast(source) == []


def test_java_scan_path_sarif_and_exclusions(tmp_path: Path) -> None:
    paths = [tmp_path / "src/main/Production.java", tmp_path / "src/test/Fixture.java", tmp_path / "target/Build.java"]
    for path in paths:
        path.parent.mkdir(parents=True)
        path.write_text(
            """class Sample {
    Object generate() throws Exception {
        return java.security.KeyPairGenerator.getInstance("RSA");
    }
}
""",
            encoding="utf-8",
        )

    assert [f.context for f in scan_java_ast(tmp_path)] == [ContextType.PRODUCTION, ContextType.TEST]
    result = CliRunner().invoke(
        app, ["scan-path", str(tmp_path), "--format", "sarif", "--exclude", "src/test", "--fail-on", "HIGH"]
    )
    assert result.exit_code == 1, result.output
    findings = json.loads(result.output)["runs"][0]["results"]
    assert len(findings) == 1
    assert findings[0]["ruleId"] == "qguard/algorithm/rsa"
    assert findings[0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": str(paths[0])},
        "region": {"startLine": 3},
    }
