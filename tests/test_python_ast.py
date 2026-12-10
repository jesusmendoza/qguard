"""Tests for Python AST cryptographic and contextual PRNG scanner."""

from pathlib import Path

from qguard.models import AssetType
from qguard.scanners.python_ast import scan_python_ast


def test_detects_rsa_jwt_and_sensitive_prng_without_noise(tmp_path: Path) -> None:
    src = tmp_path / "auth_service.py"
    src.write_text(
        '''
import hashlib
import random
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

def create_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def issue_jwt(payload, priv):
    return jwt.encode(payload, priv, algorithm="RS256")

def generate_session_token():
    # Vulnerable: non-CSPRNG in security-sensitive function
    return "".join(str(random.randint(0, 9)) for _ in range(16))

def pick_ui_color():
    # Benign: non-security context should NOT be flagged
    return random.choice(["red", "blue", "green"])

def legacy_digest(data: bytes):
    return hashlib.md5(data).hexdigest()
''',
        encoding="utf-8",
    )

    findings = scan_python_ast(src)
    algos = [(f.asset_type, f.algorithm, f.key_size) for f in findings]

    assert (AssetType.ALGORITHM, "RSA", 2048) in algos
    assert (AssetType.ALGORITHM, "RSA", None) in algos  # jwt RS256
    assert (AssetType.ALGORITHM, "MD5", None) in algos
    assert (AssetType.RANDOMNESS, "MT19937", None) in algos

    # Ensure benign random.choice in pick_ui_color was NOT flagged
    random_findings = [f for f in findings if f.asset_type == AssetType.RANDOMNESS]
    assert len(random_findings) == 1


def test_detects_fixed_seed_always(tmp_path: Path) -> None:
    src = tmp_path / "helper.py"
    src.write_text(
        """
import random
random.seed(42)
""",
        encoding="utf-8",
    )
    findings = scan_python_ast(src)
    assert len(findings) == 1
    assert findings[0].asset_type == AssetType.RANDOMNESS
    assert findings[0].algorithm == "MT19937-FixedSeed"


def test_silences_syntax_warning_and_respects_exclude(tmp_path: Path, recwarn) -> None:  # type: ignore[no-untyped-def]
    vendor_dir = tmp_path / "vendor" / "web2py"
    vendor_dir.mkdir(parents=True)
    legacy = vendor_dir / "legacy.py"
    legacy.write_text(
        'import hashlib\nPATTERN = "\\d+\\w+"\nDIGEST = hashlib.md5(b"x").hexdigest()\n',
        encoding="utf-8",
    )

    # Without exclude: should parse without emitting SyntaxWarning
    findings = scan_python_ast(tmp_path)
    assert len(findings) == 1
    assert not [w for w in recwarn if issubclass(w.category, SyntaxWarning)]

    # With exclude: should skip vendor/web2py
    excluded_findings = scan_python_ast(tmp_path, exclude=("vendor/web2py",))
    assert excluded_findings == []
