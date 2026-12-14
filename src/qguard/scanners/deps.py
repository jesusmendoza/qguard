"""Scanner for cryptographic dependencies in Python and JS/TS manifests."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import _is_excluded, iter_scannable_files

# Curated table of cryptographic packages and their PQC readiness notes
CRYPTO_PACKAGES: dict[str, tuple[str, str]] = {
    "rsa": ("RSA", "Pure-Python RSA library with no PQC support; migrate to ML-KEM/ML-DSA."),
    "ecdsa": ("ECDSA", "Classical ECDSA library with no PQC support; plan migration to ML-DSA."),
    "pyjwt": ("RSA", "JWT library commonly configured with RS256/ES256; audit asymmetric algorithms."),
    "python-jose": ("RSA", "JOSE/JWT library using classical RSA/ECDSA; audit asymmetric algorithms."),
    "paramiko": ("ECDSA", "SSH library relying on classical asymmetric key exchange/signatures."),
    "pycryptodome": ("RSA", "Supports classical RSA/ECC; no native NIST PQC (FIPS 203/204) yet."),
    "pycryptodomex": ("RSA", "Supports classical RSA/ECC; no native NIST PQC (FIPS 203/204) yet."),
    "cryptography": ("RSA", "Verify underlying OpenSSL version (>=3.5 required for native ML-KEM/ML-DSA)."),
    "pyopenssl": ("RSA", "Verify underlying OpenSSL version (>=3.5 required for native ML-KEM/ML-DSA)."),
    "node-forge": ("RSA", "JavaScript RSA/PKI library with no PQC support."),
    "jsonwebtoken": ("RSA", "Node.js JWT library; audit RS256/ES256 usage."),
    "elliptic": ("ECDSA", "JavaScript elliptic-curve library vulnerable to Shor's algorithm."),
}

_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


_DEV_DEP_GROUPS = {"dev", "test", "tests", "testing", "lint", "docs", "doc"}


def _emit_pkg(
    pkg_name: str,
    spec: str,
    path: Path,
    context: ContextType = ContextType.CONFIG,
    section: str | None = None,
) -> RawFinding | None:
    norm = _normalize_pkg(pkg_name)
    if norm not in CRYPTO_PACKAGES:
        return None
    algo, note = CRYPTO_PACKAGES[norm]
    metadata: dict[str, object] = {"package": norm, "spec": spec}
    if section:
        metadata["section"] = section
    return RawFinding(
        scanner="deps_scanner",
        asset_type=AssetType.ALGORITHM,
        algorithm=algo,
        location=str(path),
        context=context,
        summary=f"Dependency `{norm}` ({spec or 'unspecified'}) — {note}",
        metadata=metadata,
    )


def _scan_pyproject(path: Path) -> list[RawFinding]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []

    entries: list[tuple[str, ContextType, str]] = []
    project = data.get("project", {})
    if isinstance(project.get("dependencies"), list):
        entries.extend(
            (s, ContextType.CONFIG, "dependencies")
            for s in project["dependencies"]
            if isinstance(s, str)
        )
    opt = project.get("optional-dependencies", {})
    if isinstance(opt, dict):
        for group_name, group in opt.items():
            if isinstance(group, list):
                ctx = (
                    ContextType.TEST
                    if isinstance(group_name, str) and group_name.lower() in _DEV_DEP_GROUPS
                    else ContextType.CONFIG
                )
                entries.extend(
                    (s, ctx, f"optional-dependencies.{group_name}")
                    for s in group
                    if isinstance(s, str)
                )

    findings: list[RawFinding] = []
    for spec, ctx, section in entries:
        m = _PEP508_NAME_RE.match(spec)
        if m:
            f = _emit_pkg(m.group(1), spec, path, context=ctx, section=section)
            if f:
                findings.append(f)
    return findings


def _scan_requirements(path: Path) -> list[RawFinding]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    findings: list[RawFinding] = []
    for line in lines:
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith("-"):
            continue
        m = _PEP508_NAME_RE.match(stripped)
        if m:
            f = _emit_pkg(m.group(1), stripped, path)
            if f:
                findings.append(f)
    return findings


def _scan_package_json(path: Path) -> list[RawFinding]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    findings: list[RawFinding] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        ctx = ContextType.TEST if section == "devDependencies" else ContextType.CONFIG
        if isinstance(deps, dict):
            for name, ver in deps.items():
                if isinstance(name, str) and isinstance(ver, str):
                    f = _emit_pkg(name, f"{name}@{ver}", path, context=ctx, section=section)
                    if f:
                        findings.append(f)
    return findings


def scan_dependencies(target: Path, exclude: tuple[str, ...] = ()) -> list[RawFinding]:
    """Scan a file or directory for cryptographic dependencies in manifests."""
    if not target.exists():
        return []

    findings: list[RawFinding] = []
    for file_path in iter_scannable_files(target):
        if _is_excluded(file_path, exclude):
            continue
        name = file_path.name
        if name == "pyproject.toml":
            findings.extend(_scan_pyproject(file_path))
        elif name.startswith("requirements") and name.endswith(".txt"):
            findings.extend(_scan_requirements(file_path))
        elif name == "package.json":
            findings.extend(_scan_package_json(file_path))
    return findings
