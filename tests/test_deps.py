"""Tests for dependency manifest scanner."""

from pathlib import Path

from qguard.scanners.deps import scan_dependencies


def test_scans_pyproject_requirements_and_package_json(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "sample"
version = "0.1.0"
dependencies = [
    "cryptography>=43.0.0",
    "fastapi>=0.115.0",
]
""",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        """
# crypto deps
pyjwt==2.9.0
requests==2.32.0
""",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        """
{
  "name": "web-app",
  "dependencies": {
    "jsonwebtoken": "^9.0.2",
    "express": "^4.19.0"
  }
}
""",
        encoding="utf-8",
    )

    findings = scan_dependencies(tmp_path)
    pkgs = {f.metadata["package"] for f in findings}
    assert pkgs == {"cryptography", "pyjwt", "jsonwebtoken"}


def test_dev_dependencies_downgraded_to_test_context(tmp_path: Path) -> None:
    from qguard.models import ContextType, RiskLevel
    from qguard.risk import evaluate_all

    (tmp_path / "package.json").write_text(
        """
{
  "name": "web-app",
  "dependencies": {
    "jsonwebtoken": "^9.0.2"
  },
  "devDependencies": {
    "node-forge": "^1.3.1"
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "sample"
version = "0.1.0"

[project.optional-dependencies]
crypto = ["cryptography>=43.0.0"]
dev = ["pyjwt>=2.9.0"]
""",
        encoding="utf-8",
    )

    evaluated = {f.metadata["package"]: (f.context, f.risk_level) for f in evaluate_all(scan_dependencies(tmp_path))}
    assert evaluated == {
        "jsonwebtoken": (ContextType.CONFIG, RiskLevel.HIGH),
        "node-forge": (ContextType.TEST, RiskLevel.LOW),
        "cryptography": (ContextType.CONFIG, RiskLevel.HIGH),
        "pyjwt": (ContextType.TEST, RiskLevel.LOW),
    }
