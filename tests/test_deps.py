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
