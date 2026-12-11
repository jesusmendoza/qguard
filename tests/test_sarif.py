"""Tests for SARIF v2.1.0 reporter."""

import json

from qguard.models import AssetType, RawFinding, ScanReport
from qguard.reporters import render_sarif
from qguard.risk import compute_readiness_score, count_by_severity, evaluate_all


def test_render_sarif_v210_structure() -> None:
    raw = [
        RawFinding(
            scanner="python_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm="RSA",
            key_size=2048,
            location="src/auth.py",
            line=12,
            summary="RSA key generation detected (2048 bits)",
        )
    ]
    evaluated = evaluate_all(raw)
    report = ScanReport(
        target=".",
        pqc_readiness_score=compute_readiness_score(evaluated),
        summary_counts=count_by_severity(evaluated),
        findings=evaluated,
    )

    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "qguard"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 1

    res = run["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/auth.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 12
