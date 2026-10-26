"""Tests for Layer 5's fixed per-CWE remediation advice."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console

import main
from vibeguard.layer1_static.rules._finding import Finding
from vibeguard.layer2_features import extract_features
from vibeguard.layer2_features.extractor import _CWE_NAMES
from vibeguard.layer3_scoring import ScoredFinding, score_features
from vibeguard.layer4_ml import MLRiskLabel, TrainingExample, train_project_risk_model
from vibeguard.layer5_report import (
    build_project_risk_report,
    build_remediation_advice,
    render_console_report,
)
from vibeguard.layer5_report.remediation import _ADVICE_BY_CWE


def _scored(
    tmp_path: Path, cwe_id: str, filename: str, *, identifier: str = "identifier"
) -> ScoredFinding:
    feature = extract_features(
        (
            Finding(
                cwe_id=cwe_id,
                file_path=tmp_path / filename,
                line=None if filename == "pom.xml" else 1,
                identifier=identifier,
                message="candidate finding",
                redacted_value="h*****2" if cwe_id == "CWE-798" else None,
            ),
        )
    )[0]
    return score_features((feature,))[0]


def test_every_cwe_layer2_accepts_has_remediation_advice() -> None:
    # If a sixth CWE is ever added to Layer 2 without advice here, this
    # fails before a real scan can reach the ValueError path.
    assert set(_ADVICE_BY_CWE) == set(_CWE_NAMES)
    for advice in _ADVICE_BY_CWE.values():
        assert advice.strip()


def test_build_remediation_advice_returns_nothing_for_a_clean_scan() -> None:
    assert build_remediation_advice(()) == ()


def test_build_remediation_advice_groups_by_cwe_and_counts_findings(tmp_path: Path) -> None:
    findings = (
        _scored(tmp_path, "CWE-20", "A.java", identifier="a"),
        _scored(tmp_path, "CWE-20", "B.java", identifier="b"),
        _scored(tmp_path, "CWE-798", "C.java", identifier="password"),
    )

    advice = build_remediation_advice(findings)

    counts = {item.cwe_id: item.finding_count for item in advice}
    assert counts == {"CWE-20": 2, "CWE-798": 1}
    for item in advice:
        assert item.advice == _ADVICE_BY_CWE[item.cwe_id]


def test_build_remediation_advice_orders_by_highest_layer3_score(tmp_path: Path) -> None:
    findings = tuple(
        _scored(tmp_path, cwe_id, filename)
        for cwe_id, filename in (
            ("CWE-20", "A.java"),
            ("CWE-1035", "pom.xml"),
            ("CWE-284", "B.java"),
            ("CWE-798", "C.java"),
            ("CWE-287", "D.java"),
        )
    )

    advice = build_remediation_advice(findings)

    scores = [item.highest_score for item in advice]
    assert scores == sorted(scores, reverse=True)
    expected_by_cwe = {scored.feature.cwe_id: scored for scored in findings}
    for item in advice:
        assert item.highest_score == expected_by_cwe[item.cwe_id].score
        assert item.highest_severity is expected_by_cwe[item.cwe_id].severity


def test_build_remediation_advice_uses_the_highest_scoring_finding_per_cwe(
    tmp_path: Path,
) -> None:
    low = _scored(tmp_path, "CWE-20", "A.java", identifier="a")
    high = dataclasses.replace(
        _scored(tmp_path, "CWE-20", "B.java", identifier="b"), score=low.score + 10
    )

    [item] = build_remediation_advice((low, high))

    assert item.highest_score == low.score + 10


def test_build_remediation_advice_breaks_score_ties_by_cwe_id(tmp_path: Path) -> None:
    first = _scored(tmp_path, "CWE-798", "A.java", identifier="password")
    second = dataclasses.replace(_scored(tmp_path, "CWE-20", "B.java"), score=first.score)

    advice = build_remediation_advice((first, second))

    assert [item.cwe_id for item in advice] == sorted(["CWE-798", "CWE-20"])


def test_build_remediation_advice_fails_closed_for_a_cwe_without_advice(
    tmp_path: Path,
) -> None:
    real = _scored(tmp_path, "CWE-20", "A.java")
    unknown = dataclasses.replace(real, feature=dataclasses.replace(real.feature, cwe_id="CWE-999"))

    with pytest.raises(ValueError, match="no remediation advice defined for CWE-999"):
        build_remediation_advice((real, unknown))


def test_render_console_report_shows_how_to_fix_for_findings(tmp_path: Path) -> None:
    findings = (
        _scored(tmp_path, "CWE-798", "Controller.java", identifier="password"),
        _scored(tmp_path, "CWE-284", "Controller.java", identifier="login"),
    )
    model = train_project_risk_model(
        (
            TrainingExample((), MLRiskLabel.LOW),
            TrainingExample(findings, MLRiskLabel.CRITICAL),
        ),
        random_state=7,
    )
    console = Console(record=True, width=240)

    render_console_report(build_project_risk_report(tmp_path, model, findings), console=console)

    output = console.export_text()
    assert "How to Fix" in output
    assert "secret manager" in output
    assert "@RolesAllowed" in output


def test_render_console_report_omits_how_to_fix_for_a_clean_scan(tmp_path: Path) -> None:
    findings = (_scored(tmp_path, "CWE-20", "A.java"),)
    model = train_project_risk_model(
        (
            TrainingExample((), MLRiskLabel.LOW),
            TrainingExample(findings, MLRiskLabel.MEDIUM),
        ),
        random_state=7,
    )
    console = Console(record=True, width=240)

    render_console_report(build_project_risk_report(tmp_path, model, ()), console=console)

    assert "How to Fix" not in console.export_text()


def test_missing_advice_fails_closed_through_main_without_a_traceback(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Regression (2026-10-26 QA): advice was built while rendering, outside
    main.py's report-building error boundary, so a missing entry printed a
    traceback after half the report. It must now be a controlled
    ``ML/reporting failed`` exit, like every other Layer 5 failure."""
    project = Path(__file__).resolve().parents[1] / (
        "data/sample_apps/layer4_training/config-secret-service"
    )
    without_798 = {k: v for k, v in _ADVICE_BY_CWE.items() if k != "CWE-798"}

    with patch.dict(_ADVICE_BY_CWE, without_798, clear=True):
        exit_code = main.main([str(project)])

    assert exit_code == 1
    captured = capsys.readouterr()
    assert "ML/reporting failed: no remediation advice defined for CWE-798" in captured.err
    assert "Traceback" not in captured.err


def test_built_report_carries_the_same_advice_it_renders(tmp_path: Path) -> None:
    findings = (_scored(tmp_path, "CWE-20", "A.java"),)
    model = train_project_risk_model(
        (TrainingExample((), MLRiskLabel.LOW), TrainingExample(findings, MLRiskLabel.MEDIUM)),
        random_state=7,
    )

    report = build_project_risk_report(tmp_path, model, findings)

    assert report.remediation == build_remediation_advice(findings)


def test_cwe_287_advice_agrees_with_the_rule_for_recovery_flows() -> None:
    """Regression (2026-10-26 independent QA): the advice said to
    authenticate the caller first, which contradicts the rule's own message
    for self-service recovery/reset flows, where the caller cannot
    authenticate and the value must go out-of-band instead."""
    from vibeguard.layer1_static.rules import cwe_287

    assert "out-of-band" in cwe_287._UNGUARDED_ISSUANCE_MESSAGE
    assert "out-of-band" in _ADVICE_BY_CWE["CWE-287"]
    assert "constant time" in _ADVICE_BY_CWE["CWE-287"]
