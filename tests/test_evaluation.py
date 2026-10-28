"""Tests for the thesis-evaluation harness."""

from __future__ import annotations

import csv
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from evaluation import evaluate
from vibeguard.layer4_ml import EvaluationResult, MLRiskLabel, ProjectPrediction

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_CONTRACT_PATH = REPO_ROOT / "data" / "labeled" / "layer4_random_forest_contract.json"


def test_build_evaluation_report_uses_real_contract_and_dataset() -> None:
    report = evaluate.build_evaluation_report(REAL_CONTRACT_PATH)

    # Dataset expanded a fifth time 2026-10-11 - 14 Claude-generated
    # projects targeted at the four duplicate-feature-vector clusters
    # Case 17 traced (2026-09-10 entry). The new data alone did not give
    # "high" severity a real majority anywhere (0/13 high recall) - but
    # that result exposed the real bottleneck: _SENSITIVE_DOMAIN_KEYWORDS
    # was missing several real high/critical projects entirely. Widening
    # it (see IMPLEMENTATION_LOG.md's second 2026-10-11 entry) combined
    # with the new data gets "high" recall to 6/13 - better than the
    # keyword fix alone on the original 50 projects (4/10). A second
    # keyword-widening pass (2026-10-21, action-verb keywords) gets
    # "high" recall to 7/13 with zero per-class recall regression (64
    # projects at v1.0: leave-one-out 31/64 vs. baseline 23/64). On
    # 2026-10-28 CWE-89 replaced CWE-1035: one CWE-1035-only project left
    # and a pre-registered 16-project CWE-89 batch was added, giving 79
    # projects. Leave-one-out is 37/79 (macro-F1 0.4875) against the
    # baseline's 28/79 - see tests/test_layer4_ml.py for the full
    # confusion-matrix and per-batch evidence.
    assert report.contract_path == REAL_CONTRACT_PATH.resolve()
    assert report.dataset_path.name == "layer4_projects.json"
    assert report.example_count == 79
    assert report.in_sample.accuracy == pytest.approx(54 / 79)
    assert report.in_sample.macro_f1 == pytest.approx(0.6926742919389978)
    assert report.leave_one_out.accuracy == pytest.approx(37 / 79)
    assert report.baseline.accuracy == pytest.approx(28 / 79)
    assert report.leave_one_out.accuracy > report.baseline.accuracy
    assert len(report.leave_one_out.predictions) == report.example_count
    assert len(report.baseline.predictions) == report.example_count
    # Exact two-sided McNemar on the paired predictions (thesis Section 1.5,
    # IMPLEMENTATION_LOG 2026-10-26 and 2026-10-28): on the 79-project
    # dataset, 16 vs. 7 discordant projects gives
    # p = 2 * sum(C(23, k) for k <= 7) / 2**23 = 781312 / 8388608, so H0 is
    # not rejected at 0.05 despite the accuracy gap above (v1.0: 13 vs. 5,
    # p = 25232 / 262144).
    assert report.mcnemar.both_correct == 21
    assert report.mcnemar.model_only_correct == 16
    assert report.mcnemar.baseline_only_correct == 7
    assert report.mcnemar.both_wrong == 35
    assert report.mcnemar.p_value == pytest.approx(781312 / 8388608)
    assert report.mcnemar.significance_level == 0.05
    assert not report.mcnemar.null_hypothesis_rejected


def test_evaluation_main_renders_summary(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = evaluate.main(["--model-contract", str(REAL_CONTRACT_PATH)])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Layer 4 Dataset Overview" in output
    assert "Layer 4 Metrics" in output
    assert "Baseline (max Layer 3 severity, not learned)" in output
    assert "Leave-One-Out Predictions" in output
    assert "Leave-One-Out Confusion Matrix" in output
    assert "0.468" in output
    assert "Exact McNemar Test" in output
    assert "0.0931" in output
    assert "not rejected" in output


def test_build_json_report_returns_machine_readable_summary() -> None:
    report = evaluate.build_evaluation_report(REAL_CONTRACT_PATH)

    payload = evaluate.build_json_report(report)
    in_sample = cast(Mapping[str, object], payload["in_sample"])
    leave_one_out = cast(Mapping[str, object], payload["leave_one_out"])
    baseline = cast(Mapping[str, object], payload["baseline"])

    assert payload["contract_path"] == str(REAL_CONTRACT_PATH.resolve())
    assert payload["example_count"] == 79
    assert in_sample["accuracy"] == pytest.approx(54 / 79)
    assert leave_one_out["macro_f1"] == pytest.approx(report.leave_one_out.macro_f1)
    assert len(cast(list[object], leave_one_out["predictions"])) == 79
    assert baseline["accuracy"] == pytest.approx(28 / 79)
    assert len(cast(list[object], baseline["predictions"])) == 79
    assert payload["mcnemar"] == {
        "both_correct": 21,
        "model_only_correct": 16,
        "baseline_only_correct": 7,
        "both_wrong": 35,
        "p_value": pytest.approx(781312 / 8388608),
        "significance_level": 0.05,
        "null_hypothesis_rejected": False,
    }


def test_evaluation_main_writes_json_export(tmp_path: Path) -> None:
    output_path = tmp_path / "evaluation.json"

    exit_code = evaluate.main(
        ["--model-contract", str(REAL_CONTRACT_PATH), "--json-out", str(output_path)]
    )

    assert exit_code == 0
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["dataset_path"].endswith("layer4_projects.json")
    assert payload["in_sample"]["accuracy"] == pytest.approx(54 / 79)
    assert payload["leave_one_out"]["confusion"]
    assert payload["baseline"]["confusion"]


def test_evaluation_main_writes_csv_exports(tmp_path: Path) -> None:
    output_dir = tmp_path / "csv"

    exit_code = evaluate.main(
        ["--model-contract", str(REAL_CONTRACT_PATH), "--csv-dir", str(output_dir)]
    )

    assert exit_code == 0
    predictions_path = output_dir / "leave_one_out_predictions.csv"
    confusion_path = output_dir / "leave_one_out_confusion.csv"
    assert predictions_path.is_file()
    assert confusion_path.is_file()

    with predictions_path.open(encoding="utf-8", newline="") as handle:
        prediction_rows = list(csv.DictReader(handle))
    with confusion_path.open(encoding="utf-8", newline="") as handle:
        confusion_rows = list(csv.DictReader(handle))

    assert len(prediction_rows) == 79
    assert prediction_rows[0].keys() == {"index", "actual", "predicted", "confidence"}
    assert confusion_rows
    assert confusion_rows[0].keys() == {"actual", "predicted", "count"}


def test_evaluation_main_writes_bundle_exports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output_dir = tmp_path / "bundle-root"
    monkeypatch.setattr(evaluate, "_bundle_directory_name", lambda: "bundle-20260722-120000")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "evaluate.py",
            "--model-contract",
            str(REAL_CONTRACT_PATH),
            "--bundle-dir",
            str(output_dir),
        ],
    )
    exit_code = evaluate.main()

    assert exit_code == 0
    bundle_dir = output_dir / "bundle-20260722-120000"
    assert (bundle_dir / "evaluation.json").is_file()
    assert (bundle_dir / "evaluation.schema.json").is_file()
    assert (bundle_dir / "leave_one_out_predictions.csv").is_file()
    assert (bundle_dir / "leave_one_out_confusion.csv").is_file()
    assert (bundle_dir / "bundle_manifest.schema.json").is_file()
    readme_text = (bundle_dir / "README.txt").read_text(encoding="utf-8")
    assert "VibeGuard Evaluation Artifact Bundle" in readme_text
    assert "evaluation.schema.json" in readme_text
    assert "leave_one_out_predictions.csv" in readme_text
    assert "bundle_manifest.schema.json" in readme_text
    assert "exact two-sided McNemar test" in readme_text
    evaluation_schema = json.loads(
        (bundle_dir / "evaluation.schema.json").read_text(encoding="utf-8")
    )
    manifest = json.loads((bundle_dir / "bundle_manifest.json").read_text(encoding="utf-8"))
    manifest_schema = json.loads(
        (bundle_dir / "bundle_manifest.schema.json").read_text(encoding="utf-8")
    )
    assert evaluation_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert evaluation_schema["title"] == "VibeGuard Evaluation Report"
    assert evaluation_schema["required"] == [
        "contract_path",
        "dataset_path",
        "random_state",
        "example_count",
        "in_sample",
        "leave_one_out",
        "baseline",
        "mcnemar",
    ]
    assert evaluation_schema["properties"]["mcnemar"]["required"] == [
        "both_correct",
        "model_only_correct",
        "baseline_only_correct",
        "both_wrong",
        "p_value",
        "significance_level",
        "null_hypothesis_rejected",
    ]
    assert evaluation_schema["properties"]["leave_one_out"]["properties"]["predictions"]["items"][
        "required"
    ] == ["index", "actual", "predicted", "confidence"]
    assert manifest["export_mode"] == "bundle"
    assert manifest["contract_path"] == str(REAL_CONTRACT_PATH.resolve())
    assert manifest["dataset_path"].endswith("layer4_projects.json")
    assert manifest["bundle_directory"] == "bundle-20260722-120000"
    assert manifest_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert manifest_schema["title"] == "VibeGuard Evaluation Bundle Manifest"
    assert manifest_schema["properties"]["export_mode"]["const"] == "bundle"
    assert "emitted_files" in manifest_schema["required"]
    assert manifest["invocation_argv"] == [
        Path(sys.executable).name,
        "-m",
        "evaluation.evaluate",
        "--model-contract",
        str(REAL_CONTRACT_PATH),
        "--bundle-dir",
        str(output_dir),
    ]
    assert "evaluation.evaluate" in manifest["invocation_command"]
    assert manifest["emitted_files"] == [
        "evaluation.json",
        "evaluation.schema.json",
        "leave_one_out_predictions.csv",
        "leave_one_out_confusion.csv",
        "README.txt",
        "bundle_manifest.schema.json",
    ]


def test_evaluation_main_fails_closed_for_missing_dataset_in_contract(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_contract = tmp_path / "bad_contract.json"
    payload = json.loads(REAL_CONTRACT_PATH.read_text(encoding="utf-8"))
    payload["dataset_path"] = "missing.json"
    bad_contract.write_text(json.dumps(payload), encoding="utf-8")

    exit_code = evaluate.main(["--model-contract", str(bad_contract)])

    assert exit_code == 1
    assert "Evaluation failed:" in capsys.readouterr().err


def test_evaluation_main_fails_closed_for_unwritable_json_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output_path = tmp_path / "missing-dir" / "evaluation.json"

    exit_code = evaluate.main(
        ["--model-contract", str(REAL_CONTRACT_PATH), "--json-out", str(output_path)]
    )

    assert exit_code == 1
    assert "Evaluation failed: could not write JSON evaluation report" in capsys.readouterr().err


def test_evaluation_main_fails_closed_for_unwritable_csv_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output_path = tmp_path / "occupied"
    output_path.write_text("not a directory\n", encoding="utf-8")

    exit_code = evaluate.main(
        ["--model-contract", str(REAL_CONTRACT_PATH), "--csv-dir", str(output_path)]
    )

    assert exit_code == 1
    assert "Evaluation failed: could not write CSV evaluation report" in capsys.readouterr().err


def test_evaluation_main_fails_closed_for_uncreatable_bundle_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output_path = tmp_path / "occupied"
    output_path.write_text("not a directory\n", encoding="utf-8")

    exit_code = evaluate.main(
        ["--model-contract", str(REAL_CONTRACT_PATH), "--bundle-dir", str(output_path)]
    )

    assert exit_code == 1
    assert "Evaluation failed: could not create evaluation artifact bundle" in (
        capsys.readouterr().err
    )


def _paired_result(outcomes: list[tuple[int, bool]]) -> EvaluationResult:
    """Build an EvaluationResult from (project index, predicted correctly) pairs."""
    predictions = tuple(
        ProjectPrediction(
            index=index,
            actual=MLRiskLabel.HIGH,
            predicted=MLRiskLabel.HIGH if correct else MLRiskLabel.LOW,
            confidence=1.0,
        )
        for index, correct in outcomes
    )
    return EvaluationResult(predictions=predictions, accuracy=0.0, macro_f1=0.0, confusion=())


def _discordant_results(
    model_only: int, baseline_only: int, concordant: int = 0
) -> tuple[EvaluationResult, EvaluationResult]:
    model: list[tuple[int, bool]] = []
    baseline: list[tuple[int, bool]] = []
    index = 0
    for model_correct, baseline_correct, count in (
        (True, False, model_only),
        (False, True, baseline_only),
        (True, True, concordant),
    ):
        for _ in range(count):
            model.append((index, model_correct))
            baseline.append((index, baseline_correct))
            index += 1
    return _paired_result(model), _paired_result(baseline)


@pytest.mark.parametrize(
    ("model_only", "baseline_only", "expected_p", "rejected"),
    [
        # Hand-worked: 2 * (1/2)**6 - the smallest all-one-way split that
        # crosses 0.05.
        (6, 0, 2 / 64, True),
        # 2 * (1/2)**5 = 0.0625: one discordant project fewer does not.
        (5, 0, 2 / 32, False),
        # Direction must not matter for a two-sided test.
        (0, 6, 2 / 64, True),
        # An even split caps at 1.0 instead of doubling past it.
        (3, 3, 1.0, False),
        # No discordant projects means no evidence either way.
        (0, 0, 1.0, False),
    ],
)
def test_mcnemar_exact_test_matches_hand_worked_tables(
    model_only: int, baseline_only: int, expected_p: float, rejected: bool
) -> None:
    model, baseline = _discordant_results(model_only, baseline_only, concordant=4)

    result = evaluate.mcnemar_exact_test(model, baseline)

    assert result.model_only_correct == model_only
    assert result.baseline_only_correct == baseline_only
    assert result.both_correct == 4
    assert result.both_wrong == 0
    assert result.p_value == pytest.approx(expected_p)
    assert result.null_hypothesis_rejected is rejected


def test_mcnemar_exact_test_counts_both_wrong_projects() -> None:
    model = _paired_result([(0, False), (1, False), (2, True)])
    baseline = _paired_result([(0, False), (1, True), (2, True)])

    result = evaluate.mcnemar_exact_test(model, baseline)

    assert (result.both_correct, result.model_only_correct) == (1, 0)
    assert (result.baseline_only_correct, result.both_wrong) == (1, 1)


def test_mcnemar_exact_test_pairs_by_index_not_by_position() -> None:
    model = _paired_result([(0, True), (1, False)])
    baseline = _paired_result([(1, False), (0, True)])

    result = evaluate.mcnemar_exact_test(model, baseline)

    assert result.both_correct == 1
    assert result.both_wrong == 1
    assert result.model_only_correct == result.baseline_only_correct == 0


def test_mcnemar_exact_test_fails_closed_for_different_projects() -> None:
    model = _paired_result([(0, True), (1, True)])
    baseline = _paired_result([(0, True), (2, True)])

    with pytest.raises(ValueError, match="same project indices"):
        evaluate.mcnemar_exact_test(model, baseline)


def test_mcnemar_exact_test_fails_closed_for_different_actual_labels() -> None:
    model = _paired_result([(0, True)])
    baseline = EvaluationResult(
        predictions=(
            ProjectPrediction(
                index=0, actual=MLRiskLabel.LOW, predicted=MLRiskLabel.LOW, confidence=1.0
            ),
        ),
        accuracy=1.0,
        macro_f1=1.0,
        confusion=(),
    )

    with pytest.raises(ValueError, match="different actual labels for project 0"):
        evaluate.mcnemar_exact_test(model, baseline)


def test_mcnemar_exact_test_fails_closed_for_duplicate_index() -> None:
    model = _paired_result([(0, True), (0, False)])
    baseline = _paired_result([(0, True)])

    with pytest.raises(ValueError, match="duplicate leave-one-out project 0"):
        evaluate.mcnemar_exact_test(model, baseline)


def test_mcnemar_exact_test_fails_closed_for_empty_results() -> None:
    with pytest.raises(ValueError, match="at least one leave-one-out prediction"):
        evaluate.mcnemar_exact_test(_paired_result([]), _paired_result([]))


@pytest.mark.parametrize("significance_level", [0.0, 1.0, -0.05, 1.5])
def test_mcnemar_exact_test_rejects_invalid_significance_level(
    significance_level: float,
) -> None:
    model, baseline = _discordant_results(1, 0)

    with pytest.raises(ValueError, match="strictly between 0 and 1"):
        evaluate.mcnemar_exact_test(model, baseline, significance_level=significance_level)


def test_mcnemar_exact_test_stays_exact_for_large_discordant_counts() -> None:
    # 600 vs. 400 discordant projects: far past where float factorials
    # would overflow, so this checks the integer arithmetic path.
    model, baseline = _discordant_results(600, 400)

    result = evaluate.mcnemar_exact_test(model, baseline)

    assert 0.0 < result.p_value < 1e-9
    assert result.null_hypothesis_rejected
