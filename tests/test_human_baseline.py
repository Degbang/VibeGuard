"""Tests for the blind human-rater baseline comparison harness."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from evaluation import human_baseline

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_SURVEY_CSV = REPO_ROOT / "data" / "labeled" / "human_baseline_survey.csv"
REAL_PROJECTS_JSON = REPO_ROOT / "data" / "labeled" / "layer4_projects.json"
REAL_MODEL_CONTRACT = REPO_ROOT / "data" / "labeled" / "layer4_random_forest_contract.json"


def test_real_script_invocation_is_supervised_and_transparent_on_success() -> None:
    """Running ``python -m evaluation.human_baseline --help`` as a genuine
    subprocess (no worker env var set, so __main__ takes the supervisor
    branch) must still exit 0 - proving the supervisor wrapper added for
    this entry point adds one layer of re-exec without changing its
    observable exit-code contract. Mirrors main.py's own equivalent test;
    the generic crash/hang/token behavior itself is covered by
    tests/test_process_supervisor.py."""
    completed = subprocess.run(
        [sys.executable, "-m", "evaluation.human_baseline", "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0


def test_case_project_map_targets_exist_and_have_ground_truth_labels() -> None:
    projects = json.loads(REAL_PROJECTS_JSON.read_text(encoding="utf-8"))["projects"]
    known_project_ids = {project["project_id"] for project in projects}

    for relative_path in human_baseline.CASE_PROJECT_MAP.values():
        project_path = REPO_ROOT / relative_path
        assert project_path.is_dir(), f"{relative_path} does not exist"
        assert (
            project_path.name in known_project_ids
        ), f"{project_path.name} has no ground-truth label in layer4_projects.json"


def test_load_survey_responses_parses_real_committed_csv() -> None:
    responses = human_baseline.load_survey_responses(REAL_SURVEY_CSV)

    # Raters 1-3 plus Rater 4 (added 2026-10-26). The duplicate fifth Tally
    # submission (a second response from Rater 3) is deliberately absent.
    assert [response.rater_id for response in responses] == [
        "Rater 1",
        "Rater 2",
        "Rater 3",
        "Rater 4",
    ]
    for response in responses:
        assert response.rater_id.startswith("Rater ")
        assert set(response.ratings_by_case) == set(human_baseline.CASE_PROJECT_MAP)
        for rating in response.ratings_by_case.values():
            assert rating.lower() in {"low", "medium", "high", "critical"}


def test_end_to_end_comparison_against_real_pipeline() -> None:
    responses = human_baseline.load_survey_responses(REAL_SURVEY_CSV)
    projects = json.loads(REAL_PROJECTS_JSON.read_text(encoding="utf-8"))["projects"]
    ground_truth_by_project = {project["project_id"]: project["label"] for project in projects}

    signals_by_case = human_baseline.collect_vibeguard_signals(
        human_baseline.CASE_PROJECT_MAP,
        ground_truth_by_project=ground_truth_by_project,
        model_contract_path=REAL_MODEL_CONTRACT,
    )
    comparisons = human_baseline.build_case_comparisons(responses, signals_by_case)

    assert len(comparisons) == 20
    for comparison in comparisons:
        assert len(comparison.human_ratings) == 4
        assert 0.0 <= comparison.human_median_ordinal <= 3.0
        assert comparison.signals.layer4_predicted_label in {"low", "medium", "high", "critical"}

    # config-secret-service (Case 04): plaintext datasource credentials plus
    # a role-restricted health endpoint - every signal should agree this is
    # critical, humans included (all 4 rated High or Critical).
    case_04 = next(c for c in comparisons if c.case_id == "case_04")
    assert case_04.signals.ground_truth_label == "critical"
    assert case_04.signals.layer4_predicted_label == "critical"
    assert case_04.human_median_ordinal >= 2.0

    # Numeric severity order, not string order: medium/high must not outrank critical.
    for case_id in ("case_09", "case_14"):
        case = next(c for c in comparisons if c.case_id == case_id)
        assert case.signals.layer3_max_severity == "critical"


def test_summarize_agreement_computes_exact_and_within_one_and_excludes_missing() -> None:
    # case_a: layer3_max_severity "low" (ordinal 0) exactly matches human
    # median 0 - exact match, distance 0.
    # case_b: "high" (ordinal 2) vs human median 1 - within one level, not
    # exact, distance 1.
    # case_c: layer3_max_severity is None (a real state: a project with no
    # scored findings, e.g. clean-orders-service) - excluded, not scored
    # as either an exact match or a miss.
    comparisons = (
        _fake_comparison("case_a", human_median_ordinal=0.0, layer3_max_severity="low"),
        _fake_comparison("case_b", human_median_ordinal=1.0, layer3_max_severity="high"),
        _fake_comparison("case_c", human_median_ordinal=3.0, layer3_max_severity=None),
    )

    summary = human_baseline.summarize_agreement(
        comparisons,
        signal_name="test signal",
        signal_selector=lambda c: c.signals.layer3_max_severity,
    )

    assert summary.compared_case_count == 2
    assert summary.excluded_case_count == 1
    assert summary.exact_match_count == 1
    assert summary.within_one_level_count == 2
    assert summary.mean_absolute_distance == (0 + 1) / 2
    assert summary.mean_signed_distance == (0 + 1) / 2


@pytest.mark.parametrize(
    ("label", "exact", "within_one", "absolute_distance"),
    [
        # Median 1.5 sits between Medium (1) and High (2): either counts as
        # an exact match, since neither is closer to the panel.
        ("medium", 1, 1, 0.5),
        ("high", 1, 1, 0.5),
        # Low (0) is one level from Medium, the nearer level - within one.
        ("low", 0, 1, 1.5),
        # Critical (3) is one level from High - within one, not exact.
        ("critical", 0, 1, 1.5),
    ],
)
def test_summarize_agreement_treats_a_split_median_as_either_neighbouring_level(
    label: str, exact: int, within_one: int, absolute_distance: float
) -> None:
    comparisons = (_fake_comparison("case_a", human_median_ordinal=1.5, layer3_max_severity=label),)

    summary = human_baseline.summarize_agreement(
        comparisons,
        signal_name="test signal",
        signal_selector=lambda c: c.signals.layer3_max_severity,
    )

    assert summary.exact_match_count == exact
    assert summary.within_one_level_count == within_one
    # The mean distances stay measured against the median itself.
    assert summary.mean_absolute_distance == absolute_distance


def test_summarize_agreement_split_median_two_levels_away_is_outside_within_one() -> None:
    # Median 0.5 (Low/Medium split) vs. Critical (3): 2 levels from the
    # nearer level, Medium - outside both buckets.
    comparisons = (
        _fake_comparison("case_a", human_median_ordinal=0.5, layer3_max_severity="critical"),
    )

    summary = human_baseline.summarize_agreement(
        comparisons,
        signal_name="test signal",
        signal_selector=lambda c: c.signals.layer3_max_severity,
    )

    assert summary.exact_match_count == 0
    assert summary.within_one_level_count == 0


def test_summarize_inter_rater_agreement_computes_spread_buckets() -> None:
    # case_a: all 3 raters agreed exactly (spread=0).
    # case_b: raters were 1 ordinal level apart at most (spread=1).
    # case_c: raters disagreed by 2+ ordinal levels (spread=2) - outside
    # both the exact and within-one-level buckets.
    comparisons = (
        _fake_comparison("case_a", human_median_ordinal=0.0, layer3_max_severity="low", spread=0),
        _fake_comparison("case_b", human_median_ordinal=1.0, layer3_max_severity="low", spread=1),
        _fake_comparison("case_c", human_median_ordinal=1.0, layer3_max_severity="low", spread=2),
    )

    summary = human_baseline.summarize_inter_rater_agreement(comparisons)

    assert summary.case_count == 3
    assert summary.rater_count == 3
    assert summary.exact_agreement_count == 1
    assert summary.within_one_level_count == 2
    assert summary.mean_spread == (0 + 1 + 2) / 3
    assert summary.max_spread == 2


def test_summarize_inter_rater_agreement_rejects_mixed_rater_counts() -> None:
    comparisons = (
        _fake_comparison("case_a", human_median_ordinal=0.0, layer3_max_severity="low"),
        _fake_comparison(
            "case_b",
            human_median_ordinal=0.0,
            layer3_max_severity="low",
            human_ratings=("low", "low"),
        ),
    )

    with pytest.raises(ValueError, match="same number of human ratings"):
        human_baseline.summarize_inter_rater_agreement(comparisons)


def test_load_survey_responses_rejects_a_repeated_rater(tmp_path: Path) -> None:
    """A repeated rater id in the anonymised file must fail closed instead
    of doubling that rater's weight in the median. It cannot catch a raw
    export's duplicate under two name spellings (the real 2026-10-26 case),
    which has to be removed by hand before anonymising."""
    csv_path = tmp_path / "survey.csv"
    header = "Submission ID,Your name or initials," + ",".join(f"Case {i}" for i in range(1, 21))
    row = ",".join("Low" for _ in range(20))
    csv_path.write_text(f"{header}\na,Rater 1,{row}\nb,Rater 2,{row}\nc,Rater 1,{row}\n")

    with pytest.raises(ValueError, match="'Rater 1' appears more than once"):
        human_baseline.load_survey_responses(csv_path)


def test_load_survey_responses_rejects_empty_file(tmp_path: Path) -> None:
    csv_path = tmp_path / "empty.csv"
    csv_path.write_text("")

    with pytest.raises(ValueError, match="is empty"):
        human_baseline.load_survey_responses(csv_path)


def test_load_survey_responses_rejects_wrong_case_column_count(tmp_path: Path) -> None:
    csv_path = tmp_path / "survey.csv"
    csv_path.write_text("Your name or initials,Case 1\nRater 1,Low\n")

    with pytest.raises(ValueError, match="expected .* case columns, found 1"):
        human_baseline.load_survey_responses(csv_path)


def test_run_all_rules_skips_a_config_file_that_failed_to_parse(tmp_path: Path) -> None:
    """Mirrors main.py's own equivalent test: a malformed config file
    alongside a valid Java file must not crash rule-running, which this
    module deliberately duplicates from main.py rather than importing,
    per its own docstring."""
    (tmp_path / "Clean.java").write_text("public class Clean {}\n")
    (tmp_path / "application.yml").write_text("a: [1, 2\nb: {\n")

    result = human_baseline.scan_directory(tmp_path)
    findings = human_baseline._run_all_rules(result)

    assert isinstance(findings, tuple)


def test_load_survey_responses_skips_a_blank_trailing_row(tmp_path: Path) -> None:
    csv_path = tmp_path / "survey.csv"
    header = "Your name or initials," + ",".join(f"Case {i}" for i in range(1, 21))
    row = "Rater 1," + ",".join("Low" for _ in range(20))
    csv_path.write_text(f"{header}\n{row}\n\n")

    responses = human_baseline.load_survey_responses(csv_path)

    assert len(responses) == 1


def test_build_json_report_returns_machine_readable_summary() -> None:
    comparisons = (
        _fake_comparison("case_a", human_median_ordinal=0.0, layer3_max_severity="low"),
        _fake_comparison("case_b", human_median_ordinal=1.0, layer3_max_severity="high"),
    )
    summaries = (
        human_baseline.summarize_agreement(
            comparisons,
            signal_name="Layer 3 max rule severity",
            signal_selector=lambda c: c.signals.layer3_max_severity,
        ),
    )
    inter_rater = human_baseline.summarize_inter_rater_agreement(comparisons)

    payload = human_baseline.build_json_report(comparisons, summaries, inter_rater)

    cases = cast(list[Mapping[str, object]], payload["cases"])
    agreement_summaries = cast(list[Mapping[str, object]], payload["agreement_summaries"])
    inter_rater_agreement = cast(Mapping[str, object], payload["inter_rater_agreement"])
    assert [case["case_id"] for case in cases] == ["case_a", "case_b"]
    assert cases[0]["ground_truth_label"] == "low"
    assert agreement_summaries[0]["signal_name"] == "Layer 3 max rule severity"
    assert inter_rater_agreement["case_count"] == 2
    assert inter_rater_agreement["rater_count"] == 3


def test_main_writes_json_report_to_file(tmp_path: Path) -> None:
    """Real end-to-end run of main() itself (not the underlying functions
    directly), using the real committed survey/dataset defaults - the
    --json-out path, not yet exercised at the main() level."""
    output_path = tmp_path / "human_baseline.json"

    exit_code = human_baseline.main(["--json-out", str(output_path)])

    assert exit_code == 0
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert len(payload["cases"]) == 20
    assert len(payload["agreement_summaries"]) == 4
    constant = payload["agreement_summaries"][-1]
    assert constant["signal_name"] == "Always medium (constant comparator)"
    assert constant["exact_match_count"] == 11
    assert constant["mean_absolute_distance"] == pytest.approx(0.70)
    assert payload["quadratic_weighted_kappa_by_rater"]["always_medium"] == [0.0] * 4


def test_main_renders_console_report_by_default(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The default (no --json-out) path renders to the console instead -
    not yet exercised at the main() level; the other test above only
    covers --json-out."""
    exit_code = human_baseline.main([])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Human Baseline - Per-Case Comparison" in output
    assert "Human Baseline - Inter-Rater Agreement" in output
    assert "4 raters" in output


def test_main_returns_nonzero_when_survey_csv_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing_csv = tmp_path / "does-not-exist.csv"

    exit_code = human_baseline.main(["--survey-csv", str(missing_csv)])

    assert exit_code == 1
    assert "Human-baseline comparison failed" in capsys.readouterr().err


def test_end_to_end_inter_rater_agreement_on_real_survey_is_computable() -> None:
    """Sanity check against the actual committed 4-rater survey, not just
    hand-picked cases - must produce a valid, in-range summary."""
    responses = human_baseline.load_survey_responses(REAL_SURVEY_CSV)
    projects = json.loads(REAL_PROJECTS_JSON.read_text(encoding="utf-8"))["projects"]
    ground_truth_by_project = {project["project_id"]: project["label"] for project in projects}
    signals_by_case = human_baseline.collect_vibeguard_signals(
        human_baseline.CASE_PROJECT_MAP,
        ground_truth_by_project=ground_truth_by_project,
        model_contract_path=REAL_MODEL_CONTRACT,
    )
    comparisons = human_baseline.build_case_comparisons(responses, signals_by_case)

    summary = human_baseline.summarize_inter_rater_agreement(comparisons)

    assert summary.case_count == 20
    assert summary.rater_count == 4
    assert 0 <= summary.exact_agreement_count <= 20
    assert summary.exact_agreement_count <= summary.within_one_level_count <= 20
    assert 0.0 <= summary.mean_spread <= 3.0
    assert 0 <= summary.max_spread <= 3


def _fake_comparison(
    case_id: str,
    *,
    human_median_ordinal: float,
    layer3_max_severity: str | None,
    spread: int = 0,
    human_ratings: tuple[str, ...] = ("low", "low", "low"),
) -> human_baseline.CaseComparison:
    return human_baseline.CaseComparison(
        case_id=case_id,
        project_id=f"{case_id}-project",
        human_ratings=human_ratings,
        human_median_ordinal=human_median_ordinal,
        human_spread=spread,
        signals=human_baseline.VibeGuardSignals(
            ground_truth_label="low",
            layer4_predicted_label="low",
            layer4_confidence=1.0,
            layer3_max_severity=layer3_max_severity,
            finding_count=0,
        ),
    )


def _survey_csv(tmp_path: Path, rows: list[tuple[str, str, str, str]]) -> Path:
    """Write a 20-case survey: rows of (submission id, respondent id, rater, rating)."""
    header = "Submission ID,Respondent ID,Your name or initials," + ",".join(
        f"Case {i:02d}" for i in range(1, 21)
    )
    lines = [header] + [
        f"{sub},{resp},{rater}," + ",".join(rating for _ in range(20))
        for sub, resp, rater, rating in rows
    ]
    csv_path = tmp_path / "survey.csv"
    csv_path.write_text("\n".join(lines) + "\n")
    return csv_path


@pytest.mark.parametrize("variant", ["rater 1", "Rater  1", " RATER 1 "])
def test_load_survey_responses_rejects_a_case_or_spacing_variant_of_a_rater(
    tmp_path: Path, variant: str
) -> None:
    # Regression (2026-10-26 independent QA): these were accepted as a
    # fifth rater, silently doubling Rater 1's weight.
    csv_path = _survey_csv(tmp_path, [("a", "r1", "Rater 1", "Low"), ("b", "r2", variant, "Low")])

    with pytest.raises(ValueError, match="appears more than once"):
        human_baseline.load_survey_responses(csv_path)


@pytest.mark.parametrize(
    ("rows", "column"),
    [
        ([("a", "r1", "Rater 1", "Low"), ("a", "r2", "Rater 2", "Low")], "Submission ID"),
        ([("a", "r1", "Rater 1", "Low"), ("b", "r1", "Rater 2", "Low")], "Respondent ID"),
    ],
)
def test_load_survey_responses_rejects_a_repeated_tally_id_under_a_new_label(
    tmp_path: Path, rows: list[tuple[str, str, str, str]], column: str
) -> None:
    csv_path = _survey_csv(tmp_path, rows)

    with pytest.raises(ValueError, match=f"{column} .* appears more than once"):
        human_baseline.load_survey_responses(csv_path)


def test_load_survey_responses_rejects_a_short_row(tmp_path: Path) -> None:
    csv_path = _survey_csv(tmp_path, [("a", "r1", "Rater 1", "Low")])
    csv_path.write_text(csv_path.read_text() + "b,r2,Rater 2,Low\n")

    with pytest.raises(ValueError, match="survey row 3 has 4 columns, expected 23"):
        human_baseline.load_survey_responses(csv_path)


@pytest.mark.parametrize("rating", ["", "Severe", "N/A"])
def test_load_survey_responses_rejects_an_invalid_rating(tmp_path: Path, rating: str) -> None:
    csv_path = _survey_csv(tmp_path, [("a", "r1", "Rater 1", rating)])

    with pytest.raises(ValueError, match="invalid rating .* for case_01"):
        human_baseline.load_survey_responses(csv_path)


def test_run_all_rules_finds_a_sql_injection(tmp_path: Path) -> None:
    """The rule runner this module mirrors from main.py must include CWE-89."""
    (tmp_path / "Repo.java").write_text(
        "public class Repo {\n"
        "    public Object byName(String name) {\n"
        "        return jdbcTemplate.queryForList(\n"
        '            "SELECT * FROM t WHERE name = \'" + name + "\'");\n'
        "    }\n"
        "}\n"
    )

    findings = human_baseline._run_all_rules(human_baseline.scan_directory(tmp_path))

    assert [f.cwe_id for f in findings] == ["CWE-89"]


@pytest.mark.parametrize(
    "pairs,expected",
    [
        (((0, 0), (1, 1), (2, 2), (3, 3)), 1.0),
        (((1, 0), (1, 1), (1, 2), (1, 3)), 0.0),
        (((0, 3), (3, 0)), -1.0),
        (((1, 1), (1, 1)), None),
        ((), None),
    ],
)
def test_quadratic_kappa_known_cases(
    pairs: tuple[tuple[int, int], ...], expected: float | None
) -> None:
    """Perfect agreement, chance agreement, reversal and degenerate panels."""
    actual = human_baseline.quadratic_weighted_kappa(pairs)
    if expected is None:
        assert actual is None
    else:
        assert actual == pytest.approx(expected)
