"""Checks for the supplementary evaluation's fixed-feature empirical ceiling."""

import pytest

from evaluation.sensitivity import summarize_vectors
from vibeguard.layer4_ml.predictor import MLRiskLabel
from vibeguard.layer4_ml.trainer import TrainingExample


def test_identical_vectors_with_conflicting_labels_have_a_majority_ceiling() -> None:
    """A deterministic classifier cannot distinguish identical observations."""
    examples = tuple(
        TrainingExample(findings=(), label=label)
        for label in (
            MLRiskLabel.LOW,
            MLRiskLabel.LOW,
            MLRiskLabel.HIGH,
        )
    )
    summary = summarize_vectors(examples)
    assert summary.distinct_vectors == 1
    assert summary.conflicting_clusters == 1
    assert summary.maximum_correct == 2
    assert summary.project_count == 3


def test_empty_vector_summary_is_not_valid_evidence() -> None:
    with pytest.raises(ValueError):
        summarize_vectors(())
