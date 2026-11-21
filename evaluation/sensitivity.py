"""Supplementary Layer 4 seed sensitivity and fixed-feature collision evidence.

This descriptive analysis never selects a new seed, changes the contract, or
replaces the primary seed-42 evaluation. Seeds are explicit in every export.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from evaluation.evaluate import mcnemar_exact_test
from vibeguard.layer4_ml import (
    evaluate_baseline_severity_model,
    leave_one_out_evaluate_project_risk_model,
    load_training_examples,
)
from vibeguard.layer4_ml.predictor import build_project_features
from vibeguard.layer4_ml.trainer import TrainingExample

DEFAULT_SEEDS = (*range(20), 42)


@dataclass(frozen=True)
class VectorSummary:
    """Empirical discrimination limit for the current dataset and fixed features."""

    project_count: int
    distinct_vectors: int
    conflicting_clusters: int
    maximum_correct: int


@dataclass(frozen=True)
class SeedResult:
    """One full leave-one-out evaluation against the unchanged baseline."""

    seed: int
    correct: int
    macro_f1: float
    mcnemar_p: float


@dataclass(frozen=True)
class SensitivityReport:
    """Reproducible supplementary evidence, separate from the primary evaluation."""

    dataset_sha256: str
    vectors: VectorSummary
    seeds: tuple[SeedResult, ...]


def summarize_vectors(examples: tuple[TrainingExample, ...]) -> VectorSummary:
    """Count feature collisions and sum each cluster's majority-label count."""
    if not examples:
        raise ValueError("at least one project is required")
    groups: dict[tuple[float, ...], Counter[str]] = defaultdict(Counter)
    for example in examples:
        groups[build_project_features(example.findings).values][example.label.value] += 1
    return VectorSummary(
        project_count=len(examples),
        distinct_vectors=len(groups),
        conflicting_clusters=sum(len(counts) > 1 for counts in groups.values()),
        maximum_correct=sum(max(counts.values()) for counts in groups.values()),
    )


def evaluate_sensitivity(dataset: Path, seeds: tuple[int, ...]) -> SensitivityReport:
    """Evaluate every specified seed without choosing a winner or updating training."""
    if not seeds or len(set(seeds)) != len(seeds) or any(seed < 0 for seed in seeds):
        raise ValueError("seeds must be distinct nonnegative integers")
    examples = load_training_examples(dataset)
    baseline = evaluate_baseline_severity_model(examples)
    results: list[SeedResult] = []
    for seed in seeds:
        result = leave_one_out_evaluate_project_risk_model(examples, random_state=seed)
        results.append(
            SeedResult(
                seed=seed,
                correct=sum(item.actual == item.predicted for item in result.predictions),
                macro_f1=result.macro_f1,
                mcnemar_p=mcnemar_exact_test(result, baseline).p_value,
            )
        )
    return SensitivityReport(
        hashlib.sha256(dataset.read_bytes()).hexdigest(),
        summarize_vectors(examples),
        tuple(results),
    )


def main() -> None:
    """Write seed sensitivity as JSON to an explicitly selected evidence path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("data/labeled/layer4_projects.json"))
    parser.add_argument("--seeds", nargs="+", type=int, default=list(DEFAULT_SEEDS))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = evaluate_sensitivity(args.dataset, tuple(args.seeds))
    args.output.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
