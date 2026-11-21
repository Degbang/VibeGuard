"""Layer 5 final risk-report data model and console rendering."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vibeguard._display import literal_text
from vibeguard.layer3_scoring import ScoredFinding
from vibeguard.layer4_ml import RiskModel
from vibeguard.layer5_report.explainer import ProjectRiskExplanation, explain_project_risk
from vibeguard.layer5_report.plain_summary import build_plain_summary
from vibeguard.layer5_report.remediation import RemediationAdvice, build_remediation_advice


@dataclass(frozen=True)
class ProjectRiskReport:
    """Final Layer 5 report for one scanned project path."""

    scan_path: Path
    scored_findings: tuple[ScoredFinding, ...]
    explanation: ProjectRiskExplanation
    remediation: tuple[RemediationAdvice, ...]


def build_project_risk_report(
    scan_path: Path,
    model: RiskModel,
    scored_findings: tuple[ScoredFinding, ...],
) -> ProjectRiskReport:
    """Build the final Layer 5 report object for one scan.

    Remediation advice is built here, not at render time, so a failure in
    it surfaces inside the caller's existing report-building error
    boundary (``main.py``'s ``ML/reporting failed``) instead of as a
    traceback after part of the report was already printed.
    """
    return ProjectRiskReport(
        scan_path=scan_path,
        scored_findings=scored_findings,
        explanation=explain_project_risk(model, scored_findings),
        remediation=build_remediation_advice(scored_findings),
    )


def render_console_report(
    report: ProjectRiskReport,
    *,
    console: Console | None = None,
    max_contributions: int = 8,
    max_summary_features: int = 3,
) -> None:
    """Render Layer 4/5 output to the console.

    Args:
        report: The built project risk report.
        console: Rich console to render to. Defaults to a new console.
        max_contributions: How many SHAP contribution rows to show in
            the attribution table. Must be non-negative.
        max_summary_features: How many top contributing features to
            describe in the plain-language summary. Must be non-negative.
    """
    if max_contributions < 0:
        raise ValueError("max_contributions must be non-negative")
    if max_summary_features < 0:
        raise ValueError("max_summary_features must be non-negative")
    target_console = console or Console()
    _render_prediction_summary(report, target_console)
    _render_shap_contributions(report.explanation, target_console, max_contributions)
    _render_plain_summary(report, target_console, max_summary_features)
    _render_remediation(report.remediation, target_console)


def _render_prediction_summary(report: ProjectRiskReport, console: Console) -> None:
    table = Table(title="VibeGuard Layer 4 - Project Risk Prediction")
    table.add_column("Scan Path", overflow="fold")
    table.add_column("Predicted Risk")
    table.add_column("Confidence")
    table.add_column("SHAP Baseline")
    table.add_row(
        literal_text(str(report.scan_path)),
        report.explanation.prediction.label.value,
        f"{report.explanation.prediction.confidence:.3f}",
        f"{report.explanation.baseline_probability:.3f}",
    )
    console.print(table)


def _render_shap_contributions(
    explanation: ProjectRiskExplanation,
    console: Console,
    max_contributions: int,
) -> None:
    table = Table(
        title=(
            "VibeGuard Layer 5 - SHAP Feature Attribution "
            f"for predicted '{explanation.prediction.label.value}' risk"
        )
    )
    table.add_column("Feature", overflow="fold")
    table.add_column("Value")
    table.add_column("SHAP Impact")
    table.add_column("Direction")

    for contribution in explanation.contributions[:max_contributions]:
        direction = "increase" if contribution.shap_value >= 0 else "decrease"
        table.add_row(
            contribution.feature_name,
            f"{contribution.feature_value:.3f}",
            f"{contribution.shap_value:.3f}",
            direction,
        )

    console.print(table)


def _render_plain_summary(
    report: ProjectRiskReport,
    console: Console,
    max_features: int,
) -> None:
    summary = build_plain_summary(report.explanation, max_features=max_features)
    if report.remediation:
        names = {f.feature.cwe_id: f.feature.cwe_name for f in report.scored_findings}
        categories = ", ".join(
            f"{item.cwe_id} ({names[item.cwe_id].replace('_', ' ')})" for item in report.remediation
        )
        summary += f" Detected candidate categories: {categories}."
    summary += " Model confidence is not the probability that the application is secure."
    console.print(Panel(summary, title="VibeGuard Layer 5 - Plain-Language Summary"))


def _render_remediation(advice: tuple[RemediationAdvice, ...], console: Console) -> None:
    if not advice:
        return
    table = Table(title="VibeGuard Layer 5 - How to Fix (highest Layer 3 score first)")
    table.add_column("Priority")
    table.add_column("CWE")
    table.add_column("Findings")
    table.add_column("Highest Severity")
    table.add_column("How to Fix", overflow="fold")
    for priority, item in enumerate(advice, start=1):
        table.add_row(
            str(priority),
            item.cwe_id,
            str(item.finding_count),
            item.highest_severity.value,
            item.advice,
        )
    console.print(table)
