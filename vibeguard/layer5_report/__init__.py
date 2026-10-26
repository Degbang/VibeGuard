"""Layer 5: SHAP explainability and reporting.

Produces SHAP feature-attribution explanations for Layer 4 predictions
and renders final human-readable risk reports.
"""

from vibeguard.layer5_report.explainer import (
    ProjectRiskExplanation,
    SHAPContribution,
    explain_project_risk,
)
from vibeguard.layer5_report.plain_summary import build_plain_summary
from vibeguard.layer5_report.remediation import RemediationAdvice, build_remediation_advice
from vibeguard.layer5_report.report import (
    ProjectRiskReport,
    build_project_risk_report,
    render_console_report,
)

__all__ = [
    "ProjectRiskExplanation",
    "ProjectRiskReport",
    "RemediationAdvice",
    "SHAPContribution",
    "build_plain_summary",
    "build_project_risk_report",
    "build_remediation_advice",
    "explain_project_risk",
    "render_console_report",
]
