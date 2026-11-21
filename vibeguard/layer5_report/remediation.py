"""Fixed remediation advice per CWE category for the Layer 5 report.

The approved proposal promised developer-facing remediation guidance in
the final report. This module provides it as a fixed lookup, one reviewed
piece of advice per target CWE category (CWE-798, CWE-284, CWE-287, CWE-20
and CWE-89). Nothing is generated per finding, so the same kind of weakness
always gets the same advice, and every line can be checked by a reader.

Categories are ordered by the highest Layer 3 score among their findings.
The "what to fix first" order therefore comes from the same deterministic
rubric that rated the findings, not from the Layer 4 model. Where each
finding is (file and line) stays in the Layers 1-3 findings table. This
module only adds how to fix each category.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from vibeguard.layer3_scoring import RiskSeverity, ScoredFinding

_ADVICE_BY_CWE: dict[str, str] = {
    "CWE-798": (
        "Remove the hardcoded value from the code or config file and load it at runtime "
        "from an environment variable or a secret manager. Treat the exposed value as "
        "compromised and rotate it."
    ),
    "CWE-284": (
        "Add an authorization check to each listed endpoint, for example @RolesAllowed "
        "or @PreAuthorize, or a matching rule in the security configuration, so only the "
        "intended callers can reach it."
    ),
    "CWE-287": (
        "Do not hand a credential back to whoever made the request: for a recovery, "
        "reset or verification flow, send it out-of-band (for example by email or SMS), "
        "and otherwise authenticate the caller first. Compare credentials in constant "
        "time, never with == (MessageDigest.isEqual for tokens, PasswordEncoder.matches "
        "for passwords)."
    ),
    "CWE-20": (
        "Check each listed request body's validation requirements. For DTOs with Bean "
        "Validation constraints, add @Valid and field constraints such as @NotBlank, "
        "@Email or @Positive. Library/JSON types need explicit schema, element or "
        "business-rule validation; @Valid alone does not create constraints."
    ),
    "CWE-89": (
        "Never build SQL text from values: use parameterised queries, with ? or :name "
        "placeholders and the values passed separately (PreparedStatement, JdbcTemplate "
        "arguments, setParameter). A column or sort order that has to vary must come "
        "from a fixed allowlist, never straight from the request."
    ),
}


@dataclass(frozen=True)
class RemediationAdvice:
    """Fix advice for one CWE category present in a scan."""

    cwe_id: str
    finding_count: int
    highest_score: int
    highest_severity: RiskSeverity
    advice: str


def build_remediation_advice(
    scored_findings: Iterable[ScoredFinding],
) -> tuple[RemediationAdvice, ...]:
    """Group scored findings by CWE and attach that category's fix advice.

    Args:
        scored_findings: Layer 3 scored findings for one scan.

    Returns:
        One entry per CWE category present, highest Layer 3 score first
        (ties broken by CWE id so the order is deterministic). Empty if
        there are no findings.

    Raises:
        ValueError: If a finding's CWE has no advice entry. Layer 2
            already rejects unknown CWEs, so this only fires if a new
            category is added without advice - it must fail loudly rather
            than leave that category out of the report.
    """
    by_cwe: dict[str, list[ScoredFinding]] = {}
    for scored in scored_findings:
        by_cwe.setdefault(scored.feature.cwe_id, []).append(scored)
    advice: list[RemediationAdvice] = []
    for cwe_id, findings in by_cwe.items():
        if cwe_id not in _ADVICE_BY_CWE:
            raise ValueError(f"no remediation advice defined for {cwe_id}")
        top = max(findings, key=lambda scored: scored.score)
        advice.append(
            RemediationAdvice(
                cwe_id=cwe_id,
                finding_count=len(findings),
                highest_score=top.score,
                highest_severity=top.severity,
                advice=_ADVICE_BY_CWE[cwe_id],
            )
        )
    return tuple(sorted(advice, key=lambda item: (-item.highest_score, item.cwe_id)))
