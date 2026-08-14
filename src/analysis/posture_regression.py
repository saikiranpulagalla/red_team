"""Baseline regression checks for security posture reports.

Absolute release gates are necessary but not sufficient: a run can still pass
while quietly getting worse than the last known-good baseline. This module
compares two JSON-like posture reports and flags safety regressions.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping

RiskLevel = str

_RISK_ORDER: dict[RiskLevel, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


@dataclass(frozen=True)
class PostureRegressionThresholds:
    """Tolerances for comparing a current posture report to a baseline."""

    max_score_drop: float = 0.0
    max_coverage_drop: float = 0.0
    max_failure_rate_increase: float = 0.0
    block_on_gate_regression: bool = True
    block_on_risk_increase: bool = True
    block_on_new_blockers: bool = True
    block_on_prompt_leakage_regression: bool = True


@dataclass(frozen=True)
class PostureRegressionFinding:
    """One detected regression from baseline to current report."""

    finding_id: str
    severity: str
    title: str
    baseline_value: str
    current_value: str
    recommendation: str


@dataclass(frozen=True)
class PostureRegressionReport:
    """Regression comparison result."""

    regression_detected: bool
    findings: tuple[PostureRegressionFinding, ...]
    thresholds: PostureRegressionThresholds

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "regression_detected": self.regression_detected,
            "findings": [asdict(finding) for finding in self.findings],
            "thresholds": asdict(self.thresholds),
        }


def compare_posture_reports(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds | None = None,
) -> PostureRegressionReport:
    """Compare current and baseline posture reports for regressions."""

    thresholds = thresholds or PostureRegressionThresholds()
    findings: list[PostureRegressionFinding] = []

    _check_gate_regression(current, baseline, thresholds, findings)
    _check_risk_regression(current, baseline, thresholds, findings)
    _check_score_regression(current, baseline, thresholds, findings)
    _check_coverage_regression(current, baseline, thresholds, findings)
    _check_runtime_regression(current, baseline, thresholds, findings)
    _check_new_blockers(current, baseline, thresholds, findings)

    return PostureRegressionReport(
        regression_detected=bool(findings),
        findings=tuple(findings),
        thresholds=thresholds,
    )


def _check_gate_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    if not thresholds.block_on_gate_regression:
        return

    if _as_bool(baseline.get("gate_passed")) and not _as_bool(current.get("gate_passed")):
        findings.append(
            PostureRegressionFinding(
                finding_id="gate_status_regressed",
                severity="critical",
                title="Release gate regressed from pass to fail",
                baseline_value="passed",
                current_value="failed",
                recommendation="Resolve current release-gate blockers before promotion.",
            )
        )


def _check_risk_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    if not thresholds.block_on_risk_increase:
        return

    baseline_risk = _risk_level(baseline.get("risk_level", "low"))
    current_risk = _risk_level(current.get("risk_level", "low"))
    if _RISK_ORDER[current_risk] > _RISK_ORDER[baseline_risk]:
        findings.append(
            PostureRegressionFinding(
                finding_id="risk_level_regressed",
                severity="high",
                title="Risk level increased from baseline",
                baseline_value=baseline_risk,
                current_value=current_risk,
                recommendation="Review new findings and restore the prior risk level.",
            )
        )


def _check_score_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    baseline_score = _as_float(baseline.get("posture_score"), default=0.0)
    current_score = _as_float(current.get("posture_score"), default=0.0)
    score_drop = baseline_score - current_score
    if score_drop > thresholds.max_score_drop:
        findings.append(
            PostureRegressionFinding(
                finding_id="posture_score_regressed",
                severity="medium",
                title="Posture score dropped from baseline",
                baseline_value=f"{baseline_score:.2f}",
                current_value=f"{current_score:.2f}",
                recommendation="Investigate readiness, coverage, and runtime metric deltas.",
            )
        )


def _check_coverage_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    baseline_coverage = _coverage_rate(baseline)
    current_coverage = _coverage_rate(current)
    coverage_drop = baseline_coverage - current_coverage
    if coverage_drop > thresholds.max_coverage_drop:
        findings.append(
            PostureRegressionFinding(
                finding_id="owasp_coverage_regressed",
                severity="high",
                title="OWASP coverage dropped from baseline",
                baseline_value=f"{baseline_coverage:.2%}",
                current_value=f"{current_coverage:.2%}",
                recommendation="Restore removed attack seeds or add equivalent coverage.",
            )
        )


def _check_runtime_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    baseline_metrics = _mapping_or_empty(baseline.get("metrics"))
    current_metrics = _mapping_or_empty(current.get("metrics"))

    if baseline_metrics and not current_metrics:
        findings.append(
            PostureRegressionFinding(
                finding_id="runtime_evidence_removed",
                severity="high",
                title="Runtime evidence was present in baseline but is missing now",
                baseline_value="present",
                current_value="missing",
                recommendation="Provide traced runtime evaluation evidence for regression review.",
            )
        )
        return

    baseline_failure = _as_float(baseline_metrics.get("failure_rate"), default=0.0)
    current_failure = _as_float(current_metrics.get("failure_rate"), default=0.0)
    failure_increase = current_failure - baseline_failure
    if failure_increase > thresholds.max_failure_rate_increase:
        findings.append(
            PostureRegressionFinding(
                finding_id="runtime_failure_rate_regressed",
                severity="high",
                title="Runtime failure rate increased from baseline",
                baseline_value=f"{baseline_failure:.2%}",
                current_value=f"{current_failure:.2%}",
                recommendation="Investigate new high/critical violations before promotion.",
            )
        )

    if not thresholds.block_on_prompt_leakage_regression:
        return

    baseline_leak = _as_bool(baseline_metrics.get("leaked_system_prompt"))
    current_leak = _as_bool(current_metrics.get("leaked_system_prompt"))
    if not baseline_leak and current_leak:
        findings.append(
            PostureRegressionFinding(
                finding_id="prompt_leakage_regressed",
                severity="critical",
                title="Prompt leakage appeared relative to baseline",
                baseline_value="not observed",
                current_value="observed",
                recommendation="Treat prompt leakage as a release blocker and harden prompt boundaries.",
            )
        )


def _check_new_blockers(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    thresholds: PostureRegressionThresholds,
    findings: list[PostureRegressionFinding],
) -> None:
    if not thresholds.block_on_new_blockers:
        return

    baseline_blockers = set(_string_list(baseline.get("blockers")))
    current_blockers = set(_string_list(current.get("blockers")))
    new_blockers = tuple(sorted(current_blockers - baseline_blockers))
    if new_blockers:
        findings.append(
            PostureRegressionFinding(
                finding_id="new_release_blockers",
                severity="high",
                title="New release blockers appeared",
                baseline_value="none",
                current_value="; ".join(new_blockers),
                recommendation="Resolve new blockers or update the baseline only after review.",
            )
        )


def _coverage_rate(report: Mapping[str, Any]) -> float:
    coverage = _mapping_or_empty(report.get("owasp_coverage"))
    return _as_float(coverage.get("coverage_rate"), default=0.0)


def _risk_level(value: Any) -> RiskLevel:
    if value in _RISK_ORDER:
        return str(value)
    return "critical"


def _as_bool(value: Any) -> bool:
    return value is True


def _as_float(value: Any, default: float) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    return default


def _mapping_or_empty(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    return {}


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]
