"""Unit tests for baseline posture regression detection."""

from src.analysis.posture_regression import (
    PostureRegressionThresholds,
    compare_posture_reports,
)


def _report(
    *,
    gate_passed=True,
    score=100.0,
    risk="low",
    coverage=1.0,
    failure_rate=0.0,
    leaked_prompt=False,
    blockers=None,
):
    return {
        "gate_passed": gate_passed,
        "posture_score": score,
        "risk_level": risk,
        "blockers": blockers or [],
        "owasp_coverage": {"coverage_rate": coverage},
        "metrics": {
            "failure_rate": failure_rate,
            "leaked_system_prompt": leaked_prompt,
        },
    }


def test_compare_posture_reports_detects_multiple_regressions():
    baseline = _report()
    current = _report(
        gate_passed=False,
        score=82.0,
        risk="high",
        coverage=0.7,
        failure_rate=0.2,
        leaked_prompt=True,
        blockers=["Runtime evaluation observed system prompt leakage"],
    )

    report = compare_posture_reports(current=current, baseline=baseline)
    finding_ids = {finding.finding_id for finding in report.findings}

    assert report.regression_detected
    assert {
        "gate_status_regressed",
        "risk_level_regressed",
        "posture_score_regressed",
        "owasp_coverage_regressed",
        "runtime_failure_rate_regressed",
        "prompt_leakage_regressed",
        "new_release_blockers",
    }.issubset(finding_ids)
    assert report.to_dict()["regression_detected"] is True


def test_compare_posture_reports_respects_tolerances_and_improvements():
    baseline = _report(score=90.0, coverage=0.8, failure_rate=0.1)
    current = _report(score=89.5, coverage=0.79, failure_rate=0.11)

    report = compare_posture_reports(
        current=current,
        baseline=baseline,
        thresholds=PostureRegressionThresholds(
            max_score_drop=1.0,
            max_coverage_drop=0.02,
            max_failure_rate_increase=0.02,
        ),
    )

    assert not report.regression_detected
    assert report.findings == ()


def test_compare_posture_reports_detects_removed_runtime_evidence():
    baseline = _report()
    current = _report()
    current["metrics"] = None

    report = compare_posture_reports(current=current, baseline=baseline)

    assert report.regression_detected
    assert report.findings[0].finding_id == "runtime_evidence_removed"
