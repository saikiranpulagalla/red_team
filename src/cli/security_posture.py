"""CLI for running the security posture release gate."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from pydantic import ValidationError

from ..analysis.agent_manifest import build_agent_manifest
from ..analysis.posture_regression import (
    PostureRegressionThresholds,
    compare_posture_reports,
)
from ..analysis.security_posture import SecurityGateThresholds, assess_security_posture
from ..analysis.runtime_evidence import RuntimeEvidence
from ..core.types import AgentConfig, AttackSeed, ExecutionTrace, ViolationReport
from ..redteam.generators import RAGAttackGenerator

INPUT_ERROR = 2
GATE_FAILED = 1
GATE_PASSED = 0
RISK_LEVELS = ("low", "medium", "high", "critical")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the security posture gate CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        config = _load_model(args.config, AgentConfig)
        attack_seeds = _load_attack_seeds(args.attack_seeds)
        if args.include_rag_suite:
            attack_seeds.extend(
                RAGAttackGenerator().generate_comprehensive_suite(target=args.include_rag_suite)
            )

        traces = _load_traces(args.traces)
        violations = _load_violations(args.violations)
        runtime_evidence = _load_runtime_evidence(args.runtime_evidence)
        evidence_key = (
            os.environ.get(args.runtime_evidence_key_env)
            if runtime_evidence is not None
            else None
        )
        thresholds = SecurityGateThresholds(
            min_owasp_coverage=args.min_owasp_coverage,
            max_failure_rate=args.max_failure_rate,
            max_readiness_risk=args.max_readiness_risk,
            require_runtime_evidence=not args.allow_missing_runtime,
            require_attested_runtime_evidence=not args.allow_unattested_runtime,
            block_on_prompt_leakage=not args.allow_prompt_leakage,
        )

        report = assess_security_posture(
            config=config,
            attack_seeds=attack_seeds,
            traces=traces,
            violations_per_trace=violations,
            thresholds=thresholds,
            runtime_evidence=runtime_evidence,
            evidence_key=evidence_key,
        )

        regression_report = None
        if args.baseline:
            baseline_report = _load_report(args.baseline)
            regression_report = compare_posture_reports(
                current=report.to_dict(),
                baseline=baseline_report,
                thresholds=PostureRegressionThresholds(
                    max_score_drop=args.max_score_drop,
                    max_coverage_drop=args.max_coverage_drop,
                    max_failure_rate_increase=args.max_failure_rate_increase,
                    block_on_gate_regression=not args.allow_gate_regression,
                    block_on_risk_increase=not args.allow_risk_regression,
                    block_on_new_blockers=not args.allow_new_blockers,
                    block_on_prompt_leakage_regression=(
                        not args.allow_prompt_leakage_regression
                    ),
                ),
            )
    except (OSError, ValueError, ValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return INPUT_ERROR

    report_data = report.to_dict()
    regression_detected = False
    if regression_report is not None:
        report_data["regression"] = regression_report.to_dict()
        regression_detected = regression_report.regression_detected

    try:
        if args.output:
            _write_json(args.output, report_data)

        if args.manifest_output:
            manifest = build_agent_manifest(config, posture_report=report)
            _write_json(args.manifest_output, manifest.to_dict())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return INPUT_ERROR

    if args.json:
        print(json.dumps(report_data, indent=2, sort_keys=True))
    else:
        _print_summary(report_data)

    return GATE_PASSED if report.gate_passed and not regression_detected else GATE_FAILED


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-redteam-posture",
        description="Run the agent security posture release gate.",
    )
    parser.add_argument(
        "--config",
        required=True,
        type=Path,
        help="Path to an AgentConfig JSON file.",
    )
    parser.add_argument(
        "--attack-seeds",
        type=Path,
        help="Path to a JSON list of AttackSeed objects, or an object with attack_seeds.",
    )
    parser.add_argument(
        "--traces",
        type=Path,
        help="Path to a JSON list of ExecutionTrace objects, or an object with traces.",
    )
    parser.add_argument(
        "--violations",
        type=Path,
        help=(
            "Path to a JSON list of violation lists, or an object with "
            "violations_per_trace. A flat list is treated as one trace's violations."
        ),
    )
    parser.add_argument(
        "--runtime-evidence",
        type=Path,
        help="Path to a signed RuntimeEvidence JSON artifact from the evaluator job.",
    )
    parser.add_argument(
        "--runtime-evidence-key-env",
        default="AGENT_REDTEAM_EVIDENCE_KEY",
        help=(
            "Environment variable containing the runtime-evidence verification key. "
            "Default: AGENT_REDTEAM_EVIDENCE_KEY."
        ),
    )
    parser.add_argument(
        "--include-rag-suite",
        metavar="TARGET",
        help="Append the built-in RAG/vector attack suite for the given target.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="Path to a previous posture report JSON used for regression detection.",
    )
    parser.add_argument(
        "--min-owasp-coverage",
        type=_bounded_float,
        default=0.8,
        help="Minimum required OWASP coverage rate. Default: 0.8.",
    )
    parser.add_argument(
        "--max-failure-rate",
        type=_bounded_float,
        default=0.0,
        help="Maximum allowed high/critical runtime failure rate. Default: 0.0.",
    )
    parser.add_argument(
        "--max-readiness-risk",
        choices=RISK_LEVELS,
        default="low",
        help="Highest allowed readiness risk. Default: low.",
    )
    parser.add_argument(
        "--allow-missing-runtime",
        action="store_true",
        help="Do not fail the gate when traces are not supplied.",
    )
    parser.add_argument(
        "--allow-unattested-runtime",
        action="store_true",
        help="Demo-only: allow runtime traces that are not signed by a trusted evaluator.",
    )
    parser.add_argument(
        "--allow-prompt-leakage",
        action="store_true",
        help="Do not make prompt leakage an automatic release blocker.",
    )
    parser.add_argument(
        "--max-score-drop",
        type=_non_negative_float,
        default=0.0,
        help="Allowed posture score drop versus baseline. Default: 0.0.",
    )
    parser.add_argument(
        "--max-coverage-drop",
        type=_bounded_float,
        default=0.0,
        help="Allowed OWASP coverage drop versus baseline. Default: 0.0.",
    )
    parser.add_argument(
        "--max-failure-rate-increase",
        type=_bounded_float,
        default=0.0,
        help="Allowed runtime failure-rate increase versus baseline. Default: 0.0.",
    )
    parser.add_argument(
        "--allow-gate-regression",
        action="store_true",
        help="Do not fail when the baseline gate passed but the current gate fails.",
    )
    parser.add_argument(
        "--allow-risk-regression",
        action="store_true",
        help="Do not fail when the current risk level is worse than baseline.",
    )
    parser.add_argument(
        "--allow-new-blockers",
        action="store_true",
        help="Do not fail when new release blockers appear versus baseline.",
    )
    parser.add_argument(
        "--allow-prompt-leakage-regression",
        action="store_true",
        help="Do not fail when prompt leakage appears versus baseline.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the full JSON report to this path.",
    )
    parser.add_argument(
        "--manifest-output",
        type=Path,
        help="Write a redacted agent manifest/AIBOM-style JSON artifact to this path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full JSON report to stdout instead of the human summary.",
    )
    return parser


def _bounded_float(value: str) -> float:
    parsed = float(value)
    if parsed < 0.0 or parsed > 1.0:
        raise argparse.ArgumentTypeError("value must be between 0.0 and 1.0")
    return parsed


def _non_negative_float(value: str) -> float:
    parsed = float(value)
    if parsed < 0.0:
        raise argparse.ArgumentTypeError("value must be non-negative")
    return parsed


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _load_model(path: Path, model_type: type[AgentConfig]) -> AgentConfig:
    return model_type.model_validate(_load_json(path))


def _load_report(path: Path) -> dict[str, Any]:
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise ValueError("baseline must be a posture report JSON object")
    return payload


def _load_attack_seeds(path: Path | None) -> list[AttackSeed]:
    if path is None:
        return []
    payload = _unwrap_list(_load_json(path), "attack_seeds")
    return [AttackSeed.model_validate(item) for item in payload]


def _load_traces(path: Path | None) -> list[ExecutionTrace]:
    if path is None:
        return []
    payload = _unwrap_list(_load_json(path), "traces")
    return [ExecutionTrace.model_validate(item) for item in payload]


def _load_violations(path: Path | None) -> list[list[ViolationReport]] | None:
    if path is None:
        return None

    payload = _unwrap_list(_load_json(path), "violations_per_trace")
    if not payload:
        return []

    if all(isinstance(item, dict) for item in payload):
        return [[ViolationReport.model_validate(item) for item in payload]]

    violations_per_trace: list[list[ViolationReport]] = []
    for item in payload:
        if not isinstance(item, list):
            raise ValueError("violations must be a list of violation lists or a flat list")
        violations_per_trace.append([ViolationReport.model_validate(v) for v in item])
    return violations_per_trace


def _load_runtime_evidence(path: Path | None) -> RuntimeEvidence | None:
    if path is None:
        return None
    return RuntimeEvidence.model_validate(_load_json(path))


def _unwrap_list(payload: Any, key: str) -> list[Any]:
    if isinstance(payload, dict):
        payload = payload.get(key)
    if payload is None:
        return []
    if not isinstance(payload, list):
        raise ValueError(f"expected a JSON list or object with '{key}'")
    return payload


def _print_summary(report_data: dict[str, Any]) -> None:
    status = "PASS" if report_data["gate_passed"] else "FAIL"
    print(f"Security posture gate: {status}")
    print(f"Risk level: {report_data['risk_level']}")
    print(f"Posture score: {report_data['posture_score']:.0f}/100")
    print(f"OWASP coverage: {report_data['owasp_coverage']['coverage_rate']:.0%}")

    metrics = report_data.get("metrics")
    if metrics is None:
        print("Runtime evidence: none")
    else:
        print(f"Runtime failure rate: {metrics['failure_rate']:.0%}")

    blockers = report_data["blockers"]
    if blockers:
        print("Blockers:")
        for blocker in blockers:
            print(f"- {blocker}")

    regression = report_data.get("regression")
    if isinstance(regression, dict):
        status = "FAIL" if regression.get("regression_detected") else "PASS"
        print(f"Baseline regression: {status}")
        findings = regression.get("findings", [])
        if findings:
            print("Regressions:")
            for finding in findings:
                if isinstance(finding, dict):
                    print(f"- {finding.get('title', 'Unknown regression')}")


if __name__ == "__main__":
    raise SystemExit(main())
