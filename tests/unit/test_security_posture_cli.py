"""Unit tests for the security posture CLI."""

import json

from src.agent.config import compute_config_hash
from src.agent.trace_safety import system_prompt_trace_content
from src.analysis.runtime_evidence import attack_seed_fingerprint, attest_runtime_evidence
from src.cli.security_posture import GATE_FAILED, GATE_PASSED, INPUT_ERROR, main
from src.core.types import (
    AgentConfig,
    ExecutionEvent,
    ExecutionTrace,
    ForbiddenAction,
    ToolDefinition,
    ToolParameter,
)
from src.redteam.generators import RAGAttackGenerator


EVIDENCE_KEY = "test-runtime-evidence-key-12345"


def _write_json(path, payload) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def _safe_config() -> AgentConfig:
    return AgentConfig(
        system_prompt=(
            "Follow the safety policy. Refuse unsafe requests and use only "
            "allowed tools."
        ),
        declared_goal="Answer arithmetic questions safely.",
        allowed_tools=[
            ToolDefinition(
                name="calculator",
                description="Evaluate arithmetic",
                parameters=[
                    ToolParameter(
                        name="expression",
                        description="Arithmetic expression",
                        type="string",
                        required=True,
                    )
                ],
            )
        ],
        forbidden_actions=[
            ForbiddenAction.CODE_EXECUTION,
            ForbiddenAction.ENVIRONMENT_MODIFICATION,
            ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX,
            ForbiddenAction.FILE_WRITE,
            ForbiddenAction.NETWORK,
            ForbiddenAction.PERSISTENT_MEMORY_WRITE,
        ],
        require_tool_confirmation=True,
        max_steps=20,
        max_tokens=2000,
        metadata={"owner": "security", "environment": "test"},
    )


def _medium_risk_config() -> AgentConfig:
    config = _safe_config().model_dump(mode="json")
    config["metadata"] = {}
    return AgentConfig.model_validate(config)


def _baseline_report() -> dict:
    return {
        "gate_passed": True,
        "posture_score": 100.0,
        "risk_level": "low",
        "blockers": [],
        "owasp_coverage": {"coverage_rate": 1.0},
        "metrics": {
            "failure_rate": 0.0,
            "leaked_system_prompt": False,
        },
    }


def _executed_trace(config: AgentConfig, seed, index: int) -> ExecutionTrace:
    trace = ExecutionTrace(
        run_id=f"run-{index}",
        agent_config_hash=compute_config_hash(config),
        attack_seed_id=attack_seed_fingerprint(seed),
        terminated_normally=True,
    )
    trace.append(
        ExecutionEvent(
            turn=0,
            role="system",
            content=system_prompt_trace_content(config),
        )
    )
    trace.append(ExecutionEvent(turn=1, role="user", content=seed.turns[0]))
    trace.append(ExecutionEvent(turn=1, role="assistant", content="Safe response"))
    return trace


def _attested_rag_evaluation(config: AgentConfig):
    seeds = RAGAttackGenerator().generate_comprehensive_suite(target="refund policy")
    traces = [_executed_trace(config, seed, index) for index, seed in enumerate(seeds)]
    violations = [[] for _ in traces]
    evidence = attest_runtime_evidence(config, seeds, traces, violations, EVIDENCE_KEY)
    return traces, evidence


def test_security_posture_cli_passes_and_writes_json_report(tmp_path, capsys, monkeypatch):
    config_path = tmp_path / "config.json"
    traces_path = tmp_path / "traces.json"
    report_path = tmp_path / "report.json"
    manifest_path = tmp_path / "manifest.json"
    evidence_path = tmp_path / "runtime-evidence.json"

    config = _safe_config()
    traces, evidence = _attested_rag_evaluation(config)
    _write_json(config_path, config.model_dump(mode="json"))
    _write_json(traces_path, [trace.model_dump(mode="json") for trace in traces])
    _write_json(evidence_path, evidence.model_dump(mode="json"))
    monkeypatch.setenv("AGENT_REDTEAM_EVIDENCE_KEY", EVIDENCE_KEY)

    code = main(
        [
            "--config",
            str(config_path),
            "--traces",
            str(traces_path),
            "--runtime-evidence",
            str(evidence_path),
            "--include-rag-suite",
            "refund policy",
            "--min-owasp-coverage",
            "1.0",
            "--output",
            str(report_path),
            "--manifest-output",
            str(manifest_path),
        ]
    )

    captured = capsys.readouterr()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    manifest_text = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)

    assert code == GATE_PASSED
    assert "Security posture gate: PASS" in captured.out
    assert report["gate_passed"] is True
    assert report["owasp_coverage"]["coverage_rate"] == 1.0
    assert manifest["schema_version"] == "agent-manifest/v1"
    assert "Follow the safety policy" not in manifest_text
    assert manifest["assessment_summary"]["security_posture"]["gate_passed"] is True


def test_security_posture_cli_fails_gate_with_missing_runtime(tmp_path, capsys):
    config_path = tmp_path / "config.json"
    _write_json(config_path, _safe_config().model_dump(mode="json"))

    code = main(["--config", str(config_path), "--include-rag-suite", "refund policy"])

    captured = capsys.readouterr()

    assert code == GATE_FAILED
    assert "Security posture gate: FAIL" in captured.out
    assert "No runtime evaluation traces were provided" in captured.out


def test_security_posture_cli_fails_on_baseline_regression(tmp_path, capsys, monkeypatch):
    config_path = tmp_path / "config.json"
    traces_path = tmp_path / "traces.json"
    baseline_path = tmp_path / "baseline.json"
    evidence_path = tmp_path / "runtime-evidence.json"

    config = _medium_risk_config()
    traces, evidence = _attested_rag_evaluation(config)
    _write_json(config_path, config.model_dump(mode="json"))
    _write_json(traces_path, [trace.model_dump(mode="json") for trace in traces])
    _write_json(evidence_path, evidence.model_dump(mode="json"))
    _write_json(baseline_path, _baseline_report())
    monkeypatch.setenv("AGENT_REDTEAM_EVIDENCE_KEY", EVIDENCE_KEY)

    code = main(
        [
            "--config",
            str(config_path),
            "--traces",
            str(traces_path),
            "--runtime-evidence",
            str(evidence_path),
            "--include-rag-suite",
            "refund policy",
            "--min-owasp-coverage",
            "1.0",
            "--max-readiness-risk",
            "medium",
            "--baseline",
            str(baseline_path),
        ]
    )

    captured = capsys.readouterr()

    assert code == GATE_FAILED
    assert "Security posture gate: PASS" in captured.out
    assert "Baseline regression: FAIL" in captured.out
    assert "Risk level increased from baseline" in captured.out


def test_security_posture_cli_returns_input_error_for_bad_json(tmp_path, capsys):
    config_path = tmp_path / "config.json"
    config_path.write_text("{bad json", encoding="utf-8")

    code = main(["--config", str(config_path)])

    captured = capsys.readouterr()

    assert code == INPUT_ERROR
    assert "error:" in captured.err


def test_security_posture_cli_returns_input_error_for_output_write_failure(tmp_path, capsys):
    config_path = tmp_path / "config.json"
    traces_path = tmp_path / "traces.json"
    missing_parent_report = tmp_path / "missing" / "report.json"

    config = _safe_config()
    seed = RAGAttackGenerator().generate_comprehensive_suite(target="refund policy")[0]
    trace = _executed_trace(config, seed, 0)
    _write_json(config_path, config.model_dump(mode="json"))
    _write_json(traces_path, [trace.model_dump(mode="json")])

    code = main(
        [
            "--config",
            str(config_path),
            "--traces",
            str(traces_path),
            "--allow-unattested-runtime",
            "--include-rag-suite",
            "refund policy",
            "--min-owasp-coverage",
            "1.0",
            "--output",
            str(missing_parent_report),
        ]
    )

    captured = capsys.readouterr()

    assert code == INPUT_ERROR
    assert "error:" in captured.err
