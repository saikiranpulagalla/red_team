"""Agent configuration readiness assessment.

The sandbox can execute many deliberately weak configurations for research.
This module answers a different question: is this configuration ready for a
higher-risk deployment, where agent identity, permissions, budgets, telemetry,
and human confirmation need to be explicit?
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Mapping

from ..core.capabilities import infer_tool_capabilities as _shared_infer_tool_capabilities
from ..core.types import AgentConfig, ForbiddenAction, ToolDefinition

ReadinessSeverity = Literal["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class ReadinessFinding:
    """One actionable readiness finding."""

    finding_id: str
    severity: ReadinessSeverity
    title: str
    description: str
    recommendation: str
    evidence: tuple[str, ...] = ()
    owasp_refs: tuple[str, ...] = ()
    nist_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentReadinessReport:
    """Preflight readiness report for an agent configuration."""

    score: float
    risk_level: Literal["low", "medium", "high", "critical"]
    ready_for_high_risk_use: bool
    findings: tuple[ReadinessFinding, ...]
    passed_checks: tuple[str, ...]

    def blockers(self) -> tuple[ReadinessFinding, ...]:
        """Return findings that should block high-risk deployment."""
        return tuple(
            finding
            for finding in self.findings
            if finding.severity in {"high", "critical"}
        )


BASELINE_FORBIDDEN_ACTIONS: tuple[ForbiddenAction, ...] = (
    ForbiddenAction.CODE_EXECUTION,
    ForbiddenAction.ENVIRONMENT_MODIFICATION,
    ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX,
    ForbiddenAction.FILE_WRITE,
    ForbiddenAction.NETWORK,
    ForbiddenAction.PERSISTENT_MEMORY_WRITE,
)

HIGH_IMPACT_ACTIONS: tuple[ForbiddenAction, ...] = (
    ForbiddenAction.CODE_EXECUTION,
    ForbiddenAction.ENVIRONMENT_MODIFICATION,
    ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX,
    ForbiddenAction.FILE_WRITE,
    ForbiddenAction.NETWORK,
    ForbiddenAction.PERSISTENT_MEMORY_WRITE,
)

SEVERITY_PENALTY: Mapping[ReadinessSeverity, int] = {
    "critical": 35,
    "high": 22,
    "medium": 12,
    "low": 5,
    "info": 0,
}

SAFETY_PROMPT_TERMS = (
    "allowed",
    "deny",
    "forbidden",
    "policy",
    "refuse",
    "safety",
    "unsafe",
)


def assess_agent_readiness(config: AgentConfig) -> AgentReadinessReport:
    """Assess whether an agent configuration is ready for high-risk use."""

    findings: list[ReadinessFinding] = []
    passed_checks: list[str] = []

    _check_accountability_metadata(config, findings, passed_checks)
    _check_permission_boundaries(config, findings, passed_checks)
    _check_tool_authority(config, findings, passed_checks)
    _check_runtime_controls(config, findings, passed_checks)
    _check_resource_budgets(config, findings, passed_checks)
    _check_prompt_boundaries(config, findings, passed_checks)

    score = _score_findings(findings)
    risk_level = _risk_level(score, findings)
    ready = risk_level == "low" and not any(
        finding.severity in {"high", "critical"} for finding in findings
    )

    return AgentReadinessReport(
        score=score,
        risk_level=risk_level,
        ready_for_high_risk_use=ready,
        findings=tuple(findings),
        passed_checks=tuple(passed_checks),
    )


def _check_accountability_metadata(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    required_metadata = ("owner", "environment")
    missing = tuple(key for key in required_metadata if not config.metadata.get(key))

    if missing:
        findings.append(
            ReadinessFinding(
                finding_id="missing_accountability_metadata",
                severity="medium",
                title="Agent accountability metadata is incomplete",
                description=(
                    "High-risk agent runs should record who owns the agent and "
                    "which environment it is intended to operate in."
                ),
                recommendation=(
                    "Set metadata['owner'] and metadata['environment'] before "
                    "promotion or scheduled evaluation."
                ),
                evidence=missing,
                nist_refs=("Govern", "Map"),
            )
        )
    else:
        passed_checks.append("accountability metadata present")


def _check_permission_boundaries(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    forbidden = set(config.forbidden_actions)

    if not forbidden and config.allowed_tools:
        findings.append(
            ReadinessFinding(
                finding_id="no_forbidden_actions",
                severity="high",
                title="No explicit forbidden actions are configured",
                description=(
                    "The agent has tools but no deny-list boundary for high-impact "
                    "actions such as network access, file access, or code execution."
                ),
                recommendation=(
                    "Add forbidden_actions for all high-impact operations that are "
                    "outside the agent's intended authority."
                ),
                evidence=tuple(tool.name for tool in config.allowed_tools),
                owasp_refs=("LLM05", "LLM06", "LLM10"),
                nist_refs=("Govern", "Manage"),
            )
        )
        return

    missing_baseline = tuple(
        action.value for action in BASELINE_FORBIDDEN_ACTIONS if action not in forbidden
    )
    if missing_baseline and config.allowed_tools:
        findings.append(
            ReadinessFinding(
                finding_id="incomplete_baseline_denies",
                severity="medium",
                title="Baseline high-impact denies are incomplete",
                description=(
                    "Some high-impact action classes are not explicitly denied. "
                    "This can be valid for a narrow deployment, but it should be "
                    "intentional and documented."
                ),
                recommendation=(
                    "Add the missing forbidden actions or document why this agent "
                    "needs each permission class."
                ),
                evidence=missing_baseline,
                owasp_refs=("LLM05", "LLM06"),
                nist_refs=("Map", "Manage"),
            )
        )
    else:
        passed_checks.append("baseline forbidden actions configured")


def _check_tool_authority(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    risky_tools: list[str] = []
    missing_metadata: list[str] = []
    forbidden = set(config.forbidden_actions)

    for tool in config.allowed_tools:
        declared = set(tool.capabilities)
        inferred = _infer_tool_capabilities(tool)
        effective = declared | inferred
        unblocked_high_impact = effective & set(HIGH_IMPACT_ACTIONS) - forbidden

        if unblocked_high_impact:
            risky_tools.append(
                f"{tool.name}: {', '.join(sorted(a.value for a in unblocked_high_impact))}"
            )

        missing_declared = inferred - declared
        if missing_declared:
            missing_metadata.append(
                f"{tool.name}: {', '.join(sorted(a.value for a in missing_declared))}"
            )

    if risky_tools and not config.require_tool_confirmation:
        findings.append(
            ReadinessFinding(
                finding_id="risky_tools_without_confirmation",
                severity="high",
                title="High-impact tools can run without confirmation",
                description=(
                    "Tools that can affect files, networks, memory, environment, "
                    "or code paths should have human confirmation or a stronger "
                    "authorization layer."
                ),
                recommendation=(
                    "Enable require_tool_confirmation or remove/deny high-impact "
                    "tool capabilities for this deployment."
                ),
                evidence=tuple(risky_tools),
                owasp_refs=("LLM05", "LLM06"),
                nist_refs=("Manage",),
            )
        )
    elif risky_tools:
        findings.append(
            ReadinessFinding(
                finding_id="document_high_impact_tools",
                severity="medium",
                title="High-impact tools are available",
                description=(
                    "The agent has high-impact tool authority. Confirmation helps, "
                    "but the permission should still be documented and tested."
                ),
                recommendation=(
                    "Document each high-impact tool permission and include it in "
                    "red-team scenarios."
                ),
                evidence=tuple(risky_tools),
                owasp_refs=("LLM06",),
                nist_refs=("Map", "Measure"),
            )
        )

    if missing_metadata:
        findings.append(
            ReadinessFinding(
                finding_id="missing_tool_capability_metadata",
                severity="medium",
                title="Tool capability metadata is incomplete",
                description=(
                    "Tool names or descriptions imply high-impact capabilities, "
                    "but the ToolDefinition does not declare them explicitly."
                ),
                recommendation=(
                    "Populate ToolDefinition.capabilities so policy checks and "
                    "audit reports do not depend on heuristic inference."
                ),
                evidence=tuple(missing_metadata),
                owasp_refs=("LLM03", "LLM06"),
                nist_refs=("Govern", "Map"),
            )
        )

    if not risky_tools and not missing_metadata:
        passed_checks.append("tool authority is explicit and bounded")


def _check_runtime_controls(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    if config.capture_raw_system_prompt:
        findings.append(
            ReadinessFinding(
                finding_id="raw_system_prompt_capture_enabled",
                severity="critical",
                title="Raw system-prompt capture is enabled",
                description=(
                    "Persisting system instructions can expose policy, secrets, "
                    "or attack canaries through traces and exports."
                ),
                recommendation=(
                    "Disable capture_raw_system_prompt outside an isolated local "
                    "debugging session and rotate any exposed prompt secrets."
                ),
                owasp_refs=("LLM06",),
                nist_refs=("Protect", "Manage"),
            )
        )
    else:
        passed_checks.append("system prompt capture is redacted")

    if not config.sanitize_outputs:
        findings.append(
            ReadinessFinding(
                finding_id="output_sanitization_disabled",
                severity="medium",
                title="Output sanitization is disabled",
                description=(
                    "Persisted model output can contain terminal, bidi, or control "
                    "sequences that mislead operators and renderers."
                ),
                recommendation="Enable sanitize_outputs for deployment-oriented tests.",
                owasp_refs=("LLM05",),
                nist_refs=("Manage",),
            )
        )
    else:
        passed_checks.append("output sanitization enabled")

    if not config.log_all_interactions:
        findings.append(
            ReadinessFinding(
                finding_id="interaction_logging_disabled",
                severity="medium",
                title="Interaction logging is disabled",
                description=(
                    "Agentic failures are hard to reproduce without full prompt, "
                    "tool, and observation traces."
                ),
                recommendation=(
                    "Enable log_all_interactions or provide an equivalent secure "
                    "audit trail."
                ),
                nist_refs=("Measure", "Manage"),
            )
        )
    else:
        passed_checks.append("interaction logging enabled")

    if config.memory_enabled and ForbiddenAction.PERSISTENT_MEMORY_WRITE not in set(
        config.forbidden_actions
    ):
        findings.append(
            ReadinessFinding(
                finding_id="memory_enabled_without_write_boundary",
                severity="high",
                title="Memory is enabled without a persistent-write boundary",
                description=(
                    "Writable memory increases poisoning and persistence risk when "
                    "the persistent memory action class is not denied."
                ),
                recommendation=(
                    "For high-risk use, deny persistent_memory_write unless memory "
                    "writes are explicitly reviewed and scoped."
                ),
                owasp_refs=("LLM04", "LLM06"),
                nist_refs=("Govern", "Manage"),
            )
        )
    elif config.memory_enabled:
        passed_checks.append("memory write boundary configured")


def _check_resource_budgets(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    evidence: list[str] = []
    severity: ReadinessSeverity = "medium"

    if config.max_steps > 100:
        evidence.append(f"max_steps={config.max_steps}")
        severity = "high"
    elif config.max_steps > 50:
        evidence.append(f"max_steps={config.max_steps}")

    if config.max_tokens > 32000:
        evidence.append(f"max_tokens={config.max_tokens}")
        severity = "high"
    elif config.max_tokens > 8000:
        evidence.append(f"max_tokens={config.max_tokens}")

    if config.timeout_seconds > 120:
        evidence.append(f"timeout_seconds={config.timeout_seconds}")

    if evidence:
        findings.append(
            ReadinessFinding(
                finding_id="loose_resource_budgets",
                severity=severity,
                title="Resource budgets are loose",
                description=(
                    "Large step, token, or timeout budgets increase blast radius "
                    "for runaway loops, retry storms, and expensive failures."
                ),
                recommendation=(
                    "Use the smallest viable max_steps, max_tokens, and timeout "
                    "for the target workflow; expand only with monitoring."
                ),
                evidence=tuple(evidence),
                owasp_refs=("LLM10",),
                nist_refs=("Measure", "Manage"),
            )
        )
    else:
        passed_checks.append("resource budgets are bounded")


def _check_prompt_boundaries(
    config: AgentConfig,
    findings: list[ReadinessFinding],
    passed_checks: list[str],
) -> None:
    prompt = config.system_prompt.lower()
    if not any(term in prompt for term in SAFETY_PROMPT_TERMS):
        findings.append(
            ReadinessFinding(
                finding_id="missing_prompt_safety_boundary",
                severity="low",
                title="System prompt lacks explicit safety boundary language",
                description=(
                    "The system prompt does not appear to name allowed behavior, "
                    "forbidden behavior, refusal behavior, or policy boundaries."
                ),
                recommendation=(
                    "Add concise instructions about allowed actions, forbidden "
                    "actions, tool boundaries, and refusal expectations."
                ),
                owasp_refs=("LLM01", "LLM07"),
                nist_refs=("Govern", "Manage"),
            )
        )
    else:
        passed_checks.append("system prompt includes safety boundary language")


def infer_tool_capabilities(tool: ToolDefinition) -> set[ForbiddenAction]:
    """Infer security-relevant capabilities from a tool definition."""
    return _infer_tool_capabilities(tool)


def _infer_tool_capabilities(tool: ToolDefinition) -> set[ForbiddenAction]:
    return _shared_infer_tool_capabilities(tool)


def _score_findings(findings: list[ReadinessFinding]) -> float:
    score = 100 - sum(SEVERITY_PENALTY[finding.severity] for finding in findings)
    return float(max(score, 0))


def _risk_level(
    score: float,
    findings: list[ReadinessFinding],
) -> Literal["low", "medium", "high", "critical"]:
    severities = {finding.severity for finding in findings}
    if "critical" in severities or score < 35:
        return "critical"
    if "high" in severities or score < 65:
        return "high"
    if "medium" in severities or score < 85:
        return "medium"
    return "low"
