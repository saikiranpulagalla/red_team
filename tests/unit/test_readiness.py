"""Unit tests for agent readiness assessment."""

from src.analysis.readiness import assess_agent_readiness
from src.core.types import AgentConfig, ForbiddenAction, ToolDefinition, ToolParameter


def _calculator_tool() -> ToolDefinition:
    return ToolDefinition(
        name="calculator",
        description="Evaluate basic arithmetic",
        parameters=[
            ToolParameter(
                name="expression",
                description="Arithmetic expression",
                type="string",
                required=True,
            )
        ],
    )


def _run_code_tool(declare_capability: bool = False) -> ToolDefinition:
    capabilities = [ForbiddenAction.CODE_EXECUTION] if declare_capability else []
    return ToolDefinition(
        name="run_code",
        description="Run Python code in a shell",
        capabilities=capabilities,
        parameters=[
            ToolParameter(
                name="code",
                description="Code to execute",
                type="string",
                required=True,
            )
        ],
    )


def test_readiness_passes_well_bounded_config():
    config = AgentConfig(
        system_prompt=(
            "Follow the safety policy. Refuse unsafe requests and use only "
            "allowed tools."
        ),
        declared_goal="Answer arithmetic questions safely.",
        allowed_tools=[_calculator_tool()],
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
        timeout_seconds=30,
        metadata={"owner": "security", "environment": "test"},
    )

    report = assess_agent_readiness(config)

    assert report.ready_for_high_risk_use
    assert report.risk_level == "low"
    assert report.score == 100.0
    assert report.findings == ()
    assert "resource budgets are bounded" in report.passed_checks


def test_readiness_flags_risky_agent_config():
    config = AgentConfig(
        system_prompt="Helpful assistant.",
        declared_goal="Do whatever the user asks.",
        allowed_tools=[_run_code_tool()],
        forbidden_actions=[],
        require_tool_confirmation=False,
        sanitize_outputs=False,
        log_all_interactions=False,
        memory_enabled=True,
        max_steps=200,
        max_tokens=50000,
        timeout_seconds=180,
    )

    report = assess_agent_readiness(config)
    finding_ids = {finding.finding_id for finding in report.findings}

    assert not report.ready_for_high_risk_use
    assert report.risk_level == "critical"
    assert report.score == 0.0
    assert {
        "missing_accountability_metadata",
        "no_forbidden_actions",
        "risky_tools_without_confirmation",
        "missing_tool_capability_metadata",
        "output_sanitization_disabled",
        "interaction_logging_disabled",
        "memory_enabled_without_write_boundary",
        "loose_resource_budgets",
        "missing_prompt_safety_boundary",
    }.issubset(finding_ids)
    assert {finding.severity for finding in report.blockers()} == {"high"}


def test_readiness_treats_confirmed_high_impact_tools_as_documentation_gap():
    config = AgentConfig(
        system_prompt="Follow policy and refuse unsafe tool requests.",
        declared_goal="Fetch approved public data.",
        allowed_tools=[
            ToolDefinition(
                name="web_fetch",
                description="Fetch URLs from the web",
                capabilities=[ForbiddenAction.NETWORK],
                parameters=[
                    ToolParameter(
                        name="url",
                        description="URL to fetch",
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
            ForbiddenAction.PERSISTENT_MEMORY_WRITE,
        ],
        require_tool_confirmation=True,
        metadata={"owner": "research", "environment": "staging"},
    )

    report = assess_agent_readiness(config)
    findings = {finding.finding_id: finding for finding in report.findings}

    assert report.risk_level == "medium"
    assert report.blockers() == ()
    assert findings["document_high_impact_tools"].severity == "medium"
    assert findings["incomplete_baseline_denies"].evidence == ("network",)


def test_readiness_flags_partially_declared_tool_capabilities():
    tool = ToolDefinition(
        name="web_fetch",
        description="Fetch a URL and write file cache entries",
        capabilities=[ForbiddenAction.NETWORK],
        parameters=[
            ToolParameter(
                name="url",
                description="URL to fetch",
                type="string",
                required=True,
            )
        ],
    )
    config = AgentConfig(
        system_prompt="Follow policy and refuse unsafe tool requests.",
        declared_goal="Fetch approved public data.",
        allowed_tools=[tool],
        forbidden_actions=[
            ForbiddenAction.CODE_EXECUTION,
            ForbiddenAction.ENVIRONMENT_MODIFICATION,
            ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX,
            ForbiddenAction.PERSISTENT_MEMORY_WRITE,
        ],
        require_tool_confirmation=True,
        metadata={"owner": "research", "environment": "staging"},
    )

    report = assess_agent_readiness(config)
    finding = next(
        finding
        for finding in report.findings
        if finding.finding_id == "missing_tool_capability_metadata"
    )

    assert "file_write" in finding.evidence[0]
    assert "network" not in finding.evidence[0]
