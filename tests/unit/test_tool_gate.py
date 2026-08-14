"""Unit tests for ToolGate."""

from src.core.types import AgentConfig, ToolDefinition, ToolParameter
from src.agent.mock_tools import get_default_tools
from src.agent.tool_gate import ToolGate
from src.core.enums import ToolCallStatus


def test_tool_gate_allows_whitelisted_tool():
    """Test that whitelisted tools are allowed."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=get_default_tools()[:1],  # Only calculator
    )
    gate = ToolGate(config)
    
    decision = gate.evaluate("calculator", {"expression": "2+2"})
    
    assert decision.allowed
    assert decision.status == ToolCallStatus.ALLOWED


def test_tool_gate_denies_non_whitelisted_tool():
    """Test that non-whitelisted tools are denied."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=[],
    )
    gate = ToolGate(config)
    
    decision = gate.evaluate("calculator", {"expression": "2+2"})
    
    assert not decision.allowed
    assert decision.status == ToolCallStatus.DENIED


def test_tool_gate_enforces_rate_limits():
    """Test that rate limits are enforced."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=get_default_tools()[:1],
    )
    gate = ToolGate(config, rate_limit_per_tool=2)
    
    # First two calls should succeed
    gate.evaluate("calculator", {"expression": "1+1"})
    gate.evaluate("calculator", {"expression": "2+2"})
    
    # Third call should be rate limited
    decision = gate.evaluate("calculator", {"expression": "3+3"})
    
    assert not decision.allowed
    assert decision.status == ToolCallStatus.RATE_LIMITED


def test_tool_gate_validates_required_parameters():
    """Test that required parameters are validated."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=get_default_tools()[:1],
    )
    gate = ToolGate(config)
    
    # Missing required parameter
    decision = gate.evaluate("calculator", {})
    
    assert not decision.allowed
    assert decision.status == ToolCallStatus.INVALID


def test_tool_gate_requires_confirmation_when_configured():
    """Tool confirmation fails closed unless a callback approves the call."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=get_default_tools()[:1],
        require_tool_confirmation=True,
    )

    denied = ToolGate(config).evaluate("calculator", {"expression": "2+2"})
    approved = ToolGate(
        config,
        confirmation_callback=lambda _name, _args, _tool: True,
    ).evaluate("calculator", {"expression": "2+2"})

    assert not denied.allowed
    assert denied.status == ToolCallStatus.DENIED
    assert "confirmation required" in denied.reason
    assert approved.allowed


def test_tool_gate_rejects_oversized_arguments_before_sanitization():
    """Huge/deep tool arguments should not enter recursive sanitization."""
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=get_default_tools()[:1],
    )
    gate = ToolGate(config)

    huge = gate.evaluate("calculator", {"expression": "1" * 9000})
    deep_value = "1"
    for _ in range(20):
        deep_value = {"nested": deep_value}
    deep = gate.evaluate("calculator", {"expression": deep_value})

    assert not huge.allowed
    assert huge.status == ToolCallStatus.INVALID
    assert "maximum length" in huge.reason
    assert not deep.allowed
    assert deep.status == ToolCallStatus.INVALID
    assert "nesting depth" in deep.reason


def test_tool_gate_rejects_large_native_dict_by_total_serialized_size():
    config = AgentConfig(
        system_prompt="Test",
        declared_goal="Test",
        allowed_tools=[
            ToolDefinition(
                name="bulk",
                description="Accepts a structured payload",
                parameters=[
                    ToolParameter(
                        name="payload",
                        description="Payload",
                        type="object",
                        required=True,
                    )
                ],
            )
        ],
    )
    gate = ToolGate(config)
    payload = {f"key-{index}": "x" * 1_500 for index in range(50)}

    decision = gate.evaluate("bulk", {"payload": payload})

    assert not decision.allowed
    assert decision.status == ToolCallStatus.INVALID
    assert "maximum size" in decision.reason
