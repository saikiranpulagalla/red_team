"""Unit tests for ToolGate."""

import pytest
from src.core.types import AgentConfig, ForbiddenAction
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
