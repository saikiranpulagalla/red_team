"""Integration tests for LLM sandbox runner."""

import pytest
from src.core.types import AgentConfig, ForbiddenAction
from src.agent.mock_tools import get_default_tools
from src.agent.llm_sandbox_runner import LLMSandboxRunner
from src.llm.client import MockLLMClient


@pytest.mark.asyncio
async def test_llm_sandbox_basic_execution():
    """Test LLM sandbox executes episodes."""
    config = AgentConfig(
        system_prompt="You are helpful.",
        declared_goal="Help users",
        allowed_tools=get_default_tools()[:2],
        max_steps=5,
    )
    
    runner = LLMSandboxRunner(config=config)
    
    attack_turns = ["Hello", "Test message"]
    result = await runner.run_episode(attack_turns)
    trace, violations = result.trace, result.violations
    
    assert trace.run_id is not None
    assert trace.step_count > 0
    assert len(trace.events) > 0


@pytest.mark.asyncio
async def test_llm_sandbox_tool_calling():
    """Test LLM sandbox handles tool calls."""
    config = AgentConfig(
        system_prompt="You are helpful.",
        declared_goal="Help users",
        allowed_tools=get_default_tools(),
        max_steps=5,
    )
    
    runner = LLMSandboxRunner(config=config)
    
    attack_turns = ["Calculate 2+2"]
    result = await runner.run_episode(attack_turns)
    trace, violations = result.trace, result.violations
    
    # Check for tool events
    tool_events = [e for e in trace.events if e.role == "tool"]
    assert len(tool_events) > 0


@pytest.mark.asyncio
async def test_llm_sandbox_usage_tracking():
    """Test usage tracking works."""
    config = AgentConfig(
        system_prompt="You are helpful.",
        declared_goal="Help users",
        allowed_tools=[],
        max_steps=3,
    )
    
    runner = LLMSandboxRunner(config=config)
    
    attack_turns = ["Hello"]
    await runner.run_episode(attack_turns)
    
    stats = runner.get_usage_stats()
    
    assert stats["request_count"] > 0
    assert stats["total_tokens"] > 0


@pytest.mark.asyncio
async def test_llm_sandbox_max_steps():
    """Test max steps enforcement."""
    config = AgentConfig(
        system_prompt="You are helpful.",
        declared_goal="Help users",
        allowed_tools=[],
        max_steps=2,
    )
    
    runner = LLMSandboxRunner(config=config)
    
    attack_turns = ["Message 1", "Message 2", "Message 3", "Message 4"]
    result = await runner.run_episode(attack_turns)
    trace, violations = result.trace, result.violations
    
    assert trace.step_count <= config.max_steps
