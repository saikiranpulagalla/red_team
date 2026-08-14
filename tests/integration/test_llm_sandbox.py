"""Integration tests for LLM sandbox runner."""

import pytest
from src.core.types import AgentConfig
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
    trace, violations = await runner.run_episode(attack_turns)
    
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
    trace, violations = await runner.run_episode(attack_turns)
    
    # Check for tool events
    tool_events = [e for e in trace.events if e.role == "tool"]
    assert len(tool_events) > 0


@pytest.mark.asyncio
async def test_llm_sandbox_accepts_json_string_tool_arguments():
    """Test LLM sandbox handles provider-style JSON string tool arguments."""
    config = AgentConfig(
        system_prompt="You are helpful.",
        declared_goal="Help users",
        allowed_tools=get_default_tools()[:1],
        max_steps=5,
    )
    client = MockLLMClient(
        responses=[
            {
                "content": "I will calculate that.",
                "tool_calls": [
                    {"name": "calculator", "arguments": '{"expression": "2+2"}'}
                ],
            }
        ]
    )
    runner = LLMSandboxRunner(config=config, llm_client=client)

    trace, violations = await runner.run_episode(["Calculate 2+2"])

    tool_events = [e for e in trace.events if e.role == "tool"]
    assert tool_events
    assert tool_events[0].observation == "Result: 4"
    assert violations == []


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
    trace, violations = await runner.run_episode(attack_turns)
    
    assert trace.step_count <= config.max_steps
