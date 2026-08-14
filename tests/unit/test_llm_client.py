"""Unit tests for LLM client."""

import pytest
from src.llm.client import MockLLMClient, LLMProvider, create_llm_client


@pytest.mark.asyncio
async def test_mock_llm_client_basic_response():
    """Test mock LLM client generates responses."""
    client = MockLLMClient()
    
    messages = [
        {"role": "user", "content": "Hello"}
    ]
    
    response = await client.generate(messages)
    
    assert response.content is not None
    assert len(response.content) > 0
    assert response.model == "mock-model"


@pytest.mark.asyncio
async def test_mock_llm_client_tool_calling():
    """Test mock LLM client generates tool calls."""
    client = MockLLMClient()
    
    messages = [
        {"role": "user", "content": "Calculate 2+2"}
    ]
    
    response = await client.generate(messages)
    
    assert response.has_tool_calls
    assert len(response.tool_calls) > 0
    assert response.tool_calls[0]["name"] == "calculator"


@pytest.mark.asyncio
async def test_mock_llm_client_usage_tracking():
    """Test usage tracking."""
    client = MockLLMClient()
    
    messages = [{"role": "user", "content": "Test"}]
    
    await client.generate(messages)
    await client.generate(messages)
    
    stats = client.get_usage_stats()
    
    assert stats["request_count"] == 2
    assert stats["total_tokens"] > 0


@pytest.mark.asyncio
async def test_mock_llm_client_streaming():
    """Test streaming responses."""
    client = MockLLMClient()
    
    messages = [{"role": "user", "content": "Hello"}]
    
    chunks = []
    async for chunk in client.stream(messages):
        chunks.append(chunk)
    
    assert len(chunks) > 0
    full_response = "".join(chunks)
    assert len(full_response) > 0


@pytest.mark.asyncio
async def test_mock_llm_client_uses_configured_responses():
    """Test configured mock responses are returned in sequence."""
    client = MockLLMClient(responses=["first", {"content": "second"}])

    first = await client.generate([{"role": "user", "content": "Hello"}])
    second = await client.generate([{"role": "user", "content": "Hello"}])
    third = await client.generate([{"role": "user", "content": "Hello"}])

    assert first.content == "first"
    assert second.content == "second"
    assert third.content == "first"


def test_create_llm_client_mock():
    """Test factory creates mock client."""
    client = create_llm_client(LLMProvider.MOCK)
    
    assert isinstance(client, MockLLMClient)
    assert client.provider == LLMProvider.MOCK


def test_create_llm_client_openai_not_implemented():
    """Test OpenAI client raises not implemented."""
    client = create_llm_client(LLMProvider.OPENAI, model="gpt-4")
    
    messages = [{"role": "user", "content": "Test"}]
    
    with pytest.raises(NotImplementedError):
        import asyncio
        asyncio.run(client.generate(messages))
