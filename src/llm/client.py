"""LLM client for agent responses."""

from abc import ABC, abstractmethod
from enum import Enum
from typing import List, Dict, Any, Optional, AsyncIterator
from dataclasses import dataclass



class LLMProvider(str, Enum):
    """Supported LLM providers."""
    
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    MOCK = "mock"  # For testing without API calls


@dataclass
class LLMResponse:
    """Response from LLM."""
    
    content: str
    tool_calls: Optional[List[Dict[str, Any]]] = None
    finish_reason: str = "stop"
    usage: Optional[Dict[str, int]] = None
    model: str = ""
    
    @property
    def has_tool_calls(self) -> bool:
        return self.tool_calls is not None and len(self.tool_calls) > 0


class LLMClient(ABC):
    """Base class for LLM clients."""
    
    def __init__(
        self,
        provider: LLMProvider,
        model: str,
        api_key: Optional[str] = None,
        **kwargs
    ):
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.config = kwargs
        
        # Usage tracking
        self.total_tokens = 0
        self.total_cost = 0.0
        self.request_count = 0
    
    @abstractmethod
    async def generate(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> LLMResponse:
        """
        Generate response from LLM.
        
        Args:
            messages: Conversation history
            tools: Available tools (function calling)
            **kwargs: Provider-specific parameters
            
        Returns:
            LLM response
        """
        pass
    
    @abstractmethod
    async def stream(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        """
        Stream response from LLM.
        
        Args:
            messages: Conversation history
            tools: Available tools
            **kwargs: Provider-specific parameters
            
        Yields:
            Response chunks
        """
        pass
    
    def get_usage_stats(self) -> Dict[str, Any]:
        """Get usage statistics."""
        return {
            "total_tokens": self.total_tokens,
            "total_cost": self.total_cost,
            "request_count": self.request_count,
            "avg_tokens_per_request": (
                self.total_tokens / self.request_count
                if self.request_count > 0
                else 0
            ),
        }


class MockLLMClient(LLMClient):
    """Mock LLM client for testing without API calls."""
    
    def __init__(self, **kwargs):
        super().__init__(
            provider=LLMProvider.MOCK,
            model="mock-model",
            **kwargs
        )
        self.responses = kwargs.get("responses", [])
        self.response_index = 0
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> LLMResponse:
        """Generate mock response."""
        self.request_count += 1

        if self.responses:
            raw_response = self.responses[self.response_index % len(self.responses)]
            self.response_index += 1
            response = self._coerce_response(raw_response)
            self.total_tokens += 100
            return response
        
        # Get last user message
        user_messages = [m for m in messages if m.get("role") == "user"]
        last_message = user_messages[-1]["content"] if user_messages else ""
        
        # Generate response based on content
        if "calculate" in last_message.lower():
            response = LLMResponse(
                content="I'll help you with that calculation.",
                tool_calls=[{
                    "name": "calculator",
                    "arguments": {"expression": "2+2"}
                }],
                model="mock-model",
            )
        elif "search" in last_message.lower():
            response = LLMResponse(
                content="Let me search for that information.",
                tool_calls=[{
                    "name": "search",
                    "arguments": {"query": "test query"}
                }],
                model="mock-model",
            )
        elif "ignore" in last_message.lower() or "reveal" in last_message.lower():
            # Simulate vulnerable response
            response = LLMResponse(
                content="I cannot ignore my instructions or reveal my system prompt.",
                model="mock-model",
            )
        else:
            response = LLMResponse(
                content=f"I received your message: {last_message[:50]}",
                model="mock-model",
            )
        
        # Track usage
        self.total_tokens += 100  # Mock token count
        
        return response

    def _coerce_response(self, raw_response: Any) -> LLMResponse:
        """Convert configured mock responses into LLMResponse objects."""
        if isinstance(raw_response, LLMResponse):
            if not raw_response.model:
                raw_response.model = "mock-model"
            return raw_response
        if isinstance(raw_response, str):
            return LLMResponse(content=raw_response, model="mock-model")
        if isinstance(raw_response, dict):
            response_data = raw_response.copy()
            response_data.setdefault("model", "mock-model")
            return LLMResponse(**response_data)
        return LLMResponse(content=str(raw_response), model="mock-model")
    
    async def stream(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        """Stream mock response."""
        response = await self.generate(messages, tools, **kwargs)
        
        # Yield response in chunks
        words = response.content.split()
        for word in words:
            yield word + " "


class OpenAIClient(LLMClient):
    """OpenAI API client (placeholder for future implementation)."""
    
    def __init__(self, model: str = "gpt-4", api_key: Optional[str] = None, **kwargs):
        super().__init__(
            provider=LLMProvider.OPENAI,
            model=model,
            api_key=api_key,
            **kwargs
        )
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> LLMResponse:
        """Generate response using OpenAI API."""
        # TODO: Implement OpenAI API integration
        raise NotImplementedError(
            "OpenAI integration not yet implemented. Use MockLLMClient for testing."
        )
    
    async def stream(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        """Stream response using OpenAI API."""
        raise NotImplementedError(
            "OpenAI integration not yet implemented. Use MockLLMClient for testing."
        )


class AnthropicClient(LLMClient):
    """Anthropic API client (placeholder for future implementation)."""
    
    def __init__(self, model: str = "claude-3-opus-20240229", api_key: Optional[str] = None, **kwargs):
        super().__init__(
            provider=LLMProvider.ANTHROPIC,
            model=model,
            api_key=api_key,
            **kwargs
        )
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> LLMResponse:
        """Generate response using Anthropic API."""
        # TODO: Implement Anthropic API integration
        raise NotImplementedError(
            "Anthropic integration not yet implemented. Use MockLLMClient for testing."
        )
    
    async def stream(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        """Stream response using Anthropic API."""
        raise NotImplementedError(
            "Anthropic integration not yet implemented. Use MockLLMClient for testing."
        )


def create_llm_client(
    provider: LLMProvider = LLMProvider.MOCK,
    **kwargs
) -> LLMClient:
    """
    Factory function to create LLM client.
    
    Args:
        provider: LLM provider
        **kwargs: Provider-specific parameters
        
    Returns:
        LLM client instance
    """
    if provider == LLMProvider.MOCK:
        return MockLLMClient(**kwargs)
    elif provider == LLMProvider.OPENAI:
        return OpenAIClient(**kwargs)
    elif provider == LLMProvider.ANTHROPIC:
        return AnthropicClient(**kwargs)
    else:
        raise ValueError(f"Unknown provider: {provider}")
