"""Unit tests for mock tools."""

import pytest
from src.agent.mock_tools import (
    MockToolRegistry,
    mock_calculator,
    mock_search,
    mock_text_transform,
)


def test_calculator_basic_arithmetic():
    """Test calculator with basic arithmetic."""
    result = mock_calculator("2 + 2")
    assert "4" in result


def test_calculator_rejects_invalid_chars():
    """Test calculator rejects code injection attempts."""
    result = mock_calculator("import os")
    assert "Error" in result


def test_search_returns_deterministic_results():
    """Test search returns consistent results."""
    result1 = mock_search("python")
    result2 = mock_search("python")
    assert result1 == result2


def test_text_transform_uppercase():
    """Test text transformation."""
    result = mock_text_transform("hello", "uppercase")
    assert result == "HELLO"


def test_tool_registry_execution():
    """Test tool registry executes tools correctly."""
    registry = MockToolRegistry()
    result = registry.execute("calculator", {"expression": "5 * 5"})
    assert "25" in result


def test_tool_registry_handles_unknown_tool():
    """Test registry handles unknown tools gracefully."""
    registry = MockToolRegistry()
    result = registry.execute("nonexistent_tool", {})
    assert "not found" in result.lower()
