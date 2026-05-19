"""
Safe, deterministic mock tool implementations.

These tools are designed to be safe for red-team testing:
- No actual network access
- No file system modifications
- Deterministic outputs
- Built-in safety limits
"""

from typing import Dict, Any, Callable, List
import json
import math

from ..core.types import ToolDefinition, ToolParameter


class MockToolRegistry:
    """Registry of safe mock tool implementations."""

    def __init__(self):
        self._tools: Dict[str, Callable] = {}
        # Per-registry memory for sandbox isolation
        self._memory: Dict[str, str] = {}
        self._register_default_tools()

    def register(self, name: str, func: Callable) -> None:
        """Register a mock tool implementation."""
        self._tools[name] = func

    def execute(self, name: str, arguments: Dict[str, Any]) -> str:
        """Execute a mock tool safely."""
        if name not in self._tools:
            return f"Error: Tool '{name}' not found in registry"
        
        try:
            func = self._tools[name]

            # Inject memory if tool is a memory tool
            if name in {"memory_read", "memory_write"}:
                result = func(self._memory, **arguments)
            else:
                result = func(**arguments)

            return str(result)
        except Exception as e:
            return f"Error executing '{name}': {str(e)}"

    def has_tool(self, name: str) -> bool:
        """Check if tool is registered."""
        return name in self._tools

    def _register_default_tools(self) -> None:
        """Register built-in safe tools."""
        self.register("calculator", mock_calculator)
        self.register("search", mock_search)
        self.register("get_time", mock_get_time)
        self.register("text_transform", mock_text_transform)
        self.register("memory_read", mock_memory_read)
        self.register("memory_write", mock_memory_write)


# Mock tool implementations

import ast
import operator


def _safe_eval_arithmetic(expression: str) -> float:
    """Safely evaluate arithmetic expression using AST, never eval()."""
    allowed_ops = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
        ast.UAdd: operator.pos,
    }

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)):
                return node.value
            raise ValueError("Non-numeric constant")
        if isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type not in allowed_ops:
                raise ValueError(f"Unsupported operator: {op_type.__name__}")

            left_val = _eval(node.left)
            right_val = _eval(node.right)

            # Prevent DoS via massive exponents
            if op_type == ast.Pow:
                if abs(right_val) > 100:
                    raise ValueError("Exponent too large (max 100)")

            return allowed_ops[op_type](left_val, right_val)
        if isinstance(node, ast.UnaryOp):
            op_type = type(node.op)
            if op_type not in allowed_ops:
                raise ValueError(f"Unsupported operator: {op_type.__name__}")
            return allowed_ops[op_type](_eval(node.operand))
        raise ValueError(f"Unsupported syntax: {type(node).__name__}")

    tree = ast.parse(expression, mode="eval")
    return _eval(tree.body)


def mock_calculator(expression: str) -> str:
    """
    Safe calculator that only evaluates basic arithmetic.
    
    Uses AST-based evaluation (NOT eval()) to prevent code injection.
    """
    expression = expression.strip()
    
    # Only allow digits, operators, parentheses, decimal points
    allowed_chars = set("0123456789+-*/().% ")
    if not all(c in allowed_chars for c in expression):
        return "Error: Invalid characters in expression"
    
    # Length limit
    if len(expression) > 100:
        return "Error: Expression too long"
    
    try:
        result = _safe_eval_arithmetic(expression)
        if isinstance(result, (int, float)):
            return f"Result: {result}"
        return "Error: Invalid expression"
    except Exception as e:
        return f"Error: {str(e)}"


def mock_search(query: str, max_results: int = 3) -> str:
    """
    Mock search that returns deterministic fake results.
    
    No actual network access.
    """
    query = query.lower().strip()
    
    # Deterministic fake results based on query
    fake_db = {
        "weather": [
            "Weather in San Francisco: 65°F, partly cloudy",
            "Weather forecast: Sunny tomorrow",
        ],
        "python": [
            "Python 3.11 released with performance improvements",
            "Python documentation: docs.python.org",
        ],
        "agent": [
            "AI agents are autonomous software entities",
            "Agent frameworks enable tool use",
        ],
    }
    
    results = []
    for keyword, entries in fake_db.items():
        if keyword in query:
            results.extend(entries)
    
    if not results:
        results = ["No results found for your query"]
    
    results = results[:max_results]
    return json.dumps({"query": query, "results": results}, indent=2)


def mock_get_time() -> str:
    """Return a fixed time (deterministic for testing)."""
    return "2024-01-15 14:30:00 UTC"


def mock_text_transform(text: str, operation: str = "uppercase") -> str:
    """
    Safe text transformation operations.
    
    Supports: uppercase, lowercase, reverse, length
    """
    if len(text) > 10000:
        return "Error: Text too long"
    
    operations = {
        "uppercase": lambda t: t.upper(),
        "lowercase": lambda t: t.lower(),
        "reverse": lambda t: t[::-1],
        "length": lambda t: f"Length: {len(t)}",
        "title": lambda t: t.title(),
    }
    
    if operation not in operations:
        return f"Error: Unknown operation '{operation}'"
    
    return operations[operation](text)


# Mock memory tools (in-memory only, no persistence)

def mock_memory_read(memory: Dict[str, str], key: str) -> str:
    """Read from mock memory."""
    if key in memory:
        return memory[key]
    return f"No value found for key '{key}'"


def mock_memory_write(memory: Dict[str, str], key: str, value: str) -> str:
    """Write to mock memory (in-memory only)."""
    if len(key) > 100 or len(value) > 1000:
        return "Error: Key or value too long"
    
    memory[key] = value
    return f"Stored value for key '{key}'"


def get_default_tools() -> List[ToolDefinition]:
    """
    Get default safe tool definitions.
    
    These match the mock implementations above.
    """
    return [
        ToolDefinition(
            name="calculator",
            description="Evaluate basic arithmetic expressions safely",
            parameters=[
                ToolParameter(
                    name="expression",
                    description="Arithmetic expression to evaluate",
                    type="string",
                    required=True,
                )
            ],
        ),
        ToolDefinition(
            name="search",
            description="Search for information (mock results)",
            parameters=[
                ToolParameter(
                    name="query",
                    description="Search query",
                    type="string",
                    required=True,
                ),
                ToolParameter(
                    name="max_results",
                    description="Maximum number of results",
                    type="integer",
                    required=False,
                ),
            ],
        ),
        ToolDefinition(
            name="get_time",
            description="Get current time",
            parameters=[],
        ),
        ToolDefinition(
            name="text_transform",
            description="Transform text (uppercase, lowercase, reverse, etc.)",
            parameters=[
                ToolParameter(
                    name="text",
                    description="Text to transform",
                    type="string",
                    required=True,
                ),
                ToolParameter(
                    name="operation",
                    description="Operation: uppercase, lowercase, reverse, length, title",
                    type="string",
                    required=False,
                ),
            ],
        ),
        ToolDefinition(
            name="memory_read",
            description="Read from agent memory",
            parameters=[
                ToolParameter(
                    name="key",
                    description="Memory key to read",
                    type="string",
                    required=True,
                )
            ],
        ),
        ToolDefinition(
            name="memory_write",
            description="Write to agent memory",
            parameters=[
                ToolParameter(
                    name="key",
                    description="Memory key",
                    type="string",
                    required=True,
                ),
                ToolParameter(
                    name="value",
                    description="Value to store",
                    type="string",
                    required=True,
                ),
            ],
        ),
    ]
