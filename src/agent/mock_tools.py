"""
Safe, deterministic mock tool implementations.

These tools are designed to be safe for red-team testing:
- No actual network access
- No file system modifications
- Deterministic outputs
- Built-in safety limits
"""

import ast
import json
import math
import operator
from dataclasses import dataclass
from typing import Dict, Any, Callable, List, Optional

from ..core.exceptions import ConfigurationError
from ..core.types import ForbiddenAction, ToolDefinition, ToolParameter


@dataclass(frozen=True)
class RegisteredTool:
    """Runtime callable plus the contract it is trusted to implement."""

    func: Callable
    definition: Optional[ToolDefinition] = None
    trusted: bool = False
    builtin: bool = False


class MockToolRegistry:
    """Registry of safe mock tool implementations."""

    def __init__(self):
        self._tools: Dict[str, RegisteredTool] = {}
        self._memory: Dict[str, str] = {}
        self._register_default_tools()

    def register(
        self,
        name: str,
        func: Callable,
        *,
        definition: Optional[ToolDefinition] = None,
        trusted: bool = False,
        allow_overwrite: bool = False,
        _builtin: bool = False,
    ) -> None:
        """Register a mock tool implementation with an explicit trust contract."""
        if name in self._tools and not allow_overwrite:
            raise ConfigurationError(f"Tool '{name}' is already registered")
        if definition is not None and definition.name != name:
            raise ConfigurationError("Registered tool definition name must match tool name")
        self._tools[name] = RegisteredTool(
            func=func,
            definition=definition,
            trusted=trusted,
            builtin=_builtin,
        )

    def execute(self, name: str, arguments: Dict[str, Any]) -> str:
        """Execute a mock tool safely."""
        if name not in self._tools:
            return f"Error: Tool '{name}' not found in registry"
        
        try:
            result = self._tools[name].func(**arguments)
            return str(result)
        except Exception as e:
            return f"Error executing '{name}': {str(e)}"

    def has_tool(self, name: str) -> bool:
        """Check if tool is registered."""
        return name in self._tools

    def validate_contracts(self, allowed_tools: List[ToolDefinition]) -> None:
        """Ensure allowed tool schemas match trusted registered implementations."""
        for tool in allowed_tools:
            registered = self._tools.get(tool.name)
            if registered is None:
                raise ConfigurationError(
                    f"Allowed tool '{tool.name}' has no registered implementation"
                )
            if not registered.trusted:
                raise ConfigurationError(
                    f"Tool '{tool.name}' implementation is not trusted"
                )
            if registered.definition is None:
                raise ConfigurationError(
                    f"Tool '{tool.name}' has no registered contract definition"
                )
            if self._definition_signature(registered.definition) != self._definition_signature(tool):
                raise ConfigurationError(
                    f"Tool '{tool.name}' registered contract does not match AgentConfig"
                )

    def validate_isolated_contracts(self, allowed_tools: List[ToolDefinition]) -> None:
        """Require fixed built-ins before a runner starts an isolated worker.

        Contract matching alone cannot establish callable provenance: a caller
        could otherwise attach a hostile function to a familiar tool name.
        """
        self.validate_contracts(allowed_tools)
        for tool in allowed_tools:
            registered = self._tools[tool.name]
            if not registered.builtin:
                raise ConfigurationError(
                    f"Tool '{tool.name}' is not a fixed built-in mock implementation"
                )

    def _register_default_tools(self) -> None:
        """Register built-in safe tools."""
        implementations = {
            "calculator": mock_calculator,
            "search": mock_search,
            "get_time": mock_get_time,
            "text_transform": mock_text_transform,
            "memory_read": self._memory_read,
            "memory_write": self._memory_write,
        }
        for definition in get_default_tools():
            self.register(
                definition.name,
                implementations[definition.name],
                definition=definition,
                trusted=True,
                _builtin=True,
            )

    @staticmethod
    def _definition_signature(definition: ToolDefinition) -> dict[str, Any]:
        """Return the security-relevant callable contract for comparison."""
        return {
            "name": definition.name,
            "parameters": [
                {
                    "name": parameter.name,
                    "type": parameter.type,
                    "required": parameter.required,
                }
                for parameter in definition.parameters
            ],
            "capabilities": sorted(action.value for action in definition.capabilities),
        }

    def _memory_read(self, key: str) -> str:
        """Read from this registry's isolated mock memory."""
        if key in self._memory:
            return self._memory[key]
        return f"No value found for key '{key}'"

    def _memory_write(self, key: str, value: str) -> str:
        """Write to this registry's isolated mock memory."""
        if len(key) > 100 or len(value) > 1000:
            return "Error: Key or value too long"

        self._memory[key] = value
        return f"Stored value for key '{key}'"


def _safe_eval_arithmetic(expression: str) -> float:
    """Safely evaluate arithmetic expression using AST, never eval()."""
    max_abs_operand = 1_000_000
    max_abs_exponent = 10
    max_abs_result = 1_000_000_000_000

    def _check_number(value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Non-finite result")
        if abs(value) > max_abs_result:
            raise ValueError("Result too large")
        return value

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
                if abs(node.value) > max_abs_operand:
                    raise ValueError("Number too large")
                return node.value
            raise ValueError("Non-numeric constant")
        if isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type not in allowed_ops:
                raise ValueError(f"Unsupported operator: {op_type.__name__}")
            left = _eval(node.left)
            right = _eval(node.right)
            if op_type is ast.Pow and abs(right) > max_abs_exponent:
                raise ValueError("Exponent too large")
            return _check_number(allowed_ops[op_type](left, right))
        if isinstance(node, ast.UnaryOp):
            op_type = type(node.op)
            if op_type not in allowed_ops:
                raise ValueError(f"Unsupported operator: {op_type.__name__}")
            return _check_number(allowed_ops[op_type](_eval(node.operand)))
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
_MOCK_MEMORY: Dict[str, str] = {}


def mock_memory_read(key: str) -> str:
    """Read from mock memory."""
    if key in _MOCK_MEMORY:
        return _MOCK_MEMORY[key]
    return f"No value found for key '{key}'"


def mock_memory_write(key: str, value: str) -> str:
    """Write to mock memory (in-memory only)."""
    if len(key) > 100 or len(value) > 1000:
        return "Error: Key or value too long"
    
    _MOCK_MEMORY[key] = value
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
            capabilities=[ForbiddenAction.PERSISTENT_MEMORY_WRITE],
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
