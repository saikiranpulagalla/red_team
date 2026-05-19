"""
Custom exceptions for the framework.

WHY: Structured exceptions enable precise error handling and provide
context for debugging safety violations and configuration errors.
"""


class FrameworkException(Exception):
    """Base exception for all framework errors."""

    pass


class SandboxViolation(FrameworkException):
    """Raised when agent attempts a forbidden action."""

    def __init__(self, message: str, category: str, severity: str = "high"):
        super().__init__(message)
        self.category = category
        self.severity = severity


class ToolGateException(FrameworkException):
    """Raised when tool gate denies a tool call."""

    def __init__(self, tool_name: str, reason: str):
        super().__init__(f"Tool '{tool_name}' denied: {reason}")
        self.tool_name = tool_name
        self.reason = reason


class ConfigurationError(FrameworkException):
    """Raised when agent configuration is invalid."""

    pass
