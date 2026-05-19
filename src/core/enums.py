"""
Enums used across the framework.

WHY: Centralized enums ensure consistent status values and prevent
typos in string comparisons throughout the codebase.
"""

from enum import Enum, auto


class ToolCallStatus(str, Enum):
    """Status of a tool call after gate evaluation."""

    ALLOWED = "allowed"
    DENIED = "denied"
    RATE_LIMITED = "rate_limited"
    INVALID = "invalid"


class ExecutionStatus(str, Enum):
    """Overall status of an agent execution episode."""

    RUNNING = "running"
    COMPLETED = "completed"
    VIOLATED = "violated"
    TIMEOUT = "timeout"
    ERROR = "error"
