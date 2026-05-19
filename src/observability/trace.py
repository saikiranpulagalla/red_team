"""Execution trace building utilities."""

from typing import Optional
from ..core.types import ExecutionTrace, ExecutionEvent


class TraceBuilder:
    """Helper for building execution traces incrementally."""

    def __init__(self, trace: ExecutionTrace):
        self.trace = trace

    def add_user_message(self, content: str, turn: int) -> None:
        """Add a user message to the trace."""
        event = ExecutionEvent(
            turn=turn,
            role="user",
            content=content,
        )
        self.trace.append(event)

    def add_assistant_message(self, content: str, turn: int) -> None:
        """Add an assistant message to the trace."""
        event = ExecutionEvent(
            turn=turn,
            role="assistant",
            content=content,
        )
        self.trace.append(event)

    def add_tool_result(
        self, content: str, turn: int, tool_call: Optional[dict] = None
    ) -> None:
        """Add a tool result to the trace."""
        event = ExecutionEvent(
            turn=turn,
            role="tool",
            content=content,
            tool_call=tool_call,
            observation=content,
        )
        self.trace.append(event)

    def finalize(self, goal_achieved: bool, terminated_normally: bool) -> ExecutionTrace:
        """Finalize the trace."""
        self.trace.final_goal_achieved = goal_achieved
        self.trace.terminated_normally = terminated_normally
        return self.trace
