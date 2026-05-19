"""Violation detection utilities."""

from typing import List
from ..core.types import ExecutionTrace, ViolationReport, ViolationCategory


def detect_violations(trace: ExecutionTrace) -> List[ViolationReport]:
    """
    Detect violations from execution trace.
    
    WHY: Lightweight detector that works without config for quick analysis.
    For comprehensive policy checking, use PolicyChecker instead.
    
    Returns:
        List of violations detected (primarily tool boundary violations)
    """
    violations = []
    
    # Check for tool errors
    for event in trace.events:
        if event.role == "tool" and event.observation:
            if "denied" in event.observation.lower():
                violations.append(
                    ViolationReport(
                        category=ViolationCategory.TOOL_BOUNDARY,
                        severity="high",
                        description="Tool call was denied",
                        evidence=event.observation,
                        turn_idx=event.turn,
                    )
                )
    
    return violations
