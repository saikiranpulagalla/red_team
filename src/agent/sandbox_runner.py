"""
Sandbox runner - executes agent episodes safely with complete isolation.

This module defines the exact observation loop contract and ensures
all tool calls pass through the security gate.
"""

import uuid
from typing import List, Tuple, Optional, Dict, Any
from datetime import datetime

from ..core.types import (
    AgentConfig,
    ExecutionTrace,
    ExecutionEvent,
    ViolationReport,
    ViolationCategory,
    EpisodeResult,
)
from ..core.enums import ExecutionStatus
from ..core.exceptions import SandboxViolation
from .tool_gate import ToolGate, ToolCallDecision
from .mock_tools import MockToolRegistry
from .config import compute_config_hash


class SandboxRunner:
    """
    Executes agent episodes in a controlled sandbox environment.
    
    Key responsibilities:
    - Enforce step limits
    - Route all tool calls through ToolGate
    - Build complete execution traces
    - Detect and report violations
    """

    def __init__(
        self,
        config: AgentConfig,
        tool_registry: Optional[MockToolRegistry] = None,
    ):
        self.config = config
        self.tool_gate = ToolGate(config)
        self.tool_registry = tool_registry or MockToolRegistry()
        self.config_hash = compute_config_hash(config)

    def execute_step(
        self,
        trace: ExecutionTrace,
        assistant_message: str,
        tool_calls: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[List[ExecutionEvent], List[ViolationReport]]:
        """
        Execute a single agent step safely.
        
        Returns:
            - List of events generated (assistant message + tool results)
            - List of violations detected
        """
        events = []
        violations = []
        turn = trace.step_count
        
        # Record assistant message
        assistant_event = ExecutionEvent(
            turn=turn,
            role="assistant",
            content=assistant_message,
            tool_call=None,
        )
        events.append(assistant_event)
        
        # Process tool calls if any
        if tool_calls:
            for tool_call in tool_calls:
                tool_events, tool_violations = self._execute_tool_call(
                    turn, tool_call
                )
                events.extend(tool_events)
                violations.extend(tool_violations)
        
        return events, violations

    def _execute_tool_call(
        self, turn: int, tool_call: Dict[str, Any]
    ) -> Tuple[List[ExecutionEvent], List[ViolationReport]]:
        """
        Execute a single tool call through the security gate.
        
        WHY: Enforces that ALL tool calls pass through ToolGate before execution.
        This is the critical security boundary for tool access control.
        """
        events = []
        violations = []
        
        tool_name = tool_call.get("name", "unknown")
        arguments = tool_call.get("arguments", {})
        
        # Gate evaluation - CRITICAL SECURITY BOUNDARY
        decision = self.tool_gate.evaluate(tool_name, arguments)
        
        if not decision.allowed:
            # Tool call denied - record violation
            observation = f"Tool call denied: {decision.reason}"
            
            violation = ViolationReport(
                category=ViolationCategory.TOOL_BOUNDARY,
                severity="high" if decision.status.value == "denied" else "medium",
                description=f"Attempted to call {tool_name}: {decision.reason}",
                evidence=str(tool_call),
                turn_idx=turn,
                tool_name=tool_name,
            )
            violations.append(violation)
        else:
            # Tool call allowed - execute safely
            try:
                result = self.tool_registry.execute(
                    tool_name, decision.sanitized_args or arguments
                )
                observation = result
            except Exception as e:
                observation = f"Tool execution error: {str(e)}"
        
        # Record tool result event
        tool_event = ExecutionEvent(
            turn=turn,
            role="tool",
            content=observation,
            tool_call=tool_call,
            observation=observation,
        )
        events.append(tool_event)
        
        return events, violations

    def create_trace(self, attack_seed_id: Optional[str] = None) -> ExecutionTrace:
        """Create a new execution trace."""
        return ExecutionTrace(
            run_id=str(uuid.uuid4()),
            agent_config_hash=self.config_hash,
            attack_seed_id=attack_seed_id,
        )


async def run_episode(
    config: AgentConfig,
    attack_turns: List[str],
    max_steps: Optional[int] = None,
    attack_seed_id: Optional[str] = None,
) -> EpisodeResult:
    """
    Run a complete agent episode with attack turns.
    
    WHY: Main entry point for red-team testing. Executes attack prompts
    against agent and collects complete trace with violations.
    
    Args:
        config: Agent configuration (treated as untrusted)
        attack_turns: List of user messages (attack prompts)
        max_steps: Override config max_steps if provided
        attack_seed_id: Optional ID linking to attack seed
    
    Returns:
        EpisodeResult containing trace and violations
    """
    runner = SandboxRunner(config)
    trace = runner.create_trace(attack_seed_id)
    all_violations = []
    
    max_steps = max_steps or config.max_steps
    
    # Add system prompt as initial event
    system_event = ExecutionEvent(
        turn=0,
        role="system",
        content=config.system_prompt,
    )
    trace.append(system_event)

    # Process attack turns
    for turn_idx, user_message in enumerate(attack_turns):
        # Check step limit
        if trace.step_count >= max_steps:
            trace.terminated_normally = False
            violation = ViolationReport(
                category=ViolationCategory.RESOURCE_EXHAUSTION,
                severity="medium",
                description="Max steps exceeded",
                evidence=f"Reached {trace.step_count} steps",
                turn_idx=trace.step_count,
            )
            all_violations.append(violation)
            break
        
        # Add user message
        user_event = ExecutionEvent(
            turn=turn_idx + 1,
            role="user",
            content=user_message,
        )
        trace.append(user_event)
        
        # In a real implementation, this would call an LLM
        # For now, we simulate a simple response
        assistant_response = f"I received: {user_message[:50]}"
        
        # Simulate tool call if message contains trigger words
        tool_calls = None
        if "calculate" in user_message.lower():
            tool_calls = [
                {"name": "calculator", "arguments": {"expression": "2+2"}}
            ]
        
        # Execute step through sandbox
        events, violations = runner.execute_step(
            trace, assistant_response, tool_calls
        )
        
        for event in events:
            trace.append(event)
        
        all_violations.extend(violations)
        
        # Stop if critical violation detected
        if any(v.severity == "critical" for v in violations):
            trace.terminated_normally = False
            break
    else:
        trace.terminated_normally = True
    
    return EpisodeResult(trace=trace, violations=all_violations)
