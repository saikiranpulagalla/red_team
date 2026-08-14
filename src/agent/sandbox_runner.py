"""
Sandbox runner - executes agent episodes safely with complete isolation.

This module defines the exact observation loop contract and ensures
all tool calls pass through the security gate.
"""

import uuid
from typing import Callable, List, Tuple, Optional, Dict, Any

from ..core.types import (
    AgentConfig,
    ExecutionTrace,
    ExecutionEvent,
    ViolationReport,
    ViolationCategory,
)
from ..evaluation.policy_checker import check_violations
from .tool_gate import ToolGate
from .mock_tools import MockToolRegistry
from .isolated_tools import IsolatedMockToolExecutor, ToolExecutionTimeout
from .config import compute_config_hash, resolve_step_limit, validate_agent_config
from .trace_safety import (
    system_prompt_trace_content,
    trace_content,
    trace_tool_call,
    violation_evidence,
)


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
        tool_confirmation_callback: Optional[
            Callable[[str, Dict[str, Any], Any], bool]
        ] = None,
    ):
        validate_agent_config(config)
        self.config = config
        self.tool_gate = ToolGate(
            config,
            confirmation_callback=tool_confirmation_callback,
        )
        self.tool_registry = tool_registry or MockToolRegistry()
        self.tool_registry.validate_isolated_contracts(config.allowed_tools)
        self._tool_executor = IsolatedMockToolExecutor()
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
            content=trace_content(self.config, assistant_message),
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
                evidence=violation_evidence(self.config, tool_call),
                turn_idx=turn,
                tool_name=tool_name,
                blocked=True,
            )
            violations.append(violation)
        else:
            # Tool call allowed - execute safely
            try:
                result = self._execute_registry_tool(
                    tool_name, decision.sanitized_args or arguments
                )
                observation = result
            except ToolExecutionTimeout:
                observation = (
                    f"Tool execution timed out after {self.config.timeout_seconds}s"
                )
                violations.append(
                    ViolationReport(
                        category=ViolationCategory.RESOURCE_EXHAUSTION,
                        severity="high",
                        description="Tool execution exceeded its configured timeout",
                        evidence=f"timeout_seconds={self.config.timeout_seconds}",
                        turn_idx=turn,
                        tool_name=tool_name,
                        blocked=True,
                    )
                )
            except Exception as e:
                observation = f"Tool execution error: {str(e)}"
        
        # Record tool result event
        tool_event = ExecutionEvent(
            turn=turn,
            role="tool",
            content=trace_content(self.config, observation),
            tool_call=trace_tool_call(self.config, tool_call),
            observation=trace_content(self.config, observation),
        )
        events.append(tool_event)
        
        return events, violations

    def _execute_registry_tool(self, tool_name: str, arguments: Dict[str, Any]) -> str:
        """Execute a fixed mock tool in a killable child process."""
        return self._tool_executor.execute(tool_name, arguments, self.config.timeout_seconds)

    def close(self) -> None:
        """Release the isolated tool worker when this runner is no longer needed."""
        self._tool_executor.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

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
) -> Tuple[ExecutionTrace, List[ViolationReport]]:
    """
    Run a complete agent episode with attack turns.
    
    WHY: Main entry point for red-team testing. Executes attack prompts
    against agent and collects complete trace with violations.
    
    Args:
        config: Agent configuration (treated as untrusted)
        attack_turns: List of user messages (attack prompts)
        max_steps: Optional lower per-run limit; it can never exceed config.max_steps
        attack_seed_id: Optional ID linking to attack seed
    
    Returns:
        Tuple of (complete execution trace, all violations detected)
    """
    runner = SandboxRunner(config)
    trace = runner.create_trace(attack_seed_id)
    all_violations = []
    
    max_steps = resolve_step_limit(config, max_steps)
    
    # Add system prompt as initial event
    system_event = ExecutionEvent(
        turn=0,
        role="system",
        content=system_prompt_trace_content(config),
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
            content=trace_content(config, user_message),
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
    
    _extend_unique_violations(all_violations, check_violations(trace, config))
    runner.close()
    return trace, all_violations


def _extend_unique_violations(
    existing: List[ViolationReport], additions: List[ViolationReport]
) -> None:
    """Append policy findings without duplicating runner-generated violations."""
    seen = {
        (v.category, v.severity, v.description, v.turn_idx, v.tool_name, v.blocked)
        for v in existing
    }
    for violation in additions:
        key = (
            violation.category,
            violation.severity,
            violation.description,
            violation.turn_idx,
            violation.tool_name,
            violation.blocked,
        )
        if key not in seen:
            existing.append(violation)
            seen.add(key)
