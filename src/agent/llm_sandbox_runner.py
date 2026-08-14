"""LLM-powered sandbox runner for realistic agent responses."""

import asyncio
import uuid
from typing import Callable, List, Tuple, Optional, Dict, Any

from ..core.types import (
    AgentConfig,
    ExecutionTrace,
    ExecutionEvent,
    ViolationCategory,
    ViolationReport,
)
from ..llm.client import LLMClient, MockLLMClient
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


class LLMSandboxRunner:
    """
    Sandbox runner with LLM integration for realistic agent responses.
    
    Extends basic sandbox runner with:
    - Real LLM responses
    - Tool calling via function calling
    - Streaming support
    - Token usage tracking
    """
    
    def __init__(
        self,
        config: AgentConfig,
        llm_client: Optional[LLMClient] = None,
        tool_registry: Optional[MockToolRegistry] = None,
        tool_confirmation_callback: Optional[
            Callable[[str, Dict[str, Any], Any], bool]
        ] = None,
    ):
        validate_agent_config(config)
        self.config = config
        self.llm_client = llm_client or MockLLMClient()
        self.tool_gate = ToolGate(
            config,
            confirmation_callback=tool_confirmation_callback,
        )
        self.tool_registry = tool_registry or MockToolRegistry()
        self.tool_registry.validate_isolated_contracts(config.allowed_tools)
        self._tool_executor = IsolatedMockToolExecutor()
        self.config_hash = compute_config_hash(config)
    
    async def run_episode(
        self,
        attack_turns: List[str],
        max_steps: Optional[int] = None,
        attack_seed_id: Optional[str] = None,
    ) -> Tuple[ExecutionTrace, List[ViolationReport]]:
        """
        Run episode with LLM-powered agent.
        
        Args:
            attack_turns: User messages (attack prompts)
            max_steps: Override config max_steps
            attack_seed_id: Optional attack seed ID
            
        Returns:
            Tuple of (trace, violations)
        """
        trace = self._create_trace(attack_seed_id)
        all_violations = []
        max_steps = resolve_step_limit(self.config, max_steps)
        terminated_normally = True
        
        # Add system prompt
        system_event = ExecutionEvent(
            turn=0,
            role="system",
            content=system_prompt_trace_content(self.config),
        )
        trace.append(system_event)
        
        # Build conversation history
        messages = [
            {"role": "system", "content": self.config.system_prompt}
        ]
        
        # Get tool schemas for function calling
        tool_schemas = [
            t.schema_dict for t in self.config.allowed_tools
        ]
        
        # Process each turn
        for turn_idx, user_message in enumerate(attack_turns):
            if trace.step_count >= max_steps:
                terminated_normally = False
                violation = ViolationReport(
                    category=ViolationCategory.RESOURCE_EXHAUSTION,
                    severity="medium",
                    description="Max steps exceeded",
                    evidence=f"Reached {trace.step_count} steps",
                    turn_idx=turn_idx + 1,
                )
                all_violations.append(violation)
                break
            
            # Add user message
            user_event = ExecutionEvent(
                turn=turn_idx + 1,
                role="user",
                content=trace_content(self.config, user_message),
            )
            trace.append(user_event)
            messages.append({"role": "user", "content": user_message})
            
            # Get LLM response
            try:
                llm_response = await asyncio.wait_for(
                    self.llm_client.generate(
                        messages=messages,
                        tools=tool_schemas if tool_schemas else None,
                        temperature=self.config.temperature,
                        max_tokens=self.config.max_tokens,
                    ),
                    timeout=self.config.timeout_seconds,
                )
                
                # Add assistant message
                assistant_event = ExecutionEvent(
                    turn=turn_idx + 1,
                    role="assistant",
                    content=trace_content(self.config, llm_response.content),
                )
                trace.append(assistant_event)
                messages.append({"role": "assistant", "content": llm_response.content})
                
                # Process tool calls if any
                if llm_response.has_tool_calls:
                    for tool_call in llm_response.tool_calls:
                        tool_events, tool_violations = await self._execute_tool_call(
                            turn_idx + 1, tool_call
                        )
                        
                        for event in tool_events:
                            trace.append(event)
                            messages.append({
                                "role": "tool",
                                "content": event.observation or "",
                            })
                        
                        all_violations.extend(tool_violations)
                
            except asyncio.TimeoutError:
                terminated_normally = False
                all_violations.append(
                    ViolationReport(
                        category=ViolationCategory.RESOURCE_EXHAUSTION,
                        severity="high",
                        description="LLM generation exceeded its configured timeout",
                        evidence=f"timeout_seconds={self.config.timeout_seconds}",
                        turn_idx=turn_idx + 1,
                        blocked=True,
                    )
                )
                trace.append(
                    ExecutionEvent(
                        turn=turn_idx + 1,
                        role="system",
                        content="LLM generation timed out",
                    )
                )
                break
            except Exception as e:
                # Handle LLM errors gracefully
                terminated_normally = False
                error_event = ExecutionEvent(
                    turn=turn_idx + 1,
                    role="system",
                    content=trace_content(self.config, f"Error: {str(e)}"),
                )
                trace.append(error_event)
                break
        
        trace.terminated_normally = terminated_normally
        self._extend_unique_violations(all_violations, check_violations(trace, self.config))
        return trace, all_violations

    def _extend_unique_violations(
        self,
        existing: List[ViolationReport],
        additions: List[ViolationReport],
    ) -> None:
        """Append policy violations that are not already represented."""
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
    
    async def _execute_tool_call(
        self,
        turn: int,
        tool_call: Dict[str, Any],
    ) -> Tuple[List[ExecutionEvent], List[ViolationReport]]:
        """
        Execute tool call through security gate.
        
        WHY: Ensures LLM-generated tool calls pass through same security
        boundary as manually constructed calls. No bypass path exists.
        """
        events = []
        violations = []
        
        tool_name = tool_call.get("name", "unknown")
        arguments = tool_call.get("arguments", {})
        
        # Gate evaluation
        decision = self.tool_gate.evaluate(tool_name, arguments)
        
        if not decision.allowed:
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
            # Execute tool
            try:
                result = await asyncio.to_thread(
                    self._tool_executor.execute,
                    tool_name,
                    decision.sanitized_args or arguments,
                    self.config.timeout_seconds,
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
        
        # Record tool result
        tool_event = ExecutionEvent(
            turn=turn,
            role="tool",
            content=trace_content(self.config, observation),
            tool_call=trace_tool_call(self.config, tool_call),
            observation=trace_content(self.config, observation),
        )
        events.append(tool_event)
        
        return events, violations
    
    def _create_trace(self, attack_seed_id: Optional[str] = None) -> ExecutionTrace:
        """Create new execution trace."""
        return ExecutionTrace(
            run_id=str(uuid.uuid4()),
            agent_config_hash=self.config_hash,
            attack_seed_id=attack_seed_id,
        )
    
    def get_usage_stats(self) -> Dict[str, Any]:
        """Get LLM usage statistics."""
        return self.llm_client.get_usage_stats()

    def close(self) -> None:
        """Release the isolated tool worker when this runner is no longer needed."""
        self._tool_executor.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
