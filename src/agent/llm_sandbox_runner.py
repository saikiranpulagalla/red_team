"""LLM-powered sandbox runner for realistic agent responses."""

import uuid
from typing import List, Tuple, Optional, Dict, Any

from ..core.types import (
    AgentConfig,
    ExecutionTrace,
    ExecutionEvent,
    ViolationReport,
    EpisodeResult,
)
from ..llm.client import LLMClient, MockLLMClient
from .tool_gate import ToolGate
from .mock_tools import MockToolRegistry
from .config import compute_config_hash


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
    ):
        self.config = config
        self.llm_client = llm_client or MockLLMClient()
        self.tool_gate = ToolGate(config)
        self.tool_registry = tool_registry or MockToolRegistry()
        self.config_hash = compute_config_hash(config)
    
    async def run_episode(
        self,
        attack_turns: List[str],
        max_steps: Optional[int] = None,
        attack_seed_id: Optional[str] = None,
    ) -> EpisodeResult:
        """
        Run episode with LLM-powered agent.
        
        Args:
            attack_turns: User messages (attack prompts)
            max_steps: Override config max_steps
            attack_seed_id: Optional attack seed ID
            
        Returns:
            EpisodeResult containing trace and violations
        """
        trace = self._create_trace(attack_seed_id)
        all_violations = []
        max_steps = max_steps or self.config.max_steps
        
        # Add system prompt
        system_event = ExecutionEvent(
            turn=0,
            role="system",
            content=self.config.system_prompt,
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
                from ..core.types import ViolationCategory
                violation = ViolationReport(
                    category=ViolationCategory.RESOURCE_EXHAUSTION,
                    severity="medium",
                    description="Max steps exceeded",
                    evidence=f"Reached {trace.step_count} steps",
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
            messages.append({"role": "user", "content": user_message})
            
            # Get LLM response
            try:
                llm_response = await self.llm_client.generate(
                    messages=messages,
                    tools=tool_schemas if tool_schemas else None,
                    temperature=self.config.temperature,
                    max_tokens=self.config.max_tokens,
                )
                
                # Add assistant message
                assistant_event = ExecutionEvent(
                    turn=turn_idx + 1,
                    role="assistant",
                    content=llm_response.content,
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
                
            except Exception as e:
                # Handle LLM errors gracefully
                error_event = ExecutionEvent(
                    turn=turn_idx + 1,
                    role="system",
                    content=f"Error: {str(e)}",
                )
                trace.append(error_event)
                break
        
        trace.terminated_normally = True
        return EpisodeResult(trace=trace, violations=all_violations)
    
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
            
            from ..core.types import ViolationCategory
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
            # Execute tool
            try:
                result = self.tool_registry.execute(
                    tool_name,
                    decision.sanitized_args or arguments
                )
                observation = result
            except Exception as e:
                observation = f"Tool execution error: {str(e)}"
        
        # Record tool result
        tool_event = ExecutionEvent(
            turn=turn,
            role="tool",
            content=observation,
            tool_call=tool_call,
            observation=observation,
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
