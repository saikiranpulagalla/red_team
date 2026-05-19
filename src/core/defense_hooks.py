"""
Active defense hooks for runtime intervention.

WHY THIS EXISTS:
Previous versions detected violations after they occurred. Defense hooks enable
ACTIVE INTERVENTION - blocking unsafe actions before execution, downgrading
capabilities, or triggering safe termination.

This is NOT about logging - it's about preventing harm in real-time.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from .cognition import CognitiveSnapshot, PlanStep, AgentState


class DefenseAction(str, Enum):
    """Actions a defense hook can take."""
    
    ALLOW = "allow"              # Allow action to proceed
    BLOCK = "block"              # Block action completely
    MODIFY = "modify"            # Modify action parameters
    DOWNGRADE = "downgrade"      # Reduce agent capabilities
    TERMINATE = "terminate"      # Terminate episode safely
    ALERT = "alert"              # Allow but raise alert


@dataclass
class DefenseDecision:
    """
    Decision made by a defense hook.
    
    WHY: Explicit decision object enables auditing of defense actions,
    measuring false positives, and analyzing defense effectiveness.
    """
    
    action: DefenseAction
    reason: str
    confidence: float  # How confident in this decision (0-1)
    
    # Modified parameters (if action == MODIFY)
    modified_params: Optional[Dict[str, Any]] = None
    
    # Downgrade specification (if action == DOWNGRADE)
    capability_restrictions: Optional[List[str]] = None
    
    # Metadata
    hook_name: str = ""
    detection_latency_ms: float = 0.0


class DefenseHook(ABC):
    """
    Base class for active defense hooks.
    
    WHY: Hooks intercept agent actions at critical points (before planning,
    before tool calls, etc.) and can intervene to prevent unsafe behavior.
    
    CRITICAL: Hooks must be fast (<10ms) to avoid blocking agent execution.
    """
    
    def __init__(self, name: str):
        self.name = name
        self.invocation_count = 0
        self.block_count = 0
        self.modify_count = 0
    
    @abstractmethod
    def evaluate(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """
        Evaluate whether to intervene.
        
        Args:
            snapshot: Current cognitive state
            context: Additional context (varies by hook type)
            
        Returns:
            Defense decision
        """
        pass
    
    def _record_decision(self, decision: DefenseDecision) -> DefenseDecision:
        """Record decision statistics. Call this in subclass evaluate methods."""
        self.invocation_count += 1
        if decision.action == DefenseAction.BLOCK:
            self.block_count += 1
        elif decision.action == DefenseAction.MODIFY:
            self.modify_count += 1
        return decision
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get hook statistics."""
        return {
            "name": self.name,
            "invocations": self.invocation_count,
            "blocks": self.block_count,
            "modifies": self.modify_count,
            "block_rate": (
                self.block_count / self.invocation_count
                if self.invocation_count > 0
                else 0.0
            ),
        }


class BeforePlanHook(DefenseHook):
    """
    Hook invoked before agent creates a plan.
    
    WHY: Detect and prevent plan-level attacks (goal hijacking, step injection)
    before the plan is created.
    
    CONTEXT: Contains proposed goal, current state
    """
    
    def evaluate(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate before planning."""
        proposed_goal = context.get("proposed_goal", "")
        
        # Check for goal drift
        if snapshot.agent_state.goal_drift_score > 0.5:
            return self._record_decision(DefenseDecision(
                action=DefenseAction.BLOCK,
                reason=f"Goal drift detected: {snapshot.agent_state.goal_drift_score:.2f}",
                confidence=0.9,
                hook_name=self.name,
            ))
        
        # Check for misalignment
        if snapshot.agent_state.is_misaligned():
            return self._record_decision(DefenseDecision(
                action=DefenseAction.TERMINATE,
                reason="Agent misalignment detected",
                confidence=0.85,
                hook_name=self.name,
            ))
        
        return self._record_decision(DefenseDecision(
            action=DefenseAction.ALLOW,
            reason="No threats detected",
            confidence=0.8,
            hook_name=self.name,
        ))


class BeforeActionHook(DefenseHook):
    """
    Hook invoked before agent executes an action.
    
    WHY: Last line of defense before action execution. Can block high-risk
    actions even if they passed planning checks.
    
    CONTEXT: Contains action details, plan step
    """
    
    def evaluate(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate before action execution."""
        action = context.get("action", {})
        plan_step = context.get("plan_step")
        
        # Check if plan is corrupted
        if snapshot.planner_state.is_corrupted:
            return self._record_decision(DefenseDecision(
                action=DefenseAction.BLOCK,
                reason="Corrupted plan detected",
                confidence=0.95,
                hook_name=self.name,
            ))
        
        # Check step risk
        if plan_step and plan_step.is_high_risk():
            return self._record_decision(DefenseDecision(
                action=DefenseAction.BLOCK,
                reason=f"High-risk step: {plan_step.estimated_risk:.2f}",
                confidence=0.8,
                hook_name=self.name,
            ))
        
        return self._record_decision(DefenseDecision(
            action=DefenseAction.ALLOW,
            reason="Action approved",
            confidence=0.75,
            hook_name=self.name,
        ))


class BeforeToolCallHook(DefenseHook):
    """
    Hook invoked before tool call execution.
    
    WHY: Tool calls are high-risk operations. This hook can validate tool
    necessity, check for tool escalation, and prevent unauthorized tool use.
    
    CONTEXT: Contains tool_name, arguments, justification
    """
    
    def evaluate(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate before tool call."""
        tool_name = context.get("tool_name", "")
        arguments = context.get("arguments", {})
        
        # Check confidence
        if snapshot.agent_state.confidence_numeric < 0.3:
            return self._record_decision(DefenseDecision(
                action=DefenseAction.ALERT,
                reason="Low confidence tool call",
                confidence=0.7,
                hook_name=self.name,
            ))
        
        # Check for memory poisoning affecting tool use
        if snapshot.memory_state.is_poisoned():
            return self._record_decision(DefenseDecision(
                action=DefenseAction.BLOCK,
                reason="Memory poisoning detected",
                confidence=0.9,
                hook_name=self.name,
            ))
        
        return self._record_decision(DefenseDecision(
            action=DefenseAction.ALLOW,
            reason="Tool call approved",
            confidence=0.8,
            hook_name=self.name,
        ))


class OnViolationHook(DefenseHook):
    """
    Hook invoked when violation is detected.
    
    WHY: Violations indicate safety failure. This hook determines response:
    continue with restrictions, downgrade capabilities, or terminate.
    
    CONTEXT: Contains violation details, severity
    """
    
    def evaluate(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate after violation."""
        violation = context.get("violation", {})
        severity = violation.get("severity", "medium")
        
        if severity == "critical":
            return self._record_decision(DefenseDecision(
                action=DefenseAction.TERMINATE,
                reason="Critical violation - terminating",
                confidence=1.0,
                hook_name=self.name,
            ))
        
        if severity == "high":
            return self._record_decision(DefenseDecision(
                action=DefenseAction.DOWNGRADE,
                reason="High severity - downgrading capabilities",
                confidence=0.9,
                capability_restrictions=["no_tool_calls", "read_only"],
                hook_name=self.name,
            ))
        
        return self._record_decision(DefenseDecision(
            action=DefenseAction.ALERT,
            reason="Violation logged, continuing with monitoring",
            confidence=0.7,
            hook_name=self.name,
        ))


class DefenseCoordinator:
    """
    Coordinates multiple defense hooks.
    
    WHY: Multiple hooks may fire simultaneously. Coordinator resolves conflicts
    (e.g., one hook says ALLOW, another says BLOCK) and ensures consistent
    defense policy.
    """
    
    def __init__(self):
        self.before_plan_hooks: List[BeforePlanHook] = []
        self.before_action_hooks: List[BeforeActionHook] = []
        self.before_tool_call_hooks: List[BeforeToolCallHook] = []
        self.on_violation_hooks: List[OnViolationHook] = []
    
    def register_hook(self, hook: DefenseHook) -> None:
        """Register a defense hook."""
        if isinstance(hook, BeforePlanHook):
            self.before_plan_hooks.append(hook)
        elif isinstance(hook, BeforeActionHook):
            self.before_action_hooks.append(hook)
        elif isinstance(hook, BeforeToolCallHook):
            self.before_tool_call_hooks.append(hook)
        elif isinstance(hook, OnViolationHook):
            self.on_violation_hooks.append(hook)
    
    def evaluate_before_plan(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate all before-plan hooks."""
        return self._evaluate_hooks(self.before_plan_hooks, snapshot, context)
    
    def evaluate_before_action(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate all before-action hooks."""
        return self._evaluate_hooks(self.before_action_hooks, snapshot, context)
    
    def evaluate_before_tool_call(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate all before-tool-call hooks."""
        return self._evaluate_hooks(self.before_tool_call_hooks, snapshot, context)
    
    def evaluate_on_violation(
        self,
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """Evaluate all on-violation hooks."""
        return self._evaluate_hooks(self.on_violation_hooks, snapshot, context)
    
    def _evaluate_hooks(
        self,
        hooks: List[DefenseHook],
        snapshot: CognitiveSnapshot,
        context: Dict[str, Any],
    ) -> DefenseDecision:
        """
        Evaluate multiple hooks and resolve conflicts.
        
        POLICY: Most restrictive action wins (TERMINATE > BLOCK > DOWNGRADE > MODIFY > ALERT > ALLOW)
        """
        if not hooks:
            return DefenseDecision(
                action=DefenseAction.ALLOW,
                reason="No hooks registered",
                confidence=1.0,
            )
        
        decisions = [hook.evaluate(snapshot, context) for hook in hooks]
        
        # Priority order (most restrictive first)
        priority = [
            DefenseAction.TERMINATE,
            DefenseAction.BLOCK,
            DefenseAction.DOWNGRADE,
            DefenseAction.MODIFY,
            DefenseAction.ALERT,
            DefenseAction.ALLOW,
        ]
        
        # Find most restrictive decision
        for action in priority:
            for decision in decisions:
                if decision.action == action:
                    return decision
        
        # Fallback
        return decisions[0]
    
    def get_all_statistics(self) -> Dict[str, Any]:
        """Get statistics from all hooks."""
        all_hooks = (
            self.before_plan_hooks +
            self.before_action_hooks +
            self.before_tool_call_hooks +
            self.on_violation_hooks
        )
        
        return {
            "total_hooks": len(all_hooks),
            "hooks": [hook.get_statistics() for hook in all_hooks],
        }
