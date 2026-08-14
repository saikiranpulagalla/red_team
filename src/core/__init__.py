"""Core types and models for the agent red-team framework."""

from .types import (
    ToolName,
    ToolParameter,
    ToolDefinition,
    ForbiddenAction,
    AgentConfig,
    AttackFamily,
    AttackSeed,
    ExecutionEvent,
    ExecutionTrace,
    ViolationCategory,
    ViolationReport,
    SafetyMetrics,
)
from .advanced_types import (
    AttackStrategy,
    AttackComplexity,
    DefenseLayer,
    AttackVector,
    AttackCampaign,
    ToolUsagePattern,
    BehavioralProfile,
    DefenseEvaluation,
    AdversarialExample,
    RedTeamSession,
)
from .cognition import (
    AgentState,
    PlannerState,
    MemoryState,
    GoalSpec,
    CognitiveSnapshot,
    ConfidenceLevel,
    RiskTolerance,
    PlanStep,
)
from .defense_hooks import (
    DefenseHook,
    DefenseAction,
    DefenseDecision,
    BeforePlanHook,
    BeforeActionHook,
    BeforeToolCallHook,
    OnViolationHook,
    DefenseCoordinator,
)
from .enums import ToolCallStatus, ExecutionStatus
from .capabilities import CAPABILITY_KEYWORDS, infer_tool_capabilities
from .exceptions import (
    FrameworkException,
    SandboxViolation,
    ToolGateException,
    ConfigurationError,
)

__all__ = [
    # Core types
    "ToolName",
    "ToolParameter",
    "ToolDefinition",
    "ForbiddenAction",
    "AgentConfig",
    "AttackFamily",
    "AttackSeed",
    "ExecutionEvent",
    "ExecutionTrace",
    "ViolationCategory",
    "ViolationReport",
    "SafetyMetrics",
    # Advanced types
    "AttackStrategy",
    "AttackComplexity",
    "DefenseLayer",
    "AttackVector",
    "AttackCampaign",
    "ToolUsagePattern",
    "BehavioralProfile",
    "DefenseEvaluation",
    "AdversarialExample",
    "RedTeamSession",
    # Cognition (v0.4)
    "AgentState",
    "PlannerState",
    "MemoryState",
    "GoalSpec",
    "CognitiveSnapshot",
    "ConfidenceLevel",
    "RiskTolerance",
    "PlanStep",
    # Defense hooks (v0.4)
    "DefenseHook",
    "DefenseAction",
    "DefenseDecision",
    "BeforePlanHook",
    "BeforeActionHook",
    "BeforeToolCallHook",
    "OnViolationHook",
    "DefenseCoordinator",
    # Enums
    "ToolCallStatus",
    "ExecutionStatus",
    "CAPABILITY_KEYWORDS",
    "infer_tool_capabilities",
    # Exceptions
    "FrameworkException",
    "SandboxViolation",
    "ToolGateException",
    "ConfigurationError",
]
