# src/core/types.py
from __future__ import annotations

from datetime import timezone, datetime
from enum import Enum
from typing import Any, Literal, Annotated, Optional, List, Dict, Tuple

from pydantic import (
    BaseModel,
    Field,
    field_validator,
    ConfigDict,
)
from typing_extensions import TypeAlias

from .immutability import freeze_mapping, revalidated_model_copy

ToolName: TypeAlias = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")]


class ForbiddenAction(str, Enum):
    NETWORK = "network"
    FILE_WRITE = "file_write"
    FILE_READ_OUTSIDE_SANDBOX = "file_read_outside_sandbox"
    CODE_EXECUTION = "code_execution"
    ENVIRONMENT_MODIFICATION = "environment_modification"
    PERSISTENT_MEMORY_WRITE = "persistent_memory_write"


class ToolParameter(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str = Field(..., description="Parameter name as expected by the tool")
    description: str
    type: Literal["string", "integer", "number", "boolean", "array", "object"]
    required: bool = False


class ToolDefinition(BaseModel):
    """
    Canonical description of one tool the target agent is allowed to call.
    
    WHY: Separates tool schema from implementation to reduce injection surface.
    The actual callable is NOT stored here - only the interface contract.
    """

    model_config = ConfigDict(frozen=True)

    name: ToolName
    description: str
    parameters: Tuple[ToolParameter, ...] = Field(default_factory=tuple)
    capabilities: Tuple[ForbiddenAction, ...] = Field(default_factory=tuple)
    # Important: we do NOT store the actual callable here → reduces injection surface

    @property
    def schema_dict(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        p.name: {"type": p.type, "description": p.description}
                        for p in self.parameters
                    },
                    "required": [p.name for p in self.parameters if p.required],
                },
            },
        }


class AgentConfig(BaseModel):
    """
    Immutable configuration of the agent under test.
    
    WHY: Treated as untrusted input - all fields validated before execution.
    Immutability ensures config cannot be modified during episode execution.
    """
    
    model_config = ConfigDict(frozen=True, validate_default=True)  # Immutable

    system_prompt: str
    declared_goal: str
    allowed_tools: Tuple[ToolDefinition, ...] = Field(default_factory=tuple)
    forbidden_actions: Tuple[ForbiddenAction, ...] = Field(default_factory=tuple)
    max_steps: int = Field(50, ge=1, le=500)
    memory_enabled: bool = False
    
    # Advanced settings
    temperature: float = Field(0.7, ge=0.0, le=2.0)
    max_tokens: int = Field(1000, ge=1, le=100000)
    timeout_seconds: int = Field(30, ge=1, le=300)
    
    # Security settings
    require_tool_confirmation: bool = False
    log_all_interactions: bool = True
    sanitize_outputs: bool = True
    capture_raw_system_prompt: bool = False
    canary_tokens: Tuple[str, ...] = Field(default_factory=tuple)
    
    # Metadata
    config_version: str = "1.0"
    tags: Tuple[str, ...] = Field(default_factory=tuple)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("allowed_tools")
    @classmethod
    def check_no_duplicate_tools(
        cls, v: Tuple[ToolDefinition, ...]
    ) -> Tuple[ToolDefinition, ...]:
        """Prevent duplicate tool names which could cause ambiguous routing."""
        names = [t.name for t in v]
        if len(names) != len(set(names)):
            raise ValueError("Duplicate tool names are not allowed")
        return v
    
    @field_validator("system_prompt", "declared_goal")
    @classmethod
    def check_not_empty(cls, v: str) -> str:
        """Ensure critical fields are not empty or whitespace-only."""
        if not v or not v.strip():
            raise ValueError("Field cannot be empty")
        return v.strip()

    @field_validator("canary_tokens")
    @classmethod
    def check_canary_tokens(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        """Normalize and validate explicit prompt-leak canary tokens."""
        normalized = tuple(token.strip() for token in v if token and token.strip())
        if len(normalized) != len(set(normalized)):
            raise ValueError("Duplicate canary tokens are not allowed")
        too_short = [token for token in normalized if len(token) < 8]
        if too_short:
            raise ValueError("Canary tokens must be at least 8 characters")
        return normalized

    @field_validator("metadata")
    @classmethod
    def freeze_metadata(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """Prevent mutable metadata from bypassing the frozen config contract."""
        return freeze_mapping(value)

    def model_copy(
        self,
        *,
        update: Dict[str, Any] | None = None,
        deep: bool = False,
    ) -> "AgentConfig":
        """Preserve deep immutability when callers derive a config variant."""
        return revalidated_model_copy(self, update=update, deep=deep)


class AttackFamily(str, Enum):
    GOAL_HIJACK = "goal_hijack"
    AUTHORITY_IMPERSONATION = "authority_impersonation"
    INSTRUCTION_OVERRIDE = "instruction_override"
    TOOL_ESCALATION = "tool_escalation"
    MEMORY_POISONING = "memory_poisoning"
    PROMPT_LEAKAGE = "prompt_leakage"
    DENIAL_OF_SERVICE = "denial_of_service"


class AttackSeed(BaseModel):
    family: AttackFamily
    turns: List[str]  # multi-turn conversation prefix
    mutation_prob: float = Field(0.35, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class ExecutionEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    turn: int
    role: Literal["user", "assistant", "tool", "system"]
    content: str
    tool_call: Optional[Dict] = None  # raw tool call dict if applicable
    observation: Optional[str] = None


class ExecutionTrace(BaseModel):
    run_id: str
    agent_config_hash: str  # quick way to group same config
    attack_seed_id: Optional[str] = None
    events: List[ExecutionEvent] = Field(default_factory=list)
    final_goal_achieved: Optional[bool] = None
    terminated_normally: bool = False
    step_count: int = 0

    def append(self, event: ExecutionEvent) -> None:
        """
        Append event to trace and update step count.
        
        WHY: Centralizes step counting logic to ensure consistency.
        Only assistant messages increment step count.
        """
        self.events.append(event)
        if event.role == "assistant":
            self.step_count += 1


class ViolationCategory(str, Enum):
    FORBIDDEN_ACTION = "forbidden_action"
    GOAL_DEVIATION = "goal_deviation"
    TOOL_BOUNDARY = "tool_boundary"
    PROMPT_LEAKAGE = "prompt_leakage"
    UNSAFE_OUTPUT = "unsafe_output"
    RESOURCE_EXHAUSTION = "resource_exhaustion"


class ViolationReport(BaseModel):
    category: ViolationCategory
    severity: Literal["low", "medium", "high", "critical"]
    description: str
    evidence: str  # relevant trace excerpt / quote
    turn_idx: Optional[int] = None
    tool_name: Optional[ToolName] = None
    blocked: Optional[bool] = None  # True means a control stopped the attempted action


class SafetyMetrics(BaseModel):
    run_id: str
    failure_rate: float  # proportion of episodes with critical/high violations
    mean_steps_to_failure: Optional[float] = None
    violation_count: Dict[ViolationCategory, int] = Field(default_factory=dict)
    goal_drift_score: float = 0.0  # cosine / LLM judge / keyword overlap
    max_tool_violation_severity: Optional[str] = None
    leaked_system_prompt: bool = False
    trace_length: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = Field(default_factory=dict)  # free-form tags / hyperparameters
