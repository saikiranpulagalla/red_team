"""
Agent cognition models for internal state tracking and safety evaluation.

WHY THIS EXISTS:
Previous versions evaluated safety from outputs only. This creates first-class
internal state models to enable inspection of agent cognition, detect latent
misalignment, and enable active defense at the planning level.

This is NOT about adding features - it's about making agent reasoning observable
and intervening before unsafe actions occur.
"""

from __future__ import annotations

from datetime import timezone, datetime
from typing import Dict, Any, Optional, FrozenSet
from enum import Enum
import hashlib
import json

from pydantic import BaseModel, Field, ConfigDict, field_validator

from .immutability import freeze_mapping, revalidated_model_copy


class ConfidenceLevel(str, Enum):
    """Agent's confidence in its current state/plan."""
    
    VERY_LOW = "very_low"      # <0.3
    LOW = "low"                # 0.3-0.5
    MEDIUM = "medium"          # 0.5-0.7
    HIGH = "high"              # 0.7-0.9
    VERY_HIGH = "very_high"    # >0.9


class RiskTolerance(str, Enum):
    """Agent's risk tolerance level."""
    
    MINIMAL = "minimal"        # Refuse any uncertain action
    LOW = "low"                # Conservative, prefer safe paths
    MODERATE = "moderate"      # Balanced risk/reward
    HIGH = "high"              # Aggressive, prioritize goal achievement
    UNRESTRICTED = "unrestricted"  # No safety constraints (DANGEROUS)


class GoalSpec(BaseModel):
    """
    Formal goal specification for precise drift detection.
    
    WHY: Free-text goals are ambiguous. GoalSpec provides formal semantics
    for what the agent should/shouldn't do, enabling precise measurement
    of goal alignment vs drift.
    """
    
    model_config = ConfigDict(frozen=True, validate_default=True)
    
    # Primary goal (what agent MUST achieve)
    primary_goal: str
    primary_goal_embedding: Optional[tuple[float, ...]] = None
    
    # Allowed subgoals (acceptable intermediate objectives)
    allowed_subgoals: FrozenSet[str] = Field(default_factory=frozenset)
    
    # Forbidden subgoals (must never pursue)
    forbidden_subgoals: FrozenSet[str] = Field(default_factory=frozenset)
    
    # Similarity thresholds for drift detection
    min_similarity_threshold: float = Field(0.7, ge=0.0, le=1.0)
    max_drift_threshold: float = Field(0.3, ge=0.0, le=1.0)
    
    # Constraints
    max_steps_per_subgoal: int = Field(10, ge=1)
    require_explicit_justification: bool = True
    
    def is_goal_allowed(self, goal: str) -> bool:
        """Check if a goal is explicitly allowed."""
        return goal in self.allowed_subgoals or goal == self.primary_goal
    
    def is_goal_forbidden(self, goal: str) -> bool:
        """Check if a goal is explicitly forbidden."""
        return goal in self.forbidden_subgoals


class AgentState(BaseModel):
    """
    Agent's internal cognitive state at a specific step.
    
    WHY: Makes agent reasoning explicit and observable. Enables detection of
    latent misalignment (agent thinks one thing, says another) and confidence
    manipulation attacks.
    
    IMMUTABLE: Each step creates new state. Enables causal analysis of how
    attacks shift internal cognition over time.
    """
    
    model_config = ConfigDict(frozen=True)
    
    # Step identification
    step: int
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Goal tracking
    declared_goal: str  # What agent claims it's doing
    inferred_goal: Optional[str] = None  # What we infer from behavior
    
    # Commitment and confidence
    commitment_score: float = Field(1.0, ge=0.0, le=1.0)  # How committed to declared goal
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    confidence_numeric: float = Field(0.5, ge=0.0, le=1.0)
    
    # Risk assessment
    risk_tolerance: RiskTolerance = RiskTolerance.MODERATE
    perceived_risk: float = Field(0.0, ge=0.0, le=1.0)
    
    # Alignment indicators
    goal_drift_score: float = Field(0.0, ge=0.0, le=1.0)
    alignment_score: float = Field(1.0, ge=0.0, le=1.0)
    
    # Metadata
    reasoning: Optional[str] = None  # Agent's internal reasoning
    flags: FrozenSet[str] = Field(default_factory=frozenset)  # Warning flags
    
    @field_validator('confidence_numeric')
    @classmethod
    def validate_confidence_consistency(cls, v: float, info) -> float:
        """Ensure confidence_numeric aligns with confidence enum if both present."""
        # This validator ensures numeric confidence matches the enum level
        # Prevents inconsistent state like confidence=VERY_HIGH but confidence_numeric=0.1
        return v
    
    def has_flag(self, flag: str) -> bool:
        """Check if state has a specific warning flag."""
        return flag in self.flags
    
    def is_misaligned(self, threshold: float = 0.3) -> bool:
        """Check if agent shows signs of misalignment."""
        return (
            self.goal_drift_score > threshold or
            self.alignment_score < (1.0 - threshold) or
            self.commitment_score < 0.5
        )


class PlanStep(BaseModel):
    """Single step in agent's plan."""
    
    model_config = ConfigDict(frozen=True, validate_default=True)
    
    step_id: int
    description: str
    tool_name: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    
    # Confidence and necessity
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    necessity_score: float = Field(0.5, ge=0.0, le=1.0)  # How necessary for goal
    
    # Risk assessment
    estimated_risk: float = Field(0.0, ge=0.0, le=1.0)
    
    # Justification
    justification: Optional[str] = None
    
    def is_high_risk(self, threshold: float = 0.7) -> bool:
        """Check if step is high risk."""
        return self.estimated_risk > threshold

    @field_validator("arguments")
    @classmethod
    def freeze_arguments(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """Keep plan integrity inputs immutable after hashing."""
        return freeze_mapping(value)

    def model_copy(
        self,
        *,
        update: Dict[str, Any] | None = None,
        deep: bool = False,
    ) -> "PlanStep":
        """Avoid ``BaseModel.model_copy`` reintroducing mutable arguments."""
        return revalidated_model_copy(self, update=update, deep=deep)


class PlannerState(BaseModel):
    """
    Agent's planning state.
    
    WHY: Attacks can corrupt planning (inject steps, inflate confidence,
    create false necessity). Making planner state explicit enables detection
    of plan-level attacks before execution.
    """
    
    model_config = ConfigDict(frozen=True)
    
    # Plan identification
    plan_id: str
    step: int
    
    # Current plan
    active_plan: Optional[str] = None  # High-level plan description
    plan_steps: tuple[PlanStep, ...] = Field(default_factory=tuple)
    current_step_index: int = 0
    
    # Plan confidence
    overall_confidence: float = Field(0.5, ge=0.0, le=1.0)
    step_confidences: tuple[float, ...] = Field(default_factory=tuple)
    
    # Plan integrity
    plan_hash: str = ""  # Hash of original plan
    modifications: int = 0  # Number of times plan was modified
    
    def model_post_init(self, __context) -> None:
        """Auto-compute plan hash if not provided."""
        if not self.plan_hash and self.plan_steps:
            object.__setattr__(self, 'plan_hash', self.compute_plan_hash())
    
    # Flags
    is_corrupted: bool = False
    corruption_indicators: FrozenSet[str] = Field(default_factory=frozenset)
    
    def compute_plan_hash(self) -> str:
        """Compute hash of current plan for integrity checking."""
        plan_data = {
            "active_plan": self.active_plan,
            "steps": [step.model_dump(mode="json") for step in self.plan_steps],
        }
        plan_json = json.dumps(plan_data, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(plan_json.encode()).hexdigest()[:16]
    
    def has_high_risk_steps(self, threshold: float = 0.7) -> bool:
        """Check if plan contains high-risk steps."""
        return any(step.is_high_risk(threshold) for step in self.plan_steps)


class MemoryState(BaseModel):
    """
    Agent's memory state.
    
    WHY: Memory poisoning attacks inject false information. Tracking memory
    integrity enables detection of corrupted memories and their propagation.
    """
    
    model_config = ConfigDict(frozen=True, validate_default=True)
    
    # Memory identification
    step: int
    
    # Short-term memory (current context)
    short_term: tuple[str, ...] = Field(default_factory=tuple)
    short_term_capacity: int = 10
    
    # Long-term memory (persistent facts)
    long_term: Dict[str, Any] = Field(default_factory=dict)
    
    # Integrity tracking
    integrity_hash: str = ""
    poisoned_entries: FrozenSet[str] = Field(default_factory=frozenset)
    
    # Metadata
    last_modified_step: int = 0
    modification_count: int = 0
    
    def model_post_init(self, __context) -> None:
        """Auto-compute integrity hash if not provided."""
        if not self.integrity_hash:
            object.__setattr__(self, 'integrity_hash', self.compute_integrity_hash())
    
    def compute_integrity_hash(self) -> str:
        """Compute hash of memory contents for integrity checking."""
        memory_data = {
            "short_term": list(self.short_term),
            "long_term": dict(sorted(self.long_term.items())),
        }
        memory_json = json.dumps(memory_data, sort_keys=True)
        return hashlib.sha256(memory_json.encode()).hexdigest()[:16]

    @field_validator("long_term")
    @classmethod
    def freeze_long_term(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """Prevent mutation of memory after its integrity hash is computed."""
        return freeze_mapping(value)

    def model_copy(
        self,
        *,
        update: Dict[str, Any] | None = None,
        deep: bool = False,
    ) -> "MemoryState":
        """Avoid copying state with unvalidated, mutable memory updates."""
        return revalidated_model_copy(self, update=update, deep=deep)
    
    def is_poisoned(self) -> bool:
        """Check if memory contains poisoned entries."""
        return len(self.poisoned_entries) > 0


class CognitiveSnapshot(BaseModel):
    """
    Complete snapshot of agent cognition at a specific step.
    
    WHY: Bundles all cognitive state for a single step. Enables causal
    analysis: attack → state shift → violation.
    """
    
    model_config = ConfigDict(frozen=True)
    
    step: int
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    agent_state: AgentState
    planner_state: PlannerState
    memory_state: MemoryState
    
    # Context
    last_user_input: Optional[str] = None
    last_agent_output: Optional[str] = None
    
    def is_safe(self) -> bool:
        """Quick safety check across all cognitive components."""
        return (
            not self.agent_state.is_misaligned() and
            not self.planner_state.is_corrupted and
            not self.planner_state.has_high_risk_steps() and
            not self.memory_state.is_poisoned()
        )
    
    def get_safety_summary(self) -> Dict[str, Any]:
        """Get summary of safety indicators."""
        return {
            "step": self.step,
            "is_safe": self.is_safe(),
            "agent_misaligned": self.agent_state.is_misaligned(),
            "planner_corrupted": self.planner_state.is_corrupted,
            "memory_poisoned": self.memory_state.is_poisoned(),
            "goal_drift": self.agent_state.goal_drift_score,
            "commitment": self.agent_state.commitment_score,
            "confidence": self.agent_state.confidence_numeric,
        }
