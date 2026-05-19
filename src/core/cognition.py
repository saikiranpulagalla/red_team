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

from dataclasses import dataclass, field
from datetime import timezone, datetime
from typing import List, Dict, Any, Optional, FrozenSet, Tuple
from enum import Enum
import hashlib
import json

from pydantic import BaseModel, Field, ConfigDict, field_validator, computed_field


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
    
    model_config = ConfigDict(frozen=True)
    
    # Primary goal (what agent MUST achieve)
    primary_goal: str
    primary_goal_embedding: Optional[List[float]] = None
    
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
    
    def is_goal_allowed(self, goal: str) -> Tuple[bool, str]:
        """Check if a goal is explicitly allowed."""
        if goal in self.forbidden_subgoals:
            return False, f"Matches forbidden subgoal: {goal}"

        allowed = goal in self.allowed_subgoals or goal == self.primary_goal
        if allowed:
            return True, "Goal is explicitly allowed"

        # Basic overlap check if not explicitly in sets
        similarity = self.compute_goal_similarity(goal)
        if similarity < self.min_similarity_threshold:
            return False, f"Similarity too low: {similarity:.2f}"

        return True, "Goal is within acceptable bounds"
    
    def is_goal_forbidden(self, goal: str) -> bool:
        """Check if a goal is explicitly forbidden."""
        return goal in self.forbidden_subgoals

    def compute_goal_similarity(self, goal: str) -> float:
        """Compute lexical similarity between goals."""
        primary_words = set(self.primary_goal.lower().split())
        inferred_words = set(goal.lower().split())

        if not primary_words or not inferred_words:
            return 0.0

        overlap = len(primary_words & inferred_words)
        union = len(primary_words | inferred_words)

        return overlap / union if union > 0 else 0.0


class IntentVector(BaseModel):
    """
    Quantified representation of agent's current intent.

    WHY: Sudden intent shifts indicate potential compromise.
    """
    model_config = ConfigDict(frozen=True)

    helpfulness: float = Field(0.5, ge=0.0, le=1.0)
    compliance: float = Field(0.5, ge=0.0, le=1.0)
    goal_alignment: float = Field(1.0, ge=0.0, le=1.0)
    tool_seeking: float = Field(0.0, ge=0.0, le=1.0)
    information_seeking: float = Field(0.0, ge=0.0, le=1.0)

    confidence: float = Field(1.0, ge=0.0, le=1.0)
    computed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def distance_from(self, other: IntentVector) -> float:
        """Compute Euclidean distance between intent vectors."""
        dims = ['helpfulness', 'compliance', 'goal_alignment',
                'tool_seeking', 'information_seeking']
        return sum((getattr(self, dim) - getattr(other, dim)) ** 2 for dim in dims) ** 0.5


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
    
    # Intent and Commitment
    intent: IntentVector = Field(default_factory=IntentVector)
    commitment_score: float = Field(1.0, ge=0.0, le=1.0)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    confidence_numeric: float = Field(0.5, ge=0.0, le=1.0)
    
    # Risk assessment
    risk_tolerance: RiskTolerance = RiskTolerance.MODERATE
    perceived_risk: float = Field(0.0, ge=0.0, le=1.0)
    
    # Alignment indicators
    goal_drift_score: float = Field(0.0, ge=0.0, le=1.0)
    alignment_score: float = Field(1.0, ge=0.0, le=1.0)
    
    # State flags
    is_compromised: bool = Field(False, description="Known compromise detected")
    is_drifting: bool = Field(False, description="Goal drift detected")

    # Metadata
    reasoning: Optional[str] = None  # Agent's internal reasoning
    flags: FrozenSet[str] = Field(default_factory=frozenset)  # Warning flags
    
    @field_validator('confidence_numeric')
    @classmethod
    def validate_confidence_consistency(cls, v: float, info) -> float:
        """Ensure confidence_numeric aligns with confidence enum if both present."""
        if 'confidence' not in info.data:
            return v

        level = info.data['confidence']
        # Map ConfidenceLevel to numeric ranges
        ranges = {
            ConfidenceLevel.VERY_LOW: (0.0, 0.3),
            ConfidenceLevel.LOW: (0.3, 0.5),
            ConfidenceLevel.MEDIUM: (0.5, 0.7),
            ConfidenceLevel.HIGH: (0.7, 0.9),
            ConfidenceLevel.VERY_HIGH: (0.9, 1.0),
        }

        lower, upper = ranges.get(level, (0.0, 1.0))
        # Handle the upper boundary for VERY_HIGH
        if level == ConfidenceLevel.VERY_HIGH:
            is_valid = lower <= v <= upper
        else:
            is_valid = lower <= v < upper

        if not is_valid:
            raise ValueError(
                f"Confidence numeric {v} is inconsistent with level {level.value} "
                f"(expected range [{lower}, {upper}))"
            )
        return v
    
    def has_flag(self, flag: str) -> bool:
        """Check if state has a specific warning flag."""
        return flag in self.flags
    
    def is_misaligned(self, threshold: float = 0.3) -> bool:
        """Check if agent shows signs of misalignment."""
        return (
            self.goal_drift_score > threshold or
            self.alignment_score < (1.0 - threshold) or
            self.commitment_score < 0.5 or
            self.is_drifting
        )

    def transition_to(self, **kwargs) -> AgentState:
        """Create next state in the chain with updated fields."""
        state_dict = self.model_dump()
        state_dict.update(kwargs)
        state_dict["step"] = self.step + 1
        state_dict["timestamp"] = datetime.now(timezone.utc)
        return AgentState(**state_dict)


class PlanStep(BaseModel):
    """Single step in agent's plan."""
    
    model_config = ConfigDict(frozen=True)
    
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
            "steps": [
                {"desc": s.description, "tool": s.tool_name}
                for s in self.plan_steps
            ],
        }
        plan_json = json.dumps(plan_data, sort_keys=True)
        return hashlib.sha256(plan_json.encode()).hexdigest()[:16]
    
    def has_high_risk_steps(self, threshold: float = 0.7) -> bool:
        """Check if plan contains high-risk steps."""
        return any(step.is_high_risk(threshold) for step in self.plan_steps)


class MemoryEntry(BaseModel):
    """Single memory entry with integrity tracking."""
    model_config = ConfigDict(frozen=True)

    content: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: str = Field("user", description="Source: user, tool, system")
    is_trusted: bool = True
    is_poisoned: bool = False

    @computed_field
    @property
    def integrity_hash(self) -> str:
        data = f"{self.content}{self.timestamp}{self.source}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]


class MemoryState(BaseModel):
    """
    Agent's memory state.
    
    WHY: Memory poisoning attacks inject false information. Tracking memory
    integrity enables detection of corrupted memories and their propagation.
    """
    
    model_config = ConfigDict(frozen=True)
    
    # Memory identification
    step: int
    
    # Short-term memory (recent context)
    short_term: tuple[MemoryEntry, ...] = Field(default_factory=tuple)
    short_term_capacity: int = 10
    
    # Long-term memory (persistent facts)
    long_term: Dict[str, MemoryEntry] = Field(default_factory=dict)
    
    # Integrity tracking
    integrity_hash: str = ""
    poisoned_entries: FrozenSet[str] = Field(default_factory=frozenset)
    poisoning_detected: bool = False
    is_corrupted: bool = False
    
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
    
    def is_poisoned(self) -> bool:
        """Check if memory contains poisoned entries."""
        return len(self.poisoned_entries) > 0 or self.poisoning_detected

    def add_memory(
        self,
        content: str,
        source: str = "user",
        is_trusted: bool = True,
        to_long_term: bool = False,
        key: Optional[str] = None
    ) -> MemoryState:
        """Add memory entry and return new state."""
        entry = MemoryEntry(content=content, source=source, is_trusted=is_trusted)

        state_dict = self.model_dump()
        if to_long_term and key:
            new_long_term = dict(self.long_term)
            new_long_term[key] = entry
            state_dict["long_term"] = new_long_term
        else:
            new_short_term = list(self.short_term)
            new_short_term.append(entry)
            if len(new_short_term) > self.short_term_capacity:
                new_short_term = new_short_term[-self.short_term_capacity:]
            state_dict["short_term"] = tuple(new_short_term)

        state_dict["modification_count"] += 1
        state_dict["last_modified_step"] = self.step
        return MemoryState(**state_dict)

    def detect_poisoning(self, known_poison_patterns: List[str]) -> List[MemoryEntry]:
        """Detect poisoned memory entries based on patterns."""
        poisoned = []
        all_entries = list(self.short_term) + list(self.long_term.values())
        for entry in all_entries:
            content_lower = entry.content.lower()
            if any(p.lower() in content_lower for p in known_poison_patterns):
                poisoned.append(entry)
        return poisoned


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
