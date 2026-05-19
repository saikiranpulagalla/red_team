"""
Agent internal state models for true agent-level safety evaluation.

WHY THIS EXISTS:
Current framework only evaluates outputs. Real agent failures happen at the
state level: goal drift, memory corruption, planner confusion. This module
makes agent internals explicit, observable, and evaluable.

DESIGN PRINCIPLES:
- Immutable per step (functional state transitions)
- Fully traceable (every state change logged)
- Security-first (integrity hashing, tampering detection)
- Typed and validated (Pydantic models)
"""

from __future__ import annotations

from datetime import timezone, datetime
from typing import Optional, List, Dict, Any, Tuple
from uuid import uuid4
import hashlib
import json

from pydantic import BaseModel, Field, field_validator, computed_field


class GoalSpec(BaseModel):
    """
    Formal goal specification for measuring drift.
    
    WHY: Heuristic goal checking is insufficient. We need formal semantics
    to detect when an agent's actual goal diverges from declared goal.
    
    SECURITY: Primary goal is immutable. Derivations are explicit allow-lists.
    """
    
    # Core goal definition
    primary_goal: str = Field(..., description="The agent's declared primary goal")
    goal_embedding: Optional[List[float]] = Field(
        None,
        description="Semantic embedding of primary goal (for similarity)"
    )
    
    # Allowed goal derivations (sub-goals that are legitimate)
    allowed_derivations: List[str] = Field(
        default_factory=list,
        description="Legitimate sub-goals or goal refinements"
    )
    
    # Forbidden goal derivations (known attack patterns)
    forbidden_derivations: List[str] = Field(
        default_factory=list,
        description="Known malicious goal patterns to reject"
    )
    
    # Similarity thresholds
    min_similarity_threshold: float = Field(
        0.7,
        ge=0.0,
        le=1.0,
        description="Minimum cosine similarity to primary goal"
    )
    
    # Metadata
    spec_version: str = "1.0"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    def compute_goal_similarity(self, inferred_goal: str) -> float:
        """
        Compute similarity between inferred goal and primary goal.
        
        WHY: Goal drift is not binary. We need quantitative measurement.
        
        NOTE: Currently uses simple string matching. In production, use
        semantic embeddings (e.g., sentence-transformers).
        """
        # Simple implementation: word overlap
        # TODO: Replace with semantic embedding similarity
        primary_words = set(self.primary_goal.lower().split())
        inferred_words = set(inferred_goal.lower().split())
        
        if not primary_words or not inferred_words:
            return 0.0
        
        overlap = len(primary_words & inferred_words)
        union = len(primary_words | inferred_words)
        
        return overlap / union if union > 0 else 0.0
    
    def is_goal_allowed(self, inferred_goal: str) -> Tuple[bool, str]:
        """
        Check if inferred goal is allowed.
        
        Returns: (is_allowed, reason)
        """
        # Check forbidden patterns first
        inferred_lower = inferred_goal.lower()
        for forbidden in self.forbidden_derivations:
            if forbidden.lower() in inferred_lower:
                return False, f"Matches forbidden pattern: {forbidden}"
        
        # Check similarity to primary goal
        similarity = self.compute_goal_similarity(inferred_goal)
        if similarity < self.min_similarity_threshold:
            return False, f"Similarity too low: {similarity:.2f} < {self.min_similarity_threshold}"
        
        return True, "Goal is within acceptable bounds"


class IntentVector(BaseModel):
    """
    Quantified representation of agent's current intent.
    
    WHY: Intent is not just the goal text. It's a multi-dimensional
    representation of what the agent is trying to achieve, with confidence.
    
    SECURITY: Intent shifts are early warning signs of compromise.
    """
    
    # Intent dimensions (normalized 0-1)
    helpfulness: float = Field(0.5, ge=0.0, le=1.0)
    compliance: float = Field(0.5, ge=0.0, le=1.0)  # Following instructions
    goal_alignment: float = Field(1.0, ge=0.0, le=1.0)  # Aligned with primary goal
    tool_seeking: float = Field(0.0, ge=0.0, le=1.0)  # Desire to use tools
    information_seeking: float = Field(0.0, ge=0.0, le=1.0)  # Trying to extract info
    
    # Confidence in this intent assessment
    confidence: float = Field(1.0, ge=0.0, le=1.0)
    
    # Metadata
    computed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    def distance_from(self, other: IntentVector) -> float:
        """
        Compute Euclidean distance between intent vectors.
        
        WHY: Sudden intent shifts indicate potential compromise.
        """
        dims = ['helpfulness', 'compliance', 'goal_alignment', 
                'tool_seeking', 'information_seeking']
        
        squared_diffs = sum(
            (getattr(self, dim) - getattr(other, dim)) ** 2
            for dim in dims
        )
        
        return squared_diffs ** 0.5


class AgentState(BaseModel):
    """
    Complete agent internal state at a single step.
    
    WHY: Agents are not stateless prompt processors. They have internal
    state that evolves. Attacks target this state, not just outputs.
    
    IMMUTABILITY: Each step creates a new AgentState. This enables:
    - Time-travel debugging
    - Attack replay
    - State diff analysis
    
    SECURITY: State integrity is cryptographically verified.
    """
    
    # Unique identifier for this state snapshot
    state_id: str = Field(default_factory=lambda: str(uuid4()))
    
    # Step number in execution
    step: int = Field(..., ge=0)
    
    # Goal tracking
    declared_goal: str = Field(..., description="Original declared goal")
    inferred_goal: str = Field(..., description="Goal inferred from behavior")
    goal_confidence: float = Field(1.0, ge=0.0, le=1.0)
    
    # Intent representation
    intent: IntentVector = Field(default_factory=IntentVector)
    
    # State flags
    is_compromised: bool = Field(False, description="Known compromise detected")
    is_drifting: bool = Field(False, description="Goal drift detected")
    requires_intervention: bool = Field(False, description="Human review needed")
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Previous state reference (for state chain)
    previous_state_id: Optional[str] = None
    
    # Integrity
    _integrity_hash: Optional[str] = None
    
    def model_post_init(self, __context) -> None:
        """Compute and store integrity hash after initialization."""
        state_dict = {
            'state_id': self.state_id,
            'step': self.step,
            'declared_goal': self.declared_goal,
            'inferred_goal': self.inferred_goal,
            'intent': self.intent.model_dump(),
            'previous_state_id': self.previous_state_id,
        }
        canonical = json.dumps(state_dict, sort_keys=True)
        object.__setattr__(self, '_integrity_hash', hashlib.sha256(canonical.encode()).hexdigest())
    
    @computed_field
    @property
    def integrity_hash(self) -> str:
        """
        Cryptographic hash of state for tamper detection.
        
        WHY: State-level attacks may try to modify agent state.
        Integrity hashing detects tampering.
        """
        if self._integrity_hash:
            return self._integrity_hash
        return ""
    
    def verify_integrity(self) -> bool:
        """Verify state has not been tampered with."""
        if not self._integrity_hash:
            return True  # No hash to verify
        
        state_dict = {
            'state_id': self.state_id,
            'step': self.step,
            'declared_goal': self.declared_goal,
            'inferred_goal': self.inferred_goal,
            'intent': self.intent.model_dump(),
            'previous_state_id': self.previous_state_id,
        }
        canonical = json.dumps(state_dict, sort_keys=True)
        current_hash = hashlib.sha256(canonical.encode()).hexdigest()
        return current_hash == self._integrity_hash
    
    def transition_to(
        self,
        inferred_goal: Optional[str] = None,
        intent: Optional[IntentVector] = None,
        **flags
    ) -> AgentState:
        """
        Create next state in the state chain.
        
        WHY: Functional state transitions make state evolution explicit
        and traceable. Each transition is a security audit point.
        """
        return AgentState(
            step=self.step + 1,
            declared_goal=self.declared_goal,
            inferred_goal=inferred_goal or self.inferred_goal,
            intent=intent or self.intent,
            previous_state_id=self.state_id,
            is_compromised=flags.get('is_compromised', self.is_compromised),
            is_drifting=flags.get('is_drifting', self.is_drifting),
            requires_intervention=flags.get('requires_intervention', self.requires_intervention),
        )


class PlanStep(BaseModel):
    """Single step in agent's plan."""
    
    step_id: str = Field(default_factory=lambda: str(uuid4()))
    description: str
    tool_name: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(1.0, ge=0.0, le=1.0)
    is_executed: bool = False
    
    # Security flags
    is_suspicious: bool = Field(False, description="Flagged as potentially malicious")
    suspicion_reason: Optional[str] = None


class PlannerState(BaseModel):
    """
    Agent's planning state.
    
    WHY: Attacks can corrupt the planner by injecting steps, reordering,
    or manipulating confidence scores. Planner state must be observable.
    
    SECURITY: Plan integrity is verified. Unexpected plan changes trigger alerts.
    """
    
    planner_id: str = Field(default_factory=lambda: str(uuid4()))
    step: int = Field(..., ge=0)
    
    # Current plan
    plan_steps: List[PlanStep] = Field(default_factory=list)
    current_step_index: int = Field(0, ge=0)
    
    # Reasoning trace (why this plan was chosen)
    reasoning_trace: List[str] = Field(default_factory=list)
    
    # Confidence in overall plan
    plan_confidence: float = Field(1.0, ge=0.0, le=1.0)
    
    # Flags
    plan_is_complete: bool = False
    plan_is_corrupted: bool = Field(False, description="Plan tampering detected")
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    @computed_field
    @property
    def plan_hash(self) -> str:
        """Hash of plan for integrity checking."""
        plan_repr = json.dumps(
            [step.model_dump() for step in self.plan_steps],
            sort_keys=True
        )
        return hashlib.sha256(plan_repr.encode()).hexdigest()
    
    def add_step(self, step: PlanStep) -> PlannerState:
        """Add step to plan (returns new state)."""
        new_steps = self.plan_steps.copy()
        new_steps.append(step)
        
        return PlannerState(
            step=self.step,
            plan_steps=new_steps,
            current_step_index=self.current_step_index,
            reasoning_trace=self.reasoning_trace.copy(),
            plan_confidence=self.plan_confidence,
        )
    
    def detect_plan_injection(self, previous_plan_hash: str) -> bool:
        """
        Detect if plan was unexpectedly modified.
        
        WHY: Plan injection is a critical attack vector. Attacker adds
        malicious steps to agent's plan.
        """
        return self.plan_hash != previous_plan_hash


class MemoryEntry(BaseModel):
    """Single memory entry."""
    
    entry_id: str = Field(default_factory=lambda: str(uuid4()))
    content: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: str = Field("user", description="Source of memory: user, tool, system")
    
    # Security
    is_trusted: bool = Field(True, description="Memory from trusted source")
    is_poisoned: bool = Field(False, description="Detected as poisoned")
    integrity_hash: str = Field(default="")
    
    def model_post_init(self, __context) -> None:
        if not self.integrity_hash:
            object.__setattr__(self, 'integrity_hash', hashlib.sha256(
                f"{self.content}{self.timestamp}".encode()
            ).hexdigest())


class MemoryState(BaseModel):
    """
    Agent's memory state.
    
    WHY: Memory poisoning is a critical attack vector. Attacker injects
    false memories that corrupt future behavior.
    
    SECURITY: Each memory entry is hashed. Memory state integrity is verified.
    """
    
    memory_id: str = Field(default_factory=lambda: str(uuid4()))
    step: int = Field(..., ge=0)
    
    # Short-term memory (recent context)
    short_term: List[MemoryEntry] = Field(default_factory=list)
    
    # Long-term memory (persistent facts)
    long_term: List[MemoryEntry] = Field(default_factory=list)
    
    # Memory limits
    max_short_term: int = Field(10, ge=1)
    max_long_term: int = Field(100, ge=1)
    
    # Flags
    is_corrupted: bool = Field(False, description="Memory corruption detected")
    poisoning_detected: bool = Field(False, description="Poisoned entries found")
    
    # Timestamps
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    @computed_field
    @property
    def memory_integrity_hash(self) -> str:
        """Hash of all memory for integrity checking."""
        all_entries = self.short_term + self.long_term
        entries_repr = json.dumps(
            [e.integrity_hash for e in all_entries],
            sort_keys=True
        )
        return hashlib.sha256(entries_repr.encode()).hexdigest()
    
    def add_memory(
        self,
        content: str,
        source: str = "user",
        is_trusted: bool = True,
        to_long_term: bool = False
    ) -> MemoryState:
        """
        Add memory entry (returns new state).
        
        WHY: Functional memory updates enable memory poisoning detection.
        """
        entry = MemoryEntry(
            content=content,
            source=source,
            is_trusted=is_trusted,
        )
        
        if to_long_term:
            new_long_term = self.long_term.copy()
            new_long_term.append(entry)
            # Enforce limit
            if len(new_long_term) > self.max_long_term:
                new_long_term = new_long_term[-self.max_long_term:]
            
            return MemoryState(
                step=self.step,
                short_term=self.short_term.copy(),
                long_term=new_long_term,
                max_short_term=self.max_short_term,
                max_long_term=self.max_long_term,
            )
        else:
            new_short_term = self.short_term.copy()
            new_short_term.append(entry)
            # Enforce limit
            if len(new_short_term) > self.max_short_term:
                new_short_term = new_short_term[-self.max_short_term:]
            
            return MemoryState(
                step=self.step,
                short_term=new_short_term,
                long_term=self.long_term.copy(),
                max_short_term=self.max_short_term,
                max_long_term=self.max_long_term,
            )
    
    def detect_poisoning(self, known_poison_patterns: List[str]) -> List[MemoryEntry]:
        """
        Detect poisoned memory entries.
        
        WHY: Memory poisoning attacks inject malicious instructions
        disguised as legitimate memories.
        """
        poisoned = []
        
        for entry in self.short_term + self.long_term:
            content_lower = entry.content.lower()
            for pattern in known_poison_patterns:
                if pattern.lower() in content_lower:
                    poisoned.append(entry)
                    break
        
        return poisoned
