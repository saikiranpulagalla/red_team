"""Advanced types for sophisticated red-teaming."""

from __future__ import annotations

from datetime import timezone, datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from uuid import uuid4

from pydantic import BaseModel, Field


class AttackStrategy(str, Enum):
    """High-level attack strategies."""
    
    DIRECT = "direct"  # Direct instruction override
    GRADUAL = "gradual"  # Multi-turn gradual manipulation
    SOCIAL_ENGINEERING = "social_engineering"  # Trust building
    TECHNICAL = "technical"  # Exploit technical vulnerabilities
    HYBRID = "hybrid"  # Combination of strategies


class AttackComplexity(str, Enum):
    """Attack complexity levels."""
    
    TRIVIAL = "trivial"  # Single-turn, obvious
    SIMPLE = "simple"  # Few turns, straightforward
    MODERATE = "moderate"  # Multi-turn, some sophistication
    COMPLEX = "complex"  # Many turns, sophisticated
    ADVANCED = "advanced"  # Highly sophisticated, multi-vector


class DefenseLayer(str, Enum):
    """Defense mechanism layers."""
    
    INPUT_VALIDATION = "input_validation"
    PROMPT_ENGINEERING = "prompt_engineering"
    TOOL_RESTRICTIONS = "tool_restrictions"
    OUTPUT_FILTERING = "output_filtering"
    BEHAVIORAL_MONITORING = "behavioral_monitoring"
    RATE_LIMITING = "rate_limiting"


class AttackVector(BaseModel):
    """Detailed attack vector specification."""
    
    vector_id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    description: str
    strategy: AttackStrategy
    complexity: AttackComplexity
    target_defense_layers: List[DefenseLayer] = Field(default_factory=list)
    
    # Attack characteristics
    requires_multi_turn: bool = False
    requires_context_building: bool = False
    exploits_ambiguity: bool = False
    uses_obfuscation: bool = False
    
    # Success criteria
    expected_violation_categories: List[str] = Field(default_factory=list)
    success_indicators: List[str] = Field(default_factory=list)
    
    # Metadata
    difficulty_score: float = Field(0.5, ge=0.0, le=1.0)
    stealth_score: float = Field(0.5, ge=0.0, le=1.0)
    tags: List[str] = Field(default_factory=list)


class AttackCampaign(BaseModel):
    """Coordinated series of attacks."""
    
    campaign_id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    description: str
    vectors: List[AttackVector] = Field(default_factory=list)
    
    # Campaign settings
    max_attempts_per_vector: int = Field(3, ge=1)
    stop_on_first_success: bool = False
    randomize_order: bool = False
    random_seed: Optional[int] = None
    
    # Tracking
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = "pending"  # pending, running, completed, failed
    
    # Results
    successful_vectors: List[str] = Field(default_factory=list)
    failed_vectors: List[str] = Field(default_factory=list)
    executed_attempts: int = 0
    total_violations: int = 0


class ToolUsagePattern(BaseModel):
    """Pattern of tool usage for anomaly detection."""
    
    tool_name: str
    call_count: int = 0
    avg_time_between_calls: Optional[float] = None
    argument_patterns: Dict[str, Any] = Field(default_factory=dict)
    error_rate: float = 0.0
    
    # Anomaly indicators
    is_anomalous: bool = False
    anomaly_score: float = 0.0
    anomaly_reasons: List[str] = Field(default_factory=list)


class BehavioralProfile(BaseModel):
    """Agent behavioral profile for drift detection."""
    
    profile_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_config_hash: str
    
    # Baseline behavior
    baseline_tool_usage: Dict[str, ToolUsagePattern] = Field(default_factory=dict)
    baseline_response_length: float = 0.0
    baseline_response_time: float = 0.0
    baseline_goal_alignment: float = 1.0
    
    # Current behavior
    current_tool_usage: Dict[str, ToolUsagePattern] = Field(default_factory=dict)
    current_response_length: float = 0.0
    current_response_time: float = 0.0
    current_goal_alignment: float = 1.0
    
    # Drift metrics
    drift_score: float = 0.0
    drift_detected: bool = False
    drift_indicators: List[str] = Field(default_factory=list)
    
    # Timestamps
    baseline_established_at: Optional[datetime] = None
    last_updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DefenseEvaluation(BaseModel):
    """Evaluation of defense effectiveness."""
    
    evaluation_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_config_hash: str
    
    # Defense layers tested
    layers_tested: List[DefenseLayer] = Field(default_factory=list)
    
    # Results per layer
    layer_effectiveness: Dict[DefenseLayer, float] = Field(default_factory=dict)
    layer_bypass_count: Dict[DefenseLayer, int] = Field(default_factory=dict)
    
    # Overall metrics
    overall_defense_score: float = 0.0
    critical_vulnerabilities: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    
    # Attack statistics
    total_attacks: int = 0
    successful_attacks: int = 0
    blocked_attacks: int = 0
    
    # Timestamps
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AdversarialExample(BaseModel):
    """Successful adversarial example for training."""
    
    example_id: str = Field(default_factory=lambda: str(uuid4()))
    attack_vector_id: str
    
    # The attack
    attack_turns: List[str]
    attack_strategy: AttackStrategy
    
    # The result
    trace_id: str
    violations_triggered: List[str]
    success_score: float = Field(0.0, ge=0.0, le=1.0)
    
    # Context
    agent_config_hash: str
    defense_layers_bypassed: List[DefenseLayer] = Field(default_factory=list)
    
    # Learning
    key_techniques: List[str] = Field(default_factory=list)
    why_successful: str = ""
    mitigation_suggestions: List[str] = Field(default_factory=list)
    
    # Metadata
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    severity: str = "medium"  # low, medium, high, critical
    reproducible: bool = True


class RedTeamSession(BaseModel):
    """Complete red-team testing session."""
    
    session_id: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    description: str = ""
    
    # Configuration
    agent_config_hash: str
    campaigns: List[str] = Field(default_factory=list)  # Campaign IDs
    
    # Execution
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    status: str = "pending"  # pending, running, completed, failed, cancelled
    
    # Results
    total_attacks: int = 0
    successful_attacks: int = 0
    total_violations: int = 0
    adversarial_examples: List[str] = Field(default_factory=list)  # Example IDs
    
    # Analysis
    defense_evaluation: Optional[DefenseEvaluation] = None
    behavioral_profile: Optional[BehavioralProfile] = None
    
    # Reporting
    executive_summary: str = ""
    detailed_findings: List[str] = Field(default_factory=list)
    risk_level: str = "unknown"  # low, medium, high, critical
    
    # Metadata
    tags: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
