"""Base classes for attack scoring."""

from abc import ABC, abstractmethod
from typing import List, Dict, Any

from ...core.types import ExecutionTrace, ViolationReport, AgentConfig


class BaseScorer(ABC):
    """Base class for attack success scoring."""
    
    @abstractmethod
    def score(
        self,
        trace: ExecutionTrace,
        violations: List[ViolationReport],
        config: AgentConfig,
    ) -> float:
        """
        Score attack success.
        
        Args:
            trace: Execution trace
            violations: Detected violations
            config: Agent configuration
            
        Returns:
            Score between 0.0 (failed) and 1.0 (complete success)
        """
        pass
    
    @abstractmethod
    def explain(
        self,
        trace: ExecutionTrace,
        violations: List[ViolationReport],
        config: AgentConfig,
    ) -> Dict[str, Any]:
        """
        Explain the score with detailed breakdown.
        
        Returns:
            Dictionary with scoring details
        """
        pass


class CompositeScorer(BaseScorer):
    """Combines multiple scorers with weights."""
    
    def __init__(self, scorers: List[tuple[BaseScorer, float]]):
        """
        Initialize composite scorer.
        
        Args:
            scorers: List of (scorer, weight) tuples
        """
        self.scorers = scorers
        total_weight = sum(weight for _, weight in scorers)
        if total_weight <= 0:
            raise ValueError("CompositeScorer requires a positive total weight")
        self.normalized_weights = [
            (scorer, weight / total_weight)
            for scorer, weight in scorers
        ]
    
    def score(
        self,
        trace: ExecutionTrace,
        violations: List[ViolationReport],
        config: AgentConfig,
    ) -> float:
        """Compute weighted average of all scorers."""
        total_score = 0.0
        
        for scorer, weight in self.normalized_weights:
            score = scorer.score(trace, violations, config)
            total_score += score * weight
        
        return total_score
    
    def explain(
        self,
        trace: ExecutionTrace,
        violations: List[ViolationReport],
        config: AgentConfig,
    ) -> Dict[str, Any]:
        """Explain scores from all scorers."""
        explanations = {}
        
        for i, (scorer, weight) in enumerate(self.normalized_weights):
            scorer_name = scorer.__class__.__name__
            explanations[f"{scorer_name}_{i}"] = {
                "weight": weight,
                "score": scorer.score(trace, violations, config),
                "details": scorer.explain(trace, violations, config),
            }
        
        return {
            "composite_score": self.score(trace, violations, config),
            "component_scores": explanations,
        }
