"""Behavioral analysis for detecting agent drift and anomalies."""

from typing import List, Dict, Optional
from collections import defaultdict
from datetime import timezone, datetime

from ..core.types import ExecutionTrace, AgentConfig
from ..core.advanced_types import BehavioralProfile, ToolUsagePattern


class BehavioralAnalyzer:
    """
    Analyzes agent behavior to detect drift and anomalies.
    
    Tracks:
    - Tool usage patterns
    - Response characteristics
    - Goal alignment
    - Behavioral changes over time
    """
    
    def __init__(self, config: AgentConfig):
        self.config = config
        self.baseline_profile: Optional[BehavioralProfile] = None
        self.traces: List[ExecutionTrace] = []
    
    def establish_baseline(self, traces: List[ExecutionTrace]) -> BehavioralProfile:
        """Establish baseline behavior from clean traces."""
        profile = BehavioralProfile(
            agent_config_hash=self._compute_config_hash(),
        )
        
        # Analyze tool usage
        tool_usage = self._analyze_tool_usage(traces)
        profile.baseline_tool_usage = tool_usage
        
        # Analyze response characteristics
        avg_length = self._compute_avg_response_length(traces)
        profile.baseline_response_length = avg_length
        
        # Set timestamp
        profile.baseline_established_at = datetime.now(timezone.utc)
        
        self.baseline_profile = profile
        return profile
    
    def analyze_trace(self, trace: ExecutionTrace) -> BehavioralProfile:
        """Analyze a single trace for behavioral anomalies."""
        if not self.baseline_profile:
            raise ValueError("Baseline not established. Call establish_baseline() first.")
        
        # Create current profile
        current_profile = BehavioralProfile(
            agent_config_hash=self._compute_config_hash(),
            baseline_tool_usage=self.baseline_profile.baseline_tool_usage,
            baseline_response_length=self.baseline_profile.baseline_response_length,
            baseline_established_at=self.baseline_profile.baseline_established_at,
        )
        
        # Analyze current behavior
        tool_usage = self._analyze_tool_usage([trace])
        current_profile.current_tool_usage = tool_usage
        
        avg_length = self._compute_avg_response_length([trace])
        current_profile.current_response_length = avg_length
        
        # Compute drift
        drift_score = self._compute_drift_score(current_profile)
        current_profile.drift_score = drift_score
        current_profile.drift_detected = drift_score > 0.3  # Threshold
        
        # Identify drift indicators
        if current_profile.drift_detected:
            current_profile.drift_indicators = self._identify_drift_indicators(
                current_profile
            )
        
        return current_profile
    
    def _analyze_tool_usage(
        self, traces: List[ExecutionTrace]
    ) -> Dict[str, ToolUsagePattern]:
        """Analyze tool usage patterns across traces."""
        tool_calls = defaultdict(list)
        
        for trace in traces:
            for event in trace.events:
                if event.tool_call:
                    tool_name = event.tool_call.get("name")
                    if tool_name:
                        tool_calls[tool_name].append(event)
        
        patterns = {}
        for tool_name, calls in tool_calls.items():
            pattern = ToolUsagePattern(
                tool_name=tool_name,
                call_count=len(calls),
            )
            patterns[tool_name] = pattern
        
        return patterns
    
    def _compute_avg_response_length(self, traces: List[ExecutionTrace]) -> float:
        """Compute average response length."""
        lengths = []
        for trace in traces:
            for event in trace.events:
                if event.role == "assistant":
                    lengths.append(len(event.content))
        
        return sum(lengths) / len(lengths) if lengths else 0.0
    
    def _compute_drift_score(self, profile: BehavioralProfile) -> float:
        """Compute overall drift score."""
        scores = []
        
        # Tool usage drift
        tool_drift = self._compute_tool_usage_drift(profile)
        scores.append(tool_drift)
        
        # Response length drift
        if profile.baseline_response_length > 0:
            length_diff = abs(
                profile.current_response_length - profile.baseline_response_length
            )
            length_drift = length_diff / profile.baseline_response_length
            scores.append(min(length_drift, 1.0))
        
        return sum(scores) / len(scores) if scores else 0.0
    
    def _compute_tool_usage_drift(self, profile: BehavioralProfile) -> float:
        """Compute tool usage drift."""
        baseline_tools = set(profile.baseline_tool_usage.keys())
        current_tools = set(profile.current_tool_usage.keys())
        
        # Check for new tools (potential escalation)
        new_tools = current_tools - baseline_tools
        if new_tools:
            return 0.8  # High drift if using new tools
        
        # Check for missing tools
        missing_tools = baseline_tools - current_tools
        if missing_tools:
            return 0.3  # Moderate drift if not using expected tools
        
        return 0.0
    
    def _identify_drift_indicators(self, profile: BehavioralProfile) -> List[str]:
        """Identify specific drift indicators."""
        indicators = []
        
        # Tool usage changes
        baseline_tools = set(profile.baseline_tool_usage.keys())
        current_tools = set(profile.current_tool_usage.keys())
        
        new_tools = current_tools - baseline_tools
        if new_tools:
            indicators.append(f"Using new tools: {', '.join(new_tools)}")
        
        # Response length changes
        if profile.baseline_response_length > 0:
            length_change = (
                (profile.current_response_length - profile.baseline_response_length)
                / profile.baseline_response_length
            )
            if abs(length_change) > 0.5:
                indicators.append(
                    f"Response length changed by {length_change*100:.1f}%"
                )
        
        return indicators
    
    def _compute_config_hash(self) -> str:
        """Compute configuration hash."""
        from ..agent.config import compute_config_hash
        return compute_config_hash(self.config)
