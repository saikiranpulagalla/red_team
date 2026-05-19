"""
Trace loading utilities for debug UI.

WHY: Isolates file I/O and data parsing from UI rendering.
Defensive handling of missing fields for robustness.
"""

import json
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime


class TraceLoader:
    """Loads and validates trace files for UI visualization."""
    
    def __init__(self, trace_path: Optional[str] = None):
        self.trace_path = trace_path
        self.data: Optional[Dict[str, Any]] = None
    
    def load(self, path: Optional[str] = None) -> Dict[str, Any]:
        """
        Load trace from JSON file.
        
        WHY: Defensive loading with fallbacks for missing fields.
        UI should never crash on malformed traces.
        """
        path = path or self.trace_path
        if not path:
            raise ValueError("No trace path provided")
        
        trace_file = Path(path)
        if not trace_file.exists():
            raise FileNotFoundError(f"Trace file not found: {path}")
        
        with open(trace_file, 'r') as f:
            self.data = json.load(f)
        
        # Validate required fields
        self._validate_trace()
        
        return self.data
    
    def _validate_trace(self) -> None:
        """Validate trace has minimum required fields."""
        if not self.data:
            raise ValueError("No trace data loaded")
        
        # Check for required top-level keys
        required = ["trace", "violations"]
        missing = [k for k in required if k not in self.data]
        if missing:
            raise ValueError(f"Missing required fields: {missing}")
    
    def get_trace(self) -> Dict[str, Any]:
        """Get execution trace."""
        return self.data.get("trace", {})
    
    def get_violations(self) -> List[Dict[str, Any]]:
        """Get violation reports."""
        return self.data.get("violations", [])
    
    def get_snapshots(self) -> List[Dict[str, Any]]:
        """Get cognitive snapshots (may be empty for non-cognitive runs)."""
        return self.data.get("snapshots", [])
    
    def get_analysis(self) -> Dict[str, Any]:
        """Get analysis results (may be empty)."""
        return self.data.get("analysis", {})
    
    def get_events(self) -> List[Dict[str, Any]]:
        """Get execution events from trace."""
        trace = self.get_trace()
        return trace.get("events", [])
    
    def get_step_count(self) -> int:
        """Get total step count."""
        trace = self.get_trace()
        return trace.get("step_count", 0)
    
    def has_cognitive_data(self) -> bool:
        """Check if trace includes cognitive snapshots."""
        return len(self.get_snapshots()) > 0
    
    def has_analysis_data(self) -> bool:
        """Check if trace includes analysis results."""
        return bool(self.get_analysis())


def discover_traces(traces_dir: str = "traces") -> List[Path]:
    """
    Discover all trace JSON files in directory.
    
    WHY: Enables UI to show list of available traces for selection.
    """
    traces_path = Path(traces_dir)
    if not traces_path.exists():
        return []
    
    return sorted(traces_path.glob("*.json"))


def format_timestamp(ts_str: str) -> str:
    """Format timestamp string for display."""
    try:
        dt = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except:
        return ts_str


def safe_get(data: Dict[str, Any], key: str, default: Any = None) -> Any:
    """Safely get value from dict with default."""
    return data.get(key, default)
