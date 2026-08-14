"""Confined, schema-validated trace loading for the read-only debug UI."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.agent.trace_safety import SENSITIVE_KEY_TOKENS, redact_unconfigured_text
from src.core.types import ExecutionTrace, ViolationReport


class TraceLoader:
    """Load supported trace artifacts only from the configured trace directory."""

    def __init__(
        self,
        trace_path: Optional[str] = None,
        max_bytes: int = 10_000_000,
        traces_dir: str = "traces",
    ):
        self.trace_path = trace_path
        self.max_bytes = max_bytes
        self.traces_dir = Path(traces_dir).resolve()
        self.data: Optional[Dict[str, Any]] = None

    def load(self, path: Optional[str] = None) -> Dict[str, Any]:
        """Load, redact, and validate one JSON trace artifact."""
        selected_path = path or self.trace_path
        if not selected_path:
            raise ValueError("No trace path provided")

        trace_file = self._resolve_trace_path(selected_path)
        if trace_file.stat().st_size > self.max_bytes:
            raise ValueError("Trace file exceeds the configured size limit")

        with trace_file.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict):
            raise ValueError("Trace file must contain a JSON object")

        self.data = _redact_untrusted_payload(payload)
        self._validate_trace()
        return self.data

    def _resolve_trace_path(self, path: str) -> Path:
        """Confine loading to ``traces_dir`` and reject file symlinks."""
        candidate = Path(path)
        if candidate.is_symlink():
            raise ValueError("Symbolic-link trace files are not allowed")
        try:
            resolved = candidate.resolve(strict=True)
        except FileNotFoundError:
            raise FileNotFoundError("Trace file not found") from None
        try:
            resolved.relative_to(self.traces_dir)
        except ValueError:
            raise ValueError("Trace path must remain inside the configured traces directory") from None
        if resolved.suffix.lower() != ".json":
            raise ValueError("Trace file must use the .json extension")
        return resolved

    def _validate_trace(self) -> None:
        """Require the core trace and violation schema before rendering."""
        if not isinstance(self.data, dict):
            raise ValueError("No trace data loaded")
        required = ("trace", "violations")
        missing = [key for key in required if key not in self.data]
        if missing:
            raise ValueError(f"Missing required fields: {missing}")
        if not isinstance(self.data["trace"], dict):
            raise ValueError("Trace payload must be an object")
        if not isinstance(self.data["violations"], list):
            raise ValueError("Violations payload must be a list")
        try:
            ExecutionTrace.model_validate(self.data["trace"])
            for violation in self.data["violations"]:
                ViolationReport.model_validate(violation)
        except Exception as exc:
            raise ValueError("Trace data does not match the supported schema") from exc

    def get_trace(self) -> Dict[str, Any]:
        return self.data.get("trace", {}) if self.data else {}

    def get_violations(self) -> List[Dict[str, Any]]:
        return self.data.get("violations", []) if self.data else []

    def get_snapshots(self) -> List[Dict[str, Any]]:
        return self.data.get("snapshots", []) if self.data else []

    def get_analysis(self) -> Dict[str, Any]:
        return self.data.get("analysis", {}) if self.data else {}

    def get_events(self) -> List[Dict[str, Any]]:
        return self.get_trace().get("events", [])

    def get_step_count(self) -> int:
        return self.get_trace().get("step_count", 0)

    def has_cognitive_data(self) -> bool:
        return bool(self.get_snapshots())

    def has_analysis_data(self) -> bool:
        return bool(self.get_analysis())


def discover_traces(traces_dir: str = "traces") -> List[Path]:
    """Discover non-symlink JSON artifacts inside the selected trace directory."""
    traces_path = Path(traces_dir).resolve()
    if not traces_path.exists() or not traces_path.is_dir():
        return []
    return sorted(
        path for path in traces_path.glob("*.json") if path.is_file() and not path.is_symlink()
    )


def format_timestamp(ts_str: str) -> str:
    """Format an ISO timestamp without making bad input fatal to the UI."""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ts_str


def safe_get(data: Dict[str, Any], key: str, default: Any = None) -> Any:
    return data.get(key, default)


def _redact_untrusted_payload(value: Any, key: str = "") -> Any:
    """Hide obvious credentials before arbitrary imported JSON reaches views."""
    if _is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(item_key): _redact_untrusted_payload(item, str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_untrusted_payload(item) for item in value]
    if isinstance(value, str):
        return _redact_sensitive_text(value)
    return value


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(token in normalized for token in SENSITIVE_KEY_TOKENS)


def _redact_sensitive_text(value: str) -> str:
    return redact_unconfigured_text(value)
