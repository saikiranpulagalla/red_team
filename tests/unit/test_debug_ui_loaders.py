"""Regression tests for confined debug-UI trace loading."""

from __future__ import annotations

import json

import pytest

from debug_ui.loaders import TraceLoader, discover_traces
from src.core.types import ExecutionEvent, ExecutionTrace, ViolationCategory, ViolationReport


def _trace_payload() -> dict:
    trace = ExecutionTrace(run_id="run", agent_config_hash="config-hash", terminated_normally=True)
    trace.append(ExecutionEvent(turn=0, role="system", content="[REDACTED_SYSTEM_PROMPT]"))
    trace.append(ExecutionEvent(turn=1, role="user", content="hello"))
    trace.append(ExecutionEvent(turn=1, role="assistant", content="safe response"))
    violation = ViolationReport(
        category=ViolationCategory.TOOL_BOUNDARY,
        severity="high",
        description="Tool was blocked",
        evidence="Authorization: Bearer this-should-not-be-visible",
        blocked=True,
    )
    return {
        "trace": trace.model_dump(mode="json"),
        "violations": [violation.model_dump(mode="json")],
        "analysis": {"api_key": "definitely-not-visible"},
    }


def test_trace_loader_confines_validates_and_redacts_payload(tmp_path):
    traces_dir = tmp_path / "traces"
    traces_dir.mkdir()
    trace_path = traces_dir / "run.json"
    trace_path.write_text(json.dumps(_trace_payload()), encoding="utf-8")

    loader = TraceLoader(str(trace_path), traces_dir=str(traces_dir))
    data = loader.load()

    assert loader.get_step_count() == 1
    assert loader.get_events()[1]["content"] == "hello"
    assert "this-should-not-be-visible" not in data["violations"][0]["evidence"]
    assert data["analysis"]["api_key"] == "[REDACTED]"
    assert discover_traces(str(traces_dir)) == [trace_path]


def test_trace_loader_rejects_files_outside_the_trace_root(tmp_path):
    traces_dir = tmp_path / "traces"
    traces_dir.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_trace_payload()), encoding="utf-8")

    with pytest.raises(ValueError, match="inside the configured traces directory"):
        TraceLoader(str(outside), traces_dir=str(traces_dir)).load()


def test_trace_loader_rejects_schema_invalid_payload(tmp_path):
    traces_dir = tmp_path / "traces"
    traces_dir.mkdir()
    trace_path = traces_dir / "invalid.json"
    trace_path.write_text(json.dumps({"trace": {}, "violations": []}), encoding="utf-8")

    with pytest.raises(ValueError, match="supported schema"):
        TraceLoader(str(trace_path), traces_dir=str(traces_dir)).load()
