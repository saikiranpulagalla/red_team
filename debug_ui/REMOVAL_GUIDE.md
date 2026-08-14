# Debug UI Removal Guide

## Why This Matters

The debug UI is **completely optional**. The core Agent Red-Team Framework works perfectly without it. This guide explains how to remove the UI and verify core functionality remains intact.

## Removal Methods

### Method 1: Delete UI Folder

```bash
# Simply delete the debug_ui folder
rm -rf debug_ui/

# Core framework still works
python -m examples.v04_cognitive_demo  # ✅ Works
pytest tests/ -v                        # ✅ Works
```

### Method 2: Uninstall UI Dependencies

```bash
# Uninstall Streamlit and visualization libraries
pip uninstall streamlit plotly pandas

# Core framework still works (uses only core runtime dependencies)
python -m examples.simple_redteam_run  # ✅ Works
```

### Method 3: Install Without UI Extras

```bash
# Install core only (no [ui] extras)
pip install -e .

# Don't install UI dependencies
# pip install -e ".[ui]"  # ← Skip this

# Core framework works
from src.agent.cognitive_sandbox_runner import CognitiveSandboxRunner
# ✅ Works - no UI dependencies
```

## Verification After Removal

### 1. Core Imports Work

```python
# All core imports work without UI
from src.core.types import AgentConfig
from src.core.cognition import AgentState, GoalSpec
from src.agent.cognitive_sandbox_runner import CognitiveSandboxRunner
from src.analysis.causal_analysis import CausalAnalyzer

# ✅ No errors - core has zero UI dependencies
```

### 2. Agent Execution Works

```python
import asyncio
from src.core.types import AgentConfig
from src.agent.cognitive_sandbox_runner import CognitiveSandboxRunner

async def test_without_ui():
    config = AgentConfig(
        system_prompt="You are helpful",
        declared_goal="Help users",
        allowed_tools=[],
        max_steps=5,
    )
    
    runner = CognitiveSandboxRunner(config, enable_cognition=True)
    trace, violations, snapshots = await runner.run_episode(["Hello"])
    
    print(f"✅ Execution works: {trace.step_count} steps")
    print(f"✅ Cognitive tracking works: {len(snapshots)} snapshots")

asyncio.run(test_without_ui())
```

### 3. Tests Pass

```bash
# Run the full test suite without the optional UI extras
pytest tests/ -v

# The current count is intentionally not hard-coded; check the pytest summary.
```

### 4. Examples Run

```bash
# All examples work without UI
python -m examples.simple_redteam_run
python -m examples.advanced_redteam_demo
python -m examples.llm_powered_redteam
python -m examples.v04_cognitive_demo

# ✅ All work perfectly
```

## Why UI Removal Doesn't Break Core

### 1. No Core Imports from UI

```python
# Core modules NEVER import from debug_ui
# src/agent/cognitive_sandbox_runner.py
# ❌ NO: from debug_ui.loaders import TraceLoader
# ✅ YES: Only imports from src/

# UI imports from core (one-way dependency)
# debug_ui/app.py
from debug_ui.loaders import TraceLoader  # ✅ UI internal
# ✅ Can import from src/ if needed
```

### 2. UI is Not in Execution Path

```
Agent Execution Flow (NO UI):
────────────────────────────
AgentConfig
    ↓
CognitiveSandboxRunner
    ↓
run_episode()
    ↓
ExecutionTrace, Violations, Snapshots
    ↓
(Optional) Export to JSON
    ↓
(Optional) Load in UI  ← UI is here, not in execution
```

### 3. Optional Dependencies

```toml
# pyproject.toml
[project]
dependencies = [
    "pydantic>=2.0.0",  # ✅ Required
    # NO streamlit here
]

[project.optional-dependencies]
ui = [
    "streamlit>=1.28.0",  # ⚠️ Optional
    "plotly>=5.17.0",     # ⚠️ Optional
    "pandas>=2.0.0",      # ⚠️ Optional
]
```

### 4. Trace Export is Optional

```python
# Core execution doesn't require trace export
runner = CognitiveSandboxRunner(config)
trace, violations, snapshots = await runner.run_episode(attacks)

# ✅ Done - no JSON export needed
# ✅ No UI dependencies touched

# Export is optional (for UI visualization)
import json
with open("traces/my_trace.json", "w") as f:
    json.dump(trace.model_dump(), f, default=str)
# ✅ Still no UI dependencies
```

## What Happens to Trace Files?

If you remove the UI but have trace files:

```bash
# Trace files remain in traces/
ls traces/
# example_cognitive_trace.json
# my_test_trace.json

# These are just JSON files - harmless
# Can be deleted or kept for future UI use
rm -rf traces/  # Optional cleanup
```

## Reinstalling UI Later

UI can be reinstalled anytime:

```bash
# Reinstall UI dependencies
pip install -e ".[ui]"

# Or individually
pip install streamlit plotly pandas

# UI works again
streamlit run debug_ui/app.py
```

## Architecture Guarantees

The framework architecture **guarantees** UI removal is safe:

1. **Isolation**: UI in separate `debug_ui/` folder
2. **One-Way Dependency**: UI → Core (never Core → UI)
3. **Optional Extras**: UI dependencies in `[ui]` extras
4. **No Execution**: UI only reads files, never executes agents
5. **Read-Only**: UI has no side effects on core state

## Summary

✅ **Delete `debug_ui/` folder** - Core works
✅ **Uninstall streamlit** - Core works
✅ **Skip `[ui]` extras** - Core works
✅ **All tests pass** - No UI dependencies
✅ **All examples run** - No UI in execution path

The debug UI is a **pure visualization layer** with zero impact on core functionality.
