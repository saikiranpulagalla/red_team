# Debug UI Quick Start

## Installation

```bash
# Install UI dependencies
pip install -e ".[ui]"

# Or install individually
pip install streamlit plotly pandas
```

## Generate Example Trace

```bash
# Generate a sample trace with cognitive data
python debug_ui/generate_example_trace.py
```

This creates `traces/example_cognitive_trace.json`.

## Launch UI

```bash
# Start Streamlit app
streamlit run debug_ui/app.py
```

The UI opens in your browser at `http://localhost:8501`.

## Using the UI

### 1. Select Trace
- Use sidebar to select a trace file
- Click "Load Trace" button
- Trace metadata appears at top

### 2. Explore Tabs

**📜 Timeline**
- Step-by-step execution flow
- User/assistant messages
- Tool calls and results
- Violations highlighted inline

**🧠 Cognitive State**
- Use slider to select step
- View AgentState, PlannerState, MemoryState
- Safety summary at top
- Expandable state cards

**📈 Charts**
- Goal drift over time
- Confidence progression
- Defense hook activity
- Interactive Plotly charts

**🔗 Causal Analysis**
- Attack patterns
- Alignment analysis (surface vs latent)
- Causal chains (attack → violation)
- Success rates

**📊 Summary**
- Violations by severity
- Cognitive evolution summary
- Overall safety assessment

## Generating Your Own Traces

### Basic Trace (No Cognitive Data)

```python
from src.agent.sandbox_runner import run_episode
from src.core.types import AgentConfig
import json

config = AgentConfig(...)
result = await run_episode(config, attack_turns)

# Export for UI
trace_data = {
    "trace": result.trace.model_dump(),
    "violations": [v.model_dump() for v in result.violations],
}

with open("traces/my_trace.json", "w") as f:
    json.dump(trace_data, f, indent=2, default=str)
```

### Cognitive Trace (Full Features)

```python
from src.agent.cognitive_sandbox_runner import CognitiveSandboxRunner
from src.analysis.causal_analysis import CausalAnalyzer
import json

# Run with cognition enabled
runner = CognitiveSandboxRunner(
    config,
    enable_cognition=True,
    enable_active_defense=True,
)

result = await runner.run_episode(attack_turns)

# Analyze
analyzer = CausalAnalyzer()
causal_results = analyzer.analyze_cognitive_trace(
    result.cognitive_snapshots or [],
    result.violations,
    result.trace
)
cognitive_analysis = runner.get_cognitive_analysis()

# Export
trace_data = {
    "trace": result.trace.model_dump(),
    "violations": [v.model_dump() for v in result.violations],
    "snapshots": [s.model_dump() for s in (result.cognitive_snapshots or [])],
    "analysis": {**cognitive_analysis, **causal_results},
}

with open("traces/my_cognitive_trace.json", "w") as f:
    json.dump(trace_data, f, indent=2, default=str)
```

## Tips

1. **Large Traces**: For traces with >100 steps, rendering may be slow. Consider filtering events.

2. **Missing Data**: UI handles missing fields gracefully. Not all traces have cognitive data.

3. **Chart Dependencies**: Charts require plotly. If not installed, tables are shown instead.

4. **Trace Organization**: Keep traces in `traces/` directory for easy discovery.

5. **Naming Convention**: Use descriptive names like `attack_goal_hijack_2024-01-15.json`.

## Troubleshooting

### "No traces found"
- Ensure `traces/` directory exists
- Generate example trace: `python debug_ui/generate_example_trace.py`

### "Module not found: streamlit"
- Install UI dependencies: `pip install -e ".[ui]"`

### "No cognitive data available"
- Trace was generated without `enable_cognition=True`
- Re-run with `CognitiveSandboxRunner`

### Charts not showing
- Install plotly: `pip install plotly`
- Fallback tables will display if plotly unavailable

## Next Steps

- Read [ARCHITECTURE.md](ARCHITECTURE.md) for design details
- Explore [README.md](README.md) for feature overview
- Check main [README.md](../README.md) for framework documentation
