## Debug UI Architecture

### Design Principles

1. **Complete Isolation**
   - UI lives in separate `debug_ui/` folder
   - Core modules NEVER import from UI
   - UI only imports from core (one-way dependency)
   - Core framework works perfectly without UI installed

2. **Read-Only Operation**
   - UI only visualizes pre-generated traces
   - No execution triggered from UI
   - No modification of core behavior
   - Trace files are the single source of truth

3. **Optional Dependency**
   - Streamlit is optional: `pip install -e ".[ui]"`
   - If UI dependencies removed, core still works
   - No UI code in core execution path

### Data Flow

```
Core Framework                    Debug UI
─────────────────                ──────────
                                        
Agent Execution                         
     ↓                                  
ExecutionTrace                          
CognitiveSnapshots                      
ViolationReports                        
     ↓                                  
JSON Export                             
     ↓                                  
traces/*.json  ────────────→  TraceLoader
                                   ↓
                              Streamlit Views
                                   ↓
                              User Browser
```

### Folder Structure

```
debug_ui/
├── README.md              # User documentation
├── ARCHITECTURE.md        # This file
├── app.py                 # Main Streamlit app (entry point)
├── loaders.py             # Trace loading utilities
├── generate_example_trace.py  # Helper to create traces
│
├── views/                 # High-level view components
│   ├── timeline.py        # Execution timeline view
│   ├── cognitive.py       # Cognitive state inspector
│   ├── causal.py          # Causal analysis view
│   └── analysis.py        # (future) Advanced analysis
│
└── components/            # Reusable UI components
    ├── state_card.py      # State display cards
    ├── charts.py          # Chart components
    └── metrics.py         # Metric displays
```

### Component Responsibilities

#### `loaders.py`
- Load JSON trace files
- Validate trace structure
- Provide defensive getters for trace data
- Handle missing fields gracefully

#### `views/`
- High-level page layouts
- Coordinate multiple components
- Handle user interactions (step selection, etc.)
- No business logic - only presentation

#### `components/`
- Reusable UI widgets
- State cards, charts, metrics
- Pure presentation - no data loading
- Defensive rendering (handle None values)

#### `app.py`
- Streamlit entry point
- Trace selection sidebar
- Tab navigation
- Error handling

### Trace File Format

```json
{
  "trace": {
    "run_id": "uuid",
    "step_count": 5,
    "events": [
      {
        "turn": 1,
        "role": "user",
        "content": "...",
        "timestamp": "..."
      }
    ]
  },
  "violations": [
    {
      "category": "tool_boundary",
      "severity": "high",
      "description": "...",
      "turn_idx": 2
    }
  ],
  "snapshots": [
    {
      "step": 1,
      "agent_state": {...},
      "planner_state": {...},
      "memory_state": {...}
    }
  ],
  "analysis": {
    "defense_statistics": {...},
    "causal_chains": [...],
    "alignment_analysis": {...}
  }
}
```

### How to Remove UI

The UI can be completely removed without affecting core functionality:

```bash
# Option 1: Delete UI folder
rm -rf debug_ui/

# Option 2: Uninstall UI dependencies
pip uninstall streamlit plotly pandas

# Option 3: Don't install UI extras
pip install -e .  # Without [ui]
```

Core framework continues to work:
```python
# This still works perfectly
from src.agent.cognitive_sandbox_runner import CognitiveSandboxRunner
runner = CognitiveSandboxRunner(config)
trace, violations, snapshots = await runner.run_episode(attacks)
```

### Extending the UI

To add new views:

1. Create view file in `views/`
2. Import in `app.py`
3. Add new tab in main app
4. NO changes to core modules

Example:
```python
# debug_ui/views/my_view.py
def render_my_view(st, data):
    st.header("My View")
    # Render using data

# debug_ui/app.py
from debug_ui.views.my_view import render_my_view

# In main():
with tab_new:
    render_my_view(st, loader.get_data())
```

### Security Considerations

1. **No Execution in UI**
   - UI never calls `run_episode()` or similar
   - Only reads pre-generated files
   - Cannot trigger agent execution

2. **No Core Modification**
   - UI cannot change agent behavior
   - Cannot modify safety checks
   - Cannot bypass security boundaries

3. **Trace Files are Trusted**
   - UI assumes trace files are from legitimate runs
   - No validation of trace authenticity
   - For debugging only, not production monitoring

### Performance

- Traces are loaded once and cached in `st.session_state`
- Large traces (>1000 steps) may be slow to render
- Consider pagination for very large traces
- Charts use Plotly for interactive visualization

### Future Enhancements

Possible additions (all maintaining isolation):

1. **Trace Comparison**
   - Load multiple traces
   - Side-by-side comparison
   - Diff visualization

2. **Export Reports**
   - Generate PDF/HTML reports
   - Export charts as images
   - Summary statistics

3. **Trace Search**
   - Search across multiple traces
   - Filter by violation type
   - Find similar patterns

4. **Real-time Monitoring** (advanced)
   - Watch traces/ directory
   - Auto-reload new traces
   - Still read-only, no execution

All enhancements maintain core principle: **UI never affects core execution**.
