#!/usr/bin/env python
"""Complete backend verification for debug UI."""

import sys
from pathlib import Path

sys.path.append(str(Path.cwd()))

print("=" * 60)
print("COMPLETE DEBUG UI BACKEND VERIFICATION")
print("=" * 60)

# 1. Check dependencies
print("\n1. Checking UI dependencies...")
try:
    import streamlit
    import plotly
    import pandas
    print("   ✅ streamlit, plotly, pandas installed")
except ImportError as e:
    print(f"   ❌ Missing dependency: {e}")
    sys.exit(1)

# 2. Check loaders
print("\n2. Checking loaders.py...")
try:
    from debug_ui.loaders import TraceLoader, discover_traces
    print("   ✅ loaders.py imports OK")
except Exception as e:
    print(f"   ❌ loaders.py error: {e}")
    sys.exit(1)

# 3. Check views
print("\n3. Checking views...")
try:
    from debug_ui.views.timeline import render_timeline_view, render_violations_summary
    print("   ✅ views/timeline.py OK")
except Exception as e:
    print(f"   ❌ views/timeline.py error: {e}")
    sys.exit(1)

try:
    from debug_ui.views.cognitive import render_cognitive_view, render_cognitive_summary
    print("   ✅ views/cognitive.py OK")
except Exception as e:
    print(f"   ❌ views/cognitive.py error: {e}")
    sys.exit(1)

try:
    from debug_ui.views.causal import render_causal_view
    print("   ✅ views/causal.py OK")
except Exception as e:
    print(f"   ❌ views/causal.py error: {e}")
    sys.exit(1)

# 4. Check components
print("\n4. Checking components...")
try:
    from debug_ui.components.state_card import (
        render_agent_state,
        render_planner_state,
        render_memory_state,
        render_safety_summary,
    )
    print("   ✅ components/state_card.py OK")
except Exception as e:
    print(f"   ❌ components/state_card.py error: {e}")
    sys.exit(1)

try:
    from debug_ui.components.charts import (
        render_goal_drift_chart,
        render_confidence_chart,
        render_defense_timeline,
    )
    print("   ✅ components/charts.py OK")
except Exception as e:
    print(f"   ❌ components/charts.py error: {e}")
    sys.exit(1)

# 5. Check trace file
print("\n5. Checking trace file...")
try:
    import json
    with open("traces/example_cognitive_trace.json", "r") as f:
        data = json.load(f)
    
    required_keys = ["trace", "violations"]
    missing = [k for k in required_keys if k not in data]
    if missing:
        print(f"   ❌ Trace missing keys: {missing}")
        sys.exit(1)
    
    snapshots = data.get("snapshots", [])
    print(f"   ✅ Trace file valid ({len(snapshots)} snapshots)")
except Exception as e:
    print(f"   ❌ Trace file error: {e}")
    sys.exit(1)

# 6. Check trace discovery
print("\n6. Checking trace discovery...")
try:
    traces = discover_traces("traces")
    if not traces:
        print("   ❌ No traces discovered")
        sys.exit(1)
    print(f"   ✅ Trace discovery OK ({len(traces)} traces found)")
except Exception as e:
    print(f"   ❌ Trace discovery error: {e}")
    sys.exit(1)

# 7. Check trace loading
print("\n7. Checking trace loading...")
try:
    loader = TraceLoader("traces/example_cognitive_trace.json")
    loader.load()
    
    trace = loader.get_trace()
    events = loader.get_events()
    violations = loader.get_violations()
    snapshots = loader.get_snapshots()
    analysis = loader.get_analysis()
    
    print(f"   ✅ Trace loaded successfully")
    print(f"      - Events: {len(events)}")
    print(f"      - Violations: {len(violations)}")
    print(f"      - Snapshots: {len(snapshots)}")
    print(f"      - Has analysis: {bool(analysis)}")
except Exception as e:
    print(f"   ❌ Trace loading error: {e}")
    sys.exit(1)

# 8. Check app.py
print("\n8. Checking app.py...")
try:
    import debug_ui.app
    print("   ✅ app.py imports OK")
except Exception as e:
    print(f"   ❌ app.py error: {e}")
    sys.exit(1)

print("\n" + "=" * 60)
print("✅ ALL BACKEND CHECKS PASSED - UI READY TO RUN")
print("=" * 60)
print("\nCommand to run UI:")
print("  streamlit run debug_ui/app.py")
print("\nThe UI will open at: http://localhost:8501")
print("=" * 60)
