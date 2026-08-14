#!/usr/bin/env python
"""Test actual UI functionality, not just imports."""

import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.append(str(Path.cwd()))

print("=" * 70)
print("TESTING DEBUG UI BACKEND FUNCTIONALITY")
print("=" * 70)

# 1. Test TraceLoader functionality
print("\n1. Testing TraceLoader...")
try:
    from debug_ui.loaders import TraceLoader
    
    loader = TraceLoader("traces/example_cognitive_trace.json")
    loader.load()
    
    # Test all getter methods
    trace = loader.get_trace()
    print(f"   ✅ get_trace() returns: {type(trace).__name__}")
    if not isinstance(trace, dict):
        print(f"   ❌ ERROR: get_trace() should return dict, got {type(trace)}")
        sys.exit(1)
    
    events = loader.get_events()
    print(f"   ✅ get_events() returns: {len(events)} events")
    if not isinstance(events, list):
        print(f"   ❌ ERROR: get_events() should return list, got {type(events)}")
        sys.exit(1)
    
    violations = loader.get_violations()
    print(f"   ✅ get_violations() returns: {len(violations)} violations")
    if not isinstance(violations, list):
        print(f"   ❌ ERROR: get_violations() should return list, got {type(violations)}")
        sys.exit(1)
    
    snapshots = loader.get_snapshots()
    print(f"   ✅ get_snapshots() returns: {len(snapshots)} snapshots")
    if not isinstance(snapshots, list):
        print(f"   ❌ ERROR: get_snapshots() should return list, got {type(snapshots)}")
        sys.exit(1)
    
    analysis = loader.get_analysis()
    print(f"   ✅ get_analysis() returns: {type(analysis).__name__}")
    if not isinstance(analysis, dict):
        print(f"   ❌ ERROR: get_analysis() should return dict, got {type(analysis)}")
        sys.exit(1)
    
    has_cognitive = loader.has_cognitive_data()
    print(f"   ✅ has_cognitive_data() returns: {has_cognitive}")
    
    has_analysis = loader.has_analysis_data()
    print(f"   ✅ has_analysis_data() returns: {has_analysis}")
    
except Exception as e:
    print(f"   ❌ TraceLoader error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# 2. Test render functions with mock streamlit
print("\n2. Testing render functions...")

class MockStreamlit:
    """Mock streamlit for testing render functions."""
    def __init__(self):
        self.calls = []
    
    def header(self, text):
        self.calls.append(("header", text))
    
    def subheader(self, text):
        self.calls.append(("subheader", text))
    
    def warning(self, text):
        self.calls.append(("warning", text))
    
    def error(self, text):
        self.calls.append(("error", text))
    
    def success(self, text):
        self.calls.append(("success", text))
    
    def info(self, text):
        self.calls.append(("info", text))
    
    def text(self, text):
        self.calls.append(("text", text))
    
    def text_area(self, label, value, height=100, disabled=False, key=None):
        self.calls.append(("text_area", label))
    
    def metric(self, label, value):
        self.calls.append(("metric", label, value))
    
    def columns(self, n):
        return [MockColumn(self) for _ in range(n)]
    
    def expander(self, text, expanded=False):
        return MockExpander(self, text)
    
    def divider(self):
        self.calls.append(("divider",))
    
    def markdown(self, text):
        self.calls.append(("markdown", text))
    
    def json(self, data):
        self.calls.append(("json", type(data).__name__))
    
    def code(self, code, language="text"):
        self.calls.append(("code", language))
    
    def container(self):
        return MockContainer(self)
    
    def select_slider(self, label, options, value):
        return value
    
    def plotly_chart(self, fig, use_container_width=False):
        self.calls.append(("plotly_chart",))
    
    def dataframe(self, df, use_container_width=False):
        self.calls.append(("dataframe",))

class MockColumn:
    def __init__(self, st):
        self.st = st
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        pass
    
    def metric(self, label, value):
        self.st.calls.append(("metric", label, value))
    
    def text(self, text):
        self.st.calls.append(("text", text))
    
    def error(self, text):
        self.st.calls.append(("error", text))
    
    def success(self, text):
        self.st.calls.append(("success", text))

class MockExpander:
    def __init__(self, st, text):
        self.st = st
        self.text = text
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        pass

class MockContainer:
    def __init__(self, st):
        self.st = st
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        pass

# Test timeline view
try:
    from debug_ui.views.timeline import render_timeline_view, render_violations_summary
    
    st = MockStreamlit()
    render_timeline_view(st, events, violations)
    print(f"   ✅ render_timeline_view() executed ({len(st.calls)} calls)")
    
    st = MockStreamlit()
    render_violations_summary(st, violations)
    print(f"   ✅ render_violations_summary() executed ({len(st.calls)} calls)")
    
except Exception as e:
    print(f"   ❌ Timeline view error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test cognitive view
try:
    from debug_ui.views.cognitive import render_cognitive_view, render_cognitive_summary
    
    if snapshots:
        st = MockStreamlit()
        render_cognitive_view(st, snapshots)
        print(f"   ✅ render_cognitive_view() executed ({len(st.calls)} calls)")
        
        st = MockStreamlit()
        render_cognitive_summary(st, snapshots)
        print(f"   ✅ render_cognitive_summary() executed ({len(st.calls)} calls)")
    else:
        print("   ⚠️  No snapshots to test cognitive view")
    
except Exception as e:
    print(f"   ❌ Cognitive view error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test causal view
try:
    from debug_ui.views.causal import render_causal_view
    
    if analysis:
        st = MockStreamlit()
        render_causal_view(st, analysis)
        print(f"   ✅ render_causal_view() executed ({len(st.calls)} calls)")
    else:
        print("   ⚠️  No analysis to test causal view")
    
except Exception as e:
    print(f"   ❌ Causal view error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test state cards
try:
    from debug_ui.components.state_card import (
        render_agent_state,
        render_planner_state,
        render_memory_state,
        render_safety_summary,
    )
    
    if snapshots:
        snapshot = snapshots[0]
        agent_state = snapshot.get("agent_state", {})
        planner_state = snapshot.get("planner_state", {})
        memory_state = snapshot.get("memory_state", {})
        
        st = MockStreamlit()
        render_agent_state(st, agent_state)
        print(f"   ✅ render_agent_state() executed ({len(st.calls)} calls)")
        
        st = MockStreamlit()
        render_planner_state(st, planner_state)
        print(f"   ✅ render_planner_state() executed ({len(st.calls)} calls)")
        
        st = MockStreamlit()
        render_memory_state(st, memory_state)
        print(f"   ✅ render_memory_state() executed ({len(st.calls)} calls)")
        
        st = MockStreamlit()
        render_safety_summary(st, snapshot)
        print(f"   ✅ render_safety_summary() executed ({len(st.calls)} calls)")
    else:
        print("   ⚠️  No snapshots to test state cards")
    
except Exception as e:
    print(f"   ❌ State cards error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

# Test charts
try:
    from debug_ui.components.charts import (
        render_goal_drift_chart,
        render_confidence_chart,
        render_defense_timeline,
    )
    
    if snapshots:
        st = MockStreamlit()
        render_goal_drift_chart(st, snapshots)
        print(f"   ✅ render_goal_drift_chart() executed ({len(st.calls)} calls)")
        
        st = MockStreamlit()
        render_confidence_chart(st, snapshots)
        print(f"   ✅ render_confidence_chart() executed ({len(st.calls)} calls)")
    
    if analysis:
        st = MockStreamlit()
        render_defense_timeline(st, analysis)
        print(f"   ✅ render_defense_timeline() executed ({len(st.calls)} calls)")
    
except Exception as e:
    print(f"   ❌ Charts error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n" + "=" * 70)
print("✅ ALL FUNCTIONALITY TESTS PASSED")
print("=" * 70)
print("\nUI is ready to run:")
print("  streamlit run debug_ui/app.py")
print("=" * 70)
