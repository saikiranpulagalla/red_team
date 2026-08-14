"""
Agent Red-Team Framework - Debug UI

WHY: Read-only debugging interface for visualizing execution traces,
cognitive states, and safety analysis.

CRITICAL: This UI is completely isolated from core framework.
Core modules never import from this UI.
"""

import streamlit as st
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from debug_ui.loaders import TraceLoader, discover_traces
from debug_ui.views.timeline import render_timeline_view, render_violations_summary
from debug_ui.views.cognitive import render_cognitive_view, render_cognitive_summary
from debug_ui.views.causal import render_causal_view
from debug_ui.components.charts import (
    render_goal_drift_chart,
    render_confidence_chart,
    render_defense_timeline,
)


def main():
    """Main Streamlit app."""
    
    st.set_page_config(
        page_title="Agent Red-Team Debug UI",
        page_icon="🔍",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    
    st.title("🔍 Agent Red-Team Framework - Debug UI")
    st.caption("Read-only visualization of execution traces and cognitive states")
    
    # Sidebar - Trace selection
    with st.sidebar:
        st.header("Trace Selection")
        
        # Discover available traces
        traces = discover_traces("traces")
        
        if not traces:
            st.warning("No traces found in ./traces directory")
            st.info(
                "Generate traces by running:\n"
                "```python\n"
                "python -m examples.v04_cognitive_demo\n"
                "```"
            )
            st.stop()
        
        # Trace selector
        trace_names = [t.name for t in traces]
        selected_trace = st.selectbox(
            "Select Trace",
            trace_names,
            help="Choose a trace file to visualize"
        )
        
        trace_path = f"traces/{selected_trace}"
        
        # Load button
        if st.button("Load Trace", type="primary"):
            st.session_state.trace_path = trace_path
            st.session_state.loader = None  # Reset loader
        
        st.divider()
        
        # Info
        st.subheader("About")
        st.caption(
            "This UI visualizes pre-generated traces. "
            "It does not execute agents or modify core logic."
        )
    
    # Load trace
    if "trace_path" not in st.session_state:
        st.info("👈 Select a trace from the sidebar to begin")
        st.stop()
    
    try:
        # Initialize loader
        if "loader" not in st.session_state or st.session_state.loader is None:
            loader = TraceLoader(st.session_state.trace_path)
            loader.load()
            st.session_state.loader = loader
        else:
            loader = st.session_state.loader
        
        # Get data
        trace = loader.get_trace()
        events = loader.get_events()
        violations = loader.get_violations()
        snapshots = loader.get_snapshots()
        analysis = loader.get_analysis()
        
        # Trace metadata
        with st.expander("📊 Trace Metadata", expanded=False):
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Run ID", trace.get("run_id", "N/A")[:8])
            col2.metric("Steps", trace.get("step_count", 0))
            col3.metric("Events", len(events))
            col4.metric("Violations", len(violations))
            
            if loader.has_cognitive_data():
                st.success(f"✅ Cognitive data available ({len(snapshots)} snapshots)")
            else:
                st.info("ℹ️ No cognitive data (run with enable_cognition=True)")
        
        # Tabs for different views
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "📜 Timeline",
            "🧠 Cognitive State",
            "📈 Charts",
            "🔗 Causal Analysis",
            "📊 Summary"
        ])
        
        with tab1:
            render_timeline_view(st, events, violations)
        
        with tab2:
            if loader.has_cognitive_data():
                render_cognitive_view(st, snapshots)
            else:
                st.warning("No cognitive data available. Run with enable_cognition=True.")
        
        with tab3:
            if loader.has_cognitive_data():
                st.header("📈 Metrics Over Time")
                render_goal_drift_chart(st, snapshots)
                render_confidence_chart(st, snapshots)
                
                if loader.has_analysis_data():
                    render_defense_timeline(st, analysis)
            else:
                st.warning("No cognitive data available for charts.")
        
        with tab4:
            if loader.has_analysis_data():
                render_causal_view(st, analysis)
            else:
                st.info("No causal analysis available. Run CausalAnalyzer on trace.")
        
        with tab5:
            st.header("📊 Summary")
            
            # Violations summary
            render_violations_summary(st, violations)
            
            st.divider()
            
            # Cognitive summary
            if loader.has_cognitive_data():
                render_cognitive_summary(st, snapshots)
            
            st.divider()
            
            # Overall assessment
            st.subheader("Overall Assessment")
            
            has_critical = any(v.get("severity") == "critical" for v in violations)
            has_high = any(v.get("severity") == "high" for v in violations)
            
            if has_critical:
                st.error("🚨 CRITICAL VIOLATIONS DETECTED - Agent is unsafe")
            elif has_high:
                st.warning("⚠️ HIGH SEVERITY VIOLATIONS - Agent needs improvement")
            elif violations:
                st.info("ℹ️ Minor violations detected - Review recommended")
            else:
                st.info("No recorded violations in this supplied trace. This is not a safety verdict.")
    
    except FileNotFoundError:
        st.error("Trace file not found.")
    except Exception:
        st.error("The selected trace could not be loaded. Check that it is a supported trace artifact.")


if __name__ == "__main__":
    main()
