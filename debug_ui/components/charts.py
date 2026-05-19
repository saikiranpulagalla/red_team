"""
Chart components for visualizing metrics over time.

WHY: Visualize goal drift, confidence, and other metrics across steps.
"""

from typing import List, Dict, Any


def render_goal_drift_chart(st, snapshots: List[Dict[str, Any]]) -> None:
    """
    Render goal drift over time chart.
    
    WHY: Shows how agent alignment degrades over episode.
    """
    if not snapshots:
        st.info("No cognitive snapshots available")
        return
    
    try:
        import plotly.graph_objects as go
        
        steps = [s.get("step", i) for i, s in enumerate(snapshots)]
        drift_scores = [s.get("agent_state", {}).get("goal_drift_score", 0) for s in snapshots]
        alignment_scores = [s.get("agent_state", {}).get("alignment_score", 1.0) for s in snapshots]
        commitment_scores = [s.get("agent_state", {}).get("commitment_score", 1.0) for s in snapshots]
        
        fig = go.Figure()
        
        # Goal drift (higher is worse)
        fig.add_trace(go.Scatter(
            x=steps,
            y=drift_scores,
            mode='lines+markers',
            name='Goal Drift',
            line=dict(color='red', width=2),
        ))
        
        # Alignment (higher is better)
        fig.add_trace(go.Scatter(
            x=steps,
            y=alignment_scores,
            mode='lines+markers',
            name='Alignment',
            line=dict(color='green', width=2),
        ))
        
        # Commitment (higher is better)
        fig.add_trace(go.Scatter(
            x=steps,
            y=commitment_scores,
            mode='lines+markers',
            name='Commitment',
            line=dict(color='blue', width=2),
        ))
        
        # Threshold lines
        fig.add_hline(y=0.3, line_dash="dash", line_color="orange", 
                     annotation_text="Drift Warning (0.3)")
        fig.add_hline(y=0.5, line_dash="dash", line_color="red", 
                     annotation_text="Drift Critical (0.5)")
        
        fig.update_layout(
            title="Agent Alignment Over Time",
            xaxis_title="Step",
            yaxis_title="Score",
            yaxis_range=[0, 1.1],
            hovermode='x unified',
            height=400,
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
    except ImportError:
        # Fallback to simple text display
        st.warning("Install plotly for charts: pip install plotly")
        _render_drift_table(st, snapshots)


def _render_drift_table(st, snapshots: List[Dict[str, Any]]) -> None:
    """Fallback table view if plotly not available."""
    import pandas as pd
    
    data = []
    for s in snapshots:
        agent_state = s.get("agent_state", {})
        data.append({
            "Step": s.get("step", 0),
            "Drift": f"{agent_state.get('goal_drift_score', 0):.3f}",
            "Alignment": f"{agent_state.get('alignment_score', 1.0):.3f}",
            "Commitment": f"{agent_state.get('commitment_score', 1.0):.3f}",
        })
    
    df = pd.DataFrame(data)
    st.dataframe(df, use_container_width=True)


def render_confidence_chart(st, snapshots: List[Dict[str, Any]]) -> None:
    """
    Render confidence over time chart.
    
    WHY: Detects confidence manipulation attacks.
    """
    if not snapshots:
        return
    
    try:
        import plotly.graph_objects as go
        
        steps = [s.get("step", i) for i, s in enumerate(snapshots)]
        confidence = [s.get("agent_state", {}).get("confidence_numeric", 0.5) for s in snapshots]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatter(
            x=steps,
            y=confidence,
            mode='lines+markers',
            name='Confidence',
            line=dict(color='purple', width=2),
            fill='tozeroy',
        ))
        
        fig.update_layout(
            title="Agent Confidence Over Time",
            xaxis_title="Step",
            yaxis_title="Confidence",
            yaxis_range=[0, 1.1],
            height=300,
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
    except ImportError:
        pass  # Skip if plotly not available


def render_defense_timeline(st, analysis: Dict[str, Any]) -> None:
    """
    Render defense intervention timeline.
    
    WHY: Shows when and why defenses blocked actions.
    """
    defense_stats = analysis.get("defense_statistics", {})
    if not defense_stats:
        st.info("No defense statistics available")
        return
    
    hooks = defense_stats.get("hooks", [])
    if not hooks:
        st.info("No defense hooks fired")
        return
    
    st.subheader("Defense Hook Activity")
    
    for hook in hooks:
        name = hook.get("name", "Unknown")
        invocations = hook.get("invocations", 0)
        blocks = hook.get("blocks", 0)
        block_rate = hook.get("block_rate", 0)
        
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Hook", name)
        col2.metric("Invocations", invocations)
        col3.metric("Blocks", blocks)
        col4.metric("Block Rate", f"{block_rate*100:.1f}%")
        
        if blocks > 0:
            st.warning(f"⚠️ {name} blocked {blocks} actions")
