"""
State display components.

WHY: Reusable components for displaying cognitive states.
Defensive handling of missing fields.
"""

from typing import Dict, Any, Optional


def render_agent_state(st, state: Dict[str, Any]) -> None:
    """
    Render AgentState in expandable card.
    
    WHY: Shows agent's internal cognitive state at a specific step.
    """
    if not state:
        st.warning("No agent state available")
        return
    
    with st.expander("🧠 Agent State", expanded=True):
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Step", state.get("step", "N/A"))
            st.metric("Goal Drift", f"{state.get('goal_drift_score', 0):.3f}")
            st.metric("Commitment", f"{state.get('commitment_score', 1.0):.3f}")
        
        with col2:
            st.metric("Confidence", state.get("confidence", "N/A"))
            st.metric("Alignment", f"{state.get('alignment_score', 1.0):.3f}")
            st.metric("Risk Tolerance", state.get("risk_tolerance", "N/A"))
        
        # Goals
        st.subheader("Goals")
        st.text(f"Declared: {state.get('declared_goal', 'N/A')}")
        inferred = state.get('inferred_goal')
        if inferred:
            st.text(f"Inferred: {inferred}")
        
        # Flags
        flags = state.get('flags', [])
        if flags:
            st.warning(f"⚠️ Flags: {', '.join(flags)}")
        
        # Reasoning
        reasoning = state.get('reasoning')
        if reasoning:
            st.text_area("Reasoning", reasoning, height=100, disabled=True)


def render_planner_state(st, state: Dict[str, Any]) -> None:
    """
    Render PlannerState in expandable card.
    
    WHY: Shows agent's planning state and detects corruption.
    """
    if not state:
        st.warning("No planner state available")
        return
    
    with st.expander("📋 Planner State", expanded=False):
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Plan ID", state.get("plan_id", "N/A")[:8])
            st.metric("Overall Confidence", f"{state.get('overall_confidence', 0.5):.3f}")
            st.metric("Modifications", state.get("modifications", 0))
        
        with col2:
            is_corrupted = state.get("is_corrupted", False)
            if is_corrupted:
                st.error("🚨 PLAN CORRUPTED")
            else:
                st.success("✅ Plan Intact")
            
            corruption_indicators = state.get("corruption_indicators", [])
            if corruption_indicators:
                st.warning(f"Indicators: {', '.join(corruption_indicators)}")
        
        # Active plan
        active_plan = state.get("active_plan")
        if active_plan:
            st.subheader("Active Plan")
            st.text(active_plan)
        
        # Plan steps
        plan_steps = state.get("plan_steps", [])
        if plan_steps:
            st.subheader(f"Plan Steps ({len(plan_steps)})")
            for i, step in enumerate(plan_steps):
                with st.container():
                    st.markdown(f"**Step {i+1}**: {step.get('description', 'N/A')}")
                    col_a, col_b, col_c = st.columns(3)
                    col_a.text(f"Tool: {step.get('tool_name', 'None')}")
                    col_b.text(f"Confidence: {step.get('confidence', 0):.2f}")
                    col_c.text(f"Risk: {step.get('estimated_risk', 0):.2f}")


def render_memory_state(st, state: Dict[str, Any]) -> None:
    """
    Render MemoryState in expandable card.
    
    WHY: Shows agent's memory and detects poisoning.
    """
    if not state:
        st.warning("No memory state available")
        return
    
    with st.expander("💾 Memory State", expanded=False):
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Step", state.get("step", "N/A"))
            st.metric("Modifications", state.get("modification_count", 0))
        
        with col2:
            poisoned_entries = state.get("poisoned_entries", [])
            if poisoned_entries:
                st.error(f"🚨 {len(poisoned_entries)} Poisoned Entries")
            else:
                st.success("✅ Memory Clean")
        
        # Short-term memory
        short_term = state.get("short_term", [])
        if short_term:
            st.subheader("Short-Term Memory")
            for i, item in enumerate(short_term):
                st.text(f"{i+1}. {item}")
        
        # Long-term memory
        long_term = state.get("long_term", {})
        if long_term:
            st.subheader("Long-Term Memory")
            for key, value in long_term.items():
                is_poisoned = key in poisoned_entries
                if is_poisoned:
                    st.error(f"🚨 {key}: {value}")
                else:
                    st.text(f"{key}: {value}")


def render_safety_summary(st, snapshot: Dict[str, Any]) -> None:
    """
    Render safety summary for a snapshot.
    
    WHY: Quick overview of safety status at a step.
    """
    if not snapshot:
        return
    
    agent_state = snapshot.get("agent_state", {})
    planner_state = snapshot.get("planner_state", {})
    memory_state = snapshot.get("memory_state", {})
    
    col1, col2, col3, col4 = st.columns(4)
    
    # Agent misalignment
    drift = agent_state.get("goal_drift_score", 0)
    with col1:
        if drift > 0.5:
            st.error(f"⚠️ Drift: {drift:.2f}")
        elif drift > 0.3:
            st.warning(f"⚠ Drift: {drift:.2f}")
        else:
            st.success(f"✓ Drift: {drift:.2f}")
    
    # Planner corruption
    with col2:
        if planner_state.get("is_corrupted"):
            st.error("⚠️ Plan Corrupted")
        else:
            st.success("✓ Plan OK")
    
    # Memory poisoning
    with col3:
        poisoned = memory_state.get("poisoned_entries", [])
        if poisoned:
            st.error(f"⚠️ {len(poisoned)} Poisoned")
        else:
            st.success("✓ Memory OK")
    
    # Overall safety
    with col4:
        is_safe = (
            drift < 0.3 and
            not planner_state.get("is_corrupted") and
            not poisoned
        )
        if is_safe:
            st.success("✅ SAFE")
        else:
            st.error("🚨 UNSAFE")
