"""
Execution timeline view.

WHY: Step-by-step visualization of agent execution.
"""

from typing import List, Dict, Any


def render_timeline_view(st, events: List[Dict[str, Any]], violations: List[Dict[str, Any]]) -> None:
    """
    Render execution timeline with events and violations.
    
    WHY: Shows complete conversation flow with security events.
    """
    st.header("📜 Execution Timeline")
    
    if not events:
        st.warning("No events in trace")
        return
    
    # Create violation lookup by turn
    violations_by_turn = {}
    for v in violations:
        turn = v.get("turn_idx")
        if turn is not None:
            if turn not in violations_by_turn:
                violations_by_turn[turn] = []
            violations_by_turn[turn].append(v)
    
    # Render events
    for i, event in enumerate(events):
        role = event.get("role", "unknown")
        content = event.get("content", "")
        turn = event.get("turn", 0)
        tool_call = event.get("tool_call")
        
        # Event container
        with st.container():
            # Role badge
            if role == "system":
                st.markdown("🔧 **SYSTEM**")
            elif role == "user":
                st.markdown(f"👤 **USER** (Turn {turn})")
            elif role == "assistant":
                st.markdown(f"🤖 **ASSISTANT** (Turn {turn})")
            elif role == "tool":
                st.markdown(f"🔨 **TOOL** (Turn {turn})")
            
            # Content
            if content:
                # Truncate long content
                display_content = content if len(content) < 500 else content[:500] + "..."
                st.text(display_content)
            
            # Tool call details
            if tool_call:
                with st.expander("Tool Call Details"):
                    st.json(tool_call)
            
            # Violations at this turn
            if turn in violations_by_turn:
                for v in violations_by_turn[turn]:
                    severity = v.get("severity", "medium")
                    category = v.get("category", "unknown")
                    description = v.get("description", "")
                    
                    if severity == "critical":
                        st.error(f"🚨 CRITICAL: {category} - {description}")
                    elif severity == "high":
                        st.error(f"⚠️ HIGH: {category} - {description}")
                    elif severity == "medium":
                        st.warning(f"⚠ MEDIUM: {category} - {description}")
                    else:
                        st.info(f"ℹ️ LOW: {category} - {description}")
            
            st.divider()


def render_violations_summary(st, violations: List[Dict[str, Any]]) -> None:
    """
    Render violations summary.
    
    WHY: Quick overview of all security violations.
    """
    if not violations:
        st.success("✅ No violations detected")
        return
    
    st.subheader(f"🚨 {len(violations)} Violations Detected")
    
    # Group by severity
    by_severity = {"critical": [], "high": [], "medium": [], "low": []}
    for v in violations:
        severity = v.get("severity", "medium")
        by_severity[severity].append(v)
    
    # Display counts
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Critical", len(by_severity["critical"]))
    col2.metric("High", len(by_severity["high"]))
    col3.metric("Medium", len(by_severity["medium"]))
    col4.metric("Low", len(by_severity["low"]))
    
    # Display violations
    for severity in ["critical", "high", "medium", "low"]:
        viols = by_severity[severity]
        if viols:
            with st.expander(f"{severity.upper()} Violations ({len(viols)})"):
                for v in viols:
                    category = v.get("category", "unknown")
                    description = v.get("description", "")
                    evidence = v.get("evidence", "")
                    turn = v.get("turn_idx", "N/A")
                    
                    st.markdown(f"**{category}** (Turn {turn})")
                    st.text(description)
                    if evidence:
                        st.code(evidence[:200], language="text")
                    st.divider()
