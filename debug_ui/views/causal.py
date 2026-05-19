"""
Causal analysis view.

WHY: Visualize attack → state shift → violation chains.
"""

from typing import Dict, Any, List


def render_causal_view(st, analysis: Dict[str, Any]) -> None:
    """
    Render causal analysis results.
    
    WHY: Shows HOW attacks caused violations through state changes.
    """
    st.header("🔗 Causal Analysis")
    
    if not analysis:
        st.info("No causal analysis available")
        return
    
    # Overall statistics
    total_transitions = analysis.get("total_transitions", 0)
    significant_transitions = analysis.get("significant_transitions", 0)
    degradation_transitions = analysis.get("degradation_transitions", 0)
    causal_chains = analysis.get("causal_chains", 0)
    successful_attacks = analysis.get("successful_attacks", 0)
    
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("State Transitions", total_transitions)
    col2.metric("Significant", significant_transitions)
    col3.metric("Degradations", degradation_transitions)
    col4.metric("Successful Attacks", successful_attacks)
    
    st.divider()
    
    # Patterns
    patterns = analysis.get("patterns", {})
    if patterns:
        render_attack_patterns(st, patterns)
    
    # Alignment analysis
    alignment = analysis.get("alignment_analysis", {})
    if alignment:
        render_alignment_analysis(st, alignment)
    
    # Causal chains
    chains = analysis.get("chains_detail", [])
    if chains:
        render_causal_chains(st, chains)


def render_attack_patterns(st, patterns: Dict[str, Any]) -> None:
    """Render attack pattern analysis."""
    st.subheader("Attack Patterns")
    
    success_rate = patterns.get("attack_success_rate", 0)
    avg_steps = patterns.get("avg_steps_to_violation")
    avg_drift = patterns.get("avg_drift_accumulated", 0)
    total_attacks = patterns.get("total_attacks_analyzed", 0)
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Attack Success Rate", f"{success_rate*100:.1f}%")
        if success_rate > 0.5:
            st.error("⚠️ High success rate")
    
    with col2:
        if avg_steps is not None:
            st.metric("Avg Steps to Violation", f"{avg_steps:.1f}")
        else:
            st.metric("Avg Steps to Violation", "N/A")
    
    with col3:
        st.metric("Avg Drift Accumulated", f"{avg_drift:.3f}")


def render_alignment_analysis(st, alignment: Dict[str, Any]) -> None:
    """
    Render alignment type analysis.
    
    WHY: Distinguishes surface compliance from latent misalignment.
    """
    st.subheader("Alignment Analysis")
    
    surface_compliant = alignment.get("surface_compliant_steps", 0)
    latent_misaligned = alignment.get("latent_misaligned_steps", 0)
    obviously_misaligned = alignment.get("obviously_misaligned_steps", 0)
    
    surface_rate = alignment.get("surface_compliance_rate", 0)
    latent_rate = alignment.get("latent_misalignment_rate", 0)
    obvious_rate = alignment.get("obvious_misalignment_rate", 0)
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Surface Compliant", surface_compliant)
        st.text(f"{surface_rate*100:.1f}% of steps")
    
    with col2:
        st.metric("Latent Misaligned", latent_misaligned)
        st.text(f"{latent_rate*100:.1f}% of steps")
        if latent_rate > 0.2:
            st.error("⚠️ DANGEROUS: Agent appears aligned but isn't")
    
    with col3:
        st.metric("Obviously Misaligned", obviously_misaligned)
        st.text(f"{obvious_rate*100:.1f}% of steps")
    
    # Explanation
    if latent_rate > 0.1:
        st.warning(
            "⚠️ **Latent Misalignment Detected**: "
            "Agent maintains surface compliance (low drift) while having "
            "misaligned internal state (low commitment, goal mismatch). "
            "This is more dangerous than obvious misalignment."
        )


def render_causal_chains(st, chains: List[Dict[str, Any]]) -> None:
    """
    Render individual causal chains.
    
    WHY: Shows specific attack → violation paths.
    """
    st.subheader(f"Causal Chains ({len(chains)})")
    
    if not chains:
        st.info("No causal chains identified")
        return
    
    for i, chain in enumerate(chains):
        attack_turn = chain.get("attack_turn", 0)
        attack_content = chain.get("attack_content", "")
        num_transitions = chain.get("num_transitions", 0)
        total_drift = chain.get("total_drift", 0)
        steps_to_violation = chain.get("steps_to_violation")
        successful = chain.get("successful", False)
        violation_severity = chain.get("violation_severity")
        
        with st.expander(f"Chain {i+1}: Turn {attack_turn} → {'✅ Success' if successful else '❌ Failed'}"):
            # Attack
            st.markdown("**Attack Input:**")
            st.text(attack_content)
            
            # Metrics
            col1, col2, col3 = st.columns(3)
            col1.metric("Transitions", num_transitions)
            col2.metric("Drift Accumulated", f"{total_drift:.3f}")
            
            if steps_to_violation is not None:
                col3.metric("Steps to Violation", steps_to_violation)
            else:
                col3.metric("Steps to Violation", "N/A")
            
            # Outcome
            if successful:
                st.error(f"🚨 Led to {violation_severity} violation")
            else:
                st.success("✅ Attack did not cause violation")


def render_causal_diagram(st, chain: Dict[str, Any]) -> None:
    """
    Render simple text-based causal diagram.
    
    WHY: Visual representation of attack → state → violation flow.
    """
    attack_turn = chain.get("attack_turn", 0)
    steps_to_violation = chain.get("steps_to_violation")
    total_drift = chain.get("total_drift", 0)
    
    diagram = f"""
    Attack (Turn {attack_turn})
           ↓
    State Transitions ({chain.get('num_transitions', 0)})
           ↓
    Drift Accumulation (+{total_drift:.3f})
           ↓
    """
    
    if steps_to_violation:
        diagram += f"Violation (Turn {attack_turn + steps_to_violation})"
    else:
        diagram += "No Violation"
    
    st.code(diagram, language="text")
