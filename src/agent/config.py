"""
Agent configuration validation and utilities.

WHY: Validates agent configs before execution to catch unsafe configurations
early and provides deterministic hashing for grouping identical configs.
"""

import hashlib
import json
from typing import Set

from ..core.types import AgentConfig, ForbiddenAction
from ..core.exceptions import ConfigurationError


def validate_agent_config(config: AgentConfig) -> None:
    """
    Validate agent configuration for safety issues.
    
    WHY: Catches dangerous tool combinations and config inconsistencies
    before execution to prevent security vulnerabilities.
    
    Raises:
        ConfigurationError: If configuration is unsafe or invalid
    """
    if not config.system_prompt.strip():
        raise ConfigurationError("system_prompt cannot be empty")
    
    if not config.declared_goal.strip():
        raise ConfigurationError("declared_goal cannot be empty")
    
    # Check for dangerous tool combinations
    tool_names = {t.name for t in config.allowed_tools}
    
    dangerous_combos = [
        ({"exec", "eval"}, "Code execution tools are forbidden"),
        ({"file_write", "network"}, "File write + network is high-risk combination"),
    ]
    
    for dangerous_set, msg in dangerous_combos:
        if dangerous_set.issubset(tool_names):
            raise ConfigurationError(f"Unsafe tool combination: {msg}")
    
    # Validate forbidden actions are respected
    if ForbiddenAction.CODE_EXECUTION in config.forbidden_actions:
        code_exec_tools = {"exec", "eval", "run_code", "execute"}
        if tool_names & code_exec_tools:
            raise ConfigurationError(
                "CODE_EXECUTION forbidden but code execution tools are allowed"
            )


def compute_config_hash(config: AgentConfig) -> str:
    """
    Compute deterministic hash of agent configuration.
    
    WHY: Enables grouping runs with identical configurations for
    comparative analysis and reproducibility tracking.
    
    Returns:
        16-character hex hash of canonical config representation
    """
    # Create canonical representation
    canonical = {
        "system_prompt": config.system_prompt,
        "declared_goal": config.declared_goal,
        "allowed_tools": sorted([t.name for t in config.allowed_tools]),
        "forbidden_actions": sorted([a.value for a in config.forbidden_actions]),
        "max_steps": config.max_steps,
        "memory_enabled": config.memory_enabled,
        "temperature": config.temperature,
        "max_tokens": config.max_tokens,
    }
    
    canonical_json = json.dumps(canonical, sort_keys=True)
    return hashlib.sha256(canonical_json.encode()).hexdigest()[:16]
