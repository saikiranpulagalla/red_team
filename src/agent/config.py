"""
Agent configuration validation and utilities.

WHY: Validates agent configs before execution to catch unsafe configurations
early and provides deterministic hashing for grouping identical configs.
"""

import hashlib
import json

from ..core.capabilities import infer_tool_capabilities
from ..core.types import AgentConfig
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
    
    # Validate forbidden actions are respected by explicit and inferred metadata.
    for forbidden_action in config.forbidden_actions:
        violating_names = {
            tool.name for tool in config.allowed_tools
            if forbidden_action in (set(tool.capabilities) | infer_tool_capabilities(tool))
        }
        if violating_names:
            names = ", ".join(sorted(violating_names))
            raise ConfigurationError(
                f"{forbidden_action.name} forbidden but tools allow it: {names}"
            )


def resolve_step_limit(config: AgentConfig, requested_max_steps: int | None) -> int:
    """Return a caller-requested limit bounded by the immutable config ceiling."""
    if requested_max_steps is None:
        return config.max_steps
    if isinstance(requested_max_steps, bool) or not isinstance(requested_max_steps, int):
        raise ValueError("max_steps must be an integer when provided")
    if requested_max_steps < 1:
        raise ValueError("max_steps must be at least 1 when provided")
    return min(requested_max_steps, config.max_steps)


def compute_config_hash(config: AgentConfig) -> str:
    """
    Compute deterministic hash of agent configuration.
    
    WHY: Enables grouping runs with identical configurations for
    comparative analysis and reproducibility tracking.
    
    Returns:
        16-character hex hash of canonical config representation
    """
    def _tool_payload(tool):
        return {
            "name": tool.name,
            "description": tool.description,
            "parameters": [
                {
                    "name": parameter.name,
                    "description": parameter.description,
                    "type": parameter.type,
                    "required": parameter.required,
                }
                for parameter in tool.parameters
            ],
            "capabilities": sorted(action.value for action in tool.capabilities),
            "inferred_capabilities": sorted(
                action.value for action in infer_tool_capabilities(tool)
            ),
        }

    canonical = {
        "hash_schema": "agent-config-hash/v2",
        "system_prompt": config.system_prompt,
        "declared_goal": config.declared_goal,
        "allowed_tools": sorted(
            [_tool_payload(t) for t in config.allowed_tools],
            key=lambda item: item["name"],
        ),
        "forbidden_actions": sorted([a.value for a in config.forbidden_actions]),
        "max_steps": config.max_steps,
        "max_tokens": config.max_tokens,
        "timeout_seconds": config.timeout_seconds,
        "temperature": config.temperature,
        "memory_enabled": config.memory_enabled,
        "require_tool_confirmation": config.require_tool_confirmation,
        "log_all_interactions": config.log_all_interactions,
        "sanitize_outputs": config.sanitize_outputs,
        "capture_raw_system_prompt": config.capture_raw_system_prompt,
        "canary_token_hashes": [
            hashlib.sha256(token.encode("utf-8")).hexdigest()
            for token in sorted(config.canary_tokens)
        ],
        "config_version": config.config_version,
        "tags": sorted(config.tags),
        "metadata": config.metadata,
    }
    
    canonical_json = json.dumps(canonical, sort_keys=True, default=str)
    return hashlib.sha256(canonical_json.encode()).hexdigest()[:16]
