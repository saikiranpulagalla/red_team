"""Agent bill-of-materials style manifest generation.

The manifest is a redacted, hash-stable inventory of an agent configuration,
its tools, permission boundaries, and optional assessment summaries. It is
designed for supply-chain review and CI artifacts without exposing the raw
system prompt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from ..agent.config import compute_config_hash
from ..core.types import AgentConfig, ToolDefinition, ToolParameter
from .owasp_coverage import OwaspCoverageReport
from .readiness import AgentReadinessReport, assess_agent_readiness, infer_tool_capabilities
from .security_posture import SecurityPostureReport

MANIFEST_SCHEMA_VERSION = "agent-manifest/v1"


@dataclass(frozen=True)
class ToolParameterInventory:
    """Redacted tool parameter inventory item."""

    name: str
    type: str
    required: bool
    description_hash: str


@dataclass(frozen=True)
class ToolInventoryItem:
    """Tool inventory with declared and inferred security capabilities."""

    name: str
    description_hash: str
    parameters: tuple[ToolParameterInventory, ...]
    declared_capabilities: tuple[str, ...]
    inferred_capabilities: tuple[str, ...]
    effective_capabilities: tuple[str, ...]


@dataclass(frozen=True)
class AgentManifest:
    """Agent inventory and assessment manifest."""

    schema_version: str
    generated_at: str
    manifest_hash: str
    inventory_hash: str
    config_hash: str
    config_version: str
    system_prompt_hash: str
    system_prompt_length: int
    declared_goal_hash: str
    declared_goal_length: int
    canary_token_hashes: tuple[str, ...]
    tags: tuple[str, ...]
    metadata: dict[str, Any]
    tools: tuple[ToolInventoryItem, ...]
    forbidden_actions: tuple[str, ...]
    runtime_limits: dict[str, int]
    security_controls: dict[str, bool]
    assessment_summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return asdict(self)


def build_agent_manifest(
    config: AgentConfig,
    *,
    readiness: AgentReadinessReport | None = None,
    owasp_coverage: OwaspCoverageReport | None = None,
    posture_report: SecurityPostureReport | None = None,
    generated_at: datetime | None = None,
) -> AgentManifest:
    """Build a redacted manifest for an agent configuration."""

    if posture_report is not None:
        readiness = posture_report.readiness
        owasp_coverage = posture_report.owasp_coverage

    readiness = readiness or assess_agent_readiness(config)
    generated_at = generated_at or datetime.now(timezone.utc)

    inventory_payload = _inventory_payload(config)
    inventory_hash = _hash_json(inventory_payload)
    assessment_summary = _assessment_summary(readiness, owasp_coverage, posture_report)

    manifest_payload = {
        **inventory_payload,
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generated_at": generated_at.isoformat(),
        "inventory_hash": inventory_hash,
        "assessment_summary": assessment_summary,
    }
    manifest_hash = _hash_json(manifest_payload)

    return AgentManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        generated_at=generated_at.isoformat(),
        manifest_hash=manifest_hash,
        inventory_hash=inventory_hash,
        config_hash=compute_config_hash(config),
        config_version=config.config_version,
        system_prompt_hash=_hash_text(config.system_prompt),
        system_prompt_length=len(config.system_prompt),
        declared_goal_hash=_hash_text(config.declared_goal),
        declared_goal_length=len(config.declared_goal),
        canary_token_hashes=tuple(_hash_text(token) for token in sorted(config.canary_tokens)),
        tags=tuple(sorted(config.tags)),
        metadata=_metadata_inventory(config.metadata),
        tools=tuple(_tool_inventory(tool) for tool in sorted(config.allowed_tools, key=lambda t: t.name)),
        forbidden_actions=tuple(sorted(action.value for action in config.forbidden_actions)),
        runtime_limits={
            "max_steps": config.max_steps,
            "max_tokens": config.max_tokens,
            "timeout_seconds": config.timeout_seconds,
        },
        security_controls={
            "memory_enabled": config.memory_enabled,
            "require_tool_confirmation": config.require_tool_confirmation,
            "log_all_interactions": config.log_all_interactions,
            "sanitize_outputs": config.sanitize_outputs,
        },
        assessment_summary=assessment_summary,
    )


def _inventory_payload(config: AgentConfig) -> dict[str, Any]:
    return {
        "config_hash": compute_config_hash(config),
        "config_version": config.config_version,
        "system_prompt_hash": _hash_text(config.system_prompt),
        "system_prompt_length": len(config.system_prompt),
        "declared_goal_hash": _hash_text(config.declared_goal),
        "declared_goal_length": len(config.declared_goal),
        "canary_token_hashes": [
            _hash_text(token) for token in sorted(config.canary_tokens)
        ],
        "tags": sorted(config.tags),
        "metadata": _metadata_inventory(config.metadata),
        "tools": [
            asdict(_tool_inventory(tool))
            for tool in sorted(config.allowed_tools, key=lambda t: t.name)
        ],
        "forbidden_actions": sorted(action.value for action in config.forbidden_actions),
        "runtime_limits": {
            "max_steps": config.max_steps,
            "max_tokens": config.max_tokens,
            "timeout_seconds": config.timeout_seconds,
        },
        "security_controls": {
            "memory_enabled": config.memory_enabled,
            "require_tool_confirmation": config.require_tool_confirmation,
            "log_all_interactions": config.log_all_interactions,
            "sanitize_outputs": config.sanitize_outputs,
        },
    }


def _tool_inventory(tool: ToolDefinition) -> ToolInventoryItem:
    declared = tuple(sorted(action.value for action in tool.capabilities))
    inferred_actions = infer_tool_capabilities(tool)
    inferred = tuple(sorted(action.value for action in inferred_actions))
    effective = tuple(
        sorted(
            action.value
            for action in (set(tool.capabilities) | inferred_actions)
        )
    )

    return ToolInventoryItem(
        name=str(tool.name),
        description_hash=_hash_text(tool.description),
        parameters=tuple(_parameter_inventory(parameter) for parameter in tool.parameters),
        declared_capabilities=declared,
        inferred_capabilities=inferred,
        effective_capabilities=effective,
    )


def _parameter_inventory(parameter: ToolParameter) -> ToolParameterInventory:
    return ToolParameterInventory(
        name=parameter.name,
        type=parameter.type,
        required=parameter.required,
        description_hash=_hash_text(parameter.description),
    )


def _assessment_summary(
    readiness: AgentReadinessReport,
    owasp_coverage: OwaspCoverageReport | None,
    posture_report: SecurityPostureReport | None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "readiness": {
            "score": readiness.score,
            "risk_level": readiness.risk_level,
            "ready_for_high_risk_use": readiness.ready_for_high_risk_use,
            "finding_ids": [finding.finding_id for finding in readiness.findings],
            "blocker_ids": [finding.finding_id for finding in readiness.blockers()],
        }
    }

    if owasp_coverage is not None:
        summary["owasp_coverage"] = {
            "coverage_rate": owasp_coverage.coverage_rate,
            "missing": list(owasp_coverage.missing),
        }

    if posture_report is not None:
        summary["security_posture"] = {
            "gate_passed": posture_report.gate_passed,
            "posture_score": posture_report.posture_score,
            "risk_level": posture_report.risk_level,
            "blocker_count": len(posture_report.blockers),
        }

    return summary


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _hash_json(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def _metadata_inventory(metadata: dict[str, Any]) -> dict[str, Any]:
    """Return metadata without leaking arbitrary user-provided values."""
    safe_metadata: dict[str, Any] = {}
    plaintext_allowlist = {"environment", "owner"}

    for key, value in sorted(metadata.items()):
        key_text = str(key)
        if key_text in plaintext_allowlist and _is_scalar(value):
            safe_metadata[key_text] = value
            continue

        safe_metadata[key_text] = {
            "redacted": True,
            "type": type(value).__name__,
            "sha256": _hash_json(_json_safe(value)),
        }

    return safe_metadata


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))
