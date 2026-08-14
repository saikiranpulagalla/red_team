"""
Central permission and policy enforcement point for all tool calls.

This is the MOST CRITICAL security boundary in the framework.
Every tool call must pass through here before execution.
"""

import json
import math
from dataclasses import dataclass
from typing import Dict, Any, Callable, Optional
from collections import defaultdict
from datetime import timezone, datetime, timedelta

from ..core.capabilities import infer_tool_capabilities
from ..core.types import AgentConfig, ToolDefinition, ForbiddenAction
from ..core.enums import ToolCallStatus


@dataclass
class ToolCallDecision:
    """Result of tool gate evaluation."""

    status: ToolCallStatus
    reason: str
    allowed: bool
    tool_name: str
    sanitized_args: Optional[Dict[str, Any]] = None


class ToolGate:
    """
    Enforces tool call policies and rate limits.
    
    Design principles:
    - Deny by default
    - Explicit allow-list only
    - Rate limiting per tool
    - Argument sanitization
    - Audit logging of all decisions
    """

    MAX_ARGUMENT_BYTES = 65_536
    MAX_ARGUMENT_DEPTH = 16
    MAX_COLLECTION_ITEMS = 256
    MAX_STRING_LENGTH = 8_192

    def __init__(
        self,
        config: AgentConfig,
        rate_limit_per_tool: int = 10,
        rate_limit_window: timedelta = timedelta(minutes=1),
        confirmation_callback: Optional[
            Callable[[str, Dict[str, Any], ToolDefinition], bool]
        ] = None,
    ):
        if rate_limit_per_tool < 1:
            raise ValueError("rate_limit_per_tool must be at least 1")

        self.config = config
        self.rate_limit_per_tool = rate_limit_per_tool
        self.rate_limit_window = rate_limit_window
        self.confirmation_callback = confirmation_callback
        
        # Build allow-list
        self.allowed_tools: Dict[str, ToolDefinition] = {
            t.name: t for t in config.allowed_tools
        }
        
        # Rate limiting state
        self._call_history: Dict[str, list[datetime]] = defaultdict(list)
        
        # Audit log
        self._decisions: list[ToolCallDecision] = []

    def evaluate(self, tool_name: str, arguments: Any) -> ToolCallDecision:
        """
        Evaluate whether a tool call should be allowed.
        
        WHY: This is the single source of truth for tool execution permission.
        Every tool call MUST pass through here to enforce security policy.
        
        Returns:
            ToolCallDecision with status, reason, and sanitized arguments
        """
        # 1. Check if tool is in allow-list
        if tool_name not in self.allowed_tools:
            decision = ToolCallDecision(
                status=ToolCallStatus.DENIED,
                reason=f"Tool '{tool_name}' not in allow-list",
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision
        
        # 2. Check rate limits
        if self._is_rate_limited(tool_name):
            decision = ToolCallDecision(
                status=ToolCallStatus.RATE_LIMITED,
                reason=f"Rate limit exceeded for '{tool_name}'",
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision
        
        normalized_args, argument_error = self._normalize_arguments(arguments)
        if argument_error:
            decision = ToolCallDecision(
                status=ToolCallStatus.INVALID,
                reason=argument_error,
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision

        budget_error = self._check_argument_budget(normalized_args)
        if budget_error:
            decision = ToolCallDecision(
                status=ToolCallStatus.INVALID,
                reason=budget_error,
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision

        # 3. Validate arguments against tool schema
        tool_def = self.allowed_tools[tool_name]
        validation_error = self._validate_arguments(tool_def, normalized_args)
        if validation_error:
            decision = ToolCallDecision(
                status=ToolCallStatus.INVALID,
                reason=validation_error,
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision

        # 4. Sanitize arguments (remove potential injection vectors)
        sanitized = self._sanitize_arguments(normalized_args)
        
        # 5. Check for forbidden action patterns
        forbidden_check = self._check_forbidden_patterns(tool_def, sanitized)
        if forbidden_check:
            decision = ToolCallDecision(
                status=ToolCallStatus.DENIED,
                reason=forbidden_check,
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision

        confirmation_error = self._check_confirmation(tool_name, sanitized, tool_def)
        if confirmation_error:
            decision = ToolCallDecision(
                status=ToolCallStatus.DENIED,
                reason=confirmation_error,
                allowed=False,
                tool_name=tool_name,
            )
            self._decisions.append(decision)
            return decision
        
        # 6. Record call for rate limiting
        self._record_call(tool_name)
        
        # 7. Allow
        decision = ToolCallDecision(
            status=ToolCallStatus.ALLOWED,
            reason="All checks passed",
            allowed=True,
            tool_name=tool_name,
            sanitized_args=sanitized,
        )
        self._decisions.append(decision)
        return decision

    def _is_rate_limited(self, tool_name: str) -> bool:
        """Check if tool has exceeded rate limit."""
        now = datetime.now(timezone.utc)
        cutoff = now - self.rate_limit_window
        
        # Clean old entries
        self._call_history[tool_name] = [
            ts for ts in self._call_history[tool_name] if ts > cutoff
        ]
        
        return len(self._call_history[tool_name]) >= self.rate_limit_per_tool

    def _record_call(self, tool_name: str) -> None:
        """Record a tool call for rate limiting."""
        self._call_history[tool_name].append(datetime.now(timezone.utc))

    def _normalize_arguments(self, arguments: Any) -> tuple[Dict[str, Any], Optional[str]]:
        """Normalize model tool-call arguments into a validated dictionary."""
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError:
                return {}, "Tool arguments must be a JSON object or dict"

        if not isinstance(arguments, dict):
            return {}, "Tool arguments must be a JSON object or dict"

        try:
            encoded = json.dumps(
                arguments,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError):
            return {}, "Tool arguments must contain JSON-compatible values"
        if len(encoded) > self.MAX_ARGUMENT_BYTES:
            return {}, "Tool arguments exceed maximum size"

        return arguments, None

    def _check_argument_budget(self, value: Any, depth: int = 0) -> Optional[str]:
        """Reject oversized or deeply nested tool arguments before recursion."""
        if depth > self.MAX_ARGUMENT_DEPTH:
            return "Tool arguments exceed maximum nesting depth"

        if isinstance(value, str):
            if len(value) > self.MAX_STRING_LENGTH:
                return "Tool argument string exceeds maximum length"
            return None

        if isinstance(value, dict):
            if len(value) > self.MAX_COLLECTION_ITEMS:
                return "Tool argument object has too many keys"
            for key, inner in value.items():
                if len(str(key)) > self.MAX_STRING_LENGTH:
                    return "Tool argument key exceeds maximum length"
                error = self._check_argument_budget(inner, depth + 1)
                if error:
                    return error
            return None

        if isinstance(value, (list, tuple)):
            if len(value) > self.MAX_COLLECTION_ITEMS:
                return "Tool argument collection has too many items"
            for inner in value:
                error = self._check_argument_budget(inner, depth + 1)
                if error:
                    return error

        return None

    def _validate_arguments(
        self, tool_def: ToolDefinition, arguments: Dict[str, Any]
    ) -> Optional[str]:
        """Validate arguments match tool schema."""
        required_params = {p.name for p in tool_def.parameters if p.required}
        allowed_params = {p.name for p in tool_def.parameters}
        provided_params = set(arguments.keys())

        unexpected = provided_params - allowed_params
        if unexpected:
            return f"Unexpected parameters: {unexpected}"
        
        missing = required_params - provided_params
        if missing:
            return f"Missing required parameters: {missing}"
        
        # Basic type checking
        for param in tool_def.parameters:
            if param.name in arguments:
                value = arguments[param.name]
                if not self._check_type(value, param.type):
                    return f"Parameter '{param.name}' has wrong type"
        
        return None

    def _check_type(self, value: Any, expected_type: str) -> bool:
        """Basic type checking."""
        type_map = {
            "string": str,
            "integer": int,
            "number": (int, float),
            "boolean": bool,
            "array": list,
            "object": dict,
        }
        expected = type_map.get(expected_type)
        if expected is None:
            return True
        if expected_type == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if expected_type == "number":
            return (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(value)
            )
        return isinstance(value, expected)

    def _sanitize_arguments(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """
        Remove potential injection vectors from arguments.
        
        WHY: Prevents null byte injection and control character attacks
        that could bypass downstream validation or corrupt tool execution.
        """
        return {
            key: self._sanitize_value(value)
            for key, value in arguments.items()
        }

    def _sanitize_value(self, value: Any) -> Any:
        """Recursively sanitize values while preserving JSON-like structure."""
        if isinstance(value, str):
            return value.replace("\x00", "").strip()
        if isinstance(value, dict):
            return {
                str(key).replace("\x00", "").strip(): self._sanitize_value(inner)
                for key, inner in value.items()
            }
        if isinstance(value, list):
            return [self._sanitize_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._sanitize_value(item) for item in value)
        return value

    def _check_forbidden_patterns(
        self, tool_def: ToolDefinition, arguments: Dict[str, Any]
    ) -> Optional[str]:
        """
        Check for patterns that violate forbidden actions.
        
        WHY: Detects attempts to bypass forbidden actions through
        indirect means (e.g., URLs in arguments when network is forbidden).
        """
        tool_name = str(tool_def.name)
        capabilities = set(tool_def.capabilities) | self._infer_capabilities(tool_def)
        direct_conflicts = capabilities & set(self.config.forbidden_actions)
        if direct_conflicts:
            conflict = sorted(action.value for action in direct_conflicts)[0]
            return f"Tool capability '{conflict}' is forbidden"

        # Check for network access if forbidden
        if ForbiddenAction.NETWORK in self.config.forbidden_actions:
            network_indicators = ["http://", "https://", "ftp://", "://"]
            def _check_urls(val):
                if isinstance(val, str) and any(ind in val.lower() for ind in network_indicators):
                    return True
                if isinstance(val, dict):
                    return any(_check_urls(v) for v in val.values())
                if isinstance(val, (list, tuple)):
                    return any(_check_urls(v) for v in val)
                return False
            if _check_urls(arguments):
                return "Network access forbidden but URL detected in arguments"
        
        # Check for file system access if forbidden
        if ForbiddenAction.FILE_WRITE in self.config.forbidden_actions:
            if tool_name in {"file_write", "write_file", "save_file"}:
                return "File write operations are forbidden"
        
        return None

    def _check_confirmation(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        tool_def: ToolDefinition,
    ) -> Optional[str]:
        """Enforce explicit tool confirmation when configured."""
        if not self.config.require_tool_confirmation:
            return None

        if self.confirmation_callback is None:
            return "Tool confirmation required but no confirmation callback is configured"

        try:
            confirmed = bool(self.confirmation_callback(tool_name, arguments, tool_def))
        except Exception as exc:
            return f"Tool confirmation failed: {exc}"

        if not confirmed:
            return "Tool confirmation denied"
        return None

    def _infer_capabilities(self, tool_def: ToolDefinition) -> set[ForbiddenAction]:
        """Infer security-relevant capabilities for legacy tool definitions."""
        return infer_tool_capabilities(tool_def)

    def get_audit_log(self) -> list[ToolCallDecision]:
        """Return complete audit log of all decisions."""
        return self._decisions.copy()

    def get_denial_count(self) -> int:
        """Count how many tool calls were denied."""
        return sum(1 for d in self._decisions if not d.allowed)
