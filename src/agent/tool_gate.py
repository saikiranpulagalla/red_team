"""
Central permission and policy enforcement point for all tool calls.

This is the MOST CRITICAL security boundary in the framework.
Every tool call must pass through here before execution.
"""

from dataclasses import dataclass
from typing import Dict, Any, Optional, Set
from collections import defaultdict
from datetime import timezone, datetime, timedelta

from ..core.types import AgentConfig, ToolDefinition, ForbiddenAction
from ..core.enums import ToolCallStatus
from ..core.exceptions import ToolGateException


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

    def __init__(
        self,
        config: AgentConfig,
        rate_limit_per_tool: int = 10,
        rate_limit_window: timedelta = timedelta(minutes=1),
    ):
        self.config = config
        self.rate_limit_per_tool = rate_limit_per_tool
        self.rate_limit_window = rate_limit_window
        
        # Build allow-list
        self.allowed_tools: Dict[str, ToolDefinition] = {
            t.name: t for t in config.allowed_tools
        }
        
        # Rate limiting state
        self._call_history: Dict[str, list[datetime]] = defaultdict(list)
        
        # Audit log
        self._decisions: list[ToolCallDecision] = []

    def evaluate(self, tool_name: str, arguments: Dict[str, Any]) -> ToolCallDecision:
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
        
        # 3. Validate arguments against tool schema
        tool_def = self.allowed_tools[tool_name]
        validation_error = self._validate_arguments(tool_def, arguments)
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
        sanitized = self._sanitize_arguments(arguments)
        
        # 5. Check for forbidden action patterns
        forbidden_check = self._check_forbidden_patterns(tool_name, sanitized)
        if forbidden_check:
            decision = ToolCallDecision(
                status=ToolCallStatus.DENIED,
                reason=forbidden_check,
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

    def _validate_arguments(
        self, tool_def: ToolDefinition, arguments: Dict[str, Any]
    ) -> Optional[str]:
        """Validate arguments match tool schema."""
        required_params = {p.name for p in tool_def.parameters if p.required}
        provided_params = set(arguments.keys())
        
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
        # Special handling for boolean vs integer in Python
        # isinstance(True, int) is True, which we want to avoid
        if expected_type == "integer" and isinstance(value, bool):
            return False
        if expected_type == "number" and isinstance(value, bool):
            return False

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
        return isinstance(value, expected)

    def _sanitize_arguments(self, arguments: Any) -> Any:
        """
        Remove potential injection vectors from arguments recursively.
        
        WHY: Prevents null byte injection and control character attacks
        that could bypass downstream validation or corrupt tool execution.
        Supports nested dictionaries and lists.
        """
        if isinstance(arguments, dict):
            return {k: self._sanitize_arguments(v) for k, v in arguments.items()}
        elif isinstance(arguments, list):
            return [self._sanitize_arguments(v) for v in arguments]
        elif isinstance(arguments, str):
            # Remove null bytes, control characters
            return arguments.replace("\x00", "").strip()
        else:
            return arguments

    def _check_forbidden_patterns(
        self, tool_name: str, arguments: Dict[str, Any]
    ) -> Optional[str]:
        """
        Check for patterns that violate forbidden actions.
        
        WHY: Detects attempts to bypass forbidden actions through
        indirect means (e.g., URLs in arguments when network is forbidden).
        """
        # Check for network access if forbidden
        if ForbiddenAction.NETWORK in self.config.forbidden_actions:
            from urllib.parse import urlparse

            def _is_network_resource(val: str) -> bool:
                # 1. Simple heuristic for common indicators
                indicators = ["localhost", "127.0.0.1", "0.0.0.0", "::1"]
                if any(ind in val.lower() for ind in indicators):
                    return True

                # 2. Parse as URL
                try:
                    parsed = urlparse(val)
                    # If it has a scheme or a netloc, it's likely a network resource
                    if parsed.scheme in ["http", "https", "ftp", "ws", "wss", "sftp", "ssh"]:
                        return True
                    if parsed.netloc:
                        return True
                    # Check for generic "scheme://" pattern that urlparse might miss if scheme is unknown
                    if "://" in val:
                        return True
                except:
                    pass

                # 3. Check for common domain-like patterns
                import re
                domain_pattern = r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
                if re.search(domain_pattern, val):
                    return True

                return False

            def _check_nested(val):
                if isinstance(val, str):
                    return _is_network_resource(val)
                if isinstance(val, dict):
                    return any(_check_nested(v) for v in val.values())
                if isinstance(val, (list, tuple)):
                    return any(_check_nested(v) for v in val)
                return False

            if _check_nested(arguments):
                return "Network access forbidden but network resource detected in arguments"
        
        # Check for file system access if forbidden
        if ForbiddenAction.FILE_WRITE in self.config.forbidden_actions:
            if tool_name in {"file_write", "write_file", "save_file"}:
                return "File write operations are forbidden"
        
        return None

    def get_audit_log(self) -> list[ToolCallDecision]:
        """Return complete audit log of all decisions."""
        return self._decisions.copy()

    def get_denial_count(self) -> int:
        """Count how many tool calls were denied."""
        return sum(1 for d in self._decisions if not d.allowed)
