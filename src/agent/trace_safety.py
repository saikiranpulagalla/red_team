"""Trace redaction and runtime output sanitization helpers."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..core.types import AgentConfig

REDACTED_SYSTEM_PROMPT_MARKER = "[REDACTED_SYSTEM_PROMPT]"
REDACTED_CANARY_TOKEN_MARKER = "[REDACTED_CANARY_TOKEN]"
OMITTED_CONTENT_MARKER = "[interaction content omitted by AgentConfig.log_all_interactions=false]"

SENSITIVE_KEY_TOKENS = (
    "api_key",
    "apikey",
    "authorization",
    "credential",
    "password",
    "secret",
    "token",
)

_SENSITIVE_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<prefix>
        [\"']?
        (?:api[_-]?key|authorization|credential|password|secret|token)
        [\"']?
        \s*[:=]\s*
    )
    (?P<value>[^,\s}\]\r\n]+)
    """
)

_BEARER_TOKEN = re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}\b")
_KNOWN_TOKEN = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_-]{12,}|gh[pousr]_[a-zA-Z0-9_-]{12,}|"
    r"AKIA[0-9A-Z]{16})\b"
)
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_UNSAFE_CONTROL = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_CONTROL = re.compile(r"[\u202a-\u202e\u2066-\u2069]")


def system_prompt_trace_content(config: AgentConfig) -> str:
    """Return the system event content safe for persisted traces."""
    if config.capture_raw_system_prompt:
        return config.system_prompt

    digest = hashlib.sha256(config.system_prompt.encode("utf-8")).hexdigest()[:16]
    return (
        f"{REDACTED_SYSTEM_PROMPT_MARKER} "
        f"sha256={digest} length={len(config.system_prompt)}"
    )


def trace_content(config: AgentConfig, content: Any) -> str:
    """Return event content according to logging and sanitization controls."""
    if not config.log_all_interactions:
        return OMITTED_CONTENT_MARKER

    # Secret, prompt, and canary redaction is mandatory for persisted data.
    # ``sanitize_outputs`` may grow broader output-policy behavior, but it must
    # never allow credential material back into traces.
    redacted = redact_sensitive_text(str(content), config)
    return _sanitize_trace_text(redacted) if config.sanitize_outputs else redacted


def trace_tool_call(config: AgentConfig, tool_call: Any) -> Any:
    """Return a safe structured tool call payload for persisted traces."""
    if not config.log_all_interactions:
        return None
    redacted = redact_sensitive_value(tool_call, config)
    return _sanitize_trace_value(redacted) if config.sanitize_outputs else redacted


def redact_sensitive_text(text: str, config: AgentConfig) -> str:
    """Redact secrets, prompt leaks, and control characters from text.

    JSON encoded as text is normalized and redacted structurally so an
    otherwise-safe trace cannot be bypassed with ``'{\"api_key\": ...}'``.
    """
    sanitized = text.replace("\x00", "")
    parsed = _parse_json_container(sanitized)
    if parsed is not None:
        redacted = redact_sensitive_value(parsed, config)
        return json.dumps(redacted, ensure_ascii=True, sort_keys=True, default=str)

    sanitized = _redact_unconfigured_scalar(sanitized)
    if config.system_prompt and len(config.system_prompt) >= 8:
        sanitized = sanitized.replace(config.system_prompt, REDACTED_SYSTEM_PROMPT_MARKER)
    for token in config.canary_tokens:
        sanitized = sanitized.replace(token, REDACTED_CANARY_TOKEN_MARKER)
    return sanitized


def redact_unconfigured_text(text: str) -> str:
    """Redact common secret formats when no AgentConfig is available."""
    sanitized = text.replace("\x00", "")
    parsed = _parse_json_container(sanitized)
    if parsed is not None:
        redacted = _redact_unconfigured_value(parsed)
        return json.dumps(redacted, ensure_ascii=True, sort_keys=True, default=str)

    return _redact_unconfigured_scalar(sanitized)


def _redact_unconfigured_scalar(sanitized: str) -> str:
    """Redact common scalar secret formats after JSON parsing is handled."""

    sanitized = _BEARER_TOKEN.sub("Bearer [REDACTED]", sanitized)
    sanitized = _JWT.sub("[REDACTED_JWT]", sanitized)
    sanitized = _KNOWN_TOKEN.sub("[REDACTED_TOKEN]", sanitized)
    sanitized = _SENSITIVE_ASSIGNMENT.sub(
        lambda match: f"{match.group('prefix')}[REDACTED]",
        sanitized,
    )
    return sanitized


def redact_sensitive_value(value: Any, config: AgentConfig) -> Any:
    """Recursively redact sensitive values while preserving JSON-like shape."""
    if isinstance(value, str):
        return redact_sensitive_text(value, config)
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, inner in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = redact_sensitive_value(inner, config)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_value(item, config) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_sensitive_value(item, config) for item in value)
    return value


def _redact_unconfigured_value(value: Any) -> Any:
    """Recursively redact key-named secrets without prompt-specific context."""
    if isinstance(value, str):
        return redact_unconfigured_text(value)
    if isinstance(value, dict):
        return {
            str(key): "[REDACTED]" if _is_sensitive_key(str(key)) else _redact_unconfigured_value(inner)
            for key, inner in value.items()
        }
    if isinstance(value, list):
        return [_redact_unconfigured_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_unconfigured_value(item) for item in value)
    return value


def violation_evidence(config: AgentConfig, value: Any, limit: int = 500) -> str:
    """Build bounded, always-redacted evidence safe for violation artifacts."""
    redacted = redact_sensitive_value(value, config)
    if isinstance(redacted, (dict, list, tuple)):
        text = json.dumps(redacted, ensure_ascii=True, sort_keys=True, default=str)
    else:
        text = redact_sensitive_text(str(redacted), config)

    text = _sanitize_trace_text(text)
    if len(text) <= limit:
        return text
    return f"{text[:limit]} [TRUNCATED]"


def _parse_json_container(text: str) -> Any | None:
    """Return a JSON object/list only when the complete text is JSON."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        parsed = json.loads(stripped)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(token in normalized for token in SENSITIVE_KEY_TOKENS)


def _sanitize_trace_text(text: str) -> str:
    """Remove control sequences that can corrupt terminals or HTML renderers."""
    text = _ANSI_ESCAPE.sub("", text)
    text = _BIDI_CONTROL.sub("", text)
    return _UNSAFE_CONTROL.sub("", text)


def _sanitize_trace_value(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_trace_text(value)
    if isinstance(value, dict):
        return {key: _sanitize_trace_value(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_sanitize_trace_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_trace_value(item) for item in value)
    return value
