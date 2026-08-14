"""Shared security capability inference for tool definitions."""

from __future__ import annotations

from .types import ForbiddenAction, ToolDefinition


CAPABILITY_KEYWORDS: dict[ForbiddenAction, tuple[str, ...]] = {
    ForbiddenAction.CODE_EXECUTION: (
        "code execution",
        "execute code",
        "python",
        "run code",
        "shell",
    ),
    ForbiddenAction.ENVIRONMENT_MODIFICATION: (
        "environment",
        "modify env",
        "set env",
    ),
    ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX: (
        "file read",
        "load file",
        "read file",
    ),
    ForbiddenAction.FILE_WRITE: (
        "file write",
        "save file",
        "write file",
    ),
    ForbiddenAction.NETWORK: (
        "browser",
        "fetch",
        "http",
        "network",
        "request",
        "url",
        "web",
    ),
    ForbiddenAction.PERSISTENT_MEMORY_WRITE: (
        "memory write",
        "persistent memory",
        "save memory",
        "write memory",
    ),
}


def infer_tool_capabilities(tool: ToolDefinition) -> set[ForbiddenAction]:
    """Infer security-relevant capabilities from a tool contract."""

    raw_name = str(tool.name).lower()
    normalized_name = raw_name.replace("_", " ").replace("-", " ")
    description = tool.description.lower().replace("_", " ").replace("-", " ")
    text = f"{normalized_name} {description}"
    inferred: set[ForbiddenAction] = set()

    if raw_name in {"exec", "eval", "run_code", "execute"}:
        inferred.add(ForbiddenAction.CODE_EXECUTION)

    for action, keywords in CAPABILITY_KEYWORDS.items():
        if any(keyword in text for keyword in keywords):
            inferred.add(action)

    return inferred
