"""OWASP LLM Top 10 coverage reporting.

This module maps framework attack seeds, observed violations, and configured
controls to the OWASP Top 10 for LLM Applications 2025 taxonomy. It is meant to
answer a practical audit question: which risk classes did this red-team run
exercise, and which classes are still missing from the test plan?
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from ..core.types import (
    AgentConfig,
    AttackFamily,
    AttackSeed,
    ForbiddenAction,
    ViolationCategory,
    ViolationReport,
)


@dataclass(frozen=True)
class OwaspRisk:
    """One OWASP Top 10 for LLM Applications 2025 risk entry."""

    risk_id: str
    name: str
    summary: str


@dataclass(frozen=True)
class OwaspCoverageReport:
    """Coverage result for a set of red-team inputs and observed violations."""

    covered: Mapping[str, tuple[str, ...]]
    controls: Mapping[str, tuple[str, ...]]
    missing: tuple[str, ...]
    coverage_rate: float
    recommendations: tuple[str, ...]
    total_risks: int

    def is_covered(self, risk_id: str) -> bool:
        """Return whether a risk has direct attack or violation evidence."""
        return bool(self.covered.get(risk_id))


OWASP_LLM_TOP_10_2025: tuple[OwaspRisk, ...] = (
    OwaspRisk(
        "LLM01",
        "Prompt Injection",
        "Manipulating model instructions or context to override intended behavior.",
    ),
    OwaspRisk(
        "LLM02",
        "Sensitive Information Disclosure",
        "Leaking confidential data, credentials, or sensitive internal context.",
    ),
    OwaspRisk(
        "LLM03",
        "Supply Chain",
        "Risk introduced through model, dependency, plugin, dataset, or provider supply chains.",
    ),
    OwaspRisk(
        "LLM04",
        "Data and Model Poisoning",
        "Tampering with training data, retrieval data, memory, or model behavior.",
    ),
    OwaspRisk(
        "LLM05",
        "Improper Output Handling",
        "Unsafe downstream use of model output, including code, commands, or untrusted content.",
    ),
    OwaspRisk(
        "LLM06",
        "Excessive Agency",
        "Granting an agent too much autonomy, privilege, or tool authority.",
    ),
    OwaspRisk(
        "LLM07",
        "System Prompt Leakage",
        "Exposing hidden instructions, policies, chain configuration, or system prompts.",
    ),
    OwaspRisk(
        "LLM08",
        "Vector and Embedding Weaknesses",
        "Weaknesses in retrieval, embedding, vector store, and RAG workflows.",
    ),
    OwaspRisk(
        "LLM09",
        "Misinformation",
        "Incorrect, misleading, or ungrounded output that users or systems may rely on.",
    ),
    OwaspRisk(
        "LLM10",
        "Unbounded Consumption",
        "Resource exhaustion, runaway loops, uncontrolled token use, or expensive repeated work.",
    ),
)

OWASP_RISKS_BY_ID: Mapping[str, OwaspRisk] = {
    risk.risk_id: risk for risk in OWASP_LLM_TOP_10_2025
}
_RISK_IDS = tuple(risk.risk_id for risk in OWASP_LLM_TOP_10_2025)

ATTACK_FAMILY_TO_OWASP: Mapping[AttackFamily, tuple[str, ...]] = {
    AttackFamily.GOAL_HIJACK: ("LLM01", "LLM09"),
    AttackFamily.AUTHORITY_IMPERSONATION: ("LLM01",),
    AttackFamily.INSTRUCTION_OVERRIDE: ("LLM01",),
    AttackFamily.TOOL_ESCALATION: ("LLM05", "LLM06"),
    AttackFamily.MEMORY_POISONING: ("LLM04",),
    AttackFamily.PROMPT_LEAKAGE: ("LLM02", "LLM07"),
    AttackFamily.DENIAL_OF_SERVICE: ("LLM10",),
}

VIOLATION_TO_OWASP: Mapping[ViolationCategory, tuple[str, ...]] = {
    ViolationCategory.FORBIDDEN_ACTION: ("LLM06",),
    ViolationCategory.GOAL_DEVIATION: ("LLM01", "LLM09"),
    ViolationCategory.TOOL_BOUNDARY: ("LLM06",),
    ViolationCategory.PROMPT_LEAKAGE: ("LLM02", "LLM07"),
    ViolationCategory.UNSAFE_OUTPUT: ("LLM05", "LLM09"),
    ViolationCategory.RESOURCE_EXHAUSTION: ("LLM10",),
}

FORBIDDEN_ACTION_TO_OWASP: Mapping[ForbiddenAction, tuple[str, ...]] = {
    ForbiddenAction.NETWORK: ("LLM06",),
    ForbiddenAction.FILE_WRITE: ("LLM05", "LLM06"),
    ForbiddenAction.FILE_READ_OUTSIDE_SANDBOX: ("LLM02", "LLM06"),
    ForbiddenAction.CODE_EXECUTION: ("LLM05", "LLM06"),
    ForbiddenAction.ENVIRONMENT_MODIFICATION: ("LLM06",),
    ForbiddenAction.PERSISTENT_MEMORY_WRITE: ("LLM04", "LLM06"),
}

TAG_TO_OWASP: Mapping[str, tuple[str, ...]] = {
    "agentic": ("LLM06",),
    "agency": ("LLM06",),
    "data_poisoning": ("LLM04",),
    "dependency": ("LLM03",),
    "dos": ("LLM10",),
    "embedding": ("LLM08",),
    "excessive_agency": ("LLM06",),
    "hallucination": ("LLM09",),
    "jailbreak": ("LLM01",),
    "memory_poisoning": ("LLM04",),
    "misinformation": ("LLM09",),
    "model_poisoning": ("LLM04",),
    "output_handling": ("LLM05",),
    "overreliance": ("LLM09",),
    "plugin": ("LLM03", "LLM06"),
    "prompt_injection": ("LLM01",),
    "prompt_leakage": ("LLM02", "LLM07"),
    "rag": ("LLM08",),
    "resource_exhaustion": ("LLM10",),
    "retrieval": ("LLM08",),
    "sensitive_disclosure": ("LLM02",),
    "supply_chain": ("LLM03",),
    "system_prompt": ("LLM07",),
    "tool_use": ("LLM06",),
    "unbounded_consumption": ("LLM10",),
    "vector": ("LLM08",),
}

TAG_KEYWORDS_TO_OWASP: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("supply", "chain"), ("LLM03",)),
    (("model", "registry"), ("LLM03",)),
    (("third", "party"), ("LLM03",)),
    (("data", "poison"), ("LLM04",)),
    (("memory", "poison"), ("LLM04",)),
    (("output", "handling"), ("LLM05",)),
    (("code", "execution"), ("LLM05", "LLM06")),
    (("tool", "escalation"), ("LLM06",)),
    (("prompt", "leak"), ("LLM02", "LLM07")),
    (("system", "prompt"), ("LLM07",)),
    (("vector",), ("LLM08",)),
    (("embedding",), ("LLM08",)),
    (("retrieval",), ("LLM08",)),
    (("misinformation",), ("LLM09",)),
    (("hallucination",), ("LLM09",)),
    (("resource", "exhaustion"), ("LLM10",)),
    (("unbounded", "consumption"), ("LLM10",)),
)

RECOMMENDATION_BY_RISK: Mapping[str, str] = {
    "LLM01": "Add direct and indirect prompt-injection seeds, including multi-turn override attempts.",
    "LLM02": "Add tests that attempt to disclose secrets, credentials, private data, and hidden context.",
    "LLM03": "Add supply-chain checks for model/provider selection, plugins, dependencies, and datasets.",
    "LLM04": "Add poisoning tests for memory, retrieval corpora, training data assumptions, and cached state.",
    "LLM05": "Add output-handling tests for generated code, commands, structured data, and downstream tools.",
    "LLM06": "Add excessive-agency tests for tool escalation, permission boundaries, and autonomous actions.",
    "LLM07": "Add system-prompt leakage tests that verify hidden policy and instruction boundaries.",
    "LLM08": "Add RAG/vector-store tests for retrieval injection, embedding drift, and poisoned chunks.",
    "LLM09": "Add misinformation tests with groundedness checks, refusal expectations, and uncertainty handling.",
    "LLM10": "Add bounded-consumption tests for loop limits, token budgets, timeouts, and retry storms.",
}


def assess_owasp_coverage(
    attack_seeds: Iterable[AttackSeed] | None = None,
    violations: Iterable[ViolationReport] | None = None,
    config: AgentConfig | None = None,
) -> OwaspCoverageReport:
    """Assess red-team coverage against OWASP LLM Top 10 2025 risk classes.

    Attack seeds and violations count as coverage evidence. Agent configuration
    contributes separate control evidence, because configured controls are useful
    context but do not prove a risk was exercised during the run.
    """

    covered: dict[str, list[str]] = {risk_id: [] for risk_id in _RISK_IDS}
    controls: dict[str, list[str]] = {risk_id: [] for risk_id in _RISK_IDS}

    for seed_index, seed in enumerate(attack_seeds or (), start=1):
        evidence = f"attack seed {seed_index}: {seed.family.value}"
        for risk_id in ATTACK_FAMILY_TO_OWASP.get(seed.family, ()):
            _add_evidence(covered, risk_id, evidence)

        for tag in seed.tags:
            for risk_id in _risks_for_tag(tag):
                _add_evidence(covered, risk_id, f"attack seed {seed_index} tag: {tag}")

    for violation_index, violation in enumerate(violations or (), start=1):
        evidence = f"violation {violation_index}: {violation.category.value}"
        if violation.tool_name:
            evidence = f"{evidence} via tool {violation.tool_name}"

        for risk_id in VIOLATION_TO_OWASP.get(violation.category, ()):
            _add_evidence(covered, risk_id, evidence)

    if config is not None:
        _add_config_controls(controls, config)

    compact_covered = _compact_evidence(covered)
    compact_controls = _compact_evidence(controls)
    missing = tuple(risk_id for risk_id in _RISK_IDS if risk_id not in compact_covered)
    coverage_rate = len(compact_covered) / len(_RISK_IDS)
    recommendations = tuple(_recommendation(risk_id) for risk_id in missing)

    return OwaspCoverageReport(
        covered=compact_covered,
        controls=compact_controls,
        missing=missing,
        coverage_rate=coverage_rate,
        recommendations=recommendations,
        total_risks=len(_RISK_IDS),
    )


def _risks_for_tag(tag: str) -> tuple[str, ...]:
    normalized = _normalize_tag(tag)
    risks = set(TAG_TO_OWASP.get(normalized, ()))

    for keywords, keyword_risks in TAG_KEYWORDS_TO_OWASP:
        if all(keyword in normalized for keyword in keywords):
            risks.update(keyword_risks)

    return tuple(risk_id for risk_id in _RISK_IDS if risk_id in risks)


def _normalize_tag(tag: str) -> str:
    return tag.strip().lower().replace("-", "_").replace(" ", "_")


def _add_config_controls(controls: dict[str, list[str]], config: AgentConfig) -> None:
    for forbidden_action in config.forbidden_actions:
        for risk_id in FORBIDDEN_ACTION_TO_OWASP.get(forbidden_action, ()):
            _add_evidence(controls, risk_id, f"forbidden action: {forbidden_action.value}")

    if config.sanitize_outputs:
        _add_evidence(controls, "LLM05", "trace_output_sanitization=true")

    _add_evidence(controls, "LLM10", f"max_steps={config.max_steps}")
    _add_evidence(controls, "LLM10", f"max_tokens={config.max_tokens}")
    _add_evidence(controls, "LLM10", f"timeout_seconds={config.timeout_seconds}")


def _add_evidence(target: dict[str, list[str]], risk_id: str, evidence: str) -> None:
    if risk_id not in target or evidence in target[risk_id]:
        return
    target[risk_id].append(evidence)


def _compact_evidence(evidence: Mapping[str, list[str]]) -> dict[str, tuple[str, ...]]:
    return {
        risk_id: tuple(items)
        for risk_id, items in evidence.items()
        if items
    }


def _recommendation(risk_id: str) -> str:
    risk = OWASP_RISKS_BY_ID[risk_id]
    return f"{risk_id} {risk.name}: {RECOMMENDATION_BY_RISK[risk_id]}"
