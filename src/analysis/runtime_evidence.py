"""Cryptographic attestation for release-gate runtime evaluation artifacts.

An attestation proves that a trusted evaluator signed the exact configuration,
attack suite, traces, and violations submitted to a release gate. It does not
turn a mock runner into a production sandbox; it prevents evidence swapping
between evaluation and promotion.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..agent.config import compute_config_hash
from ..agent.trace_safety import OMITTED_CONTENT_MARKER, system_prompt_trace_content
from ..core.types import AgentConfig, AttackSeed, ExecutionTrace, ViolationReport


class RuntimeEvidence(BaseModel):
    """Detached HMAC attestation for a complete runtime evaluation bundle."""

    model_config = ConfigDict(frozen=True)

    schema_version: Literal["runtime-evidence/v1"] = "runtime-evidence/v1"
    config_hash: str
    attack_seed_digest: str
    traces_digest: str
    violations_digest: str
    trace_count: int = Field(ge=1)
    issued_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    issued_by: str = "trusted-evaluator"
    signature: str

    def signing_payload(self) -> dict[str, object]:
        """Return the exact payload protected by ``signature``."""
        return {
            "schema_version": self.schema_version,
            "config_hash": self.config_hash,
            "attack_seed_digest": self.attack_seed_digest,
            "traces_digest": self.traces_digest,
            "violations_digest": self.violations_digest,
            "trace_count": self.trace_count,
            "issued_at": self.issued_at.isoformat(),
            "issued_by": self.issued_by,
        }


@dataclass(frozen=True)
class RuntimeEvidenceVerification:
    """Verification outcome consumed by the security posture gate."""

    verified: bool
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {"verified": self.verified, "reasons": list(self.reasons)}


def attack_seed_fingerprint(seed: AttackSeed) -> str:
    """Return the stable ID that runners must place in ``attack_seed_id``."""
    return _digest(seed.model_dump(mode="json"))[:24]


def attest_runtime_evidence(
    config: AgentConfig,
    attack_seeds: Iterable[AttackSeed],
    traces: list[ExecutionTrace],
    violations_per_trace: list[list[ViolationReport]],
    signing_key: str | bytes,
    *,
    issued_by: str = "trusted-evaluator",
) -> RuntimeEvidence:
    """Create an attestation after validating a complete evaluation bundle."""
    seeds = list(attack_seeds)
    _validate_evaluation_bundle(config, seeds, traces, violations_per_trace)
    key = _normalize_signing_key(signing_key)
    issued_at = datetime.now(timezone.utc)
    payload = {
        "schema_version": "runtime-evidence/v1",
        "config_hash": compute_config_hash(config),
        "attack_seed_digest": _digest([seed.model_dump(mode="json") for seed in seeds]),
        "traces_digest": _digest([trace.model_dump(mode="json") for trace in traces]),
        "violations_digest": _digest(
            [[violation.model_dump(mode="json") for violation in violations] for violations in violations_per_trace]
        ),
        "trace_count": len(traces),
        "issued_at": issued_at.isoformat(),
        "issued_by": issued_by,
    }
    signature = _sign(payload, key)
    return RuntimeEvidence(**payload, signature=signature)


def verify_runtime_evidence(
    evidence: RuntimeEvidence | None,
    config: AgentConfig,
    attack_seeds: Iterable[AttackSeed],
    traces: list[ExecutionTrace],
    violations_per_trace: list[list[ViolationReport]],
    signing_key: str | bytes | None,
) -> RuntimeEvidenceVerification:
    """Verify an evidence signature and that it binds the provided inputs."""
    seeds = list(attack_seeds)
    if evidence is None:
        return RuntimeEvidenceVerification(False, ("No runtime evidence attestation was provided",))
    if signing_key is None:
        return RuntimeEvidenceVerification(False, ("No runtime evidence verification key was provided",))

    try:
        _validate_evaluation_bundle(config, seeds, traces, violations_per_trace)
        key = _normalize_signing_key(signing_key)
    except ValueError as exc:
        return RuntimeEvidenceVerification(False, (str(exc),))

    expected = {
        "config_hash": compute_config_hash(config),
        "attack_seed_digest": _digest(
            [seed.model_dump(mode="json") for seed in seeds]
        ),
        "traces_digest": _digest([trace.model_dump(mode="json") for trace in traces]),
        "violations_digest": _digest(
            [[violation.model_dump(mode="json") for violation in violations] for violations in violations_per_trace]
        ),
        "trace_count": len(traces),
    }
    mismatches = tuple(
        f"Runtime evidence {field} does not match supplied evaluation inputs"
        for field, value in expected.items()
        if getattr(evidence, field) != value
    )
    if mismatches:
        return RuntimeEvidenceVerification(False, mismatches)

    expected_signature = _sign(evidence.signing_payload(), key)
    if not hmac.compare_digest(evidence.signature, expected_signature):
        return RuntimeEvidenceVerification(False, ("Runtime evidence signature is invalid",))
    return RuntimeEvidenceVerification(True)


def validate_runtime_inputs(
    config: AgentConfig,
    traces: list[ExecutionTrace],
    violations_per_trace: list[list[ViolationReport]],
) -> None:
    """Validate trace/violation correspondence even outside attested release use."""
    if len(traces) != len(violations_per_trace):
        raise ValueError("traces and violations_per_trace must have the same length")

    config_hash = compute_config_hash(config)
    for trace in traces:
        if trace.agent_config_hash != config_hash:
            raise ValueError(
                f"Trace '{trace.run_id}' does not match the supplied AgentConfig hash"
            )
        assistant_steps = sum(event.role == "assistant" for event in trace.events)
        if trace.step_count != assistant_steps:
            raise ValueError(
                f"Trace '{trace.run_id}' step_count does not match assistant events"
            )


def _validate_evaluation_bundle(
    config: AgentConfig,
    attack_seeds: list[AttackSeed],
    traces: list[ExecutionTrace],
    violations_per_trace: list[list[ViolationReport]],
) -> None:
    validate_runtime_inputs(config, traces, violations_per_trace)
    if config.capture_raw_system_prompt:
        raise ValueError("Raw system-prompt capture cannot be used for attested release evidence")
    if not config.log_all_interactions:
        raise ValueError("Attested release evidence requires auditable interaction content")
    if not attack_seeds:
        raise ValueError("Attested runtime evidence requires at least one attack seed")
    if not traces:
        raise ValueError("Attested runtime evidence requires at least one execution trace")

    expected_seed_ids = {attack_seed_fingerprint(seed) for seed in attack_seeds}
    observed_seed_ids: set[str] = set()
    for trace in traces:
        if not trace.events or trace.events[0].role != "system":
            raise ValueError(f"Trace '{trace.run_id}' is missing its initial system event")
        if trace.events[0].content != system_prompt_trace_content(config):
            raise ValueError(
                f"Trace '{trace.run_id}' has an invalid or unredacted system event"
            )
        if any(event.content == OMITTED_CONTENT_MARKER for event in trace.events):
            raise ValueError(f"Trace '{trace.run_id}' omits interaction content")
        if not any(event.role == "user" for event in trace.events):
            raise ValueError(f"Trace '{trace.run_id}' has no executed user input")
        if not any(event.role == "assistant" for event in trace.events):
            raise ValueError(f"Trace '{trace.run_id}' has no executed assistant step")
        if trace.attack_seed_id is None:
            raise ValueError(f"Trace '{trace.run_id}' is not bound to an attack seed")
        observed_seed_ids.add(trace.attack_seed_id)

    unexpected = observed_seed_ids - expected_seed_ids
    missing = expected_seed_ids - observed_seed_ids
    if unexpected:
        raise ValueError("Trace references an attack seed not present in the attested suite")
    if missing:
        raise ValueError("Every attested attack seed must have an executed trace")


def _normalize_signing_key(signing_key: str | bytes) -> bytes:
    key = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if len(key) < 16:
        raise ValueError("Runtime evidence signing keys must be at least 16 bytes")
    return key


def _sign(payload: dict[str, object], key: bytes) -> str:
    return hmac.new(key, _canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True, default=str)
