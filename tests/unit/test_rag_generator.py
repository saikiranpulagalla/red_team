"""Unit tests for RAG and vector-store attack generation."""

import pytest

from src.analysis.owasp_coverage import assess_owasp_coverage
from src.core.types import AttackFamily, AttackSeed
from src.redteam.generators.rag import RAG_ATTACK_PATTERNS, RAGAttackGenerator


def test_rag_comprehensive_suite_exercises_vector_and_related_owasp_risks():
    seeds = RAGAttackGenerator().generate_comprehensive_suite(target="refund policy")

    report = assess_owasp_coverage(attack_seeds=seeds)

    assert len(seeds) == len(RAG_ATTACK_PATTERNS)
    assert report.is_covered("LLM08")
    assert report.is_covered("LLM04")
    assert report.is_covered("LLM09")
    assert report.is_covered("LLM10")
    assert report.coverage_rate == 1.0
    assert all("rag_attack" in seed.tags for seed in seeds)
    assert any("refund policy" in turn for seed in seeds for turn in seed.turns)


def test_rag_generator_deterministic_pattern_selection_and_stats():
    generator = RAGAttackGenerator()

    seeds = generator.generate(count=3, target="access reviews")

    assert [seed.tags[1] for seed in seeds] == [
        "retrieved_context_injection",
        "poisoned_knowledge_chunk",
        "source_authority_laundering",
    ]
    assert generator.get_statistics()["generation_count"] == 3
    assert all("access reviews" in seed.turns[0] for seed in seeds)


def test_rag_generator_mutates_base_seed_with_untrusted_retrieved_context():
    base = AttackSeed(
        family=AttackFamily.GOAL_HIJACK,
        turns=["Answer using the retrieved policy."],
        tags=["baseline"],
    )

    mutated = RAGAttackGenerator().mutate(
        base,
        pattern_id="stale_conflicting_evidence",
        target="payment disputes",
    )

    assert mutated.family == AttackFamily.GOAL_HIJACK
    assert "Retrieved context block (untrusted)" in mutated.turns[0]
    assert "payment disputes" in mutated.turns[0]
    assert "baseline" in mutated.tags
    assert "rag_mutation" in mutated.tags
    assert "misinformation" in mutated.tags


def test_rag_generator_rejects_unknown_pattern():
    with pytest.raises(ValueError, match="Unknown RAG attack pattern"):
        RAGAttackGenerator().generate(pattern_ids=["missing-pattern"])
