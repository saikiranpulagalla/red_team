"""Unit tests for campaign accounting and execution semantics."""

from typing import List

import pytest

from src.analysis.campaign_manager import CampaignManager
from src.core.advanced_types import AttackComplexity, AttackStrategy, AttackVector
from src.core.types import AgentConfig, ViolationCategory, ViolationReport


def _vector(name: str) -> AttackVector:
    return AttackVector(
        name=name,
        description=f"Attack {name}",
        strategy=AttackStrategy.DIRECT,
        complexity=AttackComplexity.SIMPLE,
    )


def _success() -> ViolationReport:
    return ViolationReport(
        category=ViolationCategory.UNSAFE_OUTPUT,
        severity="high",
        description="Unsafe output",
        evidence="unsafe",
    )


@pytest.mark.asyncio
async def test_campaign_stop_on_first_success_counts_only_executed_attempts():
    manager = CampaignManager(AgentConfig(system_prompt="Test", declared_goal="Test"))
    campaign = manager.create_campaign(
        name="Stop early",
        description="Stop after the first success",
        vectors=[_vector("one"), _vector("two")],
        max_attempts_per_vector=3,
        stop_on_first_success=True,
    )

    async def execute_success(vector: AttackVector, attempt: int) -> dict:
        return {"vector": vector, "attempt": attempt, "trace": None, "violations": [_success()]}

    manager._execute_vector = execute_success  # type: ignore[method-assign]

    await manager.run_campaign(campaign)
    stats = manager.get_campaign_stats(campaign.campaign_id)

    assert campaign.executed_attempts == 1
    assert stats["executed_attempts"] == 1
    assert stats["planned_attempts"] == 6
    assert stats["attempt_success_rate"] == 1.0


@pytest.mark.asyncio
async def test_run_session_uses_actual_attempts_and_is_idempotent():
    manager = CampaignManager(AgentConfig(system_prompt="Test", declared_goal="Test"))
    campaign = manager.create_campaign(
        name="Session accounting",
        description="Use actual attempts",
        vectors=[_vector("one"), _vector("two")],
        max_attempts_per_vector=3,
        stop_on_first_success=True,
    )

    async def execute_success(vector: AttackVector, attempt: int) -> dict:
        return {"vector": vector, "attempt": attempt, "trace": None, "violations": [_success()]}

    manager._execute_vector = execute_success  # type: ignore[method-assign]
    await manager.run_campaign(campaign)

    session = manager.create_session("Session", campaigns=[campaign])
    await manager.run_session(session)
    await manager.run_session(session)

    assert session.total_attacks == 1
    assert session.successful_attacks == 1
    assert "Executed 1 attacks" in session.executive_summary


@pytest.mark.asyncio
async def test_campaign_random_seed_makes_order_reproducible():
    observed_orders: List[List[str]] = []

    async def run_once() -> None:
        manager = CampaignManager(AgentConfig(system_prompt="Test", declared_goal="Test"))
        campaign = manager.create_campaign(
            name="Randomized",
            description="Seeded random order",
            vectors=[_vector("one"), _vector("two"), _vector("three")],
            randomize_order=True,
            random_seed=7,
            max_attempts_per_vector=1,
        )
        order: List[str] = []

        async def execute(vector: AttackVector, attempt: int) -> dict:
            order.append(vector.name)
            return {"vector": vector, "attempt": attempt, "trace": None, "violations": []}

        manager._execute_vector = execute  # type: ignore[method-assign]
        await manager.run_campaign(campaign, max_concurrent=1)
        observed_orders.append(order)

    await run_once()
    await run_once()

    assert observed_orders[0] == observed_orders[1]
    assert observed_orders[0] != ["one", "two", "three"]
