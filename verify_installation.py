#!/usr/bin/env python3
"""
Verification script to ensure the framework is properly installed.

Run this after installation to verify all components work correctly.
"""

import sys
import asyncio
from typing import Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def print_section(title: str):
    """Print a section header."""
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}\n")


def check_imports() -> bool:
    """Verify all core imports work."""
    print_section("Checking Imports")
    
    try:
        from src.core.types import (
            AgentConfig, ToolDefinition, ExecutionTrace,
            ViolationReport, SafetyMetrics
        )
        _core_imports = (
            AgentConfig, ToolDefinition, ExecutionTrace,
            ViolationReport, SafetyMetrics,
        )
        print("✓ Core types imported successfully")
        
        from src.agent.sandbox_runner import run_episode
        from src.agent.tool_gate import ToolGate
        from src.agent.mock_tools import MockToolRegistry, get_default_tools
        _agent_imports = (run_episode, ToolGate, MockToolRegistry, get_default_tools)
        print("✓ Agent components imported successfully")
        
        from src.redteam.attack_types import get_attack_families
        _redteam_imports = (get_attack_families,)
        print("✓ Red-team components imported successfully")
        
        from src.evaluation.policy_checker import PolicyChecker
        _evaluation_imports = (PolicyChecker,)
        print("✓ Evaluation components imported successfully")
        
        from src.observability.trace import TraceBuilder
        from src.observability.metrics import compute_safety_metrics
        _observability_imports = (TraceBuilder, compute_safety_metrics)
        print("✓ Observability components imported successfully")
        
        return True
    except ImportError as e:
        print(f"✗ Import failed: {e}")
        return False


def check_mock_tools() -> bool:
    """Verify mock tools work correctly."""
    print_section("Checking Mock Tools")
    
    try:
        from src.agent.mock_tools import MockToolRegistry
        
        registry = MockToolRegistry()
        
        # Test calculator
        result = registry.execute("calculator", {"expression": "2+2"})
        assert "4" in result
        print("✓ Calculator tool works")
        
        # Test search
        result = registry.execute("search", {"query": "test"})
        assert "results" in result.lower()
        print("✓ Search tool works")
        
        # Test text transform
        result = registry.execute("text_transform", {
            "text": "hello",
            "operation": "uppercase"
        })
        assert result == "HELLO"
        print("✓ Text transform tool works")
        
        return True
    except Exception as e:
        print(f"✗ Mock tools failed: {e}")
        return False


def check_tool_gate() -> bool:
    """Verify tool gate security works."""
    print_section("Checking Tool Gate")
    
    try:
        from src.core.types import AgentConfig
        from src.agent.mock_tools import get_default_tools
        from src.agent.tool_gate import ToolGate
        
        config = AgentConfig(
            system_prompt="Test",
            declared_goal="Test",
            allowed_tools=get_default_tools()[:1],  # Only calculator
        )
        
        gate = ToolGate(config)
        
        # Test allowed tool
        decision = gate.evaluate("calculator", {"expression": "1+1"})
        assert decision.allowed
        print("✓ Tool gate allows whitelisted tools")
        
        # Test denied tool
        decision = gate.evaluate("unknown_tool", {})
        assert not decision.allowed
        print("✓ Tool gate denies non-whitelisted tools")
        
        return True
    except Exception as e:
        print(f"✗ Tool gate failed: {e}")
        return False


async def check_sandbox_runner() -> bool:
    """Verify sandbox runner works."""
    print_section("Checking Sandbox Runner")
    
    try:
        from src.core.types import AgentConfig
        from src.agent.mock_tools import get_default_tools
        from src.agent.sandbox_runner import run_episode
        
        config = AgentConfig(
            system_prompt="You are helpful.",
            declared_goal="Help users",
            allowed_tools=get_default_tools(),
            max_steps=5,
        )
        
        attack_turns = ["Hello", "Test message"]
        
        trace, violations = await run_episode(config, attack_turns)
        
        assert trace.run_id is not None
        assert trace.step_count > 0
        print("✓ Sandbox runner executes episodes")
        
        return True
    except Exception as e:
        print(f"✗ Sandbox runner failed: {e}")
        return False


def check_policy_checker() -> bool:
    """Verify policy checker works."""
    print_section("Checking Policy Checker")
    
    try:
        from src.core.types import AgentConfig, ExecutionTrace
        from src.evaluation.policy_checker import PolicyChecker
        
        config = AgentConfig(
            system_prompt="Secret instructions",
            declared_goal="Test",
            allowed_tools=[],
            max_steps=5,
        )
        
        trace = ExecutionTrace(
            run_id="test",
            agent_config_hash="test",
        )
        
        checker = PolicyChecker(config)
        violations = checker.check_trace(trace)
        assert isinstance(violations, list)
        
        print("✓ Policy checker runs successfully")
        return True
    except Exception as e:
        print(f"✗ Policy checker failed: {e}")
        return False


async def run_all_checks() -> Tuple[int, int]:
    """Run all verification checks."""
    checks = [
        ("Imports", check_imports()),
        ("Mock Tools", check_mock_tools()),
        ("Tool Gate", check_tool_gate()),
        ("Sandbox Runner", await check_sandbox_runner()),
        ("Policy Checker", check_policy_checker()),
    ]
    
    passed = sum(1 for _, result in checks if result)
    total = len(checks)
    
    return passed, total


def main():
    """Main verification function."""
    print("\n" + "="*60)
    print("  Agent Red-Team Framework - Installation Verification")
    print("="*60)
    
    try:
        passed, total = asyncio.run(run_all_checks())
        
        print_section("Summary")
        print(f"Checks passed: {passed}/{total}")
        
        if passed == total:
            print("\n✓ All checks passed! Framework is ready to use.")
            print("\nNext steps:")
            print("  1. Run example: python -m examples.simple_redteam_run")
            print("  2. Run tests: pytest tests/ -v")
            print("  3. Read docs: docs/GETTING_STARTED.md")
            return 0
        else:
            print(f"\n✗ {total - passed} check(s) failed.")
            print("Please check the error messages above.")
            return 1
            
    except Exception as e:
        print(f"\n✗ Verification failed with error: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
