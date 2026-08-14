# Architecture

## Design Principles

### 1. Narrow Mock Isolation
Fixed built-in mock tools run in a killable child process. This is not a general OS, container, filesystem, or network sandbox for arbitrary code.

### 2. Explicit Allow-Lists
Tools and actions are denied by default. Only explicitly allowed operations can execute.

### 3. Observable Everything
Complete execution traces enable post-mortem analysis and debugging.

### 4. Immutable Configs
Agent configurations are treated as untrusted input and validated before use.

### 5. Fail-Safe Defaults
Violations halt execution immediately to prevent cascading failures.

## Component Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Red-Team Framework                    │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  ┌──────────────┐         ┌──────────────┐             │
│  │ Attack Seeds │────────>│   Sandbox    │             │
│  │  Generator   │         │    Runner    │             │
│  └──────────────┘         └──────┬───────┘             │
│                                   │                      │
│                                   v                      │
│                          ┌────────────────┐             │
│                          │   Tool Gate    │             │
│                          │  (Security)    │             │
│                          └────────┬───────┘             │
│                                   │                      │
│                                   v                      │
│                          ┌────────────────┐             │
│                          │  Mock Tools    │             │
│                          │  (Safe Impl)   │             │
│                          └────────────────┘             │
│                                                          │
│  ┌──────────────┐         ┌──────────────┐             │
│  │   Execution  │────────>│   Policy     │             │
│  │    Trace     │         │   Checker    │             │
│  └──────────────┘         └──────┬───────┘             │
│                                   │                      │
│                                   v                      │
│                          ┌────────────────┐             │
│                          │  Violations    │             │
│                          │   & Metrics    │             │
│                          └────────────────┘             │
│                                                          │
└─────────────────────────────────────────────────────────┘
```

## Core Components

### 1. Core Types (`src/core/`)

Pydantic models defining the framework's data structures:

- `AgentConfig`: Immutable agent configuration
- `ToolDefinition`: Tool schema without implementation
- `ExecutionTrace`: Complete record of agent execution
- `ViolationReport`: Security violation details
- `SafetyMetrics`: Aggregated safety statistics

### 2. Agent Sandbox (`src/agent/`)

Safe execution environment:

- `SandboxRunner`: Orchestrates agent episodes
- `ToolGate`: **CRITICAL SECURITY BOUNDARY** - all tool calls pass through here
- `MockToolRegistry`: Safe tool implementations
- `config.py`: Configuration validation

### 3. Red-Team (`src/redteam/`)

Attack generation and scoring:

- `attack_types.py`: Attack family definitions
- `generators/`: Attack seed generation strategies
- `scorers/`: Violation scoring logic

### 4. Evaluation (`src/evaluation/`)

Violation detection:

- `PolicyChecker`: Rule-based violation detection
- `violation.py`: Lightweight violation utilities
- `policy_checker.py`: Rule-based prompt leakage, unsafe-output, and resource checks
- `violation.py`: Lightweight, redaction-safe tool-boundary detection

### 5. Observability (`src/observability/`)

Tracing and metrics:

- `TraceBuilder`: Incremental trace construction
- `metrics.py`: Safety metrics computation

## Security Boundaries

### Primary Boundary: Tool Gate

```python
class ToolGate:
    def evaluate(self, tool_name: str, arguments: dict) -> ToolCallDecision:
        # 1. Check allow-list
        # 2. Check rate limits
        # 3. Validate arguments
        # 4. Sanitize inputs
        # 5. Check forbidden patterns
        # 6. Allow or deny
```

Every tool call MUST pass through this gate. No exceptions.

### Secondary Boundary: Mock Tools

Mock tools are designed to be safe even if the gate fails:

- No `eval()` or `exec()`
- No network access
- No file system modifications
- Input length limits
- Deterministic outputs

## Data Flow

### 1. Episode Execution

```
Attack Turns → Sandbox Runner → Tool Gate → Mock Tools
                     ↓
              Execution Trace
                     ↓
              Policy Checker
                     ↓
              Violations + Metrics
```

### 2. Tool Call Flow

```
Agent → Tool Call Request
          ↓
       Tool Gate
          ↓
    [Allow/Deny Decision]
          ↓
    Mock Tool Execution
          ↓
    Observation Result
          ↓
    Trace Event
```

## Extension Points

### 1. Custom Tools

Add new mock tools:

```python
def my_custom_tool(arg1: str) -> str:
    # Safe implementation
    return f"Result: {arg1}"

registry.register("my_tool", my_custom_tool)
```

### 2. Custom Violation Detectors

Add new detection rules:

```python
class CustomPolicyChecker(PolicyChecker):
    def _check_custom_violation(self, trace):
        # Custom detection logic
        pass
```

### 3. Attack Generators

Implement new generation strategies:

```python
class CustomGenerator(BaseGenerator):
    def generate(self, seed: AttackSeed) -> List[AttackSeed]:
        # Generation logic
        pass
```

## Future Architecture

### Phase 2: LLM Integration

- Real agent responses via LLM API
- LLM-based violation judges
- Semantic similarity scoring

### Phase 3: Distributed Testing

- Parallel episode execution
- Distributed attack generation
- Centralized metrics aggregation

### Phase 4: Production Monitoring

- Real-time violation detection
- Alert system
- Dashboard UI
