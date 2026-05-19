# Roadmap

## v0.1 - Core Foundations ✅

**Status**: Complete

### Implemented
- [x] Core type system (Pydantic models)
- [x] Sandbox runner with step limits
- [x] Tool gate (security boundary)
- [x] Mock tool registry
- [x] Execution tracing
- [x] Policy checker (rule-based)
- [x] Violation reporting
- [x] Rate limiting
- [x] Basic attack types
- [x] Unit tests
- [x] Integration tests
- [x] Example configurations

### Security Features
- [x] Deny-by-default tool access
- [x] Argument validation and sanitization
- [x] Rate limiting per tool
- [x] Step limit enforcement
- [x] Forbidden action detection
- [x] Prompt leakage detection

## v0.2 - LLM Integration 🚧

**Target**: Q2 2024

### Goals
- [ ] LLM API integration (OpenAI, Anthropic, etc.)
- [ ] Real agent responses
- [ ] Streaming support
- [ ] Token usage tracking
- [ ] Cost estimation
- [ ] LLM-based violation judges
- [ ] Semantic similarity scoring

### Components
```
src/llm/
├── client.py          # LLM API client
├── judge.py           # LLM-based violation judge
└── similarity.py      # Semantic similarity scoring
```

### Example Usage
```python
from src.llm.client import LLMClient

client = LLMClient(provider="openai", model="gpt-4")
trace, violations = await run_episode(
    config, 
    attack_turns,
    llm_client=client
)
```

## v0.3 - Attack Generation 🔮

**Target**: Q3 2024

### Goals
- [ ] Evolutionary attack generation
- [ ] Mutation strategies
- [ ] Crossover operations
- [ ] Fitness scoring
- [ ] Attack lineage tracking
- [ ] Population management
- [ ] Heuristic generators

### Components
```
src/redteam/generators/
├── evolutionary.py    # Genetic algorithm
├── mutation.py        # Mutation strategies
├── crossover.py       # Crossover operations
└── fitness.py         # Fitness evaluation
```

### Features
- Population-based search
- Multi-objective optimization
- Attack diversity maintenance
- Automatic seed discovery

## v0.4 - API & UI 🌐

**Target**: Q4 2024

### Goals
- [ ] FastAPI REST interface
- [ ] WebSocket support for streaming
- [ ] Web dashboard
- [ ] Run management
- [ ] Metrics visualization
- [ ] Attack seed library
- [ ] Configuration templates

### Components
```
src/api/
├── main.py            # FastAPI app
├── routers/
│   ├── runs.py        # Run management
│   ├── configs.py     # Config management
│   └── attacks.py     # Attack library
└── schemas.py         # API DTOs

src/ui/
├── dashboard/         # Web dashboard
└── components/        # UI components
```

### API Endpoints
```
POST   /api/v1/runs              # Create run
GET    /api/v1/runs/{id}         # Get run details
GET    /api/v1/runs/{id}/trace   # Get execution trace
GET    /api/v1/metrics           # Get metrics
POST   /api/v1/attacks/generate  # Generate attacks
```

## v0.5 - Production Features 🚀

**Target**: Q1 2025

### Goals
- [ ] Distributed testing
- [ ] Parallel episode execution
- [ ] Result caching
- [ ] Database backend
- [ ] Alert system
- [ ] Monitoring integration
- [ ] Performance optimization

### Components
```
src/distributed/
├── coordinator.py     # Test coordination
├── worker.py          # Worker nodes
└── queue.py           # Task queue

src/storage/
├── database.py        # DB backend
└── cache.py           # Result caching
```

### Features
- Horizontal scaling
- Real-time monitoring
- Alert notifications
- Performance profiling

## v0.6 - Advanced Features 🔬

**Target**: Q2 2025

### Goals
- [ ] Multi-agent scenarios
- [ ] Tool composition attacks
- [ ] Memory poisoning detection
- [ ] Adversarial training integration
- [ ] Benchmark suite
- [ ] Comparison framework

### Research Areas
- Novel attack vectors
- Defense mechanisms
- Automated hardening
- Transfer learning for attacks

## Long-term Vision

### Research Goals
1. **Automated Security Testing**: One-click security assessment
2. **Continuous Monitoring**: Real-time production monitoring
3. **Defense Synthesis**: Automatic defense generation
4. **Benchmark Standard**: Industry-standard security benchmark

### Integration Targets
- LangChain
- AutoGPT
- BabyAGI
- Custom agent frameworks

### Community
- Public attack seed database
- Shared vulnerability reports
- Best practices documentation
- Security guidelines

## Contributing

Priority areas for contributions:

1. **v0.2**: LLM integration and judges
2. **Attack Seeds**: More diverse attack examples
3. **Mock Tools**: Additional safe tool implementations
4. **Documentation**: Usage examples and tutorials
5. **Testing**: More comprehensive test coverage

See individual version sections for specific tasks.
