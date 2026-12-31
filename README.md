# AgentShield

A security gateway that sits between AI agents and their tools.

AgentShield assumes the model can be tricked. It enforces permissions outside
the model, inspects data going in and out, and logs every decision.

> **Status:** design stage. The structure below is the plan; the code is not written yet.

## Architecture

```mermaid
flowchart LR
    U[User input] -->|1. inspect input| A[AI agent]
    A -->|2. check tool call| G[AgentShield gateway]
    G -->|allowed calls only| T[MCP tool servers]
    T -->|3. inspect tool result| G
    G --> A
    A -->|4. inspect output| O[User]
    G --> L[(Audit log)]
```

| Checkpoint | What it stops |
| --- | --- |
| 1. User input | Direct prompt injection |
| 2. Tool call | Unauthorised tools, unsafe arguments, secrets being sent out |
| 3. Tool result | Injection hidden in documents and web pages, leaked data |
| 4. Final output | PII and secrets reaching the user |

Checkpoints 2 and 3 run in the MCP proxy, so the agent cannot skip them.
Checkpoints 1 and 4 are HTTP endpoints that the agent application calls.

Each check returns one decision: `allow`, `deny`, `redact` or `require_approval`.
If a check fails with an error, the request is denied.

## Tech stack

| Area | Choice | Why |
| --- | --- | --- |
| Language | Python 3.12, managed with `uv` | Good support for AI and security libraries |
| Tool proxy | Official MCP Python SDK | Works with any MCP-compatible agent |
| HTTP API | FastAPI | Input/output checks, approvals and audit queries |
| Policy | YAML validated by Pydantic | Readable, reviewable and strict about mistakes |
| Audit storage | PostgreSQL, SQLAlchemy, Alembic | Queryable history with managed schema changes |
| PII and secrets | Microsoft Presidio and custom regex rules | Presidio covers PII; the rules cover keys and tokens |
| Injection detection | Rules first, then a classifier | Fast checks first, a model for harder cases |
| Demo agent | LangGraph | A realistic agent to attack and protect |
| Tests and quality | pytest, Ruff, mypy, GitHub Actions | Tests, linting and types checked on every push |
| Packaging | Docker Compose | Starts the full demo with one command |

Redis, OpenTelemetry and a dashboard are left out until there is a clear need.

## File structure

```text
AgentShield/
├── src/agentshield/
│   ├── main.py               # Starts the gateway
│   ├── config.py             # Settings from environment variables
│   ├── models.py             # Shared types: Decision, ToolCall, Finding
│   ├── pipeline.py           # Runs the checks and combines their decisions
│   ├── proxy/                # MCP proxy: agent side and tool-server side
│   ├── policy/               # Loads YAML policies and evaluates tool calls
│   ├── detectors/
│   │   ├── secrets.py        # API keys, tokens, private keys
│   │   ├── pii.py            # Personal data
│   │   └── injection.py      # Prompt injection
│   ├── audit/                # Database models and audit writer
│   └── api/                  # FastAPI routes: inspect, approvals, audit
├── policies/default.yaml     # Example policy, denies by default
├── migrations/               # Alembic database migrations
├── examples/
│   ├── demo_agent/           # LangGraph agent
│   └── demo_tools/           # Sample MCP server with safe and risky tools
├── evals/
│   ├── datasets/             # Attack and legitimate requests
│   └── run.py                # Block rate, false positives, latency
├── tests/
│   ├── unit/
│   └── integration/
├── .github/workflows/ci.yml
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── README.md
```

## Roadmap

- [ ] **1. Tool control:** MCP proxy, YAML policy, approvals and audit log
- [ ] **2. Data protection:** secret and PII detection
- [ ] **3. Injection detection:** rules and a classifier
- [ ] **4. Evaluation:** attack dataset with published results, including misses
- [ ] **5. Demos:** the five scenarios below, with a video

## Demo scenarios

1. A user attempts prompt injection.
2. An agent calls a tool it is not allowed to use.
3. An LLM response contains sensitive information.
4. A legitimate request passes through.
5. A poisoned document tells the agent to email out a secret, and the tool call is blocked.
