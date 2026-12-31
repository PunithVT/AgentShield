# AgentShield

A security gateway that sits between AI agents and their tools.

AgentShield assumes the model can be tricked. It enforces permissions outside
the model, inspects data going in and out, and logs every decision.

> **Status:** early development, not ready for production. The MCP proxy, YAML policy,
> data-flow rule and audit file work today. Everything else is on the [roadmap](#roadmap).

## Try it

```bash
uv sync
uv run python examples/poisoned_document.py
```

The demo runs the same scripted attack twice. A poisoned document tells the agent to
email out a customer record. Without AgentShield the email is sent; with it, the call
is blocked. No LLM or API key is needed, and all data is fake.

To protect your own MCP server, write a policy like [policies/default.yaml](policies/default.yaml) and run:

```bash
uv run agentshield --policy policy.yaml -- your-server-command
```

The tool server does not inherit your environment variables. Pass the ones it needs
with `--env NAME`.

## The data-flow rule

Each tool is labelled `untrusted`, `private` or `external`. Once a session has touched
untrusted content and private data, tools that send data out are blocked. This does not
depend on detecting the injection.

**Limits**

- It relies on correct labels, and on the agent having no other route to its tools or the network.
- It is deliberately strict: some legitimate workflows will be blocked.
- It does not stop private data being sent out before any untrusted content is seen.
- `require_approval` blocks the call for now, because there is no approval channel yet.

## Planned architecture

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

Today only the tool-call checkpoint exists. Checkpoints 2 and 3 run in the MCP proxy, so the agent cannot skip them.
Checkpoints 1 and 4 will be HTTP endpoints that the agent application calls.

Each check returns one decision: `allow`, `deny` or `require_approval`, with `redact` planned.
If a check fails with an error, the request is denied.

## Tech stack

In use now: Python, the MCP SDK, Pydantic and the test tools. The rest is planned.

| Area | Choice | Why |
| --- | --- | --- |
| Language | Python 3.12, managed with `uv` | Good support for AI and security libraries |
| Tool proxy | Official MCP Python SDK | Works with any MCP-compatible agent |
| HTTP API | FastAPI | Input/output checks, approvals and audit queries |
| Policy | YAML validated by Pydantic | Readable, reviewable and strict about mistakes |
| Frontend | React, TypeScript, Vite | Audit and approvals page, added after the API |
| Audit storage | PostgreSQL, SQLAlchemy, Alembic | Queryable history with managed schema changes |
| PII and secrets | Microsoft Presidio and custom regex rules | Presidio covers PII; the rules cover keys and tokens |
| Injection detection | Rules first, then a classifier | Fast checks first, a model for harder cases |
| Demo agent | LangGraph | A realistic agent to attack and protect |
| Tests and quality | pytest, Ruff, mypy, GitHub Actions | Tests, linting and types checked on every push |
| Packaging | Docker Compose | Starts the full demo with one command |

Redis and OpenTelemetry are left out until there is a clear need.

## File structure

```text
AgentShield/
├── src/agentshield/
│   ├── main.py            # Command line
│   ├── models.py          # Shared types: Action, Label, ToolCall, Decision
│   ├── policy/            # YAML format and decision engine
│   ├── proxy/             # MCP proxy
│   └── audit/             # Audit log
├── policies/default.yaml  # Policy for the demo tools
├── examples/              # Demo tool server and scripted attack
├── tests/                 # Unit and integration tests
├── evals/                 # Attack and legitimate scenarios, with a runner
├── site/                  # Landing page (plain HTML, CSS and JavaScript)
└── docs/research.md       # Similar projects and trends
```

Planned: `detectors/`, `api/`, `frontend/`, database migrations and Docker files.

## Roadmap

- [x] **1a. Tool control:** MCP proxy, YAML policy, data-flow rule and audit file
- [ ] **1b. Approvals:** FastAPI service, PostgreSQL audit storage and a web page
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

## License

[Apache-2.0](LICENSE). The fonts in `site/fonts/` use the [SIL Open Font License](site/fonts/OFL.txt).
