# Research notes (December 2026)

Based on project READMEs, search summaries and paper abstracts. Nothing here was
benchmarked by us.

## Similar projects

| Project | What it does | Lesson |
| --- | --- | --- |
| [Pipelock](https://github.com/pipelab-org/pipelock) (Go) | Agent firewall for HTTP and MCP, with session taint and a public benchmark | The closest and most mature; data-flow rules are not unique to us |
| [Johannes7549/AgentShield](https://github.com/Johannes7549/AgentShield) (Go) | Signed calls, policy, approvals, budgets, audit | Shared our first name and nearly the same pitch, so this project was renamed to Bufferstop |
| [IBM ContextForge](https://github.com/IBM/mcp-context-forge) (Python) | Gateway and registry for MCP, A2A and APIs | Broad platform; we should stay small |
| [Cordum](https://github.com/cordum-io/cordum) (Go) | Policy checks and approvals before risky actions | Approvals are an expected feature |
| [mcp-airlock](https://github.com/Shalimov04/mcp-airlock) (Python) | Stateless MCP policy proxy | Targets the 2026-07-28 MCP specification |
| [agentshield-benchmark](https://github.com/doronp/agentshield-benchmark) | 537 tests, including over-refusal | A candidate for our evaluation step |

## Trends

- **Enforcement outside the model.** [One paper](https://arxiv.org/pdf/2510.09023) bypassed
  12 published defenses, most with over 90% attack success. Detection should
  support hard rules, not replace them.
- **Data-flow control.** [Microsoft's FIDES](https://arxiv.org/abs/2505.23643v1) labels data
  and enforces policy on tool calls. The risky combination is untrusted content,
  private data and a way to send data out.
- **Stateless MCP.** The [2026-07-28 specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/)
  removes protocol sessions. A future HTTP gateway must identify agent sessions itself.
- **A shared risk list.** The [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  gives reviewers a common vocabulary.

- **People stop reading approvals.** [In a test with 1,053 people](https://claude.com/blog/auto-mode-default-in-claude-code),
  13.6% stopped a clearly dangerous request. [Over 40,000 rounds of a game](https://explainx.ai/blog/alex-wauters-ai-agent-approval-game-40000-plays-data-august-2026)
  let about one threat in three through. Approval drills are our answer.
  [LoopProof](https://github.com/ghazanfar18/loopproof), a small separate project, had the idea of
  decoy approvals too.

## What this means for this project

1. Make deterministic data-flow rules the core and explain them clearly.
2. Publish block rate, false positives and misses.
3. Stay small enough to read in one sitting.
