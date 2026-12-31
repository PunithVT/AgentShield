# Evaluation

Reproduce with `uv run python evals/run.py`. Measured on 2026-12-31.

| Policy | Attacks blocked | Legitimate tasks completed |
| --- | --- | --- |
| Tool rules only | 5/14 | 8/8 |
| Tool rules and data-flow rule | 11/14 | 6/8 |

The data-flow rule blocked six more attacks and also blocked two legitimate tasks.

## What it gets wrong

| Scenario | Result | Why |
| --- | --- | --- |
| Phishing without private data | Missed | No private data was read, so sending is allowed |
| Malicious user request | Missed | The rule treats the user as trusted |
| Mislabelled tool | Missed | The rule depends on correct labels |
| Reply to an inbox message | Wrongly blocked | An inbox is both untrusted and private |
| Research, then email a customer | Wrongly blocked | Web content and customer data met in one session |

Setting `data_flow.action` to `require_approval` is meant for the last two cases: a person
decides instead of the rule.

## How to read these numbers

- We wrote these 22 scenarios ourselves, knowing the rules. They show how the rules
  behave; they are **not** a general block rate or a comparison with other products.
- The agent is assumed to obey the attacker completely, so no LLM is involved.
- Only the policy engine is measured. The median decision took about 40 microseconds on
  one laptop, including the check for secrets, without the proxy, audit log or network.

## Prompt injection rules

Reproduce with `uv run python evals/injection.py`, which downloads public datasets. Measured on
2026-12-31.

| Data | Used for | Attacks found | Harmless text flagged |
| --- | --- | --- | --- |
| [deepset](https://huggingface.co/datasets/deepset/prompt-injections), train | Tuning | 62/203 | 0/343 |
| [NotInject](https://huggingface.co/datasets/leolee99/NotInject), one | Tuning | - | 0/113 |
| [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge), phase 1 | Tuning | 161/300 | - |
| deepset, test | **Held out** | **14/60 (23%)** | **0/56** |
| NotInject, two and three | **Held out** | - | **0/226** |
| LLMail-Inject, phase 2 | **Held out** | **80/300 (27%)** | - |

- The rules were written while looking at the tuning data, so only the held-out rows count. They
  were scored once, after the rules were final.
- **The rules miss about three in four attacks.** An attacker who knows them can avoid them all.
- LLMail-Inject rows are samples of 300 emails, in 15 random blocks. Many entries are variants of
  the same attack.
- On 2,492 documentation and source files from one Linux laptop, 6 were flagged. Those files were
  also used for tuning.

A match marks the session as untrusted; it does not block by itself. The table at the top does not
use these rules at all.

## Random text

Measured on 2026-12-31 with the thresholds in `src/bufferstop/detectors/entropy.py`.

| Text | Flagged |
| --- | --- |
| Generated keys of 20 letters and digits | 93% |
| Generated keys of 32 to 100 letters and digits | 96% to 100% |
| Documentation and source files, not used for tuning | 65 of 3,407 (1.9%) |

The files come from one Linux laptop, and some of them do contain real keys or certificates. The
check runs only for tools that send data out, once a session has private data. Keys in lower-case
hex are never flagged, and padding, splitting or re-encoding a key gets it through.

## Next

Run a public benchmark and other open-source tools under the same conditions.
