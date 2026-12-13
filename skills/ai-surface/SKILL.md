---
name: ai-surface
description: Map the AI attack surface in a codebase (agents, tools, MCP servers, LLM calls, provider keys, RAG) and flag high-risk actions that have no human approval gate. Use when code adds or changes an AI agent, an agent tool, an MCP server, or an LLM call, or when asked what AI the repository contains. Local and offline; sends nothing unless the user runs share.
---

# ai-surface

ai-surface is a static scanner for the AI layer of a codebase. It finds LLM calls, agent frameworks, agent tools, MCP servers and clients, RAG and vector stores, model gateways, self-hosted runtimes, provider keys, and the HTTP endpoints that expose them. For each risky finding it states a verdict and says what evidence it has. It executes no code and makes no network call during a scan.

## When to use this skill

- The user adds, changes, or reviews an AI agent, an agent tool, an MCP server, or an LLM call. Run a check after the edit and report only what changed.
- The user asks what AI the repository contains, what an agent can do, or whether a high-risk action (payments, refunds, deletes, sending messages, shell or file access) has a human in the loop.
- The user asks for an AI-BOM, a security review of MCP servers, or evidence for OWASP LLM Top 10, EU AI Act, NIST AI RMF, or ISO 42001.
- Before a pull request that touches any of the above.

Do not run it on every edit of unrelated code. Default behaviour is to offer: when an edit adds AI surface, say so in one line and offer to run the check. Run without asking when the user has said "always check" or when the repository has a committed `.ai-surface` baseline. Stay silent when the edit touches no AI code.

## How to run it

Prefer an installed binary; fall back to `uvx` so nothing has to be installed.

```bash
ai-surface version || alias ai-surface='uvx --from "apisec-ai-surface[mcp]" ai-surface'
```

Commands:

| Task | Command |
|---|---|
| Full inventory with verdicts and a scorecard | `ai-surface scan .` |
| Machine-readable result | `ai-surface scan . --output json` |
| AI-BOM | `ai-surface scan . --output cyclonedx` |
| What changed since a saved scan | `ai-surface compare before.json after.json` |
| Fail on new high or critical risk (CI) | `ai-surface scan . --fail-on high` |
| Wire the editor hook and MCP server for this repo | `ai-surface init --agent <claude-code,cursor,vscode,opencode,codex,windsurf>` |
| Check the install | `ai-surface doctor` |
| Send a report to a colleague as a link | `ai-surface share .` |

When the MCP server is configured, call `scan_ai_surface` for an inventory and `check_new_ai_surface` for the delta since the last call. In Claude Code the post-edit hook already runs the delta check; do not run it again.

## How to read and report results

- Report what changed, not the whole inventory, unless the user asked for the inventory.
- Lead with confirmed risks. A confirmed risk is a fact of the code as written, for example a tool that moves money with no approval step between the model and the action. A likely risk is inferred from names or patterns and wants a human look. Say which it is.
- Give the file and line for every finding. Do not summarise findings the tool did not make.
- When a finding is about a missing approval gate, the fix is a gate between the model's decision and the action (an interrupt, an approval flag, a human-input step, or a confirmation elicitation), not a comment and not a rename. After the fix, run the check again and report whether the risk cleared.
- Static findings are not proof of runtime exploitability. Say so when the user treats them as such. Runtime confirmation needs a running application and a test harness, which this tool does not provide.

## Rules this tool keeps

- A name or a pattern can raise a flag. It can never clear one. If the scanner cannot see a gate, it says the gate is undetermined; it does not assume one exists.
- No network call during a scan, no telemetry, no credentials. The only request it ever makes is `ai-surface share`, which the user runs by choice and which sends the findings summary only, never source code.
- Coverage is listed in `docs/DETECTORS.md` and `docs/LANGUAGE_SUPPORT.md`. Frameworks and languages outside those lists are not scanned; say so rather than reporting a clean result.

## Links

- Repository: https://github.com/apisec-inc/AI-Surface
- Package: https://pypi.org/project/apisec-ai-surface/
- Docs: https://github.com/apisec-inc/AI-Surface/tree/main/docs
