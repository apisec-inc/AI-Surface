# Changelog

All notable changes to `ai-surface` will be documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Map layout for large applications.** Each category's wedge is sized by how many nodes it shows (square-root weighted), a category draws at most 24 nodes with assessed ones first and folds the rest into a "+N more" node that lists them on click, bands are spread so stacked rings do not touch, labelled groups keep room for their labels, and the outer ring stays clear of the legend. A 147-agent repository now reads as a map instead of a smear. Live on the hosted share page; the local `--ui` picks it up in the next release.

## [1.2.1] - 2026-12-13

**The map, reworked.** Same engine as 1.2.0; this release brings the viewer used by `scan --ui` level with the hosted share page after a day of hands-on review.

### Changed
- **Map colours.** Every category has its own hue (agents orange, MCP servers red, LLM SDKs lemon, env keys peach, RAG lime, gateways grapefruit, infra amber, APIs mint) on nodes, hubs and edges, so an inventory-only repository still reads as a map. Severity colours are reserved for assessed nodes, which also carry the glowing risk ring. The legend lists the categories present.
- **Hover and click resolve by nearest node centre**, in the map's own coordinates, instead of DOM hit-testing. In a crowded fan the invisible hit areas overlapped and the wrong node, or none, responded; nearest-centre is deterministic for every node, and taps work on touch screens.
- **Hover card.** A card at the pointer's height on the opposite side of the map shows the surface name, category, severity or "inventoried", verdict and file; hovering a category hub shows its count and split. Solid background in light mode.
- **Layout.** The page is 1600px wide (was 1240px), the map panel is about a third taller, and the drawing uses the panel's real size instead of a fixed 16:11 box, so large applications spread out.
- **Governance badges link** to the official framework pages (EU AI Act, NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, MITRE ATLAS) in a new tab.
- `share` accepts only `https` endpoints (plain `http` is allowed for localhost during development), so a mistyped `AI_SURFACE_SHARE_URL` cannot send a report in the clear.

### Fixed
- Switching the colour theme redrew the map without re-attaching hover and click, so the map went inert until the page was reloaded. The toggle now re-wires it.
- The hosted share banner showed dates in 1970 because two date helpers shared a name; the epoch helper has its own name.
- CI: the test matrix is pinned to `ubuntu-24.04` (the floating image dropped Python 3.9) and one failing leg no longer cancels the others.

## [1.2.0] - 2026-12-13

**Share a report with your team.** `ai-surface share` scans, uploads the findings summary and prints a link to the hosted viewer, so a developer can send the result to a security lead instead of pasting a terminal.

### Added
- **`ai-surface share [path]`.** Runs the scan, then sends the same JSON the `--output json` reporter emits (surfaces, risk flags, file paths, framework mappings) to the share service and prints a link. The report is viewable for 90 days in the same viewer `scan --ui` serves locally. A work email is asked for the first time only; the service answers with a token that is kept in the state directory. `--yes` skips the confirmation, `--email` supplies the address, `--forget` removes the stored email and token. The service endpoint can be overridden with `AI_SURFACE_SHARE_URL`.
- A one-line hint after a terminal scan, shown once per machine, pointing at `ai-surface share`. It is never repeated.
- **Private links: `ai-surface share --private`.** Each viewer of a private link verifies a work email with a six-digit code sent by mail (ten-minute expiry, five attempts, single use) before the report is served; a cookie scoped to that report keeps them in for 30 days. The default link stays open to anyone who has it, and the consent prompt now says which kind is being made.
- **Hosted report page.** A share link opens on the report itself, with a banner naming the repository, the sharer's email domain, the scan date, the tool version and the expiry date, plus a one-line command to scan your own repository. The page offers the report JSON for download and has no scan form.
- **Agent skill.** `skills/ai-surface/SKILL.md` tells an AI coding agent when to run ai-surface (after an edit that adds an agent, a tool, an MCP server or an LLM call; offer by default, silent otherwise), how to run it, how to read a verdict, and the rules it keeps (a name can raise a flag and never clear one; static findings are not runtime proof). Installs into any supported agent with `npx skills add apisec-inc/AI-Surface`, and ships inside the package at `ai_surface/data/skill/SKILL.md`.
- **`llms.txt`.** An agent-readable install and usage page at the repository root, so "Install ai-surface by reading this file" works as a one-line instruction to any coding agent.
- **`ai-surface init --agent <name>`** for `claude-code`, `cursor`, `vscode` (GitHub Copilot), `opencode`, `codex` and `windsurf`. Claude Code gets the hook and the MCP server as before; Cursor, VS Code and OpenCode get the MCP server written into their project config file, merged with existing entries; Codex and Windsurf, which keep MCP configuration in the home directory, get the exact lines to add. `--claude-code` remains as an alias.
- **`ai-surface doctor`.** Checks the binary on PATH, the Python version, the MCP extra, and which agent configurations and skill folders in the current repository reference ai-surface.

### Changed
- `ai-surface share` prints the link on its own line so it copies whole in any terminal width.

### Unchanged
- Scanning stays offline. No source code and no secret values are sent by `share`; the local scan root path is replaced by the directory name. No other command makes a network request, and there is still no telemetry.

## [1.1.1] - 2026-10-08

**Fix confirmation.** The in-the-loop integrations now close the loop: when a developer resolves a risk that ai-surface flagged, ai-surface confirms it, by name, in the same session.

### Added
- **Fix confirmation: the hook and MCP diff report cleared risks.** When an edit puts a human approval gate in front of a flagged financial or destructive action, the Claude Code hook posts "a flagged risk was cleared by this edit" and the `check_new_ai_surface` diff reports `risks_removed` and a `risks_cleared` count, instead of staying silent. Previously the rolling baseline only ever reported additions, so a fix produced no feedback.

### Changed
- The `no-human-oversight` audit flag is mirrored as a severity-free risk indicator (`no human approval gate on a high-risk action`) so the gate's absence and its later presence both survive the baseline diff.
- Once an approval gate is detected on the path, the `financial-action` and `destructive-action` remediation reads "Approval gate detected on this path. Keep it in front of the action and least-privilege the agent." rather than telling the user to add a gate that is already there. Severity is unchanged.

### Fixed
- Upgrading from 1.1.0 no longer produces a one-time "risk added: no human approval gate" message for agents that were already ungated: a baseline written by an older version is reconciled on its first diff, so only changes the developer makes are reported.

## [1.1.0] - 2026-09-21

ai-surface now runs inside the AI coding tools that write the code: as an MCP server, and as an automatic post-edit hook for Claude Code. The finding arrives at the moment the surface is created, not at PR time.

### Added
- **MCP server: `ai-surface mcp`.** A stdio Model Context Protocol server any MCP client can launch (Claude Code, Cursor, Windsurf, Cline). Two tools: `scan_ai_surface(path, max_surfaces)` inventories a path with counts, top risks, governance frameworks, and the highest-severity surfaces; `check_new_ai_surface(path, baseline_file)` reports only what is NEW, MODIFIED, or REMOVED since the previous call, or since a given committed baseline. Every entry carries the compliance block (OWASP LLM Top 10 ids, EU AI Act / NIST AI RMF / ISO 42001 clauses, remediation). Read-only, offline, no network listener. Installed with the optional extra `pip install "apisec-ai-surface[mcp]"` (Python 3.10+; works with mcp 1.x and 2.x).
- **Claude Code hook: `ai-surface hook claude-code`.** A `PostToolUse` hook that diffs the AI surface after every `Edit` / `Write` / `MultiEdit` / `NotebookEdit` / `Bash` call and injects the finding into the session when a change introduces or expands AI surface, plus a `SessionStart` mode that seeds the baseline so the very first surface-adding edit is caught. Silent on ordinary edits, exits 0 on every internal error so it never breaks the editor, refuses to scan a home directory or filesystem root, and scans once per edit (in-process). `--reset` forgets the rolling baseline.
- **`ai-surface init --claude-code`.** Writes the hook into `.claude/settings.json` and the MCP server into `.mcp.json` for the current repo, merging with existing entries and idempotent on re-run.
- **`docs/INTEGRATIONS.md`** covering both integrations, the hook contract, state location, and troubleshooting.

### Changed
- **Integration state lives outside the repository.** The rolling baselines used by the MCP tool and the hook are stored under a per-user state directory (`$XDG_CACHE_HOME/ai-surface`, `~/.cache/ai-surface`, or `%LOCALAPPDATA%\ai-surface`; override with `AI_SURFACE_STATE_DIR`), keyed by repo path. They never touch a committed `.ai-surface-baseline.json`, which stays a reviewable CI control, and never appear as untracked files.
- **Diff JSON carries governance standards.** `scan --baseline -o json` (and the Action's diff) now serializes added and removed findings through the JSON reporter, so their risk flags include the `standards` join exactly as in a full report. Additive; schema version unchanged.
- The self-test matrix and the security scan install the `[mcp]` extra so the MCP protocol round-trip runs in CI on Python 3.10+.

## [1.0.8] - 2026-08-26

### Added
- **Unsafe command-allowlist detection (MCP).** Flags MCP servers whose command allowlist (e.g. `ALLOW_COMMANDS`) names a binary with its own argument-level execution primitive, where checking `argv[0]` alone does not restrict execution: `git -c alias`, `find -exec`, `python -c`, `tar --checkpoint-action`, and shells / `env` / `xargs` / `ssh`. Raised as a `confirmed` risk under the MCP audit and mapped to OWASP LLM06 (Excessive Agency). Token-based key matching excludes denylists (`DISALLOW_COMMANDS`), unrelated toggles (`ALLOW_COMMAND_LOGGING`), and full-argument-vector allowlists (`ALLOW_COMMANDS="git status"`). Original detection contributed in `apisec-inc/mcp-audit`.

## [1.0.7] - 2026-07-17

Findings now carry a verdict, every scan ends on a scorecard, and CI setup is one command.

### Added
- **Verdicts on every risky finding.** Each finding with risk signal is tagged `confirmed` (the risk is an unambiguous fact of the code or config as written: a declared capability, a present secret name, a declared remote endpoint) or `likely` (inferred from a pattern, a reputation signal, or an absence of signal; wants a human look). Verdicts render in the terminal, JSON, SARIF, the PR comment, and the offline UI. A verdict never claims runtime exploitability; proving that against the running application is what the APIsec platform validates.
- **AI Surface Scorecard.** Every terminal scan now ends with a compact scorecard: a posture grade (A through D), surface / confirmed / likely counts, and the single worst finding. Built for the screenshot.
- **`ai-surface init`.** Writes the recommended GitHub Action workflow (`.github/workflows/ai-surface.yml`) into your repo so every PR is gated on net-new AI attack surface. Prints the pre-commit snippet for local scans.
- **pre-commit support.** The repo now ships `.pre-commit-hooks.yaml`; add `apisec-inc/AI-Surface` to your `.pre-commit-config.yaml` to scan before every commit.

### Fixed
- The runtime version string now matches the release. 1.0.6 shipped with an un-bumped `__version__`, so `ai-surface version` and the `tool_version` field in reports said 1.0.5 from the 1.0.6 package.

## [1.0.6] - 2026-07-09

Fixes the GitHub Action's net-new PR diff, which silently degraded to a full-inventory comparison in the published Docker action.

### Fixed

- **Action: PR base-branch diff works again.** The Docker action runs as root while the checked-out workspace is owned by the runner user, so `git fetch origin <base_ref>` hit git's dubious-ownership guard and the action silently fell back to comparing against the full inventory instead of net-new findings. The workspace is now marked as a git `safe.directory` before the base fetch, and an already-fetched `origin/<base_ref>` (from `actions/checkout` with `fetch-depth: 0`) is used as a fallback if the fetch fails. `fail-on` now gates on net-new findings in PRs, as documented.

### Added

- A one-line star ask in the CLI footer, the markdown report footer, the Action's PR comment, and the README, so users who find the tool useful know the one thing that helps other engineers discover it.

## [1.0.5] - 2026-06-25

Adds detection for the two provider agent SDKs teams are migrating to as they move off the heavier first-generation frameworks.

### Added

- **OpenAI Agents SDK detection (Python).** Recognizes the SDK from its distinctive symbols (a `from agents import Agent/Runner/function_tool/...` line, a `Runner.run` call, or the `@function_tool` decorator), never a bare `import agents`, so a repo's own local `agents` module is not misdetected. Agent definitions (`agent = Agent(name=..., tools=[...])`), their tools, and the risk classification all fire. The TypeScript side (`@openai/agents`) was already covered.
- **Claude Agent SDK detection (Python and TypeScript).** Python via the `claude_agent_sdk` import plus `ClaudeSDKClient(...)` / `ClaudeAgentOptions(...)`, with `@tool`-decorated tools; TypeScript via `@anthropic-ai/claude-agent-sdk` and `new ClaudeSDKClient(...)`.
- `@function_tool` is now recognized as a tool decorator alongside `@tool`.

This closes the agent-layer gap for the OpenAI Agents SDK and Claude Agent SDK. Detection of agent tools built dynamically through factory functions remains a roadmap item (AST/dataflow).

## [1.0.4] - 2026-06-24

Hardens the `--baseline` workflow against silent suppression, reported by Simon Essien during the beta. A baseline accepts pre-existing findings by design; the gap was that this acceptance was invisible and had no floor, so a high-severity finding captured into a committed baseline could pass the gate silently on every later run.

### Added

- **`--always-fail-on <severity>` floor.** Exits non-zero if any finding in the current scan is at or above the given severity, including pre-existing ones a baseline would otherwise accept. Lets you keep the low-noise `--baseline --fail-on high` PR gate while guaranteeing, say, that no critical finding can ever be baselined away: `ai-surface scan . --baseline --fail-on high --always-fail-on critical`.

### Changed

- **Baseline acceptance is now visible.** When `--baseline` passes, ai-surface prints a one-line notice of how many high+ findings it is accepting as pre-existing, so a passing gate is never mistaken for "nothing risky here."
- **`docs/CI_INTEGRATION.md`** Option B now documents the baseline as a security-relevant control: protect `.ai-surface-baseline.json` with review/CODEOWNERS and pair it with `--always-fail-on`.

## [1.0.3] - 2026-06-24

Feedback-driven release from the first beta cohort: keep the default output focused for practitioners while preserving the full governance depth on demand.

### Added

- **`--governance` flag.** Per-finding governance clauses (EU AI Act / NIST / ISO) under each risk flag are now off by default in terminal and markdown output, and a single one-line governance summary is always shown instead. Pass `--governance` to print the clause under each flag. JSON, CycloneDX (AI-BOM), and the `--ui` always carry the full per-finding governance detail, so the data contract is unchanged. Beta testers found the per-finding clauses noisy for day-to-day security work while valuable for compliance; this makes both audiences happy.
- **`--ai-only` flag.** Excludes the plain (non-AI) API-endpoint category from results, so output focuses on the AI-specific surface (agents, MCP, LLM calls, RAG, gateways, keys). Errors clearly if it would exclude every selected category.

### Changed

- The committed `.ai-inventory.md` (via `--write-inventory`) follows the same governance default: a one-line summary unless `--governance` is passed.
- README: documented both flags, and clarified that the sample report is shown with `--governance`.

## [1.0.2] - 2026-06-17

### Changed

- Widened two dependency upper bounds so installs are not pinned to old majors: `rich` to `>=13.0.0,<16.0.0` (allows rich 14/15) and `pathspec` to `>=0.11.0,<2.0.0` (allows pathspec 1.x). The full suite passes against rich 15.0.0 and pathspec 1.1.1. This removes install conflicts for projects already on newer versions of those libraries.

## [1.0.1] - 2026-06-17

A maintenance release focused on the GitHub Action output, link correctness, and the `--ui` runtime-validation panel.

### Fixed

- **GitHub Action PR comments were corrupted.** The `compare` and `scan --output markdown` output was routed through the rich console, which hard-wrapped long URLs (breaking the links) and consumed single-token link labels such as `[ai-surface]` as markup. Markdown is now emitted as raw text, so the captured PR comment renders correctly. Added regression tests at the CLI boundary.
- Replaced every dead `apisec.ai/ai-validation` / `apisec.ai/api-validation` link (CLI footers, the PR comment, the README, the docs, and the committed sample outputs) with the live `apisec.ai/products` page.
- **The GitHub Action Docker image could not build.** `pyproject.toml` declares `readme = "README.md"`, but the Dockerfile did not copy `README.md` into the build context, so the in-image `pip install` failed metadata generation. `README.md` is now copied in.

### Changed

- **`--ui` runtime-validation panel.** Only the API surface, which the platform validates today, shows an active CTA; MCP and agent surfaces now render as disabled "coming soon" instead of links to a journey that does not exist yet. The panel is more compact.

### Added

- **`repository` field** on the report (owner/repo, derived from the local `.git/config` with any embedded credentials stripped) and a **`Governance:` line** (the EU AI Act / NIST / ISO clauses a flag evidences) in the terminal, markdown, and JSON reporters, so the governance mapping is visible outside the `--ui`.
- Vector-store / RAG and API (BOLA-candidate) examples in the bundled `examples/demo-app`, so the demo exercises all eight detector categories.

## [1.0.0] - 2026-06-15

The 1.0 release. The MCP deep-dive audit is merged in, two new detector categories ship, every audited finding now maps to AI-governance frameworks, and the whole tool has been validated against 19 popular public AI repositories.

### Added

- **Vector store / RAG detector (8th category).** Detects Pinecone, Weaviate, Chroma, Qdrant, Milvus, FAISS, LanceDB, pgvector, and Elasticsearch / OpenSearch / Vespa / Redis in vector mode, plus LangChain and LlamaIndex retrieval pipelines, across Python, JS/TS, and `.sql`. Flags managed-store egress, the RAG data flow, embeddings, and external ingestion (the poisoning surface). Maps to OWASP LLM08 and EU Art. 10 / ISO A.7.
- **API endpoint detector.** OpenAPI / Swagger specs and framework routes (FastAPI / Starlette with `APIRouter` prefix resolution, Flask, Express, Spring, Django), with method / path / auth-style capture and BOLA-candidate flagging on object-id path segments.
- **MCP deep-dive audit merged in** (the former `mcp-audit` tool): severity, risk flags with OWASP-LLM mappings and remediation, detected secrets by NAME and TYPE only (values redacted), and registry / trust signals.
- **Agent and RAG audits** with `financial-action`, `destructive-action`, `high-blast-radius`, `no-human-oversight`, `pii-to-llm`, and `no-observability` flags.
- **JS/TS agent detection**: LangChain.js, LangGraph.js, Vercel AI SDK, Mastra, OpenAI Agents, LlamaIndex.ts, with tool extraction.
- **Governance mapping.** Every audited finding maps to OWASP LLM Top 10 and the specific EU AI Act / NIST AI RMF / ISO 42001 clauses it evidences. Rendered as badges in the UI, as a `standards` array per risk flag in JSON, and in the CycloneDX AI-BOM. New `docs/COMPLIANCE.md`.
- **CycloneDX AI-BOM** (`--output cyclonedx`) and **SARIF 2.1.0** (`--output sarif`) reporters.
- **Interactive `--ui` attack-surface map** served on loopback, with the governance-evidence bar and AI-BOM download.
- **`--categories` aliases for `api` and `vector`/`rag`** so the new categories are selectable by short name.
- **`docs/STATE_OF_AI_SURFACE.md`**: results of scanning 19 popular public AI repos (about 941k combined stars); 12/12 applications trip at least one risk and one governance rule.

### Fixed

- These three efficacy bugs were found and fixed by running against the 19 public repos:
  - Agents defined only inside test/spec files were counted as real surfaces; test paths are now excluded.
  - Observability was credited from dependency manifests and lockfiles, so a transitive `langsmith` dependency of `langchain` made every such repo look "observed." Observability now requires real wiring (a source import or an enabled tracing flag); manifests and lockfiles are excluded.
  - The bare word `weave` matched inside minified Next.js `_next` build bundles; `_next` is now skipped and the signal requires real W&B Weave usage.

### Security and hardening (pre-release audit)

- Fixed two ReDoS vectors (a crafted YAML file that hung any scan via `yaml_top_value`, and the BOLA path-segment regex) so a single malicious file can no longer stall a scan or CI run.
- Added an SSRF guard to `--repo` / the UI scan: internal, loopback, link-local, and cloud-metadata addresses (and URL-embedded credentials) are rejected.
- Stopped the Portkey config detector from echoing a hardcoded value, closing the one path that bypassed the name/type-only secret guarantee.
- Test-file skipping now applies across all code-level detectors (was agent-only), so test fixtures no longer inflate the inventory.
- Excluded a custom `--baseline-file` inside the scan root from the walk, so the tool never re-ingests its own output.
- env-key detection no longer lists non-credential configuration (endpoint URLs, org/project ids, hosts) as keys.
- Django `re_path` routes no longer leak regex anchors into the displayed path.

### Changed

- The category count is now **8** (added vector/RAG and API endpoints). README, DETECTORS, and LANGUAGE_SUPPORT updated accordingly.
- Repo URL casing normalized to `apisec-inc/AI-Surface`; CI actions bumped to current Node-24 major versions.
- Test suite expanded to **348 passing**.

## [0.5.3] - 2026-05-28

### Added

- **Baseline mode for the `scan` command.** Three new flags work together so a team can capture an "accepted" snapshot of the AI inventory and from then on review only what has changed:
  - `--update-baseline` writes the current scan as the baseline snapshot at `.ai-surface-baseline.json` (or wherever `--baseline-file` points). Use it once after reviewing the initial inventory of a mature repo.
  - `--baseline` reads the snapshot back, runs the current scan, and prints the diff (new, modified, removed surfaces). The renderer is the same one the GitHub Action already uses for PR diff comments.
  - `--baseline-file PATH` overrides the default snapshot path so a team can store the baseline outside the scan root (for example in a separate config directory under CI control).
  - `--fail-on-risk` paired with `--baseline` gates only on risks introduced since the snapshot. Risks that were present in the baseline and have been accepted do not retrip the gate. This is the gating semantics most teams want once they are past initial onboarding.
- **`docs/PRIVACY.md`**, a procurement-grade data-handling contract that enumerates what the tool reads, what it writes, what network calls it makes (none for a CLI scan), what it explicitly does not do, and how to verify the claims with `strace`, `tcpdump`, or a no-network container. Linked from the README hero and from `SECURITY.md`.
- **README privacy callout** near the top, plus a "No Telemetry" badge, so a security-conscious reader is reassured about the data posture above the fold rather than after scrolling into the internals section.
- **Recommended first-run flow** added to the Quick Start section, walking through inventory, snapshot, and ongoing diff use.

### Changed

- Roadmap updated: baseline mode moves from the v0.6 planned list into the v0.5 shipped list. v0.6 now scopes to SARIF, AI-BOM export, the `.ai-surface.yml` policy file, AST-based tool resolution, and the GitLab CI component.

### Fixed

- End-to-end testing of baseline mode surfaced two correctness bugs that were fixed before the release was tagged.
- The file walker now skips ai-surface's own output artifacts (`.ai-surface-baseline.json`, `.ai-inventory.md`). Without this, re-scanning a repo that had run `--update-baseline` produced a phantom `Model Gateway: Helicone` finding because the baseline JSON captured env-key names such as `HELICONE_API_KEY` in metadata, and the source-level Helicone pattern in the gateway detector matched that text inside the baseline file. The artifact-skip rule covers the default paths; for custom `--baseline-file` paths outside the scan root the rule does not apply, and gitignoring or storing outside the scan root is the recommended pattern.
- `--baseline` combined with `--categories` now filters the loaded baseline to the same category set before diffing. Previously every surface in a non-matching category appeared as "removed" in the diff (e.g. `--baseline --categories infra` reported every non-infra surface as removed), which was misleading.

### Security

These items came out of a pre-public-flip code-quality and security-gaps review. None are known to be live exploits in v0.5.3, but each closes a class of attack that becomes interesting once the repo is public.

- The GitHub Action now validates `GITHUB_BASE_REF` against a strict refspec regex before passing it to `git fetch`. A ref of the shape `--upload-pack=cmd` would otherwise be interpreted by git as an option and could execute `cmd` as a transport helper. In practice `GITHUB_BASE_REF` is set by GitHub from the target repo's branch list (not by the PR author), so this is defence in depth rather than a live exploit, but the validation removes the entire argument-injection class.
- The Action's `_set_action_output` helper now strips carriage return and newline from any output value before writing to `GITHUB_OUTPUT`. Today every caller passes a numeric or fixed string, but a future caller could pass a free-text value; the hardening prevents the CVE-2024-27302 class of `GITHUB_OUTPUT` injection.
- The terminal reporter's verbose detector-error path now escapes Rich markup on the error text before printing. Detector exceptions can carry fragments of attacker-controlled source content (e.g. a YAML parse error that quotes the offending input), and unescaped markup in those strings could render fake hyperlinks or terminal styles in the operator's console.
- The baseline JSON loader (`_report_from_dict`) now sanitises the loaded `scan_root` to its basename and caps finding-list and per-finding list lengths. Without sanitisation, an attacker who committed a hand-crafted `.ai-surface-baseline.json` could write an absolute path (`/home/victim/internal-repo`) that would then re-emerge in the diff output, defeating the existing path-redaction contract. The list caps (10 000 findings, 2 000 per inner list) prevent baseline files that would force quadratic diffs or unbounded memory use.
- `parse_yaml_lenient` now refuses to invoke PyYAML on documents that exceed an anchor-or-alias density threshold (200 of either). PyYAML's `safe_load` is safe against `!!python/object` deserialisation but does not bound alias expansion, so a small file (under 100 KB) using nested aliases can expand to multi-GB at load time and OOM the scan host. The heuristic preserves every well-formed YAML file we have seen in the wild.

### Quality

Also from the pre-public review:

- Removed an unused `typing.List` import from `.github/action/entry.py`.
- Tightened bare `set` annotations in `env_keys.py` to `set[str]`.
- Tightened the `_f` test helper in `test_diff.py` to use `list[str] | None` instead of `list = None`.

### Tested

- 196 tests passing on Python 3.9 through 3.12; ruff and mypy clean.
- Three new regression tests cover the loaded-scan-root sanitisation, the loaded-findings cap, and the YAML alias-bomb refusal.

## [0.5.2] - 2026-05-27

### Added

- **AI infrastructure is now a first-class category with its own detector.** `ai-surface scan --categories infra` previously errored because no detector claimed the `ai-infra` category (the detection was bundled inside `model_gateways` and reported under the gateway detector's name). AI infrastructure now has a dedicated `ai_infra` detector, so the category is selectable and findings are attributed correctly. This completes the 6-category coverage the project advertises: LLM calls, agents, MCP, model gateways, **AI infrastructure**, provider keys.
- Expanded AI infrastructure coverage:
  - Kubernetes kinds beyond `Deployment` / `StatefulSet`: `DaemonSet`, `Pod`, `Job`, `CronJob`, `ReplicaSet`, and Argo `Rollout`.
  - More self-hosted runtime images: SGLang, NVIDIA Triton, llama.cpp, text-embeddings-inference, LocalAI, Aphrodite, Infinity, OpenLLM, NVIDIA NIM, Ray LLM, in addition to the existing ollama / vllm / TGI / FastChat / xinference.
  - **Dockerfiles** (`Dockerfile`, `*.Dockerfile`, `Containerfile`): matched on the `FROM` base image, with a fallback to serve commands (`vllm serve`, `ollama serve`, `text-generation-launcher`, `tritonserver`, etc.) so a generic base image that launches a runtime is still caught.
  - **docker-compose** (`docker-compose*.yml`, `compose*.yml`): service images matched against the runtime catalogue.
- **`--fail-on-risk` flag on the `scan` command.** Exits with code 1 when any risk indicator is detected, so a PR can be gated on risk in any CI (GitLab, CircleCI, Jenkins, pre-commit), not only via the GitHub Action. Works across all output modes including `--quiet`.
- Demo app (`examples/demo-app/`) gains a `deploy/` directory (a Kubernetes vllm deployment and a Terraform Bedrock provisioned-throughput resource) so a scan exercises all six categories. Sample outputs in `examples/sample-outputs/` regenerated accordingly (12 surfaces, 13 risk indicators, 6 detectors).

### Changed

- `model_gateways` detector now covers gateways only (LiteLLM, Portkey, Helicone, Cloudflare AI Gateway, OpenRouter). Kubernetes / Helm / Terraform detection moved to the new `ai_infra` detector.
- Shared YAML and HCL parsing helpers (multi-document split, nested-scalar lookup, image-value extraction, the brace-balanced HCL body extractor with heredoc / comment handling) extracted to `utils/specs.py` and used by both detectors, so the edge-case-heavy Terraform parser lives and is tested in one place.
- GitHub Action `fail-on-risk` now exits with code 1 (was 2) to match the CLI gate convention. Code 2 remains reserved for usage errors.

## [0.5.1] - 2026-05-12

### Added

- AWS Strands SDK detection (`from strands import Agent`, `from strands.models import BedrockModel`). Adds named-agent findings for `agent = Agent(model=..., tools=...)` patterns common in Strands code.
- Bedrock model-ID regex now accepts cross-region inference profile prefixes (e.g. `us.anthropic.claude-sonnet-4-...`, `eu.anthropic.claude-...`).
- Agent regex now matches indented assignments inside functions (previously only module-level Agent declarations were captured).
- Repo hygiene for public release: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue templates, PR template, PyPI Trusted Publisher workflow.
- Expanded README with "How it works (and what stays local)" section, Troubleshooting section, and explicit static-analysis / no-runtime / no-auth framing.
- Terraform parser handles nested braces, HCL heredocs (`<<EOT ... EOT`, `<<-EOT ... EOT`), and `/* ... */` block comments. Previous `[^}]*` body capture silently truncated bodies at the first inner `}`.

### Changed

- Detector name `mcp-servers` is now `mcp_servers` for consistency with the other detector identifiers (`env_keys`, `llm_sdks`, `agent_frameworks`, `model_gateways`). Anyone scripting against the detector list should update; the CLI alias `--categories mcp-servers` continues to work.
- Cross-promotion deep-link query parameter renamed from `?surface=` to `?category=` since the value being passed is the finding's category, not its surface name. The APIsec validation landing page accepts both during the v0.5 transition.
- `Report.scan_root` now contains the basename of the scan root (e.g. `demo-app`) rather than the resolved absolute filesystem path. Reports are routinely committed to git or posted as PR comments, and absolute paths leak the user's home directory, employer name, and internal mount layout. Detectors continue to receive the resolved path internally.
- File walker is documented as honouring the **root** `.gitignore` only. Nested per-directory `.gitignore` files, `.git/info/exclude`, and the global git excludesfile are not consulted (the implementation was always this narrow; the docs previously implied otherwise).

### Security

- GitHub Action refuses to run under the `pull_request_target` event. That event combines repo write secrets with attacker-controlled PR code and is the canonical supply-chain vector for Actions. The Action exits with an error before any input is read or scan is invoked. Use the `pull_request` event instead; for fork PRs, the recommended pattern is a downstream `workflow_run` workflow that consumes the artifact produced by the safe `pull_request` run.
- File walker enforces hard resource caps to prevent denial-of-service on pathological trees: `MAX_FILES = 250,000` per traversal, `MAX_TOTAL_BYTES = 5 GiB` cumulative content size accounted via `os.lstat`. A symlink to a 100 GiB blob outside the tree contributes the symlink's own inode size (~40 bytes), not the target's.
- `read_text_safe` refuses symlinks outright (`S_ISLNK` check after `os.lstat`) and re-bounds reads at `max_bytes` as defence-in-depth against TOCTOU races between stat and open.
- `relative_to_root` no longer falls back to the absolute path when a path lies outside the scan root. Returns `<outside-root>/{basename}` instead so the report makes it visible that a path was redacted rather than silently truncated.
- Fixed ReDoS in agent-framework constructor patterns. Previous DOTALL + lazy-quantifier regexes for crewai / autogen made the detector quadratic on adversarial input (~5 s per 5 K unmatched `Agent(` tokens, unresponsive at 5 MB). Patterns now anchor only the constructor opening; the body is extracted by a bracket-balanced scanner with per-call (16 KB) and per-file (256-attempt) caps. A regression test pins 5 MB of adversarial input under 8 s.
- Fixed markdown injection in PR comment and inventory output. Snippets are now wrapped in a length-aware code fence longer than any internal backtick run, so an attacker source line containing ``` cannot break out of the fence. Surface names, file paths, permissions, and risk indicators flow through a shared sanitiser that strips control characters, angle brackets, backticks, and leading markdown structural characters.

### Fixed

- `_PROMPT_NONLITERAL` flow detector no longer flags `None`, `True`, `False`, or other Python keywords as "non-literal data flow into LLM call."
- Word-boundary tokenisation in broad-permission / financial-action classifiers eliminates substring false positives (`install_app` no longer matches `all`, `customer_address` no longer matches `customer`, etc.).
- LLM SDK detector resolves model names to the SDK they belong to via affinity heuristics, so a file using both Anthropic and OpenAI SDKs no longer cross-attributes models.
- LangChain `AgentExecutor(agent=...)` wraps are now recognised and merged with the underlying agent rather than emitting a duplicate finding.

## [0.5.0] - 2026-05-11

Initial public alpha release.

### Added

- Static-analysis detection across 5 AI surface categories:
  - LLM SDK call sites (12+ providers: Anthropic, OpenAI, Azure OpenAI, AWS Bedrock, Google Generative AI, Vertex AI, Together, Mistral, Cohere, Replicate, Groq, LiteLLM)
  - Agent frameworks (8+ frameworks: LangChain, LangGraph, CrewAI, LlamaIndex, AutoGen, Haystack, Semantic Kernel, Pydantic AI, plus Anthropic-shape tool definitions)
  - MCP servers (configured and in-house, Python `FastMCP` + `mcp.Server`, JS `@modelcontextprotocol/sdk`)
  - AI provider environment variable names (names only, never values)
  - Model gateways and AI infrastructure (LiteLLM, Portkey, Helicone, Cloudflare AI Gateway, self-hosted runtimes via Kubernetes/Terraform)
- 13 named risk indicators with conservative semantics (broad permissions, financial action exposed, destructive action exposed, blast-radius combinations, non-literal data flow, etc.)
- Three output formats: rich terminal, JSON, markdown
- Committable `.ai-inventory.md` artifact
- Base-vs-head diff engine for PR comment generation
- GitHub Action wrapper with sticky PR comments showing surface changes
- Cross-promotion links to specialist tools (mcp-audit) and the APIsec platform
- Verbose mode for debugging detector errors

### Known limitations in v0.5

- Regex-based tool resolution (AST coming in v0.6)
- Single-document YAML parsing only
- No live cluster scanning (planned for v0.7)
- No multi-repo aggregation (planned for v0.8)
