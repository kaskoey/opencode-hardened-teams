# Research Foundation (6 Empirical Papers)

This setup translates the empirical findings of six 2026 research papers on AI coding agents directly into file structure, skill design, token discipline, and permission-harness engineering.

## 1. Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?
- **Source:** [arXiv:2602.11988](https://arxiv.org/abs/2602.11988)
- **Key finding:** Auto-generated `AGENTS.md` files (e.g., via `/init` with directory trees and repo overviews) increase cost by ~20% without improving resolution rates when a `README.md` already exists — bloated context files can even distract agents.
- **Applied here:**
  - Global `AGENTS.md` distilled to **35 dense lines** (Single Source of Truth — no duplicated rule blocks across agents).
  - Explicit rule in `AGENTS.md`: never run `/init` blindly; create a repo-level `AGENTS.md` only for genuine non-discoverable quirks (exotic build/test commands or forbidden paths), capped at 10–40 lines.

## 2. On the Impact of AGENTS.md Files on the Efficiency of AI Coding Agents
- **Source:** [arXiv:2601.20404](https://arxiv.org/abs/2601.20404)
- **Key finding:** Concise, task-focused instruction files reduce execution time, tool round-trips, and token consumption.
- **Applied here:**
  - All internal instructions (`AGENTS.md`, `agents/*.md`, `skills/*/SKILL.md`) are written in **token-efficient, machine-readable English** (while Primary Leads reply in the user's preferred language).
  - Internal `hy4-flash` cross-family reviewers output strictly in compact ASCII English (~25% fewer output tokens and zero CJK tokenizer slips).

## 3. From Registry to Repository: How AI Agent Skills Are Written, Adapted, and Maintained
- **Source:** [arXiv:2607.00911](https://arxiv.org/abs/2607.00911)
- **Key finding:** Every installed skill injects its YAML frontmatter into **every** session. Unused skills waste context, vague descriptions misfire, and copied upstream skills silently go stale (>50%).
- **Applied here:**
  - Pruned strictly to **6 focused, original domain skills** (every `SKILL.md` well under the 500-line ceiling).
  - Every `SKILL.md` frontmatter defines crisp **`Use when … / Do NOT use for …`** trigger boundaries.
  - Recurring system and security audits are packaged as **deterministic, read-only scripts (`chmod 555`)** (`oc-mac-net-audit`, `oc-linux-net-audit`, `oc-docker-audit`, `oc-injection-scan`).

## 4. Harness Engineering for Agentic AI Coding Tools: An Exploratory Study
- **Source:** [arXiv:2602.14690](https://arxiv.org/abs/2602.14690)
- **Key finding:** Reliable agent behavior comes from **harness engineering** — combining hard permission guardrails, deterministic validators, isolated roles, and real test execution rather than relying on prompt prose alone.
- **Applied here:**
  - **6-layer V2 mechanical harness:** Root-owned Precedence #2 `policies` (`provider.use`, `plugin.use`, `mcp.use`, `tool.use`), default-`ask` `shell`/`external_directory` with a narrow read-only allowlist (closing `file -f`, `wc --files0-from`, `git diff --output`/`--no-index`, and shell redirects), and removal of command-rewriting plugins (`opencode-snip`).
  - Role firewall: all 23 agents enforce YAML `subagent` locks, and all 8 read-only scouts/reviewers enforce `edit: deny`, `subagent: deny`, and narrow redirect-free RO `shell`.
  - Real verification gate: edits require executed validators/tests (`node --check`, `zsh -n`, `plutil -lint`, unit tests) rather than grep-only guesses.

## 5. A Dataset of Agentic AI Coding Tool Configurations
- **Source:** [arXiv:2605.08435](https://arxiv.org/abs/2605.08435)
- **Key finding:** Mature real-world setups cleanly separate global invariants (`AGENTS.md`), specialized roles (`agents/*.md`), repeatable workflows (`commands/*.md`), and on-demand domain skills (`skills/*/SKILL.md`).
- **Applied here:** Strict 4-layer architecture (Global -> Lead/Subagent -> Slash Command -> On-Demand Skill) with zero duplicated rule walls.

## 6. How Do Developers Maintain and Evolve Their Agents' Instructions? An Empirical Study
- **Source:** [arXiv:2606.25257](https://arxiv.org/abs/2606.25257)
- **Key finding:** Developers tend to append new instructions at a ~6.1:1 add-to-delete ratio, causing instruction drift, internal contradictions, and reasoning loops.
- **Applied here:**
  - Throughout the 11-cycle stress-test marathon, contradictory rules were actively pruned (e.g., removing `trap 'rm -rf'` from reviewer prompts where `rm -rf` is policy-blocked, and removing rigid line-count rules that conflicted with visual craft guidelines in `designer-go`).
  - Ongoing maintenance rule: prune or replace stale lines whenever adding new constraints.
