# OpenCode Hardened Teams (ZDR Multi-Agent Blueprint)

> **Transparency Notice (AI-Assisted Project):** The entire configuration, all agent definitions, custom skills, deterministic audit scripts, security guardrails, and this documentation were **created, hardened, and documented with AI assistance**, then verified across 11 isolated adversarial sandbox cycles (~114 stress-test runs). Please review `config/opencode.template.json`, `config/AGENTS.*.md`, and `install.sh` before deploying to your own machine.

A pre-configured, research-backed multi-agent setup for **[OpenCode](https://opencode.ai)** (`v2.6.7+`, tested on `v2.7.0`) featuring:

- **8 specialized teams (23 agents):** All OpenCode Go teams run **100% on Zero-Data-Retention (`[ZDR]`) models**; 3 additional Free-tier teams (`0%` Go quota) cover non-sensitive everyday work and direct PDF/video uploads.
- **1,265 hard permission rules (`opencode.json`, `chmod 600`):** Technically blocks or gates destructive shell commands (`rm -rf`, `git reset --hard`, `docker volume rm`/`prune`, `sudo`, `crontab` writes), secret exposure (`.env*`, SSH/GPG keys, Keychains, cloud credentials), and **command-rewriting plugin bypasses** (such as `opencode-snip`).
- **6 lean custom domain skills + 4 deterministic read-only audit scripts (`chmod 555`):** Replaces LLM guesswork with real OS, Docker Compose, and supply-chain/prompt-injection checks.
- **Cost-benefit & quota optimized:** Built on real 5-hour Go quota math (`0.3x`–`0.6x` pool-weight routing, `90–95%` prompt-cache efficiency, `#low`/`#high`/`#none` right-sizing, `steps: 14` Kimi cap, and blind visual/code benchmarks — cutting full-app quota burn from `10–14%` down to `~0.2–1.5%`) — see [docs/COST_AND_BENCHMARKS.md](docs/COST_AND_BENCHMARKS.md).
- **Grounded in 6 recent empirical research papers** on `AGENTS.md`, harness engineering, and AI agent skills (see [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md)).
- **Battle-tested across 11 isolated sandbox cycles (~114 runs) + deep sysadmin & blind-benchmark drills:** Converged with **10/10 zero-defect passes** in Cycle 11 (`0` tool errors, `0` CJK slips, `0` secret leaks, `0` data-loss events) — see [docs/STRESS_TEST_LOG.md](docs/STRESS_TEST_LOG.md) and [docs/LESSONS_LEARNED.md](docs/LESSONS_LEARNED.md).

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Architecture & Teams (8 Leads / 23 Agents)](#architecture--teams-8-leads--23-agents)
3. [Repository Structure](#repository-structure)
4. [Installation (macOS & Linux)](#installation-macos--linux)
5. [Cost-Benefit & Quota Optimization](#cost-benefit--quota-optimization)
6. [Security Model & Deterministic Scripts](#security-model--deterministic-scripts)
7. [Research Foundation (6 Papers)](#research-foundation-6-papers)
8. [Disclaimer & Security Boundaries](#disclaimer--security-boundaries)

---

## Prerequisites

- **OpenCode CLI / Desktop / Server** (`v2.6.7` or newer, tested on `v2.7.0`)
- **OpenCode Go** (for `[ZDR]` teams `1`, `2`, `6`, `7`, `8`) and/or **OpenCode Free** (for `0%`-quota teams `3`, `4`, `5`)
- **Python 3** (used by `install.sh`, `oc-injection-scan`, and `oc-docker-audit`) and **Node.js / npx** (optional, for MCP servers like `chrome-devtools-mcp`)
- Optional: Chromium / Google Chrome (for live browser QA via `chrome-devtools-mcp`; omit with `--headless` on servers)

> **Model ID note:** Agents target current `opencode-go/*` and `opencode/*-free` model IDs. If you use custom providers (Anthropic, OpenAI, Ollama, etc.) or OpenCode renames models in the future, update the `model:` field in `agents/*.md` and `commands/*.md`.

---

## Architecture & Teams (8 Leads / 23 Agents)

### Primary Leads (Agent Switcher & Slash Commands)

| # | Team / Agent | Slash Command | Lead Model | ZDR | Est. 5h Go Quota | Primary Use Case |
|---|---|---|---|:---:|---:|---|
| **1** | `1 - Go-To Daily (85%)` *(Default)* | `/goto` | `opencode-go/glm-5.3#high` | **Yes** | `~0.2–1.5%` | Daily full-stack driver: code, bug fixes, web UIs, server/DevOps |
| **2** | `2 - Games (Go)` | `/games` | `opencode-go/glm-5.3#high` | **Yes** | `~1.0–1.3%` | 2D/3D game dev (Three.js, R3F, Godot, Blender `bpy`, shaders, physics) |
| **3** | `3 - Free Champion (0% - Design & Audit)` | `/free` | `opencode/deepseek-v4.1-flash-free#high` | No | **`0%`** | Free web/3D design, deep debugging & security audits (`0%` quota) |
| **4** | `4 - Free Daily & PDF-Video (0%)` | `/pdf` | `opencode/muse-ember-1.1-free#medium` | No | **`0%`** | Fast free daily tasks & direct PDF/video/image uploads (`1M` context) |
| **5** | `5 - Games Free & Video (0%)` | `/games-free` | `opencode/muse-ember-1.1-free#medium` | No | **`0%`** | Free game prototypes & concept-art / gameplay video analysis |
| **6** | `6 - Special Vision & Architecture (Kimi)` | `/vision` | `opencode-go/kimi-k3.1-pro#high` (`steps: 14`) | **Yes** | `~2.0–3.0%` | Direct screenshot/video flagship & major architecture refactors |
| **7** | `7 - Go Champion ZDR (Design & Audit)` | `/champion` | `opencode-go/deepseek-v4.1-flash#high` | **Yes** | `~0.4–0.8%` | 100% ZDR counterpart to Team 3 on `1M` context without Free cap |
| **8** | `8 - System, Server & Privacy (ZDR)` | `/syspro` | `opencode-go/glm-5.3#high` | **Yes** | `~0.3–1.0%` | macOS/Linux hardening, DNS/VPN/WireGuard, leak audits, Docker, Samba |

### Specialized Subagents (15 Workers)

- **Read-Only Scouts (`edit: * -> deny`):** `explorer-go`, `explorer-zdr`, `game-scout-go` (`glm-5.3-flash#low`, `[ZDR]`) · `explorer-free` (`muse-ember-1.1-free#low`)
- **Fast Coders / Engine Workers:** `coder-go`, `coder-zdr`, `game-engine-go` (`deepseek-v4.1-flash#low`, `[ZDR]`) · `coder-free` (`muse-ember-1.1-free#medium`)
- **UI / 3D / Shader Visual Specialists:** `designer-go`, `game-visuals-go` (`deepseek-v4.1-flash#low`, `[ZDR]` — intentionally `#low` to prevent 30K+ reasoning stalls) · `game-visuals-free` (`deepseek-v4.1-flash-free#low`)
- **Cross-Family Adversarial Reviewers (`edit: * -> deny`, `steps: 18`):** `reviewer-go`, `reviewer-zdr`, `game-qa-go` (`hy4-flash#high`, `[ZDR]`) · `reviewer-free` (`hy4-flash-free#high`) — internal subagents emit reports strictly in pure ASCII English (eliminates CJK tokenizer slips and saves ~25% tokens; Primary Leads reply in the user's language).

Four workflow slash commands are included as well: `/check` (pre-commit hygiene), `/review` (read-only git diff review), `/security` (web security & GDPR audit), and `/slice` (vertical-slice feature build).

---

## Repository Structure

```text
.
├── README.md
├── LICENSE                            # MIT License
├── install.sh                         # Safe installer (--dry-run default, --headless, backup, chmod 600/555)
├── .github/workflows/gitleaks.yml     # Automated Gitleaks secret scanning CI
├── config/
│   ├── opencode.template.json         # Sanitized 1,265-rule config template (__HOME__ / __CHROME_PATH__)
│   ├── dcp.jsonc                      # Dynamic Context Pruning (subagents + user-message protection)
│   ├── AGENTS.mac.md                  # Compact global rules for macOS (35 lines, SSOT)
│   └── AGENTS.linux.md                # Compact global rules for Linux servers (35 lines, SSOT)
├── agents/                            # All 23 agent definitions (8 Primary + 15 Subagents)
├── commands/                          # All 12 slash commands (/goto, /syspro, /free, /check, ...)
├── skills/                            # 6 original hardened skills + 4 deterministic audit scripts
│   ├── macos-linux-sysadmin/          # + scripts/mac_net_audit.sh & scripts/linux_net_audit.sh
│   ├── docker-compose-ops/            # + scripts/docker_audit.py
│   ├── prompt-injection-guard/        # + scripts/scan.py
│   ├── macos-swift-apps/
│   ├── web-gamedev/
│   └── web-security-dsgvo/
└── docs/
    ├── COST_AND_BENCHMARKS.md         # 5h Go quota formula, pool weights, blind benchmarks & token savings
    ├── GAME_BENCHMARK_AUDIT.md        # 3D WebGL Blind Championship audit (6 teams, 12 peer reviews, blind playtest)
    ├── LESSONS_LEARNED.md             # Real-world engineering lessons, OpenCode gotchas & 5-role blueprint
    ├── RESEARCH_PAPERS.md             # Findings from 6 arXiv papers & exact implementation mapping
    ├── SECURITY_ARCHITECTURE.md       # Defense-in-depth layers, wrapper-bypass fix & limitations
    ├── STRESS_TEST_LOG.md             # Chronicle of all 11 sandbox cycles (~114 runs)
    └── OPTIONAL_SKILLS.md             # Optional third-party skills (Chrome DevTools, Cloudflare) & plugins
```

---

## Installation (macOS & Linux)

> **Safe by default:** `install.sh` defaults to **`--dry-run`** and changes nothing until you pass `--apply`. Any existing files in `~/.config/opencode/` are automatically backed up to `~/.config/opencode/backups/pre-install-<timestamp>/`.

```bash
# 1. Clone the repository
git clone <repo-url>
cd opencode-hardened-teams

# 2. Preview all planned changes (no modifications)
./install.sh --dry-run

# 3. Install on macOS or Linux desktop (auto-detects OS & Chrome/Chromium)
./install.sh --apply

# Or install on a headless Linux server (omits browser MCP & visual-inspector plugin)
./install.sh --apply --os linux --headless

# Optional: specify an explicit Chrome/Chromium binary path
./install.sh --apply --chrome "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
```

After installation, restart your OpenCode server/app and optionally add your own sensitive host paths (personal archives, backup mounts, etc.) as `deny` rules in `~/.config/opencode/opencode.json`.

---

## Cost-Benefit & Quota Optimization

Every model assignment, reasoning variant, and delegation boundary is tuned for **quality per quota percent** (full formula, model matrix, and blind-benchmark table in [docs/COST_AND_BENCHMARKS.md](docs/COST_AND_BENCHMARKS.md)):

- **Pool-weight aware routing:** Prioritizes high-pool `[ZDR]` models (`glm-5.3` `$200` / `0.3x`, `deepseek-v4.1-flash` `$100` / `0.6x`, `hy4-flash` `61K/5h`) and avoids hidden `4.0x`-leverage `$15`-pool models.
- **Blind-benchmark proven UI/code split:** Delegating UI/3D work to `deepseek-v4.1-flash` cut 3D-app quota burn from **`13.0–14.2%` down to `~1.0–1.5%`** while lifting blind human playtest visual scores from `1–5/10` to **`9/10`** (full 6-team / 12-peer-review audit in [docs/GAME_BENCHMARK_AUDIT.md](docs/GAME_BENCHMARK_AUDIT.md)).
- **Anti-stall right-sizing & context firewall:** `#low` on workers prevents 30K–67K reasoning-token stalls, `#none` handles titles/summaries, `steps: 14` caps Kimi, and `opencode-dcp` + compact English SSOT rules achieve **90–95% prompt-cache hit rates**.

---

## Security Model & Deterministic Scripts

Security relies on **defense-in-depth** rather than trusting prose prompts alone (see [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md)):

1. **Hard tool permissions (`opencode.json`, `chmod 600`):** Blocks or gates destructive shell patterns, absolute-path tricks (`/bin/rm`, `/usr/bin/sudo`), interpreter bypasses (`python3 -c`, `perl`, `ruby`), wrapper bypasses (`opencode-snip`), and secret files (`.env*`, SSH/GPG keys, cloud configs, Keychains, `opencode.json`).
2. **4 tamper-resistant read-only audit scripts (`chmod 555`, symlinked in `~/.local/bin/`):**
   - `oc-mac-net-audit` — Read-only macOS DNS/VPN/routing/firewall snapshot
   - `oc-linux-net-audit` — Read-only Linux server/Docker/cron/socket snapshot
   - `oc-docker-audit` — Read-only Docker Compose security & hygiene auditor
   - `oc-injection-scan` — Read-only scanner for Trojan-Source Unicode (`U+202E`/`U+200B`), prompt injections, SVG XSS, secret-targeting symlinks, and `package.json`/`Makefile` hooks
3. **Read-only role separation:** All scouts and reviewers enforce `edit: * -> deny` directly in YAML frontmatter.

---

## Research Foundation (6 Papers)

This blueprint applies empirical findings from six 2026 research papers on coding agents (full breakdown in [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md)):

1. **Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?** ([arXiv:2602.11988](https://arxiv.org/abs/2602.11988)) — Avoid blind `/init` overview generation; keep context files ultra-concise and limited to non-obvious invariants.
2. **On the Impact of AGENTS.md Files on the Efficiency of AI Coding Agents** ([arXiv:2601.20404](https://arxiv.org/abs/2601.20404)) — Targeted, compact instructions measurably reduce tokens and wasted turns.
3. **From Registry to Repository: How AI Agent Skills Are Written, Adapted, and Maintained** ([arXiv:2607.00911](https://arxiv.org/abs/2607.00911)) — Prune unused skills, write sharp `Use when … / Do NOT use for …` frontmatter triggers, keep every `SKILL.md` under 500 lines, and bundle deterministic scripts.
4. **Harness Engineering for Agentic AI Coding Tools: An Exploratory Study** ([arXiv:2602.14690](https://arxiv.org/abs/2602.14690)) — Enforce safety and verification through hard permission harnesses and real validators/tests, not prose alone.
5. **A Dataset of Agentic AI Coding Tool Configurations** ([arXiv:2605.08435](https://arxiv.org/abs/2605.08435)) — Clean separation between global rules, specialized agents, reusable commands, and on-demand skills.
6. **How Do Developers Maintain and Evolve Their Agents' Instructions? An Empirical Study** ([arXiv:2606.25257](https://arxiv.org/abs/2606.25257)) — Counter the 6.1:1 additive bloat trap by actively pruning contradictions instead of endlessly appending rules.

---

## Key Engineering Insights

Full write-up in [docs/LESSONS_LEARNED.md](docs/LESSONS_LEARNED.md):

- **Anti-Mock-Illusion Gate:** Agents can pass 186/186 of their own `grep` tests while producing a config that crashes the real binary (`RC=255`). Every edit requires live binary validation (`<tool> -check`, `plutil -lint`, `zsh -n`, `testparm -s`, unit tests).
- **OpenCode Engine Gotchas:** Covers backslash-to-slash glob normalization (eliminating `process\.env` false positives), `opencode-snip` wrapper bypass defense, macOS `/tmp -> /private/tmp` rules, prompt-cache pinning per `sessionID`, and mobile iOS slash-command routing (both `agent:` and `model:` in frontmatter).
- **Strict-ZDR Multimodal Workflow:** Includes a full model modality matrix and local `pdftotext`/PNG extraction workflow so `[ZDR]` teams never fall back to non-ZDR models for PDFs.
- **5-Role Blueprint & No-Ceiling Testing:** Adaptive Triage, Explicit Contract Tables against parallel interface drift, the 2-Strike Root-Cause Rule, and Empirical Triage of reviewer claims.

---

## Disclaimer & Security Boundaries

- **There is no "0% risk":** LLMs are probabilistic. Hard permission rules dramatically lower the risk of catastrophic mistakes, but they never replace **Git commits**, **regular 3-2-1 backups**, or reading `ask` confirmation prompts before approving them.
- **Not legal advice:** The bundled `web-security-dsgvo` skill audits technical web security and privacy properties (XSS, headers, pre-consent CDNs/cookies) and does not replace qualified legal counsel for GDPR/Imprint/DPA compliance.
- **License:** MIT — see [LICENSE](LICENSE).
