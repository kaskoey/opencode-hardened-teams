# OpenCode Hardened Teams (ZDR Multi-Agent Blueprint · V2)

> **Transparency Notice (AI-Assisted Project):** The configuration, all agent definitions, custom skills, deterministic audit scripts, automated security tests, and documentation were **created, hardened, and documented with AI assistance**, then verified across **12 adversarial sandbox cycles** (including kernel-sealed macOS Seatbelt red-teaming and 3 independent cross-family security audits). Review `config/opencode.template.json`, `config/system-policies.*.json`, `install.sh`, and `system-hardening.sh` before deploying.

A hardened, research-backed multi-agent blueprint for **[OpenCode](https://opencode.ai)** (`v2.7.0`) featuring:

- **8 specialized teams (23 mechanically-locked agents):** All 5 OpenCode Go teams run exclusively on Zero-Data-Retention (`[ZDR]`)-labeled models with mechanical `subagent` allowlists; 3 isolated Free-tier teams (`0%` Go quota) cover non-sensitive everyday work and direct PDF/video uploads.
- **6-layer V2 mechanical defense (`policies` + default-`ask` `permissions`):** Replaces fragile allow-all blacklists with **un-overridable V2 `policies`** (`provider.use`, `plugin.use`, `mcp.use`, `skill.use`, `tool.use` — optionally installed as `root` at Precedence #2 via `system-hardening.sh`, including `--strict-zdr` mode), **default-`ask` for `shell` & `external_directory`** with a narrow read-only allowlist (exact safe `git diff` subforms only, zero raw `bash -n`/`zsh -n`/`plutil -lint`, `.git/*` edit-locked against Zero-Prompt RCE), Code Mode (`execute`) & `browser` disabled, `opencode-snip` removed, and remote `context7` MCP disabled by default for strict ZDR.
- **6 lean custom domain skills + 5 hardened read-only audit/syntax scripts:** Hard-pinned `PATH`, `O_NOFOLLOW` + `fstat S_ISREG`, `oc-syntax-check` wrapper (eliminating `bash -n +n -c` RO escapes), `--no-interpolate` Compose auditing (closing `.env` stderr leak oracles), multiline EN/DE prompt-injection scanning (incl. `.env.example`, `.ipynb`, section-aware `.git/config`, `.git/hooks` symlinks, and skipped-dir traps), and `CRITICAL` detection of rogue `.opencode/` dirs & repo `opencode.json` overrides.
- **Cost-benefit & quota optimized:** Built on real 5-hour Go quota math (`0.3x`–`0.6x` pool weights, `90–95%` prompt-cache efficiency, `#low` worker tuning, `steps: 14` Kimi cap, and a 6-team blind 3D WebGL championship) — see [docs/COST_AND_BENCHMARKS.md](docs/COST_AND_BENCHMARKS.md) and [docs/GAME_BENCHMARK_AUDIT.md](docs/GAME_BENCHMARK_AUDIT.md).
- **Automated CI & unit test suite:** Includes `tests/test_security_suite.py` (testing `scan.py`, `docker_audit.py`, V2 policy/permission layering, and all 23 agents) plus SHA-pinned GitHub Actions for unit tests and Gitleaks.
- **Grounded in 6 empirical 2026 research papers** on `AGENTS.md`, harness engineering, and AI agent skills (see [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md)).

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Architecture & Teams (8 Leads / 23 Agents)](#architecture--teams-8-leads--23-agents)
3. [Repository Structure](#repository-structure)
4. [Installation (User Install + Optional Root Hardening)](#installation-user-install--optional-root-hardening)
5. [Cost-Benefit & Blind 3D Visual Benchmark](#cost-benefit--blind-3d-visual-benchmark)
6. [Security Model, Automated Tests & Honest Limits](#security-model-automated-tests--honest-limits)
7. [Research Foundation (6 Papers)](#research-foundation-6-papers)
8. [Disclaimer & License](#disclaimer--license)

---

## Prerequisites

- **OpenCode CLI / Desktop / Server** (`v2.7.0` or newer with V2 `policies` & `permissions`)
- **OpenCode Go** (for `[ZDR]` teams `1`, `2`, `6`, `7`, `8`) and/or **OpenCode Free** (for `0%`-quota teams `3`, `4`, `5`)
- **Python 3** (used by `install.sh`, `oc-injection-scan`, `oc-docker-audit`, and `tests/test_security_suite.py`)
- Optional: Node.js / `npx` + Chromium / Google Chrome for live browser QA (`chrome-devtools-mcp`; omit with `--headless` on servers)

> **Model ID note:** Agents target current `opencode-go/*` and `opencode/*-free` model IDs. If you use other providers (Anthropic, OpenAI, Ollama, etc.), update `provider.use` in `policies` and the `model:` fields in `agents/*.md` and `commands/*.md`.

---

## Architecture & Teams (8 Leads / 23 Agents)

### Primary Leads (Mechanically Locked via YAML `subagent` Allowlists)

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

### Specialized Subagents (15 Mechanically-Locked Workers)

- **Read-Only Scouts (`edit: deny`, `subagent: deny`, narrow RO `shell` only):** `explorer-go`, `explorer-zdr`, `game-scout-go` (`glm-5.3-flash#low`, `[ZDR]`) · `explorer-free` (`muse-ember-1.1-free#low`)
- **Fast Coders / Engine Workers (`subagent: deny`):** `coder-go`, `coder-zdr`, `game-engine-go` (`deepseek-v4.1-flash#low`, `[ZDR]`) · `coder-free` (`muse-ember-1.1-free#medium`)
- **UI / 3D / Shader Visual Specialists (`subagent: deny`):** `designer-go`, `game-visuals-go` (`deepseek-v4.1-flash#low`, `[ZDR]` — `#low` avoids 30K+ reasoning stalls) · `game-visuals-free` (`deepseek-v4.1-flash-free#low`)
- **Cross-Family Adversarial Reviewers (`edit: deny`, `subagent: deny`, narrow RO `shell`, `steps: 18`):** `reviewer-go`, `reviewer-zdr`, `game-qa-go` (`hy4-flash#high`, `[ZDR]`) · `reviewer-free` (`hy4-flash-free#high`) — internal subagents emit reports strictly in pure ASCII English (eliminates CJK tokenizer slips and saves ~25% tokens; Primary Leads translate for the user).

Workflow slash commands: `/check` (pre-commit hygiene), `/review` (read-only git diff review), `/security` (web security & GDPR audit), `/slice` (vertical-slice feature build).

---

## Repository Structure

```text
.
├── README.md
├── LICENSE                                  # MIT License
├── install.sh                               # Safe user installer (--dry-run default, umask 077, atomic 0600, --headless, --with-context7)
├── system-hardening.sh                      # Optional root OS hardening (Precedence #2 policies + root-owned /usr/local/sbin/oc-*)
├── .github/workflows/
│   ├── gitleaks.yml                         # SHA-pinned Gitleaks secret scanning CI
│   └── security-tests.yml                   # SHA-pinned unit, scanner, auditor & V2 policy-layering CI
├── scripts/
│   └── generate_configs.py                  # Single-Source-of-Truth generator & CI drift gate (`--write` / `--check`)
├── tests/
│   └── test_security_suite.py               # Automated tests for scan.py, docker_audit.py, V2 policies/permissions & 23 agents
├── config/
│   ├── opencode.template.json               # Lean V2 policies + default-ask permissions template
│   ├── system-policies.desktop.json         # Root-owned Precedence #2 policies (macOS & Linux desktop)
│   ├── system-policies.headless.json        # Root-owned Precedence #2 policies (headless Linux servers)
│   ├── system-policies.strict-zdr.json      # Root-owned Precedence #2 policies (strict ZDR: denies non-ZDR Free provider)
│   ├── dcp.jsonc                            # Dynamic Context Pruning config
│   ├── AGENTS.mac.md                        # Compact global rules for macOS (36 lines, SSOT)
│   └── AGENTS.linux.md                      # Compact global rules for Linux servers (36 lines, SSOT)
├── agents/                                  # All 23 mechanically-locked agent definitions
├── commands/                                # All 12 slash commands
├── skills/                                  # 6 original hardened skills + 5 hardened read-only scripts
└── docs/
    ├── COST_AND_BENCHMARKS.md               # 5h Go quota formula, pool weights & token savings
    ├── GAME_BENCHMARK_AUDIT.md              # 6-team 3D WebGL blind championship + full 6-screenshot gallery
    ├── assets/game-benchmark/               # 6 metadata-free PNG viewport captures
    ├── LESSONS_LEARNED.md                   # Real-world engineering lessons, OpenCode V2 gotchas & 5-role blueprint
    ├── RESEARCH_PAPERS.md                   # Findings from 6 arXiv papers & exact implementation mapping
    ├── SECURITY_ARCHITECTURE.md             # 6-layer V2 defense, Seatbelt red-team before/after & honest engine limits
    ├── STRESS_TEST_LOG.md                   # Chronicle of all 12 sandbox cycles (~134 runs)
    └── OPTIONAL_SKILLS.md                   # Optional third-party skills & plugins
```

---

## Installation (User Install + Optional Root Hardening)

Both installers default to **`--dry-run`** and modify nothing until you pass `--apply`.

### Step 1 — Standard User-Level Install (`$HOME/.config/opencode`)

```bash
git clone <repo-url>
cd opencode-hardened-teams

# Preview planned changes (no writes)
./install.sh --dry-run

# Install on macOS or Linux desktop (strict ZDR: context7 omitted by default)
./install.sh --apply

# Headless Linux server (omits chrome-devtools MCP & visual-inspector plugin)
./install.sh --apply --os linux --headless

# Strict NDA/ZDR environment (blocks non-ZDR `opencode` Free provider in policies)
./install.sh --apply --strict-zdr

# Optional opt-in to external Context7 docs MCP (leaves strict ZDR for doc queries)
./install.sh --apply --with-context7
```

### Step 2 — Optional Root-Level OS Hardening (Recommended!)

Installs **un-overridable V2 `policies`** at Precedence #2 (`/Library/Application Support/opencode/opencode.json` on macOS or `/etc/opencode/opencode.json` on Linux, `root 644` — outranks malicious repo `opencode.json` and saved approvals) AND moves the 5 read-only scripts to root-owned **`/usr/local/sbin/oc-*`** (`root 755`, eliminating user-UID symlink/TOCTOU poisoning):

```bash
# Preview exact root actions & blast radius
./system-hardening.sh --dry-run

# Apply on macOS / Linux desktop (pass --headless on servers, --strict-zdr for ZDR-only, --allow-skill <name> for optional skills)
sudo ./system-hardening.sh --apply

# Re-run user installer once so agents & skills bind directly to /usr/local/sbin/oc-*
./install.sh --apply

# Rollback root hardening anytime
sudo ./system-hardening.sh --uninstall
```

Verify the effective merged configuration with `opencode debug config` and run the included test suite locally:

```bash
python3 -m unittest discover -s tests -v
```

---

## Cost-Benefit & Blind 3D Visual Benchmark

Full quota math and blind benchmark audit in [docs/COST_AND_BENCHMARKS.md](docs/COST_AND_BENCHMARKS.md) and [docs/GAME_BENCHMARK_AUDIT.md](docs/GAME_BENCHMARK_AUDIT.md).

Why we enforce a strict **logic vs. visual specialist split** (`coder-go` || `designer-go`): in a 6-team blind human playtest of identical offline 3D WebGL builds, **Creation E (`DeepSeek V4.1 Flash`, `0.39%` Go equiv.)** scored **`17/20` (`9/10` visuals, `42/42` tests)** while **Creation D (`GLM-5.3 + Muse`, ranked #1 `89/100` in automated code review!)** scored **`5/20` (`1/10` visuals)**:

| #1 Blind Winner — Creation E (`17/20` · `9/10` Visuals · `0.39%` Go equiv.) | #6 Blind Last — Creation D (`5/20` · `1/10` Visuals · Ranked #1 Code Review!) |
|---|---|
| ![#1 Creation E — DeepSeek V4.1 Flash](docs/assets/game-benchmark/01-creation-e-deepseek.png) | ![#6 Creation D — GLM-5.3 + Muse](docs/assets/game-benchmark/06-creation-d-glm-muse.png) |

*(See all 6 blind-playtested builds side-by-side in [docs/GAME_BENCHMARK_AUDIT.md](docs/GAME_BENCHMARK_AUDIT.md#3-visual-comparison-gallery-sorted-by-blind-rank).)*

---

## Security Model, Automated Tests & Honest Limits

Full before/after kernel-Seatbelt red-team table and engine-boundary breakdown in [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md):

1. **V2 `policies` (Precedence #2 / #4):** Hard-blocks rogue `provider.use` (`--strict-zdr` also blocks non-ZDR `opencode`), `plugin.use`, `mcp.use`, `skill.use`, `browser:*`, secret reads/edits (incl. `.git/*`, `.gitattributes`, `.gitmodules`, `.git-credentials`, `.pgpass`, `.my.cnf`, `id_ed25519`, uppercase APFS variants), credential CLIs (`security`, `gh auth token`, `git credential`, `gpg --export-secret*`, `opencode auth`, `pbpaste`), nuclear shell, and `git diff`/`git log`/`bash -n +n` traps.
2. **Default-`ask` `permissions`:** `shell` and `external_directory` default to `ask` with only a narrow read-only allowlist (exact safe `git diff` subforms only — no `git diff *`, no raw `bash -n *`/`zsh -n *`/`plutil -lint *`) — closing `$HOME`, `python3 -c`, `/usr/bin/curl`, `curl` GET, implicit `git diff --no-index`, `bash -n +n -c`, `cp /dev/null`, and `eval` without an unmaintainable blacklist.
3. **5 hardened read-only scripts (`/usr/local/sbin/oc-*`):** `oc-mac-net-audit` (`--offline` supported, IPv4+IPv6+MTU), `oc-linux-net-audit` (untruncated, cron/URL/`curl -u` secret redaction), `oc-syntax-check` (`O_NOFOLLOW`, secret-path guard, safe `--` wrapper for `sh`/`bash`/`zsh`/`plutil`), `oc-docker-audit` (`--env-file /dev/null --no-interpolate`, PyYAML + 4-space fallback, host bind-mount/`devices:`/`include:`/`extends:` checks), `oc-injection-scan` (`O_NOFOLLOW`, multiline EN/DE, `.env.example`/`.ipynb`/`.vue`, `.git/hooks` symlinks, section-aware `.git/config`, skipped-dir traps, `.opencode/` + repo `opencode.json` `CRITICAL` gate).
4. **Honest upstream OpenCode `v2.7.0` & operational limits (full details in [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md#4-empirically-verified-opencode-v270-engine--structural-limits-no-0-risk)):**
   - `grep`/`glob` match regex/pattern, not file paths -> **never open `$HOME` as your OpenCode Location**; keep plaintext secrets out of `~/Downloads` and repos.
   - `read` checks symlink names, not canonical targets -> run `oc-injection-scan` before opening unfamiliar repos.
   - A hostile repo's `opencode.json` can still re-expose Code Mode `execute`, override commands/options/versions of already-allowed desktop MCPs/plugins (`plugin.use` matches unversioned package names), and `.opencode/agents/` can shadow agent frontmatters -> **always run `oc-injection-scan <repo>` BEFORE opening an untrusted repo** (flags all of these as `CRITICAL`).
   - **macOS APFS case-insensitivity:** OpenCode `v2.7.0` loads mixed-case `OpEnCoDe.JsOn` on default case-insensitive APFS while wildcard matching is case-sensitive on macOS (unaffected on Linux `ext4`; put untrusted repos on a Case-Sensitive APFS volume on macOS if needed).
   - **No runtime OS sandbox** for user-approved `ask` commands (`npm test`, `pytest`, etc.); desktop `chrome-devtools-mcp` and 3 pinned npm plugins remain in the TCB (use `--headless` when browser QA is unneeded, `--strict-zdr` for strict NDA work, and containers/VMs for untrusted code execution). Agents are instructed via `AGENTS.md` to explain every `ask` command in 1–2 plain-language lines beforehand and never emit dummy probes (`true`, `echo noop`).

---

## Research Foundation (6 Papers)

Full mapping in [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md):
1. [arXiv:2602.11988](https://arxiv.org/abs/2602.11988) — *Evaluating AGENTS.md* (no blind `/init`; compact non-obvious invariants only)
2. [arXiv:2601.20404](https://arxiv.org/abs/2601.20404) — *Impact of AGENTS.md on Efficiency* (concise English instructions cut tokens & turns)
3. [arXiv:2607.00911](https://arxiv.org/abs/2607.00911) — *How AI Agent Skills Are Written & Maintained* (`< 500` lines, sharp triggers, bundled scripts)
4. [arXiv:2602.14690](https://arxiv.org/abs/2602.14690) — *Harness Engineering for Agentic Coding Tools* (mechanical policies & real validators over prose)
5. [arXiv:2605.08435](https://arxiv.org/abs/2605.08435) — *Dataset of Agentic Tool Configurations* (clean global/agent/command/skill separation)
6. [arXiv:2606.25257](https://arxiv.org/abs/2606.25257) — *Maintaining Agents' Instructions* (actively prune contradictions vs. 6.1:1 bloat)

---

## Disclaimer & License

- **No "0% risk":** LLMs are probabilistic and coding agents need workspace write access. Mechanical policies reduce blast radius dramatically, but never replace **Git history**, **3-2-1 backups**, pre-open `oc-injection-scan` checks, or reading `ask` prompts before approving them.
- **Not legal advice:** `web-security-dsgvo` checks technical security/privacy hygiene and does not replace legal counsel.
- **License:** MIT — see [LICENSE](LICENSE).
