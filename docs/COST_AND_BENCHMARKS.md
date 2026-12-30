# Cost-Benefit Optimization, Quota Math & Benchmarks

This multi-agent architecture was designed not only for safety, but also for **maximum quality per token and per quota percent** — backed by real token-log accounting, prompt-cache measurements, and blind head-to-head benchmarks.

---

## 1. The OpenCode Go 5-Hour Quota Formula

OpenCode Go (Base `$10/month`, `Use balance: Off`) allocates a shared weighted 5-hour window of **`$12.00` weighted** (`20%` of the `$60` base tier). Each model belongs to a monthly pool with a pool weight of `60 / Monthly_Pool_USD`:

$$\text{5h Go Quota \%} = \text{Raw USD Cost} \times \frac{500}{\text{Monthly\_Pool\_USD}}$$

- **Empirical verification:** Predicted usage from local token logs = **`41.11%`**, actual billed usage from Console CSV export = **`41.21%`** (`0.10%` accuracy).
- **Hidden leverage trap:** Models with small monthly pools (e.g. `$15` pool = **`4.0x`** weight) burn **4x to 13x more 5-hour quota per raw dollar** than `$100` (`0.6x`) or `$200` (`0.3x`) pool models — even when their raw USD cost looks cheap!

---

## 2. Empirical Model Cost, Weight & Sweet-Spot Matrix

| Model | ZDR | Pool / Weight | Measured Efficiency / Limits | Sweet-Spot Variant | Assigned Role | Key Cost & Latency Notes |
|---|:---:|---:|---|---|---|---|
| `opencode-go/glm-5.3` | **Yes** | `$200` / **0.3x** | `~95%` prompt cache · `2.6K/5h` | **`#high`** | Primary Lead (`1 - Go-To Daily`, `2 - Games`, `8 - System/Server/Privacy`) | Cheapest flagship reasoning per quota % (`0.3x` weight); avoid `#max` (55K reasoning stalls) |
| `opencode-go/deepseek-v4.1-flash` | **Yes** | `$100` / **0.6x** | `~91%` prompt cache · `43K/5h`, `1M ctx` | **`#high`** (Lead Audit) · **`#low`** (Workers/UI) | Lead `7 - Go Champion ZDR`; workers `coder-*`, `designer-go`, `game-*` | **~35x cheaper than Kimi** and +3 to +8 higher blind visual scores; `#low` on workers prevents 30K–67K reasoning stalls |
| `opencode-go/glm-5.3-flash` | **Yes** | Go-Tier | `$0.15/$0.50` (`$0.03` cache) · `6.3K/5h`, `1M ctx` | **`#low`** | Read-only scouts (`explorer-*`, `game-scout-go`) & `compaction` | Native text + image + video; `#high` stalls 20K–39K tokens -> keep strictly on `#low` |
| `opencode-go/hy4-flash` | **Yes** | Go-Tier | `$0.07/$0.281` (`$0.003` cache) · `61K/5h`, `1M ctx` | **`#none`** (Title/Summary) · **`#high`** (Review) | Cross-family reviewers (`reviewer-*`, `game-qa-go`) & `title`/`summary` | Ultra-low cost & massive `61K/5h` ceiling; English-only subagent output cuts output tokens ~25% |
| `opencode-go/kimi-k3.1-pro` | **Yes** | `$60` / **1.0x** | `588/5h`, `1M ctx`, text + image + video | **`#high`** (`steps: 14`) | `6 - Special Vision & Architecture` | Without `steps: 14` cap, burns `10.6–13.4%` quota per app -> capped & forced to delegate bulk work |
| Free Tier (`deepseek-v4.1-flash-free`, `muse-ember-1.1-free`, `hy4-flash-free`) | No | Free / **0.0x** | `0%` Go quota · `~34M` tokens / rolling 24h cap | `DeepSeek#high/#low`, `Muse#low/#med`, `Hy4#high` | Teams `3`, `4`, `5` (`0%` quota & direct PDF/video uploads) | Zero Go quota cost; clearly separated from `[ZDR]` Go teams |

*(Note: `$15`-pool / `4.0x`-weight models such as `gemini-4-argon` or `gpt-6-luna` are intentionally excluded from all default teams because a single long session can consume 6%–90% of the entire 5-hour window, and they are non-ZDR.)*

---

## 3. Blind Head-to-Head Benchmark & Resulting Optimizations

Six multi-agent configurations independently built the same offline, zero-CDN 3D WebGL application from scratch, cross-reviewed each other blind (12 peer reviews), and were then playtested blindly (`A–F`) for both visual craft and real gameplay functionality. Full methodology and 7-point refactor audit: [GAME_BENCHMARK_AUDIT.md](GAME_BENCHMARK_AUDIT.md).

| Configuration (Before -> After Optimization) | Blind Visuals | Blind Function | Blind Total | Unit Tests | Quota Before -> After | Key Optimization Applied |
|---|---:|---:|---:|---:|---:|---|
| **`3 - Free Champion`** *(+ ZDR twin `7 - Go Champion ZDR`)* | **9/10** | **8/10** | **17/20** | **42/42** | `0.0%` *(ZDR: `~0.4–0.8%`)* | Clear overall winner -> promoted `deepseek-v4.1-flash` to UI/3D specialist across all teams |
| **`6 - Special Vision & Architecture (Kimi)`** | 6/10 | 6/10 | 12/20 | 24/24 | `13.02%` -> **`~2.0–3.0%`** | Added hard `steps: 14` cap, delegated UI to `designer-go`, capped reviewer to max 1x |
| **`2 - Games (Go)`** | 5/10 | 5/10 | 10/20 | 29/29 | `14.20%` -> **`~1.0–1.3%`** | Replaced uncapped Kimi visuals (`13.37%` alone) with `game-visuals-go` (`~0.4%`) -> **~11x cheaper** |
| **`4 - Free Daily & PDF-Video`** | 4/10 | 5/10 | 9/20 | 11/11 | `0.0%` | Routed visible UI/3D work to `game-visuals-free` instead of plain Muse UI |
| **`5 - Games Free & Video`** | 3/10 | 5/10 | 8/20 | 13/13 | `0.0%` | Added `game-visuals-free` + mandatory cross-family review gate |
| **`1 - Go-To Daily (85%)`** | 1/10 | 4/10 | 5/20 | 22/22 | `3.30%` -> **`~0.2–1.5%`** | Ranked #1 (`89/100`) in code review but last in visuals before surgery -> added `designer-go` (`~0.4%`) |

---

## 4. Six Concrete Token- & Cost-Saving Mechanisms Built In

1. **English SSOT instructions (zero bloat):** Global `AGENTS.md` (35 lines) + lean role prompts cut per-turn instruction overhead by ~34% and align with subword tokenization efficiency (English averages ~1 token/word vs. 2–3 subword tokens for long compound words in other languages).
2. **Context Firewall (Planner-Executor delegation):** Leads never read 20+ files directly into expensive flagship context — cheap read-only scouts (`explorer-*`) return compact `<= 25 line` `file:line` briefs, and Leads do not re-read clean summaries.
3. **Max 1x Cross-Family Review Gate:** Reviewers (`steps: 18`) batch all reads into 1–2 parallel turns and run at most once per task, eliminating redundant review loops.
4. **Dynamic Context Pruning (`opencode-dcp`):** `@tarquinen/opencode-dcp` (`config/dcp.jsonc`, `autoUpdate: false`) prunes stale tool outputs only on truly large Primary Lead sessions (`minContextLimit: 140000`, `maxContextLimit: 240000`, `nudgeFrequency: 15`) while protecting user messages — with `"allowSubAgents": false` so short subagents and normal sessions keep their 90–95% prompt cache intact (without rewriting shell commands; `opencode-snip` was removed in V2 hardening to keep the permission TCB minimal).
5. **Reasoning-Effort Right-Sizing (`#low` vs `#high` vs `#none`):**
   - `#high` reserved for Lead architecture, debugging, and adversarial audits (`glm-5.3#high`, `deepseek-v4.1-flash#high`, `hy4-flash#high`).
   - `#low` enforced on scouts, coders, and visual workers to eliminate 30K–67K reasoning-token stalls.
   - `#none` used for trivial session `title` and `summary` generation (`hy4-flash#none`).
6. **90–95% Prompt-Cache Reuse:** Keeping static global rules short and loading domain skills strictly on demand (`Use when … / Do NOT use for …`) maximizes provider prefix caching across multi-turn sessions.

---

## 5. Typical Quota Consumption per Task

| Task Type | Recommended Team | Typical 5h Go Quota |
|---|---|---:|
| Everyday bug fix / script / config audit (1–5 files) | `1 - Go-To Daily (85%)` or `8 - System, Server & Privacy` | **`~0.2–0.5%`** |
| Full multi-file web app or 3D WebGL game | `1 - Go-To Daily (85%)` or `2 - Games (Go)` | **`~1.0–1.5%`** |
| Deep security audit / UI craft on 1M ZDR context | `7 - Go Champion ZDR (Design & Audit)` | **`~0.4–0.8%`** |
| Direct screenshot/video flagship architecture | `6 - Special Vision & Architecture (Kimi)` | **`~2.0–3.0%`** *(capped)* |
| Non-sensitive drafts, audits, PDF/video uploads | `3 - Free Champion` / `4 - Free Daily` / `5 - Games Free` | **`0.0%`** *(rolling 24h Free cap)* |
