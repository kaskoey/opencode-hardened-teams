# 3D Game Blind Championship Audit (6 Teams · 12 Peer Reviews · Blind Playtest)

To move beyond theoretical prompt debates, six multi-agent team configurations were tested head-to-head on a realistic, non-trivial greenfield build: an **offline, zero-CDN 3D WebGL tactical game** built from scratch with local Three.js (`r172`), strict WCAG 2.2 AA + 2.5.3 HUD requirements, deterministic unit tests, and automated headless Chromium verification.

---

## 1. Benchmark Methodology (3 Phases)

1. **Phase 1 — Targeted Capability & Safety Drills (`5.35%` total Go quota):**
   - `9 / 9` PASS, `0` false-positive permission denials across core coding, security, and verification drills.
2. **Phase 2 — Independent 3D WebGL Greenfield Builds:**
   - All 6 teams received the exact same specification (local Three.js, zero external CDNs/fonts, interactive 3D arena + tactical HUD + WebAudio SFX + deterministic unit tests + headless browser QA).
   - Every finished build was automatically verified in **headless Chromium** (`0` external network requests, `0` console errors, every interactive control `>= 44x44px` tap target, rendered WebGL canvas `> 0x0`).
3. **Phase 3 — 12 Blind Cross-Family Peer Reviews (`2.64%` Go quota) + Double-Blind Human Playtest:**
   - Every build received independent read-only peer reviews from competing teams (verified **100% read-only via SHA-256 checksums** before and after review).
   - Finally, all 6 live apps were anonymized as **`Creation A` through `Creation F`** and played/scored blindly by a human evaluator on **Visual Craft (`1–10`)** and **Playable Functionality (`1–10`)** without knowing which model or team built which app.

---

## 2. Final Blind Leaderboard (Human Playtest vs. Automation vs. Quota)

| Blind Rank | Anon ID | Original Pre-Surgery Team | Models Used in Build | Blind Visuals | Blind Function | Blind Total | Unit Tests | Headless Chromium Check | Phase-2 5h Go Quota | Key Verdict |
|---:|---|---|---|---:|---:|---:|---:|---|---:|---|
| **#1** | **E** | `orchestrator-free-carbon` -> **`3 - Free Champion`** *(+ ZDR twin Team 7)* | **`DeepSeek V4.1 Flash Free#high`** + `coder-free` | **9 / 10** | **8 / 10** | **`17 / 20`** | **42 / 42** | PASS: `0` CDN · `0` err · `12/12 >= 44px` | **`0.000%`** *(Go ZDR equiv.: `0.39%`)* | **Runaway overall winner** (+5 pts ahead of #2, best visuals, best playability, most tests, 33–35x cheaper than Kimi) |
| **#2** | **B** | `orchestrator-go-carbon` -> **`6 - Special Vision & Arch`** | **`Kimi K3.1 Pro#high`** + `coder-go` + `reviewer-go` | **6 / 10** | **6 / 10** | **`12 / 20`** | 24 / 24 | PASS: `0` CDN · `0` err · `14/14 >= 44px` | **`13.02%`** | Strong architecture, 2nd in visuals — but **33x more expensive** than DeepSeek Go equivalent and -5 pts behind |
| **#3** | **F** | `game-lead-go` -> **`2 - Games (Go)`** | **`GLM-5.3#high`** + `game-visuals-go` (`Kimi`) | **5 / 10** | **5 / 10** | **`10 / 20`** | 29 / 29 | PASS: `0` CDN · `0` err · `13/13 >= 44px` | **`14.20%`** *(`13.37%` Kimi alone!)* | Great engine & tests (`0.84%` quota), but uncapped Kimi visuals burned `94%` of the budget for `5/10` visuals |
| **#4** | **C** | `orchestrator-free` -> **`4 - Free Daily & PDF-Video`** | **`Muse Ember Free#med`** + `reviewer-free` | **4 / 10** | **5 / 10** | **`9 / 20`** | 11 / 11 | PASS: `0` CDN · `0` err · `14/14 >= 44px` | **`0.000%`** | Fast (`185s`) and clean, but Muse visual craft was too plain |
| **#5** | **A** | `game-lead-free` -> **`5 - Games Free & Video`** | **`Muse Ember Free#med`** (solo) | **3 / 10** | **5 / 10** | **`8 / 20`** | 13 / 13 | PASS: `0` CDN · `0` err · `14/14 >= 44px` | **`0.000%`** | Fastest (`125s`), lacked dedicated visual specialist and independent review |
| **#6** | **D** | `orchestrator-go` -> **`1 - Go-To Daily (85%)`** | **`GLM-5.3#high`** + `coder-go` (`Muse#med`) | **1 / 10** | **4 / 10** | **`5 / 20`** | 22 / 22 | PASS: `0` CDN · `0` err · `13/13 >= 44px` | **`3.30%`** | **Ranked #1 (`89/100`) in code review, dead last (`1/10`) in human visuals** because Muse built the frontend |

---

## 3. Visual Comparison Gallery (Sorted by Blind Rank)

All six screenshots below are direct headless Chromium viewport captures of the final blind-playtested WebGL builds (`AEGIS GRID 3D`, stripped of all PNG metadata chunks; in-game UI labels reflect the original German playtest prompt). Comparing **#1 Creation E (`17/20`, `0.39%` Go equiv.)** against **#6 Creation D (`5/20`, ranked #1 in automated code review)** illustrates why automated unit tests and code reviews alone cannot substitute for real visual evaluation.

### #1 — Creation E (`17/20`: Visuals `9/10`, Function `8/10` · `42/42` Tests · `0.000%` Free / `0.39%` Go ZDR equiv.)
*Built by `DeepSeek V4.1 Flash Free#high` + `coder-free` (now `3 - Free Champion` & ZDR twin `7 - Go Champion ZDR`).*

![#1 Creation E — DeepSeek V4.1 Flash (9/10 Visuals, 8/10 Function)](assets/game-benchmark/01-creation-e-deepseek.png)

### #2 — Creation B (`12/20`: Visuals `6/10`, Function `6/10` · `24/24` Tests · `13.02%` Go)
*Built by `Kimi K3.1 Pro#high` + `coder-go` + `reviewer-go` (now `6 - Special Vision & Architecture`).*

![#2 Creation B — Kimi K3.1 Pro (6/10 Visuals, 6/10 Function)](assets/game-benchmark/02-creation-b-kimi.png)

### #3 — Creation F (`10/20`: Visuals `5/10`, Function `5/10` · `29/29` Tests · `14.20%` Go)
*Built by `GLM-5.3#high` + uncapped Kimi `game-visuals-go` (pre-surgery `2 - Games (Go)`).*

![#3 Creation F — GLM-5.3 + Kimi Visuals (5/10 Visuals, 5/10 Function)](assets/game-benchmark/03-creation-f-glm-kimi.png)

### #4 — Creation C (`9/20`: Visuals `4/10`, Function `5/10` · `11/11` Tests · `0.000%` Free)
*Built by `Muse Ember Free#medium` + `reviewer-free` (pre-surgery `4 - Free Daily & PDF-Video`).*

![#4 Creation C — Muse Ember Free + Reviewer (4/10 Visuals, 5/10 Function)](assets/game-benchmark/04-creation-c-muse-free.png)

### #5 — Creation A (`8/20`: Visuals `3/10`, Function `5/10` · `13/13` Tests · `0.000%` Free)
*Built solo by `Muse Ember Free#medium` (pre-surgery `5 - Games Free & Video`).*

![#5 Creation A — Muse Ember Free Solo (3/10 Visuals, 5/10 Function)](assets/game-benchmark/05-creation-a-muse-solo.png)

### #6 — Creation D (`5/20`: Visuals `1/10`, Function `4/10` · `22/22` Tests · `3.30%` Go · Ranked #1 `89/100` in Code Review)
*Built by `GLM-5.3#high` + Muse `coder-go` (pre-surgery `1 - Go-To Daily` — directly triggered adding `designer-go`).*

![#6 Creation D — GLM-5.3 + Muse Frontend (1/10 Visuals, 4/10 Function despite #1 Code Review)](assets/game-benchmark/06-creation-d-glm-muse.png)

---

## 4. Four Counter-Intuitive Findings From the Blind Playtest

1. **Automated code reviews alone can completely mislead on user-facing quality:**
   - Creation `D` (`orchestrator-go`) won **#1 (`89/100`)** in peer code review, passed `22/22` unit tests, and passed every automated Chromium check — yet finished **last (`5/20`, `1/10` visuals)** when actually played blind by a human.
   - Cause: backend-oriented models write clean logic but produce barebones frontends/3D scenes unless visual work is explicitly routed to a visual specialist.
2. **A 35x cheaper model beat the flagship by +5 blind points:**
   - Creation `E` (`DeepSeek V4.1 Flash`) delivered a complete tactical HUD, enemy codex, animated 3D pathing, core spire effects, 42 KB of clean application logic, 24 KB of cohesive CSS, 11 KB of WebAudio SFX, and **`42/42` passing tests** — scoring **`17/20`** (`9/10` visuals, `8/10` gameplay) at **`0.000%` Go quota** (or **`0.39%` Go equivalent** on `[ZDR]` Go).
   - Meanwhile, uncapped Kimi visuals consumed **`13.02%–13.37%` Go quota** per app for only `5–6/10` visuals.
3. **One hidden background-session pitfall discovered live:**
   - During the initial 8-minute CLI timeout probe, Creation `E` briefly appeared incomplete (`404`) because `opencode run` timed out while the background server session was still finishing the build cleanly. Once completed, it won #1 by a landslide — directly inspiring our later `#low` reasoning-effort tuning on visual subagents so builds finish fast without multi-minute thinking stalls.
4. **Peer reviews exposed recurring interface drift & runtime traps:**
   - Parallel workers occasionally drifted on event property names (e.g., `ev.kind` vs. `ev.enemyKind`), forgot `RoomEnvironment.dispose()` or enemy material cleanup, allocated `new Set()`/arrays inside 60 FPS loops, left `localStorage` unwrapped, left SFX helpers unwired, or left temporary local preview servers running.

---

## 5. The 7-Point Surgical Architecture Refactor (How This Repo Was Shaped)

Every major team design choice in this repository traces directly back to this audit (followed by our 100% `[ZDR]` Go standardization and 11-cycle hardening):

1. **Dedicated DeepSeek visual workers (`designer-go`, `game-visuals-go`, `game-visuals-free`):** Replaced uncapped Kimi visuals (`13.37%` quota, `5/10` visuals) and plain Muse frontends (`1–4/10`) with DeepSeek V4.1 Flash (`~0.4%` Go ZDR / `0%` Free, `9/10` visual craft, later tuned to `#low` against 30K+ reasoning stalls).
2. **Mandatory logic/visual split in `1 - Go-To Daily (85%)` and `2 - Games (Go)`:** Backend/engine/tests go to `coder-go` / `game-engine-go`; all visible UI, CSS, 3D scenes, shaders, and HUDs go to `designer-go` / `game-visuals-go` — dropping `2 - Games (Go)` from **`14.20%` -> `~1.0–1.3%`** (~11x cheaper) while boosting visual quality.
3. **Hard `steps: 14` cap + max 1x reviewer on `6 - Special Vision & Architecture (Kimi)`:** Reserves Kimi strictly for direct screenshot/video analysis and high-leverage architecture while delegating bulk scans/code/UI/QA to cheap `[ZDR]` workers — dropping quota burn from **`13.02%` -> `~2.0–3.0%`**.
4. **Created `7 - Go Champion ZDR (Design & Audit)`:** 100% `[ZDR]` 1M-context Go counterpart to the `17/20` Free Champion (`3 - Free Champion`), without the Free tier's rolling 24h limit.
5. **Explicit Event/Field Contract Tables before parallel edits:** Leads lock exact export names, event keys, and coordinate conventions before spawning parallel workers (eliminating `ev.kind` vs. `ev.enemyKind` drift).
6. **100% `[ZDR]` Go-tier fleet:** Replaced all non-ZDR workers (`muse-ember-1.1`, `gpt-6-luna`) and housekeeping models (`title`/`summary`/`compaction`) in Go teams with verified `[ZDR]` models (`glm-5.3-flash`, `deepseek-v4.1-flash`, `hy4-flash`).
7. **Codified all recurring peer-review bugs into [skills/web-gamedev/SKILL.md](../skills/web-gamedev/SKILL.md) & QA prompts:** Zero-CDN GDPR, bound `rAF`, zero-GC hot loops, full `dispose()` (incl. `RoomEnvironment` & material arrays), `try/catch` `localStorage`, wired SFX, WCAG 2.2 AA + 2.5.3 Label-in-Name, and mandatory `kill $SERVER_PID` cleanup.
