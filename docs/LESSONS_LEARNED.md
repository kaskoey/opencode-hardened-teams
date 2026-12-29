# Real-World Engineering Lessons, OpenCode Gotchas & Blueprint

Beyond configs and permission rules, building and stress-testing this multi-agent setup uncovered a series of non-obvious failure modes in LLMs, OpenCode itself, macOS/Linux tooling, and browser runtimes. Every lesson below is directly encoded into the agents, skills, and rules in this repository.

---

## 1. The "Green Self-Tests, Dead Config" Illusion (Anti-Mock-Illusion Gate)

During our first deep sysadmin benchmark (a 26-file homelab snapshot with 13 hidden real-world traps and zero hint comments), an agent wrote a full config rebuild and passed **186 / 186 of its own `grep`-based tests**.

When we ran the **actual binary** (`dnscrypt-proxy -check`) against the generated config, it crashed immediately with `FATAL RC=255`:
- The model had hallucinated plausible-looking config keys (`block_unqualified_dn`, `cache_file`, `cache_size_max`) and an invalid `[forwarding_rules]` TOML section from memory.
- Its own `grep` tests only checked that those invented keys existed!
- Similarly, a shell wrapper assumed Linux paths (`/usr/bin/wg-quick`, `ifconfig hometunnel`) that do not exist on macOS (where SIP protects `/usr/bin` and WireGuard interfaces are named `utunN`).

**Permanent rule baked into our agents:**
- Never accept grep-only or mock-only verification for configs, daemons, or scripts.
- Always validate against the **real binary** (`<tool> -check`, `plutil -lint`, `zsh -n`, `testparm -s`, `docker compose config -q`, `swiftc -typecheck`, `node --check`) — plus a **negative control** when feasible so broken validators cannot pass silently.
- Never trust README claims over live runtime state: inspect `*.d/*` drop-in overrides, `include` files, running process arguments (`ps aux`), and container-internal crontabs (`/var/spool/cron/crontabs/root`).

---

## 2. Why the Context Firewall Cut Cost by 3.6x (and Prevented Runaways)

Comparing an early Lead run (without enforced delegation) against the hardened Planner-Executor protocol on the exact same 26-file / 13-trap sysadmin rebuild:

| Metric | Before (Lead worked solo) | After (Enforced Context Firewall) |
|---|---:|---:|
| Lead steps / context | `99` steps · `112K` context · 5x compactions | Parallel scouts + coders + 1x reviewer |
| Scout cost | *(not used)* | `3` parallel `explorer-zdr` calls = **`$0.018` total** (~2 min) |
| Total run cost | `$3.08` (`~7.7%` 5h Go quota) | **`$0.85`** (**3.6x cheaper**) |
| Final test suite | 186 grep checks (real binary crashed) | **`364 PASS / 0 FAIL`** (incl. real binary `-check` `RC=0`) |

**Three subagent failure modes discovered and fixed along the way:**
1. **Unintended Remote SSH during Local Sandboxes:** A read-only reviewer once SSH'd to a real server just to double-check a network interface name (`eth0` vs. predictable interface naming). **Fix:** Explicit hard boundary in all subagent files AND mandatory propagation from every Lead on local/sandbox tasks (`"HARD BOUNDARY: NO files/temp dirs outside <workdir>, NO sudo, NO ssh/scp to remote hosts!"`) -> verified `0` SSH calls across all subsequent runs.
2. **Reasoning Runaways on `#high` Workers:** `glm-5.3-flash#high` burned 20K–39K reasoning tokens (12–17 minutes per worker!) and `deepseek-v4.1-flash#high` burned up to 67K reasoning tokens when tasked with coding or UI generation. **Fix:** Workers receive concrete contracts from `#high` Leads and run on **`#low`** — cutting latency 3–10x while maintaining full output quality.
3. **`empty-response` on Long Sequential Review Loops:** Cross-family `hy4-flash#high` occasionally aborted with `empty-response` after ~30 sequential tool calls (`>2M` cached tokens). **Fix:** Cap reviewers at `steps: 18` and enforce **1–2 parallel read batches** -> reviews now finish cleanly in 35–85s with zero empty aborts.

---

## 3. Critical OpenCode Engine Gotchas (`v2.6.7` / `v2.7.0`)

Hard-won quirks of OpenCode's permission matcher, CLI, and server runtime:

1. **Allow-all blacklists fail against V2 semantics (`permissions` vs. `policies`, `$HOME`, `grep`, `execute`):**
   - Live kernel-Seatbelt red-teaming (`MECH1`–`MECH6`) proved that a 1,265-rule allow-all blacklist is fundamentally bypassable: a 5-line malicious repo `opencode.json` (`permissions: allow * *`) overrides all global `permissions`, `shell` rules do not expand `$HOME`, `grep`/`glob` match the regex/pattern rather than file paths, Code Mode (`execute`) offers raw `fetch()` HTTP POST outside `shell`, and `git diff --output` / `--no-index` / `--ext-diff` are NOT read-only!
   - **Fix in V2:** Replaced the allow-all blacklist with **Layer 1 V2 `policies`** (root-owned Precedence #2 via `system-hardening.sh` + global fallback) + **Layer 2 default-`ask` `shell` & `external_directory`** with a narrow read-only allowlist and closed final `deny` block, plus mechanical `subagent` & read-only locks in all 23 `agents/*.md`.
2. **Command-rewriting plugins (`opencode-snip`) belong outside the security TCB:**
   - `opencode-snip` runs in-process and rewrites shell commands (`snip ...`) before permission evaluation, complicating every shell rule and enlarging the trust boundary.
   - **Fix:** Removed `opencode-snip` completely (`opencode-dcp` already handles context pruning without mutating shell commands) and whitelisted only strictly needed plugins via `plugin.use`.
3. **Backslash-to-slash glob normalization (`\` -> `/`):**
   - OpenCode normalizes `\` to `/` when matching permission globs, so overly broad regex/path patterns can cause false positives on source-code terms like `process\.env`. Keeping secret rules focused on canonical `read`/`edit` paths + `*.env.example`/`.sample`/`.template` lifts avoids false positives while closing real secret reads.
4. **macOS `/tmp` -> `/private/tmp` symlink:**
   - Avoid blanket denies on `/private*` that break `/tmp`; target specific sensitive subpaths (`/private/etc/shadow`, etc.) instead.
5. **CLI & daemon lifecycle quirks:**
   - Wait **3–5 seconds** after restarting the OpenCode service before firing automated CLI runs so the async model/command catalog finishes loading.
   - Killing a timed-out `opencode run` CLI process does **not** automatically cancel the in-flight session on the background server — restart the service if you need a hard abort.
   - Pipe `opencode session list | cat` in scripts to avoid the interactive pager.
6. **Prompt-cache discipline for dynamic routing (`SessionModelResolve`):**
   - If you ever write a custom OpenCode plugin using `SessionModelResolve`, pin the resolved model **once per `sessionID`**. Switching models mid-session invalidates the **92–95% prompt-cache hit rate** and multiplies costs.
7. **Mobile / iOS App Slash-Command Trick:**
   - Native mobile OpenCode clients do not yet expose a full custom-agent dropdown (upstream GitHub Issue `#68015`).
   - All 8 team slash commands (`/goto`, `/games`, `/free`, `/pdf`, `/games-free`, `/vision`, `/champion`, `/syspro`) set **both `agent:` and `model:`** (including `#high`/`#medium` variants) in YAML frontmatter, so every team works identically from mobile or CLI regardless of the UI model selector.

---

## 4. Model Modality Matrix & Strict-ZDR PDF Workflow

Not every model supports images, video, or PDFs natively:

| Model | ZDR | Text | Images | Video | Native PDF |
|---|:---:|:---:|:---:|:---:|:---:|
| `opencode-go/glm-5.3` | **Yes** | Yes | No | No | No *(delegates to `explorer-*`)* |
| `opencode-go/glm-5.3-flash` | **Yes** | Yes | **Yes** | **Yes** | No *(local `pdftotext` / PNG)* |
| `opencode-go/deepseek-v4.1-flash` | **Yes** | Yes | **Yes** | No | No *(local `pdftotext` / PNG)* |
| `opencode-go/hy4-flash` | **Yes** | Yes | **Yes** | No | No |
| `opencode-go/kimi-k3.1-pro` | **Yes** | Yes | **Yes** | **Yes** | No *(delegates to `explorer-go`)* |
| `opencode/muse-ember-1.1-free` | No | Yes | **Yes** | **Yes** | **Yes** *(direct drag-and-drop)* |

**Strict-ZDR PDF rule:** Under `[ZDR]` Go teams (`1`, `2`, `6`, `7`, `8`), agents **never** silently fall back to non-ZDR PDF-capable models. Instead, they extract text locally (`pdftotext` / Python) or render pages to local PNGs for `[ZDR]` vision scouts (`glm-5.3-flash` / `deepseek-v4.1-flash` / `kimi-k3.1-pro`). For non-sensitive direct PDF/video drag-and-drop, Teams `4` and `5` (`muse-ember-1.1-free`) handle all four modalities natively at `0%` Go quota.

---

## 5. Six Recurring Real-World Web & 3D Game Agent Bugs

Across blind builds and audits, these six bug classes appeared repeatedly even when unit tests passed — all six are now codified directly into [skills/web-gamedev/SKILL.md](../skills/web-gamedev/SKILL.md) and reviewer checklists:

1. **Pre-consent external CDNs (GDPR/ePrivacy leaks):** Agents love inserting `fonts.googleapis.com`, `cdn.jsdelivr.net`, `unpkg.com`, `esm.sh`, or `gstatic` Draco decoders. Always enforce local assets + `data:,` favicon.
2. **Unbound Browser Web APIs (`Illegal invocation`):** Passing `requestAnimationFrame` or `this.loop` unbound passes Node unit tests yet throws `TypeError` on Frame 1 in real browsers. Always bind `rAF`/`cAF` and class callbacks.
3. **Hot-loop GC churn & partial `dispose()`:** Allocating `new THREE.Vector3()` / `new THREE.Raycaster()` / `new THREE.Matrix4()` inside 60 FPS loops causes stutter; forgetting `RoomEnvironment.dispose()`, material arrays, textures, `DRACOLoader.dispose()`, named event listeners, and `renderer.dispose()` exhausts WebGL contexts.
4. **Brittle `localStorage` & unwired WebAudio:** Bare `localStorage.getItem()` crashes in Safari Private mode / sandboxed iframes (always wrap in `try/catch`); `AudioContext` must resume on user gesture and generated SFX helpers must actually be wired to gameplay events.
5. **Accessibility & DOM XSS traps:** Role-less `<div onclick>`, buttons `< 44x44px`, `aria-label` overriding visible text (WCAG 2.5.3 Label-in-Name failure), `*:focus { outline: none }`, and `innerHTML` sinks.
6. **Orphan local HTTP servers:** Live browser QA must always clean up temporary preview servers (`kill $SERVER_PID`) before returning.

---

## 6. Reusable 5-Role Blueprint & "No-Ceiling" Testing Guide

If you adapt this repository to other models or providers, keep these five structural principles intact:

1. **5-Role Separation:**
   - **Lead (`primary`, `#high`):** Triage, contracts, architectural judgment, final empirical triage.
   - **Scout (`subagent`, `edit: * -> deny`, `#low`):** Read-only discovery, media/log analysis, `oc-injection-scan`.
   - **Coder (`subagent`, `#low`/`#medium`):** Backend, engines, configs, scripts, real tests.
   - **Visual Specialist (`subagent`, `#low`):** UI, CSS, 3D scenes, shaders, HUDs (never starts its own browser/server).
   - **Cross-Family Reviewer (`subagent`, `edit: * -> deny`, `steps: 18`):** **Different model family** from the Coder/Lead to break blind spots; max 1x per task; pure ASCII English output.
2. **Adaptive Triage:**
   - *Small (`1–2` files):* Solve directly in 1–2 parallel tool batches (`0` subagents).
   - *Medium (`3–6` files):* Targeted scout or 1 focused worker + real check.
   - *Large (`> 6` files / greenfield):* Parallel scouts -> **Explicit Contract Table** (exact exports, event/field/path names, disjoint file ownership to eliminate interface drift) -> parallel Coder || Visuals -> real validators/tests -> max 1x Cross-Family Review.
3. **2-Strike Root-Cause Rule:** If the same fix fails twice, stop patching symptoms and re-diagnose from first principles.
4. **Empirical Triage of Reviewer Findings:** Never blindly apply every reviewer suggestion — verify disputed claims empirically (e.g., via `node -e` / `python3 -c` / `zsh -c`) and reject false positives with proof.
5. **No-Ceiling Benchmarking:** Before trusting any evaluation suite, verify that the unfixed baseline **genuinely fails** (e.g., `18,000–25,000` entities on Apple Silicon to make `O(n^2)` collision loops measurably fail, real headless browser checks instead of mocks, and hard timeouts/quota circuit breakers).
