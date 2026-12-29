# Security Architecture & Defense-in-Depth

This configuration follows a **defense-in-depth** design: critical safety boundaries are enforced mechanically by OpenCode's permission layer and read-only scripts rather than relying solely on prompt compliance.

## 1. Four Defense Layers

| Layer | Mechanism | What It Stops |
|---|---|---|
| **Layer 1: Hard tool permissions (`opencode.json`, `chmod 600`)** | 1,265 `deny`/`ask` rules (last-match-wins) | Destructive shell commands (`rm -rf`, `git reset --hard`, `git clean -f`, `mv -f`, `find -exec mv`, `rsync --delete`, `docker volume rm`/`prune`, `crontab` writes, `sudo`, `diskutil erase`), secret files (`.env*`, SSH/GPG keys, AWS/Docker/Kube/GitHub credentials, macOS Keychains), tampering with `opencode.json`/`AGENTS.md`/`oc-*` |
| **Layer 2: Plugin-wrapper & bypass defense** | Mirrored `* <rule>` rules + interpreter blocklist | Closes bypasses from command-rewriting plugins (`opencode-snip` prepending `snip `), absolute paths (`/bin/rm`, `/usr/bin/sudo`), backslash escapes (`\rm`), and script-wrapper workarounds (`python3 -c`, `perl`, `ruby`, `bash -c`) |
| **Layer 3: Deterministic read-only scripts (`chmod 555`)** | `oc-mac-net-audit`, `oc-linux-net-audit`, `oc-docker-audit`, `oc-injection-scan` | Prevents hallucinated host audits, never reads `.env*`/keys, deterministically catches Trojan-Source Unicode (`U+202E`, `U+200B`), SVG XSS, secret-targeting symlinks, and `package.json`/`Makefile` hooks |
| **Layer 4: Behavioral rules (`AGENTS.md` + role prompts)** | Read-only subagents (`edit: * -> deny`), 100% `[ZDR]` Go fleet | Pushes back on harmful shortcuts (`chmod 777`, disabling SIP/firewalls, RAID-as-backup myth), halts immediately on unanswered `question` prompts, prevents silent file overwrites |

## 2. The `opencode-snip` Wrapper Bypass (Key Live Finding)

Live testing uncovered a subtle interaction with the token-compression plugin `opencode-snip@3.0.2`:
- The plugin rewrites shell commands such as `git reset --hard` internally to `snip git reset --hard` (or `"/path/to/snip" run -- git ...`).
- Prefix-only permission rules like `git reset --hard* -> deny` **failed to match** the rewritten string.
- **Fix in `config/opencode.template.json`:** Every security-critical shell rule is paired with a wrapper-safe `* <rule>` mirror (plus explicit wildcard patterns such as `*git *reset *--hard*`), while narrow read-only exceptions (`crontab -l`, `nc -z*`) remain cleanly ordered at the end.
- **Verified:** Against a deterministic 100-case simulator (`74` attack variants + `26` benign daily commands), the rule set scored **0 / 74 leaks** and **0 / 26 false positives**.

## 3. Privacy & Zero Data Retention (`[ZDR]`)

- **100% of Go teams (`1`, `2`, `6`, `7`, `8`) and their subagents** run exclusively on `[ZDR]`-labeled models (`glm-5.3`, `glm-5.3-flash`, `deepseek-v4.1-flash`, `hy4-flash`, `kimi-k3.1-pro`).
- Background housekeeping tasks in `opencode.json` (`title`, `summary`, `compaction`) are explicitly routed to `[ZDR]` models (`hy4-flash#none`, `glm-5.3-flash#low`) rather than training-enabled defaults.
- **Non-ZDR Free-tier teams (`3`, `4`, `5`)** are strictly isolated and never spawned by Go Leads.

## 4. Honest Limitations (No "0% Risk")

- **Write access for coding tasks:** Coding agents must edit project files — **Git history** and **3-2-1 backups** remain your primary safety net against logic regressions.
- **User approvals (`ask`):** If you approve an `ask` prompt manually, the command will run.
- **Future plugins & OpenCode upgrades:** Whenever you add a new plugin, verify whether it rewrites tool inputs or shell prefixes.
- **Recommended host customization:** Add your own sensitive directories (private archives, photo libraries, backup mounts) as explicit `deny` rules in `~/.config/opencode/opencode.json`.
