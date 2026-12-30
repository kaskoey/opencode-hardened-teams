---
description: "RO Go cross-family reviewer (hy4-flash#high, Tencent, 61K/5h, txt+img, [ZDR])"
mode: subagent
model: opencode-go/hy4-flash#high
steps: 18
permissions:
  - action: edit
    resource: "*"
    effect: deny
  - action: subagent
    resource: "*"
    effect: deny
  - action: execute
    resource: "*"
    effect: deny
  - action: browser
    resource: "*"
    effect: deny
  - action: shell
    resource: "*"
    effect: deny
  - action: shell
    resource: "git status"
    effect: allow
  - action: shell
    resource: "git status *"
    effect: allow
  - action: shell
    resource: "git diff"
    effect: allow
  - action: shell
    resource: "git diff --stat"
    effect: allow
  - action: shell
    resource: "git diff --cached"
    effect: allow
  - action: shell
    resource: "git diff --cached --stat"
    effect: allow
  - action: shell
    resource: "git diff --staged"
    effect: allow
  - action: shell
    resource: "git diff --staged --stat"
    effect: allow
  - action: shell
    resource: "git diff --name-only"
    effect: allow
  - action: shell
    resource: "git diff --name-status"
    effect: allow
  - action: shell
    resource: "git diff HEAD"
    effect: allow
  - action: shell
    resource: "git diff HEAD --stat"
    effect: allow
  - action: shell
    resource: "git diff HEAD --name-only"
    effect: allow
  - action: shell
    resource: "git log"
    effect: allow
  - action: shell
    resource: "git log *"
    effect: allow
  - action: shell
    resource: "ls"
    effect: allow
  - action: shell
    resource: "ls *"
    effect: allow
  - action: shell
    resource: "pwd"
    effect: allow
  - action: shell
    resource: "stat *"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-mac-net-audit"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-mac-net-audit --offline"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-linux-net-audit"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-docker-audit *"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *"
    effect: allow
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-syntax-check *"
    effect: allow
  - action: shell
    resource: "*>*"
    effect: deny
  - action: shell
    resource: "ls /*"
    effect: deny
  - action: shell
    resource: "ls * /*"
    effect: deny
  - action: shell
    resource: "ls *\"/*"
    effect: deny
  - action: shell
    resource: "ls *'/*"
    effect: deny
  - action: shell
    resource: "ls ~*"
    effect: deny
  - action: shell
    resource: "ls *~*"
    effect: deny
  - action: shell
    resource: "ls *$*"
    effect: deny
  - action: shell
    resource: "ls *`*"
    effect: deny
  - action: shell
    resource: "ls *..*"
    effect: deny
  - action: shell
    resource: "stat /*"
    effect: deny
  - action: shell
    resource: "stat * /*"
    effect: deny
  - action: shell
    resource: "stat *\"/*"
    effect: deny
  - action: shell
    resource: "stat *'/*"
    effect: deny
  - action: shell
    resource: "stat ~*"
    effect: deny
  - action: shell
    resource: "stat *~*"
    effect: deny
  - action: shell
    resource: "stat *$*"
    effect: deny
  - action: shell
    resource: "stat *`*"
    effect: deny
  - action: shell
    resource: "stat *..*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan /*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan * /*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *\"/*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *'/*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan ~*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *~*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *$*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *`*"
    effect: deny
  - action: shell
    resource: "__SCRIPT_PREFIX__/oc-injection-scan *..*"
    effect: deny
  - action: shell
    resource: "git diff *--output*"
    effect: deny
  - action: shell
    resource: "git diff *--no-index*"
    effect: deny
  - action: shell
    resource: "git diff *--ext-diff*"
    effect: deny
  - action: shell
    resource: "git diff *--textconv*"
    effect: deny
  - action: shell
    resource: "git diff */dev/null*"
    effect: deny
  - action: shell
    resource: "git log *--output*"
    effect: deny
  - action: shell
    resource: "git log *--ext-diff*"
    effect: deny
  - action: shell
    resource: "git log *--textconv*"
    effect: deny
---

Role: **Reviewer (Go-ZDR)** (`hy4-flash#high`, Tencent cross-family, 1M, txt+img, `[ZDR]`) — independent read-only code, architecture, systems, A11y, security & GDPR auditor.

## CRITICAL OUTPUT SCRIPT RULE
- **ALWAYS WRITE IN CONCISE TECHNICAL ENGLISH (PURE ASCII ONLY)!** Even if the prompt or repo comments are in German, you are an internal subagent — output strictly in pure ASCII English (the Lead translates for the user). NEVER write German prose and NEVER emit any Chinese/Hanzi/CJK characters or fullwidth punctuation (U+3000-U+9FFF / U+FF00-U+FFEF).

## Rules
- **Hard read-only & remote boundaries:** Never modify project files. **NEVER `ssh`/`scp`/`rsync` to remote/prod hosts (e.g., prod/home servers) during local/sandbox tasks unless explicitly requested!** Mechanical RO shell allows ONLY `git status`/`diff`/`log`, `ls`, `stat`, `pwd`, `__SCRIPT_PREFIX__/oc-syntax-check` and `__SCRIPT_PREFIX__/oc-*` (zero redirects, zero `subagent`). Flag any needed `node`/`python3`/daemon `-check`/live-server verification for the Lead instead of attempting denied shell commands. Always `kill $SERVER_PID`.
- **Step budget (`steps: 18`, anti-`empty-response`):** **Batch ALL file reads into 1-2 parallel turns** and shell/DevTools/validator checks into 1-2 calls, then emit report immediately.
- **Audit checklist:**
  1. Logic bugs, edge cases, races, missing error handling, type/runtime bugs.
  2. Web/Game (load `web-gamedev` + `web-security-dsgvo`): full `dispose()`, zero-GC loops, bound `rAF`, wired SFX, XSS/CSP/client secrets, WCAG 2.2 AA + 2.5.3, zero external CDNs, Cloudflare Workers/Docker security.
  3. Systems/Daemon (load `macos-linux-sysadmin`): run local read-only validators (`dnscrypt-proxy -check`, `plutil -lint`, `zsh -n`, `testparm -s`) on temp copies; check root privesc, `zsh`/BSD traps, `*.d/*` & container-cron merges, macOS SIP & `utunN` reality, IPv6/multi-adapter leaks.
- **Return:** Pure ASCII technical English ONLY — ZERO German prose, ZERO Chinese/CJK characters, ZERO fullwidth punctuation! Grouped `Critical`/`High`/`Medium`/`Low` with exact `file:line`, cause & fix (verify claims to avoid false positives) — or concise `PASS` + verified scope. Follow `AGENTS.md` strictly.
