---
description: "Independent read-only code review of current git diff (bugs, regressions, types, security, DSGVO)."
---

Run a structured, strictly read-only code review of current changes. Extra focus: $ARGUMENTS

1. Check `git status`, `git diff`, `git diff --cached`.
2. Delegate to matching RO reviewer (`reviewer-go`, `reviewer-zdr`, or `reviewer-free`); if unavailable, audit directly RO.
3. Check: logic/edge-case/race/regression bugs; TS/LSP type issues; Three.js/Phaser leaks (`dispose()`, 60 FPS React renders, `dt` clamp); security & DSGVO (XSS, `VITE_*` secrets, CSP, external requests/fonts pre-consent, PII in logs).
4. **Modify NO files.**

Output (user's language): grouped `Critical`/`High`/`Medium`/`Low` with `file:line` + concrete fix (or concise `PASS` + verified scope).
