---
description: "Pre-commit check: git status, secret hygiene, typecheck, tests, build & commit message suggestion (no commit/push)."
---

Run a fast, thorough pre-commit check. Extra note: $ARGUMENTS

1. Check `git status`, `git diff --stat`, `git diff --cached --stat`.
2. **Secret/hygiene check:** Flag accidental `.env*` (except `.env.example`), keys (`*.key`/`*.pem`), build artifacts, huge binaries, or debug logs leaking sensitive data.
3. **Run project checks** (per `AGENTS.md`/`package.json`/`Package.swift`): typecheck (`npm run typecheck`/`npx tsc --noEmit`), tests (`npm test`/`vitest run`/`swift test`), fast build (`npm run build`/`swift build`).
4. **DO NOT run `git commit` or `git push`.**

Output (user's language): compact checklist (Git/Secrets, Typecheck, Tests, Build), `file:line` on failures, or 1 crisp commit message suggestion if green.
