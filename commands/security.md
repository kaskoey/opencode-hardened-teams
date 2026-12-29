---
description: "Web/code security & DSGVO audit (loads web-security-dsgvo skill + Chrome DevTools live check)."
---

Load and execute skill `web-security-dsgvo` on current project. Target URL/focus: $ARGUMENTS

1. **Phase 1 (Static Code/Build):** Audit project files, `_headers`, `wrangler.*`, `vite.config.*`, `package.json`, `src/`, `worker/`, `functions/`, and `npm audit` (if Node).
2. **Phase 2 (Live Browser via Chrome DevTools MCP):** Run if `$ARGUMENTS` has a URL or local dev/preview server (`localhost:5173`/`4173`) is active. Inspect ALL external requests, cookies, storage, and HTTP security headers **before** any consent click.
3. **Phase 3 (Forms, Imprint/Privacy & Data Minimization).**
4. **Modify NO files unasked.**

Output (user's language): prioritized `Critical`/`High`/`Medium`/`Low`/`Verified OK` report with `file:line` + fixes.
