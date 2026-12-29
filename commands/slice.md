---
description: "Plan & build a game/app feature as a small playable vertical slice (plan first, wait for approval, then build & verify)."
---

Design & build this feature as a small, testable **Vertical Slice**: $ARGUMENTS

1. **Discovery (RO):** Read local `AGENTS.md` (if present) and use `explorer-go`/`explorer-zdr`/`explorer-free` to map architecture. Load `web-gamedev` for Three.js/Phaser/WebGL.
2. **Plan FIRST — DO NOT code yet:**
   - Define smallest testable/playable slice (core loop/controls before polish).
   - List exact files to create/edit; keep game/business logic decoupled from React UI.
   - State concrete verification criteria (`npm run build`, tests, browser check).
   - Present plan via `plannotator` (or chat) and **wait for user approval** before editing.
3. **After approval:** Delegate build to `coder-go`/`coder-zdr`/`coder-free` (and `designer-go`/`game-visuals-*` for UI/3D); verify build/tests + Chrome DevTools (`kill $SERVER_PID`); run 1x reviewer on multi-file diffs.
