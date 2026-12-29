# Optional Third-Party Skills, MCP Servers & Plugins

This repository intentionally bundles only the **6 original, custom-built skills** (MIT-licensed, zero third-party copyright baggage). Several agent prompts optionally reference popular community/vendor skills and MCP servers that you can install separately if they match your stack.

## 1. Included MCP Servers & Plugins (`config/opencode.template.json`)

| Component | Purpose | Notes |
|---|---|---|
| `context7` (Remote MCP) | Fetches up-to-date library/API documentation instead of relying on stale model weights | Works out of the box |
| `chrome-devtools-mcp` (Local MCP) | Live browser QA, screenshots, console/network/accessibility inspection | Requires Node.js (`npx`) + Chrome/Chromium (`install.sh` auto-detects Chrome; omit with `--headless` on servers) |
| `@tomdewildt/opencode-lsp` | Language Server Protocol integration (go-to-definition, diagnostics) | Optional |
| `@tarquinen/opencode-dcp` | Dynamic Context Pruning (`config/dcp.jsonc`) | Reduces input tokens on long sessions |
| `@frontendxlab/opencode-visual-inspector` | Visual UI inspection | Optional; omitted automatically when using `./install.sh --headless` |
| `@mohak34/opencode-notifier` | Desktop completion notifications | Optional |
| `opencode-snip` | Compresses verbose CLI outputs (`git`, `grep`, etc.) | **Important:** `config/opencode.template.json` already ships with wrapper-safe `* <rule>` permission mirrors so `opencode-snip` cannot bypass safety rules |

## 2. Optional Upstream Skills

If your projects heavily use browser debugging or Cloudflare Workers, these upstream skills pair cleanly with the references in `AGENTS.md` and `agents/*.md`:

- **Chrome DevTools Skills** (`a11y-debugging`, `chrome-devtools`, `cookie-debugging`, `memory-leak-debugging`, `web-perf`) — from the official Chrome DevTools MCP plugin ecosystem.
- **Cloudflare Skills** (`workers-best-practices`, `wrangler`) — from the official Cloudflare skills repository (`github.com/cloudflare/skills`).
- **Modern Web Guidance** (`modern-web-guidance`) — for up-to-date native web APIs.

**Rule of thumb (from Paper 3, `arXiv:2607.00911`):** Only install skills you actively use, since every installed skill loads its YAML frontmatter into every session.
