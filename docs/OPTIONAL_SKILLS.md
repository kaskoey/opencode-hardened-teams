# Optional Third-Party Skills, MCP Servers & Plugins

This repository intentionally bundles only the **6 original, custom-built skills** (MIT-licensed, zero third-party copyright baggage) and whitelists only strictly needed plugins/MCPs via V2 `plugin.use` / `mcp.use` policies.

## 1. MCP Servers & Plugins (`config/opencode.template.json` & `config/system-policies.*.json`)

| Component | Default Status | Purpose | Notes |
|---|---|---|---|
| `@tarquinen/opencode-dcp@3.2.2` | **Enabled & whitelisted** | Dynamic Context Pruning (`config/dcp.jsonc`) | Reduces input tokens on long sessions without rewriting shell commands |
| `@tomdewildt/opencode-lsp@0.2.0` | **Enabled & whitelisted** | Language Server Protocol integration (go-to-definition, diagnostics) | Local LSP bridge |
| `@frontendxlab/opencode-visual-inspector@1.5.1` | **Desktop only** | Visual UI inspection | Omitted automatically on `--headless` (and denied in `system-policies.headless.json`) |
| `chrome-devtools-mcp@1.17.0` (Local MCP) | **Desktop only** | Live browser QA, screenshots, console/network/accessibility inspection | Requires Node.js (`npx`) + Chrome/Chromium; omitted on `--headless` |
| `context7` (Remote MCP) | **Disabled by default** *(opt-in)* | Fetches external library/API docs from `mcp.context7.com` | Leaves strict ZDR for doc queries -> opt in explicitly via `./install.sh --apply --with-context7` + `sudo ./system-hardening.sh --apply --with-context7` |
| `opencode-snip` | **Removed & denied** | CLI output compression | Removed in V2 hardening because in-process shell command rewriting enlarges the TCB (`opencode-dcp` covers context pruning safely) |
| `@mohak34/opencode-notifier` | **Removed & denied** | Desktop completion notifications | Optional convenience plugin removed to minimize the in-process TCB |

## 2. Optional Upstream Skills

If your projects heavily use browser debugging or Cloudflare Workers, these upstream skills pair cleanly with the optional references in `AGENTS.md` and `agents/*.md`:

- **Chrome DevTools Skills** (`a11y-debugging`, `chrome-devtools`, `cookie-debugging`, `memory-leak-debugging`, `web-perf`) — from the official Chrome DevTools MCP plugin ecosystem.
- **Cloudflare Skills** (`workers-best-practices`, `wrangler`) — from the official Cloudflare skills repository (`github.com/cloudflare/skills`).
- **Modern Web Guidance** (`modern-web-guidance`) — for up-to-date native web APIs.

**Skill allowlist note (`skill.use`):** Layer 1 `policies` deny unknown skills (`skill.use: * -> deny`) and allow only the 6 bundled skills by default (blocking untrusted repo-bundled `.opencode/skills/*`). When you install any optional skill above globally, whitelist it explicitly with repeatable `--allow-skill <name>` flags in `./install.sh --apply` and `sudo ./system-hardening.sh --apply`.

**Rule of thumb (from Paper 3, `arXiv:2607.00911`):** Only install skills you actively use, since every installed skill loads its YAML frontmatter into every session.
