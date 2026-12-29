# Optional Third-Party Skills, MCP Servers & Plugins

Dieses Repository enthält bewusst nur die **6 vollständig selbst erstellten/gehärteten Skills** (`MIT`-lizenziert, ohne fremdes Copyright). Zwei Agenten- und Workflow-Regeln verweisen optional auf bewährte Open-Source-Skills und MCP-Server, die du bei Bedarf separat installieren kannst.

## 1. Enthaltene MCP-Server & Plugins (`config/opencode.template.json`)

| Komponente | Zweck | Hinweis |
|---|---|---|
| `context7` (Remote MCP) | Aktuelle Library-/API-Dokumentation statt veraltetem Modellwissen | Funktioniert direkt ohne lokalen Build |
| `chrome-devtools-mcp` (Local MCP) | Live-Browser-QA, Screenshots, Konsolen-/Netzwerk-/A11y-Checks | Benötigt Node.js (`npx`) + Chrome/Chromium (`install.sh` erkennt Chrome automatisch oder nutzt Standard-Erkennung) |
| `@tomdewildt/opencode-lsp` | Language-Server-Integration (Go-to-Definition, Diagnostics) | Optional |
| `@tarquinen/opencode-dcp` | Dynamic Context Pruning (`config/dcp.jsonc`) | Spart Input-Tokens bei langen Sessions |
| `@frontendxlab/opencode-visual-inspector` | Visuelle UI-Inspektion | Optional; nutzt den von `install.sh` gesetzten Browser-Pfad |
| `@mohak34/opencode-notifier` | Desktop-Benachrichtigung bei Fertigstellung | Optional |
| `opencode-snip` | Komprimiert lange CLI-Outputs (`git`, `grep`, etc.) | **Wichtig:** Unsere `opencode.json` enthält bereits Wrapper-sichere `* <rule>`-Regeln, damit `opencode-snip` keine Sicherheitsregeln umgehen kann |

> Wenn du bestimmte Plugins nicht brauchst (z. B. auf einem Headless-Linux-Server ohne Browser), entferne einfach `chrome-devtools` und `@frontendxlab/opencode-visual-inspector` aus deiner `~/.config/opencode/opencode.json`.

## 2. Optionale Drittanbieter-Skills

Wenn du viel mit Browser-Debugging oder Cloudflare Workers arbeitest, passen folgende offizielle Skills nahtlos zu den Agenten-Verweisen (`a11y-debugging`, `modern-web-guidance`):

- **Chrome DevTools Skills** (`a11y-debugging`, `chrome-devtools`, `cookie-debugging`, `memory-leak-debugging`, `web-perf`) — aus dem offiziellen Chrome-DevTools-MCP-Plugin-Ökosystem.
- **Cloudflare Skills** (`workers-best-practices`, `wrangler`) — aus dem offiziellen Cloudflare-Skills-Repository (`github.com/cloudflare/skills`).
- **Web Platform / Modern Web Guidance** (`modern-web-guidance`) — für aktuelle native Web-APIs.

**Faustregel (aus Paper 3, `arXiv:2607.00911`):** Installiere immer nur die Skills, die du in deinen echten Projekten wirklich regelmäßig nutzt, da jedes Skill-Frontmatter in jeder Session mitgeladen wird.
