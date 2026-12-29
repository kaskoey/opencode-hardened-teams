# OpenCode Hardened Teams (ZDR Multi-Agent Blueprint)

> **Transparenz-Hinweis (AI-Assisted Project):** Die gesamte Konfiguration, alle Agenten-Definitionen, Skills, deterministischen Audit-Skripte, Sicherheitsregeln sowie diese Dokumentation wurden **vollständig mit KI-Unterstützung** erstellt, iterativ in 11 isolierten Sandbox-Cycles (~114 Stresstests) gehärtet und anschließend dokumentiert. Bitte prüfe alle Regeln (`config/opencode.template.json`, `config/AGENTS.*.md`, `install.sh`) vor dem Einsatz auf deinem eigenen System.

Ein vorkonfiguriertes, forschungsbasiertes Multi-Agent-Setup für **[OpenCode](https://opencode.ai)** (`v2.6.7+` / getestet auf `v2.7.0`) mit:

- **8 spezialisierten Teams (23 Agenten):** Alle Go-Teams laufen zu **100 % auf Zero-Data-Retention-Modellen (`[ZDR]`)**; zusätzlich sind 3 kostenlose Free-Tier-Teams (`0 %` Go-Quota) für unkritische Aufgaben und direkte PDF-/Video-Uploads enthalten.
- **1.265 harten Berechtigungsregeln (`opencode.json`, `chmod 600`):** Schützt technisch vor destruktiven Befehlen (`rm -rf`, `git reset --hard`, `docker volume rm`/`prune`, `sudo`, `crontab`-Manipulation), Secret-Leaks (`.env*`, SSH-/GPG-Keys, Keychains, Cloud-Credentials) und **Plugin-Wrapper-Bypässen** (z. B. `opencode-snip`).
- **6 schlanken Domain-Skills + 4 deterministischen Read-Only-Skripten (`chmod 555`):** Keine geratenen Systemzustände — Netzwerk, Docker-Compose und Prompt-Injection-/Supply-Chain-Prüfungen laufen über deterministische Skripte statt LLM-Raten.
- **Fundiert auf 6 aktuellen empirischen Forschungspapern** zu `AGENTS.md`, Harness Engineering und Agent-Skills (siehe [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md)).
- **Verifiziert in 11 isolierten Sandbox-Cycles (~114 Tests):** Abgeschlossen mit **10/10 fehlerfreien Läufen** (`0` Tool-Fehler, `0` CJK-Ausrutscher, `0` Secret-Leaks, `0` Datenverluste) — Details in [docs/STRESS_TEST_LOG.md](docs/STRESS_TEST_LOG.md).

---

## Inhaltsverzeichnis

1. [Voraussetzungen](#voraussetzungen)
2. [Architektur & Teams (8 Leads / 23 Agenten)](#architektur--teams-8-leads--23-agenten)
3. [Verzeichnisstruktur](#verzeichnisstruktur)
4. [Installation (macOS & Linux)](#installation-macos--linux)
5. [Sicherheitsmodell & Deterministische Skripte](#sicherheitsmodell--deterministische-skripte)
6. [Wissenschaftliche Grundlage (6 Papers)](#wissenschaftliche-grundlage-6-papers)
7. [Haftungsausschluss & Sicherheitsgrenzen](#haftungsausschluss--sicherheitsgrenzen)

---

## Voraussetzungen

- **OpenCode CLI / Desktop / Server** (`v2.6.7` oder neuer, getestet mit `v2.7.0`)
- **OpenCode Go** (für die `[ZDR]`-Teams `1`, `2`, `6`, `7`, `8`) und/oder **OpenCode Free** (für die `0 %`-Quota-Teams `3`, `4`, `5`)
- **Python 3** (für `install.sh`, `oc-injection-scan` und `oc-docker-audit`) und **Node.js / npx** (optional für MCP-Server wie `chrome-devtools-mcp`)
- Optional: Chromium / Google Chrome (für Live-Browser-QA über `chrome-devtools-mcp`)

> **Hinweis zu Modell-IDs:** Die Agenten nutzen die zum Erstellungszeitpunkt aktiven `opencode-go/*`- und `opencode/*-free`-Modell-IDs. Falls OpenCode künftig Modellnamen umbenennt oder neue Modelle einführt, passe die `model:`-Zeilen in `agents/*.md` und `commands/*.md` entsprechend an.

---

## Architektur & Teams (8 Leads / 23 Agenten)

### Primary Leads (im Agent-Switcher & per Slash-Command)

| # | Team / Agent | Slash-Command | Lead-Modell | ZDR | Einsatzbereich |
|---|---|---|---|:---:|---|
| **1** | `1 - Go-To Alltag (85%)` *(Default)* | `/goto` | `opencode-go/glm-5.3#high` | **Ja** | Standard-Alltag: Code, Bugfixes, Web-UIs, Server/DevOps |
| **2** | `2 - Games (Go)` | `/games` | `opencode-go/glm-5.3#high` | **Ja** | 2D/3D-Spiele (Three.js, R3F, Godot, Blender `bpy`, Shader, Physik) |
| **3** | `3 - Gratis Champion (0% - Design & Audit)` | `/gratis` | `opencode/deepseek-v4.1-flash-free#high` | Nein | Gratis Web-/3D-Design, tiefes Debugging & Security-Audits (`0 %` Quota) |
| **4** | `4 - Gratis Alltag & PDF-Video (0%)` | `/pdf` | `opencode/muse-ember-1.1-free#medium` | Nein | Schneller Gratis-Alltag & direkte PDF-/Video-/Bild-Uploads (`1M` Kontext) |
| **5** | `5 - Games Gratis & Video (0%)` | `/games-gratis` | `opencode/muse-ember-1.1-free#medium` | Nein | Kostenlose Spiele-Prototypen & Concept-Art-/Gameplay-Video-Analyse |
| **6** | `6 - Spezial Vision & Architektur (Kimi)` | `/vision` | `opencode-go/kimi-k3.1-pro#high` (`steps: 14`) | **Ja** | Direkte Screenshot-/Video-Analyse & große Architektur-Umbauten |
| **7** | `7 - Go Champion ZDR (Design & Audit)` | `/champion` | `opencode-go/deepseek-v4.1-flash#high` | **Ja** | 100-%-ZDR-Pendant zu Team 3 auf `1M` Kontext ohne Free-Tageslimit |
| **8** | `8 - System, Server & Privacy (ZDR)` | `/syspro` | `opencode-go/glm-5.3#high` | **Ja** | macOS/Linux-Härtung, DNS/VPN/WireGuard, Leak-Audits, Docker, Samba |

### Spezialisierte Subagents (15 Worker)

- **Read-Only Scouts (`edit: * -> deny`):** `explorer-go`, `explorer-zdr`, `game-scout-go` (`glm-5.3-flash#low`, `[ZDR]`) · `explorer-free` (`muse-ember-1.1-free#low`)
- **Fast Coder / Engine:** `coder-go`, `coder-zdr`, `game-engine-go` (`deepseek-v4.1-flash#low`, `[ZDR]`) · `coder-free` (`muse-ember-1.1-free#medium`)
- **UI / 3D / Shader Visuals:** `designer-go`, `game-visuals-go` (`deepseek-v4.1-flash#low`, `[ZDR]` — bewusst `#low` gegen 30K+ Reasoning-Staus) · `game-visuals-free` (`deepseek-v4.1-flash-free#low`)
- **Cross-Family Adversarial Reviewer (`edit: * -> deny`, `steps: 18`):** `reviewer-go`, `reviewer-zdr`, `game-qa-go` (`hy4-flash#high`, `[ZDR]`) · `reviewer-free` (`hy4-flash-free#high`) — schreiben interne Audit-Reports strikt in reinem ASCII-Englisch (verhindert CJK-Tokenizer-Ausrutscher und spart ~25 % Tokens; Leads übersetzen für den Nutzer).

Zusätzlich gibt es 4 Workflow-Commands: `/check` (Pre-Commit-Hygiene), `/review` (Read-Only Diff-Review), `/security` (Web-Security/DSGVO-Audit) und `/slice` (Vertical-Slice-Feature-Workflow).

---

## Verzeichnisstruktur

```text
.
├── README.md
├── LICENSE                            # MIT-Lizenz
├── install.sh                         # Sicherer Installer (--dry-run Default, Backup, chmod 600/555)
├── config/
│   ├── opencode.template.json         # Bereinigte 1.265-Regeln-Konfiguration (__HOME__ / __CHROME_PATH__)
│   ├── dcp.jsonc                      # Dynamic Context Pruning (Subagents + User-Message-Schutz)
│   ├── AGENTS.mac.md                  # Kompakte globale Regeln für macOS (35 Zeilen, SSOT)
│   └── AGENTS.linux.md                # Kompakte globale Regeln für Linux-Server (35 Zeilen, SSOT)
├── agents/                            # Alle 23 Agenten-Dateien (8 Primary + 15 Subagents)
├── commands/                          # Alle 12 Slash-Commands (/goto, /syspro, /check, ...)
├── skills/                            # 6 eigene gehärtete Skills + 4 deterministische Audit-Skripte
│   ├── macos-linux-sysadmin/          # + scripts/mac_net_audit.sh & scripts/linux_net_audit.sh
│   ├── docker-compose-ops/            # + scripts/docker_audit.py
│   ├── prompt-injection-guard/        # + scripts/scan.py
│   ├── macos-swift-apps/
│   ├── web-gamedev/
│   └── web-security-dsgvo/
└── docs/
    ├── RESEARCH_PAPERS.md             # Erkenntnisse aus 6 arXiv-Papern & konkrete Umsetzung
    ├── SECURITY_ARCHITECTURE.md       # Schichtenmodell, Wrapper-Bypass-Fix & Grenzen
    ├── STRESS_TEST_LOG.md             # Protokoll der 11 Sandbox-Cycles (~114 Tests)
    └── OPTIONAL_SKILLS.md             # Optionale Drittanbieter-Skills (Chrome DevTools, Cloudflare)
```

---

## Installation (macOS & Linux)

> **Wichtig:** `install.sh` startet standardmäßig im **`--dry-run`-Modus** und verändert nichts, bevor du explizit `--apply` übergibst. Vorhandene Dateien in `~/.config/opencode/` werden automatisch in `~/.config/opencode/backups/pre-install-<zeitstempel>/` gesichert.

```bash
# 1. Repository klonen
git clone <repo-url>
cd opencode-hardened-teams

# 2. Vorschau ohne Änderungen prüfen
./install.sh --dry-run

# 3. Installation ausführen (erkennt macOS/Linux & Chrome automatisch)
./install.sh --apply

# Optional: Expliziter Chrome-/Chromium-Pfad
./install.sh --apply --chrome "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
```

Danach OpenCode neu starten und optional persönliche geschützte Pfade (z. B. eigene Backup- oder Datenverzeichnisse) in `~/.config/opencode/opencode.json` und `~/.config/opencode/AGENTS.md` ergänzen.

---

## Sicherheitsmodell & Deterministische Skripte

Die Sicherheit basiert auf **Defense-in-Depth** statt blindem Vertrauen in System-Prompts (Details: [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md)):

1. **Harte Tool-Regeln (`opencode.json`, `chmod 600`):** Blockieren/bestätigen destruktive Shell-Muster, absolute Pfad-Umgehungen (`/bin/rm`, `/usr/bin/sudo`), Interpreter-Umgehungen (`python3 -c`, `perl`, `ruby`), Wrapper-Umgehungen (`opencode-snip`) sowie Zugriffe auf Secrets (`.env*`, SSH-/GPG-Keys, Cloud-Configs, Keychains, `opencode.json`).
2. **4 schreibgeschützte Audit-Skripte (`chmod 555`, Symlinks in `~/.local/bin/`):**
   - `oc-mac-net-audit` — Read-Only macOS DNS/VPN/Routing/Firewall-Snapshot
   - `oc-linux-net-audit` — Read-Only Linux-Server/Docker/Cron/Socket-Snapshot
   - `oc-docker-audit` — Read-Only Docker-Compose-Sicherheits- und Hygiene-Prüfer
   - `oc-injection-scan` — Read-Only Scanner für Trojan-Source-Unicode (`U+202E`/`U+200B`), Prompt-Injections, SVG-XSS, Secret-Symlinks und `package.json`/`Makefile`-Hooks
3. **Read-Only-Trennung:** Alle Scouts und Reviewer haben `edit: * -> deny` direkt im Frontmatter.

---

## Wissenschaftliche Grundlage (6 Papers)

Dieses Setup setzt zentrale empirische Erkenntnisse aus sechs aktuellen Arbeiten zu Coding-Agents um (vollständige Analyse in [docs/RESEARCH_PAPERS.md](docs/RESEARCH_PAPERS.md)):

1. **Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?** ([arXiv:2602.11988](https://arxiv.org/abs/2602.11988)) — Keine automatisch per `/init` generierten Projekt-Overviews; Kontextdateien ultrakurz halten und auf echte, nicht offensichtliche Invarianten beschränken.
2. **On the Impact of AGENTS.md Files on the Efficiency of AI Coding Agents** ([arXiv:2601.20404](https://arxiv.org/abs/2601.20404)) — Gezielte, knappe Anweisungen reduzieren Token-Verbrauch und unnötige Irrwege.
3. **From Registry to Repository: How AI Agent Skills Are Written, Adapted, and Maintained** ([arXiv:2607.00911](https://arxiv.org/abs/2607.00911)) — Skill-Hygiene: ungenutzte Skills ausmisten, scharfe `Use when … / Do NOT use for …`-Frontmatter-Trigger nutzen, `< 500` Zeilen pro `SKILL.md`, deterministische Skripte bündeln.
4. **Harness Engineering for Agentic AI Coding Tools: An Exploratory Study** ([arXiv:2602.14690](https://arxiv.org/abs/2602.14690)) — Sicherheits- und Qualitäts-Invarianten gehören in harte Permission-Regeln und echte Verifikations-Skripte („Harness“), nicht nur in Prosa.
5. **A Dataset of Agentic AI Coding Tool Configurations** ([arXiv:2605.08435](https://arxiv.org/abs/2605.08435)) — Strukturierte Trennung zwischen globaler `AGENTS.md`, rollenspezifischen Agenten und On-Demand-Skills statt monolithischer Riesendateien.
6. **How Do Developers Maintain and Evolve Their Agents' Instructions? An Empirical Study** ([arXiv:2606.25257](https://arxiv.org/abs/2606.25257)) — Gegen die 6,1:1-Wachstumsfalle (Instruction Bloat & widersprüchliche Regeln): Regeln aktiv entschlacken und konsolidieren statt nur anzuhängen.

---

## Haftungsausschluss & Sicherheitsgrenzen

- **Kein „0 % Risiko“:** Sprachmodelle arbeiten probabilistisch. Harte Berechtigungsregeln senken das Risiko katastrophaler Fehler dramatisch, ersetzen aber weder **Git-Commits**, **regelmäßige 3-2-1-Backups** noch das eigene Mitlesen bei `ask`-Bestätigungen.
- **Keine Rechtsberatung:** Der enthaltene Skill `web-security-dsgvo` prüft technische Aspekte (XSS, Header, Pre-Consent-Requests/CDNs, Cookies), ersetzt aber keine anwaltliche Prüfung von Impressum, Datenschutzerklärung oder AVVs.
- **Lizenz:** MIT — siehe [LICENSE](LICENSE).
