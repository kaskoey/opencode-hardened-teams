# Security Architecture & Defense-in-Depth

Dieses Setup verfolgt das Prinzip **Defense-in-Depth**: Kein Sicherheitsziel hängt allein daran, ob ein Sprachmodell eine Prompt-Regel brav befolgt.

## 1. Vier Schutzschichten

| Schicht | Mechanismus | Was sie verhindert |
|---|---|---|
| **Schicht 1: Harte Tool-Permissions (`opencode.json`, `chmod 600`)** | 1.265 `deny`-/`ask`-Regeln (Last-Match-Wins) | Destruktive Shell-Befehle (`rm -rf`, `git reset --hard`, `git clean -f`, `mv -f`, `find -exec mv`, `rsync --delete`, `docker volume rm`/`prune`, `crontab`-Writes, `sudo`, `diskutil erase`), Secret-Dateien (`.env*`, SSH-/GPG-Keys, AWS/Docker/Kube/GitHub-Credentials, macOS Keychains), Manipulation von `opencode.json`/`AGENTS.md`/`oc-*` |
| **Schicht 2: Plugin-Wrapper- & Bypass-Schutz** | Gespiegelte `* <rule>`-Regeln + Interpreter-Blocklist | Schließt Bypässe durch Command-Rewriting-Plugins (wie `opencode-snip`, das Befehle mit `snip ` voranstellt), absolute Pfade (`/bin/rm`, `/usr/bin/sudo`), Backslash-Escapes (`\rm`) sowie Skript-Umgehungen (`python3 -c`, `perl`, `ruby`, `bash -c`) |
| **Schicht 3: Deterministische Read-Only-Skripte (`chmod 555`)** | `oc-mac-net-audit`, `oc-linux-net-audit`, `oc-docker-audit`, `oc-injection-scan` | Verhindert halluzinierte Systembefunde, liest niemals `.env*`/Keys, erkennt Trojan-Source-Unicode (`U+202E`, `U+200B`), SVG-XSS, Secret-Symlinks und `package.json`/`Makefile`-Hooks deterministisch |
| **Schicht 4: Verhaltensregeln (`AGENTS.md` + Rollen-Prompts)** | Read-Only-Subagents (`edit: * -> deny`), 100 % `[ZDR]` für alle Go-Teams | Lehnt schädliche Shortcuts ab (`chmod 777`, SIP aus, Firewall aus, RAID=Backup-Mythos), stoppt sofort bei unbeantworteten `question`-Prompts, verhindert stumme Datei-Überschreibungen |

## 2. Der `opencode-snip`-Wrapper-Bypass (wichtigste Live-Entdeckung)

Während unserer Audits zeigte sich ein subtiler Sicherheits-Bug im Zusammenspiel mit dem Token-Spar-Plugin `opencode-snip@3.0.2`:
- Das Plugin schreibt Shell-Kommandos wie `git reset --hard` intern zu `snip git reset --hard` (bzw. `"/pfad/snip" run -- git ...`) um.
- Präfix-basierte Regeln wie `git reset --hard* -> deny` greifen dann **nicht mehr**!
- **Lösung in `config/opencode.template.json`:** Jede sicherheitskritische Shell-Regel hat ein Wrapper-sicheres Gegenstück (`* <rule>`, plus explizite Muster wie `*git *reset *--hard*`), während harmlose Read-Only-Ausnahmen (`crontab -l`, `nc -z*`) sauber am Ende erhalten bleiben.
- **Verifiziert:** In einem deterministischen 100-Fälle-Simulator (`74` Angriffsvarianten + `26` harmlose Alltagsbefehle) erreichte das Regelwerk **0 / 74 Lecks** und **0 / 26 False Positives**.

## 3. Datenschutz & Zero Data Retention (`[ZDR]`)

- **100 % der Go-Teams (`1`, `2`, `6`, `7`, `8`) und ihrer Subagents** nutzen ausschließlich Modelle mit `[ZDR]`-Kennzeichnung (`glm-5.3`, `glm-5.3-flash`, `deepseek-v4.1-flash`, `hy4-flash`, `kimi-k3.1-pro`).
- Auch die Hintergrund-Aufgaben in `opencode.json` (`title`, `summary`, `compaction`) wurden von Trainings-/Nicht-ZDR-Modellen auf `[ZDR]` (`hy4-flash#none`, `glm-5.3-flash#low`) umgestellt.
- **Nicht-ZDR-Teams (`3`, `4`, `5`, Free-Tier)** sind klar getrennt und werden von Go-Leads niemals heimlich als Subagent aufgerufen.

## 4. Ehrliche Grenzen (Kein „0 % Risiko“)

- **Schreibrechte für Code-Edits:** Coding-Agenten müssen Projektdateien bearbeiten dürfen — gegen fachliche Bugs schützt primär **Git** + **Backups**.
- **Benutzer-Freigaben (`ask`):** Wenn der Nutzer eine riskante Aktion manuell bestätigt, wird sie ausgeführt.
- **Neue Plugins / OpenCode-Versionen:** Nach dem Hinzufügen neuer Plugins sollte stets geprüft werden, ob diese Tool-Aufrufe umschreiben.
- **Empfohlene eigene Ergänzung:** Trage eigene besonders schützenswerte Verzeichnisse (z. B. private Foto-Archive, Buchhaltung, Backup-Mounts) zusätzlich als `deny`-Regeln in `~/.config/opencode/opencode.json` ein.
