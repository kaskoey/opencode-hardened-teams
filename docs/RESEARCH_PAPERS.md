# Research Foundation (6 Empirical Papers)

Dieses Setup entstand nicht aus Bauchgefühl, sondern überträgt die empirischen Befunde von sechs aktuellen Studien (2026) direkt in Dateistruktur, Skill-Design, Token-Budget und Permission-Harness.

## 1. Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for Coding Agents?
- **Quelle:** [arXiv:2602.11988](https://arxiv.org/abs/2602.11988)
- **Kernaussage:** Automatisch generierte `AGENTS.md`-Dateien (z. B. via `/init` mit Ordnerbaum und Repo-Überblick) erhöhen die Kosten um ~20 %, ohne die Lösungsrate gegenüber einer normalen `README.md` zu verbessern — zu lange Anweisungen lenken Modelle sogar ab.
- **Umsetzung hier:**
  - Globale `AGENTS.md` radikal auf **35 dichte Zeilen** reduziert (SSOT — keine Duplikate in Agenten-Prompts).
  - Explizite Regel in `AGENTS.md`: Niemals `/init` blind laufen lassen; projektlokale `AGENTS.md` nur anlegen, wenn echte, nicht offensichtliche Build-/Test- oder Sicherheits-Invarianten existieren (10–40 Zeilen).

## 2. On the Impact of AGENTS.md Files on the Efficiency of AI Coding Agents
- **Quelle:** [arXiv:2601.20404](https://arxiv.org/abs/2601.20404)
- **Kernaussage:** Präzise, aufgabenspezifische Kontextdateien senken Rechenzeit, Tool-Runden und Token-Verbrauch spürbar.
- **Umsetzung hier:**
  - Alle internen Anweisungen (`AGENTS.md`, `agents/*.md`, `skills/*/SKILL.md`) sind in **tokensparsamem, maschinenlesbarem Englisch** verfasst (während Leads dem Nutzer in seiner Sprache antworten).
  - Interne `hy4-flash`-Reviewer schreiben knappe englische Audit-Reports (spart ~25 % Output-Tokens und verhindert CJK-Tokenizer-Ausrutscher).

## 3. From Registry to Repository: How AI Agent Skills Are Written, Adapted, and Maintained
- **Quelle:** [arXiv:2607.00911](https://arxiv.org/abs/2607.00911)
- **Kernaussage:** Jede installierte Skill lädt ihr YAML-Frontmatter in **jeden** Chat. Überflüssige Skills blähen den Kontext auf, unklare Beschreibungen verursachen Fehl-Trigger, und übernommene Skills veralten häufig unbemerkt (> 50 %).
- **Umsetzung hier:**
  - Striktes Ausmisten auf **6 eigene, schlanke Domain-Skills** (alle deutlich unter dem 500-Zeilen-Limit).
  - Jede `SKILL.md` nutzt scharfe **`Use when … / Do NOT use for …`**-Trigger im Frontmatter.
  - Wiederkehrende System-/Security-Prüfungen sind als **deterministische, schreibgeschützte Skripte (`chmod 555`)** direkt in die Skills gebündelt (`oc-mac-net-audit`, `oc-linux-net-audit`, `oc-docker-audit`, `oc-injection-scan`).

## 4. Harness Engineering for Agentic AI Coding Tools: An Exploratory Study
- **Quelle:** [arXiv:2602.14690](https://arxiv.org/abs/2602.14690)
- **Kernaussage:** Zuverlässige Agenten entstehen durch **Harness Engineering** — also das Zusammenspiel aus harten Berechtigungsgrenzen, deterministischen Validatoren, isolierter Rollenaufteilung und echten Tests statt bloßer Prompt-Appelle.
- **Umsetzung hier:**
  - **1.265 harte Permission-Regeln** in `opencode.json` inkl. Wrapper-Schutz (`* <rule>`) gegen Command-Rewriting-Plugins wie `opencode-snip`.
  - Rollen-Firewall: `explorer-*` und `reviewer-*` sind per `edit: * -> deny` technisch schreibgeschützt.
  - Verifikationspflicht: Kein Code-Fix gilt ohne echte Test-/Validator-Ausführung (`node --check`, `zsh -n`, `plutil -lint`, Unit-Tests) als erledigt.

## 5. A Dataset of Agentic AI Coding Tool Configurations
- **Quelle:** [arXiv:2605.08435](https://arxiv.org/abs/2605.08435)
- **Kernaussage:** Erfolgreiche reale Konfigurationen trennen globale Invarianten (`AGENTS.md`), spezialisierte Rollen (`agents/*.md`), wiederholbare Workflows (`commands/*.md`) und domänenspezifisches Wissen (`skills/*/SKILL.md`).
- **Umsetzung hier:** Klare 4-Schichten-Architektur (Global -> Lead/Subagent -> Slash-Command -> On-Demand-Skill) ohne doppelte Regelblöcke.

## 6. How Do Developers Maintain and Evolve Their Agents' Instructions? An Empirical Study
- **Quelle:** [arXiv:2606.25257](https://arxiv.org/abs/2606.25257)
- **Kernaussage:** Entwickler hängen typischerweise neue Regeln im Verhältnis ~6,1:1 an bestehende Dateien an, ohne veraltete oder widersprüchliche Passagen zu kürzen — das führt zu Instruction Drift, Selbstwidersprüchen und Reasoning-Staus.
- **Umsetzung hier:**
  - Beim gesamten 11-Cycle-Stresstest wurden Widersprüche aktiv entfernt (z. B. `trap 'rm -rf'` vs. `rm -rf`-Deny, `~150-280 lines` vs. `polished UI`-Konflikt bei `designer-go`, doppelte Skill-Aufrufe).
  - Empfohlene Wartungsregel: Bei jeder neuen Regel eine veraltete oder redundante Zeile streichen.
