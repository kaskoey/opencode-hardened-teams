---
name: docker-compose-ops
description: "Docker Compose operations, stack hardening, safe upgrades, VPN netns (gluetun), logging/daemon.json merging, and read-only compose audits (`__SCRIPT_PREFIX__/oc-docker-audit`). Use when editing, auditing, debugging, or upgrading Docker Compose stacks (e.g., `/srv/docker/stacks/*`). Do NOT use for pure frontend/web coding, Swift/macOS apps, or non-Docker scripts."
---

# Docker Compose Operations & Hardening

## 1. Run Deterministic Read-Only Audit FIRST
Before changing or judging any Compose stack, run the bundled read-only auditor (zero writes, zero sudo, NEVER prints secret values):
```bash
__SCRIPT_PREFIX__/oc-docker-audit <stack_dir_or_compose.yaml>
```
Also run `docker compose --env-file /dev/null -f <compose.yaml> config --no-interpolate -q` (never bare `config -q`, which can echo interpolated `.env` secrets on syntax errors) before any `up -d`.

## 2. High-Impact Safety & Data-Loss Guards
- **Never wipe state blindly:** NEVER run `docker compose down -v`, `docker volume rm`, or `docker system prune -af --volumes` unless explicitly requested after showing `docker system df` and stating exact blast radius.
- **Backup before edits:** Copy `compose.yaml` (`cp compose.yaml compose.yaml.bak`) before structural edits or image upgrades.
- **Diagnose BEFORE restarting/cleaning:** On hanging/unhealthy containers, inspect `docker ps -a`, `docker inspect --format '{{.State.Health}}' <c>`, and `docker logs --tail 100 <c>` BEFORE stopping or pruning logs.
- **Protected host data:** NEVER touch sensitive user/media/backup directories (add your host's protected paths to `opencode.json`) or read `.env*` files.

## 3. Non-Obvious Compose Traps
- **VPN shared netns (`network_mode: service:gluetun`):** All published `ports:` belong on the parent (`gluetun`), NEVER on child containers (`qbittorrent`). Whenever `gluetun` is recreated/upgraded, dependent `service:gluetun` containers lose their network namespace and MUST be recreated too (`docker compose up -d --force-recreate <child>`).
- **Stateful databases (Postgres/Valkey/MariaDB):** Keep version/digest pins (`postgres:14-vectorchord...@sha256:...`); NEVER blindly bump major DB versions or switch `:latest` without checking upstream migration notes and verifying a backup exists.
- **`/etc/docker/daemon.json` log rotation:** ALWAYS inspect and **merge** existing `/etc/docker/daemon.json` keys — NEVER overwrite it blindly! Use `max-size` + `max-file` either globally in `daemon.json` or per-service `logging:`.
- **Least privilege, env precedence & exposure:** NEVER mount `/var/run/docker.sock` directly (even `:ro` does NOT restrict Docker API writes over a Unix socket and still grants host root!) — use an API-filtering socket proxy (e.g., `docker-socket-proxy` with `POST=0`); avoid `privileged: true`, `pid: host`, `ipc: host`, `cgroup: host`, and `network_mode: host` (exposes host `127.0.0.1` services); prefer `127.0.0.1:<port>` for local/reverse-proxy UIs; keep secrets in `.env` (`${VAR}`) instead of literal strings in `compose.yaml` (remember: `environment:` silently overrides `env_file:`!).

## 4. Safe Upgrade Workflow
1. Read-only check: `__SCRIPT_PREFIX__/oc-docker-audit <dir>` + `docker compose --env-file /dev/null -f <compose.yaml> config --no-interpolate -q`.
2. Backup: `cp compose.yaml compose.yaml.bak` (plus DB dump reminder for major database/app version bumps).
3. Apply: `docker compose pull` -> `docker compose up -d` (recreate dependent `network_mode: service:*` children if parent changed).
4. Verify: `docker ps -a` (healthy), `docker logs --tail 40 <service>`, zero restart loops.
