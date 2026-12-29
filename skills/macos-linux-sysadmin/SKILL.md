---
name: macos-linux-sysadmin
description: "macOS & Linux systems engineering, daemon/launchd/systemd hardening, DNS/dnscrypt-proxy/Pi-hole/Unbound, WireGuard split-tunnels, leak audits, Docker, Samba, and shell safety. Use when inspecting, auditing, scripting, or fixing OS services, networks, firewalls, VPNs, DNS, or Linux servers (incl. remote-server). Do NOT use for web/React/Three.js frontend coding, Cloudflare Workers, or casual non-system scripts."
---

# macOS & Linux Systems, Daemon & Privacy Hardening

## 1. Run Deterministic Read-Only Snapshot FIRST
Before claiming network, DNS, VPN, firewall, or service facts, run the matching read-only script (zero writes, zero sudo, zero secret reads):
- **macOS:** `__SCRIPT_PREFIX__/oc-mac-net-audit`
- **Linux (Debian/Ubuntu/server):** `__SCRIPT_PREFIX__/oc-linux-net-audit`
- **Read-only syntax checks (`.sh`/`.bash`/`.zsh`/`.plist`):** `__SCRIPT_PREFIX__/oc-syntax-check <file>` (replaces raw `bash -n`/`zsh -n`/`plutil -lint` in RO subagents)
Always verify the **active running config path** from `ps aux` / `launchctl` / `systemctl cat` — NEVER assume unused `/opt/homebrew/etc/` stock templates are active.

## 2. Ground Truth & Effective Merged State
- Read effective merged configs (`*.d/*`, `include`, `apt-config dump`, `systemctl cat`, `testparm -s`, `scutil --dns`, `launchctl print`).
- Check **ALL** physical adapters (`Wi-Fi`, `USB 10/100/1000 LAN`, `iPhone USB`; exclude virtual bridges via denylist) + IPv4 & IPv6 (`v6-off` on IPv4-only VPN).
- **macOS WireGuard `/1` routing trap:** `route -n get default` often stays `en0` under `0.0.0.0/1` + `128.0.0.0/1`. ALWAYS check `route -n get 9.9.9.9` and `route -n get 1.2.3.4` alongside `default`, and identify `utunN` by actual IP/peer/config. Run `whois` before naming any IP owner (`1.2.3.4` is APNIC, not ISP; an answer to `dig @1.2.3.4` proves active Port-53 interception on that route, e.g., VPN transparent DNS proxy).
- **Unfiltered inventories:** Read small lists unfiltered (`crontab -l`, `/etc/cron*`, `/var/spool/cron/crontabs/*` incl. **inside Docker containers**, `systemctl list-timers --all`, `~/.local/bin`, `/etc/os-release`, exact `wc -l`).

## 3. Zero Root Privesc & Safe Atomic Root Ops
- Root jobs (`LaunchDaemons`, root `systemd`/cron) NEVER execute binaries/scripts or load dylibs from user-writable dirs (`/opt/homebrew`, `~`, `/tmp`) — not even for `-check`.
- Copy to `/usr/local/sbin` + `/usr/local/etc/...`; verify Mach-O (`file`), dylibs (`otool -L`/`ldd`), signature (`codesign --verify --strict`); guard staging trust & parent dirs (`root:wheel`, octal `(( (8#$mode & 8#022) != 0 ))`).
- Drop privileges (`user_name = 'nobody'`, separate `nobody`-writable cache under `/usr/local/var/...`); note manual upgrade step after `brew upgrade`.
- Atomic writes: `mktemp` inside root dest dir (never `/tmp`), explicit `chmod 644` + `chown root:wheel` before atomic `mv` for `nobody`-read files; `--retry` for wake-from-sleep downloads; validate lists before swap; never overwrite fresher runtime blocklists/user configs on re-run.
- Secrets (`PrivateKey`, `PSK`): `root:wheel 600` placeholder `.tpl` only — never echo raw keys.

## 4. macOS `launchd`, DNS, WireGuard & Shell Reality
- **`launchd` & logs:** `sleep 1` between `launchctl bootout` and `bootstrap`; no `kickstart -k` on `RunAtLoad = true`; never rotate open `launchd` `StandardOutPath` via BSD `newsyslog` (unlinked-inode FD leak; `JN` only for short-lived cron). Uninstall System Extension apps via Finder Trash (`sysextd`), never `rm -rf`.
- **macOS DNS & SIP:** `/usr/bin` is SIP-protected (tools live in `/usr/local/sbin`, never `/usr/bin/wg-quick`); `mDNSResponder` uses UDP `5353` (not `53`); `dnscrypt-proxy` uses `listen_addresses` (no `dns_port` key) and `blocked-names.txt` treats `#` as comments (no `# include: URL` directive); no `*-ip6-*` DoH upstreams when `v6-off`; never bare `box` in `forwarding-rules.txt` (use `=box` or an exact LAN router FQDN). Scrub stock defaults (`bootstrap_resolvers`, `netprobe_address`, `SMB1`/`NT1`/`SMB2`, NetBIOS 139, `guest ok`).
- **Nested WireGuard split-tunnel:** macOS creates `utunN` (`/var/run/wireguard/<name>.name` / `wg show interfaces`), NEVER named `wg0`/`hometunnel`. Enforce `MTU <= 1280`, `/32` Address & AllowedIPs only (reject `0.0.0.0/0`, `::/0`, `/24`, `.1`), strip `DNS =`, resolve endpoint to IPv4 via `127.0.0.1`, fail-neutral (`rc 2`) on unconfigured Home-MAC.
- **`zsh` & BSD traps:** Test good+bad inputs (`zsh -n` alone is insufficient). Store regex in single-quoted var (`local re='...'`), octal `8#`, never `local path` (clobbers `$PATH`), explicit `|| return 1` on left of `||`, `grep -c ... || true` (never `|| echo 0`), `(om)` = oldest-first vs `(Om)` = newest-first, `$status` is read-only, `networksetup -setv6automatic <svc>` takes no value arg.

## 5. Real Validation & One-Shot Root Handoff
- Run real validators unprivileged on sandbox copies (`dnscrypt-proxy -check`, `plutil -lint`, `testparm -s`, `sshd -t`, `nginx -t`, `docker compose config`) with `rc 0` + negative control. Pre-test daemons on local test port + PID-checked SIGHUP before `sudo`.
- Consolidate root steps into 1 idempotent script (validate -> readiness check before DNS switch -> self-test -> rollback CLI). Clean up staging/temp files.
- **Cleanup scripts & cron safety:** Any deletion script MUST require an explicit target (no hidden default delete), reject `/`, `$HOME`, `/Users`, `/etc`, `/var`, `/System` (and verify the guard empirically with `TARGET_DIR="$HOME"` -> non-zero exit!), default to `--dry-run` unless `--apply` is passed, and NEVER write to live `crontab`/`LaunchAgents` without showing the exact entry and getting explicit user confirmation.
