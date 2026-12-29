#!/usr/bin/env bash
# Safe, non-destructive user-level installer for opencode-hardened-teams (v2).
# Defaults to --dry-run (preview only). Pass --apply to install into $HOME.
# For optional root-level OS hardening (un-overridable Precedence #2 V2 policies
# + root-owned /usr/local/sbin/oc-*), run `sudo ./system-hardening.sh --apply` afterwards.
set -euo pipefail

APPLY=0
HEADLESS=0
WITH_CONTEXT7=0
STRICT_ZDR=0
EXTRA_SKILLS=()
CHROME_PATH=""
OS_OVERRIDE=""

usage() {
  cat <<'USAGE'
Usage: ./install.sh [--dry-run | --apply] [--os mac|linux] [--headless] [--strict-zdr] [--with-context7] [--allow-skill <name>] [--chrome /path/to/chrome]

Options:
  --dry-run             Preview all actions without modifying anything (default).
  --apply               Install config, agents, commands, skills, and oc-* scripts into $HOME.
  --os mac|linux        Override OS detection (mac selects AGENTS.mac.md, linux selects AGENTS.linux.md).
  --headless            Omit browser-dependent chrome-devtools MCP & visual-inspector plugin (for headless Linux servers).
  --strict-zdr          Deny non-ZDR `opencode` Free provider in embedded user policies (Go ZDR provider only).
  --with-context7       Opt-in to external remote Context7 MCP (omitted by default to preserve strict ZDR).
  --allow-skill <name>  Repeatable. Allow an optional globally installed skill in `skill.use` policy.
  --chrome <path>       Explicit Chromium/Chrome binary path for chrome-devtools MCP & visual-inspector.
  -h, --help            Show this help.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --headless) HEADLESS=1; shift ;;
    --strict-zdr) STRICT_ZDR=1; shift ;;
    --with-context7) WITH_CONTEXT7=1; shift ;;
    --allow-skill)
      [[ $# -lt 2 ]] && { echo "ERROR: Missing value for --allow-skill" >&2; exit 1; }
      EXTRA_SKILLS+=("$2"); shift 2 ;;
    --os)
      [[ $# -lt 2 ]] && { echo "ERROR: Missing value for --os (expected mac or linux)" >&2; exit 1; }
      OS_OVERRIDE="$2"; shift 2 ;;
    --chrome)
      [[ $# -lt 2 ]] && { echo "ERROR: Missing value for --chrome" >&2; exit 1; }
      CHROME_PATH="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${HOME}/.config/opencode"
BIN_DIR="${HOME}/.local/bin"

if [[ -n "$OS_OVERRIDE" ]]; then
  PLATFORM="$OS_OVERRIDE"
else
  case "$(uname -s)" in
    Darwin) PLATFORM="mac" ;;
    Linux)  PLATFORM="linux" ;;
    *)      echo "Unsupported OS: $(uname -s). Use --os mac|linux." >&2; exit 1 ;;
  esac
fi

if [[ "$PLATFORM" != "mac" && "$PLATFORM" != "linux" ]]; then
  echo "Invalid --os value: $PLATFORM (expected mac or linux)" >&2
  exit 1
fi

# Auto-detect Chromium/Chrome unless --headless or --chrome was provided
if [[ $HEADLESS -eq 0 && -z "$CHROME_PATH" ]]; then
  if [[ "$PLATFORM" == "mac" ]]; then
    for cand in \
      "${HOME}"/Library/Caches/ms-playwright/chromium-*/chrome-mac-*/"Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing" \
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
      "/Applications/Chromium.app/Contents/MacOS/Chromium"; do
      if [[ -x "$cand" ]]; then
        CHROME_PATH="$cand"
        break
      fi
    done
  else
    for cand in \
      "${HOME}"/.cache/ms-playwright/chromium-*/chrome-linux*/chrome \
      /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome; do
      if [[ -x "$cand" ]]; then
        CHROME_PATH="$cand"
        break
      fi
    done
  fi
fi

# Detect whether root-level system hardening (/usr/local/sbin/oc-*) is already installed
SCRIPT_PREFIX="${BIN_DIR}"
if [[ -x "/usr/local/sbin/oc-injection-scan" ]]; then
  SCRIPT_PREFIX="/usr/local/sbin"
fi

echo "=== opencode-hardened-teams user installer (v2) ==="
echo "Mode          : $([[ $APPLY -eq 1 ]] && echo 'APPLY' || echo 'DRY-RUN (no changes)')"
echo "Platform      : ${PLATFORM} (AGENTS.${PLATFORM}.md)"
echo "Headless mode : $([[ $HEADLESS -eq 1 ]] && echo 'YES (browser MCP/plugin omitted)' || echo 'NO')"
echo "Strict ZDR    : $([[ $STRICT_ZDR -eq 1 ]] && echo 'YES (provider.use: opencode denied)' || echo 'NO (Go ZDR + Free providers allowed)')"
echo "Context7 MCP  : $([[ $WITH_CONTEXT7 -eq 1 ]] && echo 'OPT-IN (external third-party docs MCP)' || echo 'DISABLED (strict ZDR default)')"
if [[ ${#EXTRA_SKILLS[@]} -gt 0 ]]; then
  echo "Extra skills  : ${EXTRA_SKILLS[*]}"
fi
echo "Script prefix : ${SCRIPT_PREFIX}"
echo "Target config : ${TARGET_DIR}"
echo "Target bin    : ${BIN_DIR}"
if [[ $HEADLESS -eq 0 ]]; then
  echo "Chrome binary : ${CHROME_PATH:-<not found; chrome-devtools will use its default auto-detection>}"
fi
echo ""

if [[ $APPLY -eq 0 ]]; then
  echo "Planned actions (re-run with --apply to execute):"
  echo "  1. If ${TARGET_DIR} exists, back up existing config/agents/commands/skills with umask 077 + cp -Rp to ${TARGET_DIR}/backups/<timestamp>/"
  echo "  2. Render config/opencode.template.json -> ${TARGET_DIR}/opencode.json atomically with mode 0600"
  echo "  3. Copy config/dcp.jsonc -> ${TARGET_DIR}/dcp.jsonc and config/AGENTS.${PLATFORM}.md -> ${TARGET_DIR}/AGENTS.md"
  echo "  4. Copy 23 mechanically-locked agents -> ${TARGET_DIR}/agents/ and 12 commands -> ${TARGET_DIR}/commands/"
  echo "  5. Mirror 6 hardened skills -> ${TARGET_DIR}/skills/ and set chmod 555 on the 5 read-only audit/syntax scripts (write-protected against accidental edits)"
  echo "  6. Create symlinks in ${BIN_DIR}/oc-* ONLY if no non-symlink collision exists"
  echo ""
  echo "For full OS-level tamper & repo-override protection (root-owned Precedence #2 policies + /usr/local/sbin/oc-*):"
  echo "  sudo ./system-hardening.sh --dry-run"
  echo "  sudo ./system-hardening.sh --apply"
  exit 0
fi

mkdir -p "${TARGET_DIR}" "${BIN_DIR}"

# 1. Timestamped backup preserving permissions (umask 077 + cp -Rp)
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${TARGET_DIR}/backups/pre-install-${TS}"
NEED_BACKUP=0
for item in opencode.json dcp.jsonc AGENTS.md agents commands skills; do
  if [[ -e "${TARGET_DIR}/${item}" ]]; then
    NEED_BACKUP=1
    break
  fi
done

if [[ $NEED_BACKUP -eq 1 ]]; then
  (
    umask 077
    mkdir -p "${BACKUP_DIR}"
    for item in opencode.json dcp.jsonc AGENTS.md agents commands skills; do
      if [[ -e "${TARGET_DIR}/${item}" ]]; then
        cp -Rp "${TARGET_DIR}/${item}" "${BACKUP_DIR}/${item}"
      fi
    done
  )
  echo "[OK] Existing config backed up with mode 0700/preserved perms to: ${BACKUP_DIR}"
fi

# 2. Render opencode.json safely (recursive JSON replace AFTER json.loads + atomic 0600 write)
EXTRA_SKILLS_CSV=""
if [[ ${#EXTRA_SKILLS[@]} -gt 0 ]]; then
  EXTRA_SKILLS_CSV="$(IFS=,; echo "${EXTRA_SKILLS[*]}")"
fi
python3 - "$SCRIPT_DIR/config/opencode.template.json" "$TARGET_DIR/opencode.json" "$HOME" "$CHROME_PATH" "$HEADLESS" "$WITH_CONTEXT7" "$SCRIPT_PREFIX" "$STRICT_ZDR" "$EXTRA_SKILLS_CSV" <<'PY'
import json, os, pathlib, sys, tempfile

tpl_path, out_path, home, chrome, headless_flag, ctx7_flag, script_prefix, strict_zdr_flag, extra_skills_csv = sys.argv[1:10]
headless = headless_flag == "1"
with_ctx7 = ctx7_flag == "1"
strict_zdr = strict_zdr_flag == "1"
extra_skills = [s.strip() for s in extra_skills_csv.split(",") if s.strip()]

cfg = json.loads(pathlib.Path(tpl_path).read_text(encoding="utf-8"))

def replace_rec(obj):
    if isinstance(obj, str):
        return (
            obj.replace("__HOME__", home)
               .replace("__SCRIPT_PREFIX__", script_prefix)
               .replace("__CHROME_PATH__", chrome)
        )
    if isinstance(obj, list):
        return [replace_rec(x) for x in obj]
    if isinstance(obj, dict):
        return {k: replace_rec(v) for k, v in obj.items()}
    return obj

cfg = replace_rec(cfg)

servers = cfg.setdefault("mcp", {}).setdefault("servers", {})
if headless:
    servers.pop("chrome-devtools", None)
elif "chrome-devtools" in servers:
    cd_cmd = servers["chrome-devtools"].get("command", [])
    if not chrome:
        cd_cmd = [arg for arg in cd_cmd if not arg.startswith("--executablePath=")]
    servers["chrome-devtools"]["command"] = cd_cmd

if with_ctx7:
    servers["context7"] = {"type": "remote", "url": "https://mcp.context7.com/mcp"}
    cfg.setdefault("policies", []).append({"action": "mcp.use", "resource": "context7", "effect": "allow"})

for sk in extra_skills:
    rule = {"action": "skill.use", "resource": sk, "effect": "allow"}
    if rule not in cfg.setdefault("policies", []):
        cfg["policies"].append(rule)

plugins = cfg.get("plugins", [])
new_plugins = []
for p in plugins:
    is_vi = (isinstance(p, dict) and "opencode-visual-inspector" in p.get("package", "")) or (isinstance(p, str) and "opencode-visual-inspector" in p)
    if headless and is_vi:
        continue
    if isinstance(p, dict) and isinstance(p.get("options"), dict) and p["options"].get("browser") == "":
        new_plugins.append(p["package"])
    else:
        new_plugins.append(p)
cfg["plugins"] = new_plugins

if headless:
    cfg["policies"] = [
        pol for pol in cfg.get("policies", [])
        if not (pol.get("action") == "plugin.use" and pol.get("resource") == "@frontendxlab/opencode-visual-inspector")
        and not (pol.get("action") == "mcp.use" and pol.get("resource") == "chrome-devtools")
    ]

if strict_zdr:
    cfg["policies"] = [
        pol for pol in cfg.get("policies", [])
        if not (pol.get("action") == "provider.use" and pol.get("resource") == "opencode")
    ]

# Atomic write via O_EXCL + O_NOFOLLOW NamedTemporaryFile (0600, no predictable .tmp race)
tmp_out = None
try:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=os.path.dirname(out_path),
        prefix="opencode.json.", suffix=".tmp", delete=False,
    ) as f:
        tmp_out = f.name
        os.chmod(tmp_out, 0o600)
        f.write(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp_out, out_path)
    tmp_out = None
finally:
    if tmp_out and os.path.exists(tmp_out):
        os.unlink(tmp_out)
PY
echo "[OK] Rendered ${TARGET_DIR}/opencode.json (atomic 0600)"

# 3. Copy dcp.jsonc, AGENTS.md, agents/, commands/, skills/ (mirroring skills cleanly)
cp "${SCRIPT_DIR}/config/dcp.jsonc" "${TARGET_DIR}/dcp.jsonc"
sed "s|__SCRIPT_PREFIX__|${SCRIPT_PREFIX}|g" "${SCRIPT_DIR}/config/AGENTS.${PLATFORM}.md" > "${TARGET_DIR}/AGENTS.md"
mkdir -p "${TARGET_DIR}/agents" "${TARGET_DIR}/commands" "${TARGET_DIR}/skills"
for ag in "${SCRIPT_DIR}"/agents/*.md; do
  sed "s|__SCRIPT_PREFIX__|${SCRIPT_PREFIX}|g" "$ag" > "${TARGET_DIR}/agents/$(basename "$ag")"
done
cp "${SCRIPT_DIR}"/commands/*.md "${TARGET_DIR}/commands/"

for sk in "${SCRIPT_DIR}"/skills/*; do
  sk_name="$(basename "$sk")"
  if [[ -d "${TARGET_DIR}/skills/${sk_name}" ]]; then
    chmod -R u+w "${TARGET_DIR}/skills/${sk_name}" 2>/dev/null || true
    rm -rf "${TARGET_DIR}/skills/${sk_name}"
  fi
  cp -R "$sk" "${TARGET_DIR}/skills/${sk_name}"
  if [[ -f "${TARGET_DIR}/skills/${sk_name}/SKILL.md" ]]; then
    sed "s|__SCRIPT_PREFIX__|${SCRIPT_PREFIX}|g" "${sk}/SKILL.md" > "${TARGET_DIR}/skills/${sk_name}/SKILL.md"
  fi
done

# 4. Write-protect audit/syntax scripts (chmod 555 against accidental edits) & safe non-clobbering symlinks
SCRIPTS=(
  "oc-mac-net-audit:${TARGET_DIR}/skills/macos-linux-sysadmin/scripts/mac_net_audit.sh"
  "oc-linux-net-audit:${TARGET_DIR}/skills/macos-linux-sysadmin/scripts/linux_net_audit.sh"
  "oc-syntax-check:${TARGET_DIR}/skills/macos-linux-sysadmin/scripts/syntax_check.py"
  "oc-injection-scan:${TARGET_DIR}/skills/prompt-injection-guard/scripts/scan.py"
  "oc-docker-audit:${TARGET_DIR}/skills/docker-compose-ops/scripts/docker_audit.py"
)
for pair in "${SCRIPTS[@]}"; do
  name="${pair%%:*}"
  target="${pair#*:}"
  chmod 555 "$target"
  link_path="${BIN_DIR}/${name}"
  if [[ -e "$link_path" && ! -L "$link_path" ]]; then
    echo "[WARN] Skipping ${link_path}: existing regular file would be overwritten (move it manually to install symlink)" >&2
  else
    ln -sf "$target" "$link_path"
  fi
done
echo "[OK] Installed 23 mechanically-locked agents, 12 commands, 6 skills, and 5 read-only scripts."
echo ""
echo "Recommended next step (root-owned Precedence #2 policies + TOCTOU-free /usr/local/sbin/oc-*):"
echo "  ./system-hardening.sh --dry-run"
echo "  sudo ./system-hardening.sh --apply$([[ $HEADLESS -eq 1 ]] && echo ' --headless')$([[ $STRICT_ZDR -eq 1 ]] && echo ' --strict-zdr')$([[ $WITH_CONTEXT7 -eq 1 ]] && echo ' --with-context7')"
echo "  ./install.sh --apply$([[ $HEADLESS -eq 1 ]] && echo ' --headless')$([[ $STRICT_ZDR -eq 1 ]] && echo ' --strict-zdr')$([[ $WITH_CONTEXT7 -eq 1 ]] && echo ' --with-context7')  # re-run once so agents/skills bind to /usr/local/sbin/oc-*"
echo ""
echo "Verify effective merged rules:"
echo "  opencode debug config"
