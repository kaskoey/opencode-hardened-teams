#!/usr/bin/env bash
# Safe, non-destructive installer for opencode-hardened-teams.
# Defaults to --dry-run (preview only). Pass --apply to install.
# Creates a timestamped backup of any existing ~/.config/opencode before copying.
set -euo pipefail

APPLY=0
HEADLESS=0
CHROME_PATH=""
OS_OVERRIDE=""

usage() {
  cat <<'USAGE'
Usage: ./install.sh [--dry-run | --apply] [--os mac|linux] [--headless] [--chrome /path/to/chrome]

Options:
  --dry-run          Preview all actions without modifying anything (default).
  --apply            Install config, agents, commands, skills, and oc-* scripts.
  --os mac|linux     Override OS detection (mac selects AGENTS.mac.md, linux selects AGENTS.linux.md).
  --headless         Omit browser-dependent chrome-devtools MCP & visual-inspector plugin (ideal for headless Linux servers).
  --chrome <path>    Explicit Chromium/Chrome binary path for chrome-devtools MCP & visual-inspector.
  -h, --help         Show this help.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --headless) HEADLESS=1; shift ;;
    --os) OS_OVERRIDE="${2:-}"; shift 2 ;;
    --chrome) CHROME_PATH="${2:-}"; shift 2 ;;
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

echo "=== opencode-hardened-teams installer ==="
echo "Mode          : $([[ $APPLY -eq 1 ]] && echo 'APPLY' || echo 'DRY-RUN (no changes)')"
echo "Platform      : ${PLATFORM} (AGENTS.${PLATFORM}.md)"
echo "Headless mode : $([[ $HEADLESS -eq 1 ]] && echo 'YES (browser MCP/plugin omitted)' || echo 'NO')"
echo "Target config : ${TARGET_DIR}"
echo "Target bin    : ${BIN_DIR}"
if [[ $HEADLESS -eq 0 ]]; then
  echo "Chrome binary : ${CHROME_PATH:-<not found; chrome-devtools will use its default auto-detection>}"
fi
echo ""

if [[ $APPLY -eq 0 ]]; then
  echo "Planned actions (re-run with --apply to execute):"
  echo "  1. If ${TARGET_DIR} exists, back up existing opencode.json, AGENTS.md, agents/, commands/, skills/ to ${TARGET_DIR}/backups/<timestamp>/"
  echo "  2. Render config/opencode.template.json -> ${TARGET_DIR}/opencode.json (chmod 600, __HOME__ -> ${HOME})"
  echo "  3. Copy config/dcp.jsonc -> ${TARGET_DIR}/dcp.jsonc"
  echo "  4. Copy config/AGENTS.${PLATFORM}.md -> ${TARGET_DIR}/AGENTS.md"
  echo "  5. Copy 23 agents -> ${TARGET_DIR}/agents/ and 12 commands -> ${TARGET_DIR}/commands/"
  echo "  6. Copy 6 hardened skills -> ${TARGET_DIR}/skills/ and set chmod 555 on the 4 read-only audit scripts"
  echo "  7. Symlink oc-mac-net-audit, oc-linux-net-audit, oc-injection-scan, oc-docker-audit into ${BIN_DIR}/"
  echo ""
  echo "Tip: Review config/opencode.template.json and config/AGENTS.${PLATFORM}.md before running --apply."
  exit 0
fi

mkdir -p "${TARGET_DIR}" "${BIN_DIR}"

# 1. Timestamped backup of existing files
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
  mkdir -p "${BACKUP_DIR}"
  for item in opencode.json dcp.jsonc AGENTS.md agents commands skills; do
    if [[ -e "${TARGET_DIR}/${item}" ]]; then
      cp -R "${TARGET_DIR}/${item}" "${BACKUP_DIR}/${item}"
    fi
  done
  echo "[OK] Existing config backed up to: ${BACKUP_DIR}"
fi

# 2. Render opencode.json cleanly using Python
python3 - "$SCRIPT_DIR/config/opencode.template.json" "$TARGET_DIR/opencode.json" "$HOME" "$CHROME_PATH" "$HEADLESS" <<'PY'
import json, pathlib, sys

tpl_path, out_path, home, chrome, headless_flag = sys.argv[1:6]
headless = headless_flag == "1"
raw = pathlib.Path(tpl_path).read_text(encoding="utf-8").replace("__HOME__", home)
cfg = json.loads(raw)

servers = cfg.get("mcp", {}).get("servers", {})
if headless:
    servers.pop("chrome-devtools", None)
elif "chrome-devtools" in servers:
    cd_cmd = servers["chrome-devtools"].get("command", [])
    if chrome:
        cd_cmd = [arg.replace("__CHROME_PATH__", chrome) for arg in cd_cmd]
    else:
        cd_cmd = [arg for arg in cd_cmd if "__CHROME_PATH__" not in arg]
    servers["chrome-devtools"]["command"] = cd_cmd

plugins = cfg.get("plugins", [])
new_plugins = []
for p in plugins:
    is_vi = (isinstance(p, dict) and "opencode-visual-inspector" in p.get("package", "")) or (isinstance(p, str) and "opencode-visual-inspector" in p)
    if headless and is_vi:
        continue
    if isinstance(p, dict) and p.get("options", {}).get("browser") == "__CHROME_PATH__":
        if chrome:
            p["options"]["browser"] = chrome
            new_plugins.append(p)
        else:
            new_plugins.append(p["package"])
    else:
        new_plugins.append(p)
cfg["plugins"] = new_plugins

pathlib.Path(out_path).write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY
chmod 600 "${TARGET_DIR}/opencode.json"
echo "[OK] Rendered ${TARGET_DIR}/opencode.json (chmod 600)"

# 3. Copy dcp.jsonc, AGENTS.md, agents/, commands/, skills/
cp "${SCRIPT_DIR}/config/dcp.jsonc" "${TARGET_DIR}/dcp.jsonc"
cp "${SCRIPT_DIR}/config/AGENTS.${PLATFORM}.md" "${TARGET_DIR}/AGENTS.md"
mkdir -p "${TARGET_DIR}/agents" "${TARGET_DIR}/commands" "${TARGET_DIR}/skills"
cp "${SCRIPT_DIR}"/agents/*.md "${TARGET_DIR}/agents/"
cp "${SCRIPT_DIR}"/commands/*.md "${TARGET_DIR}/commands/"

for sk in "${SCRIPT_DIR}"/skills/*; do
  sk_name="$(basename "$sk")"
  mkdir -p "${TARGET_DIR}/skills/${sk_name}"
  if [[ -d "${TARGET_DIR}/skills/${sk_name}/scripts" ]]; then
    chmod -R u+w "${TARGET_DIR}/skills/${sk_name}/scripts" 2>/dev/null || true
  fi
  cp -R "${sk}/." "${TARGET_DIR}/skills/${sk_name}/"
done

# 4. Lock deterministic read-only audit scripts to chmod 555 & create symlinks
SCRIPTS=(
  "oc-mac-net-audit:${TARGET_DIR}/skills/macos-linux-sysadmin/scripts/mac_net_audit.sh"
  "oc-linux-net-audit:${TARGET_DIR}/skills/macos-linux-sysadmin/scripts/linux_net_audit.sh"
  "oc-injection-scan:${TARGET_DIR}/skills/prompt-injection-guard/scripts/scan.py"
  "oc-docker-audit:${TARGET_DIR}/skills/docker-compose-ops/scripts/docker_audit.py"
)
for pair in "${SCRIPTS[@]}"; do
  name="${pair%%:*}"
  target="${pair#*:}"
  chmod 555 "$target"
  ln -sf "$target" "${BIN_DIR}/${name}"
done
echo "[OK] Installed 23 agents, 12 commands, 6 skills, and 4 chmod-555 audit scripts in ${BIN_DIR}/"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) echo "[NOTE] Add ${BIN_DIR} to your PATH (e.g., export PATH=\"\$HOME/.local/bin:\$PATH\")." ;;
esac

echo ""
echo "Done! Restart your OpenCode server/app to load the new configuration."
echo "Verify installation:"
echo "  opencode --version"
echo "  ~/.local/bin/oc-injection-scan --help 2>&1 || true"
