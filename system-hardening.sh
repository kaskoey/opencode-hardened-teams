#!/usr/bin/env bash
# Optional root-level OS hardening for opencode-hardened-teams (macOS & Linux).
# Installs:
#   1. Un-overridable V2 `policies` at Precedence #2 (beats global, project opencode.json,
#      .opencode/opencode.json, and saved "Allow always" approvals):
#        macOS: /Library/Application Support/opencode/opencode.json  (root:wheel 644)
#        Linux: /etc/opencode/opencode.json                          (root:root  644)
#   2. Root-owned immutable read-only audit/syntax scripts (eliminates user-UID TOCTOU):
#        /usr/local/sbin/oc-mac-net-audit     (root 755)
#        /usr/local/sbin/oc-linux-net-audit   (root 755)
#        /usr/local/sbin/oc-docker-audit      (root 755)
#        /usr/local/sbin/oc-injection-scan    (root 755)
#        /usr/local/sbin/oc-syntax-check      (root 755)
#
# Defaults to --dry-run (safe preview, zero changes).
# Usage:
#   ./system-hardening.sh --dry-run [--headless] [--strict-zdr] [--with-context7] [--allow-skill <name>] [--os mac|linux]
#   sudo ./system-hardening.sh --apply [--headless] [--strict-zdr] [--with-context7] [--allow-skill <name>] [--os mac|linux]
#   sudo ./system-hardening.sh --uninstall [--os mac|linux]
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
umask 022

MODE="dry-run"
HEADLESS=0
STRICT_ZDR=0
WITH_CONTEXT7=0
EXTRA_SKILLS=()
OS_OVERRIDE=""

usage() {
  cat <<'USAGE'
Usage: ./system-hardening.sh [--dry-run | --apply | --uninstall] [--headless] [--strict-zdr] [--with-context7] [--allow-skill <name>] [--os mac|linux]

Options:
  --dry-run             Preview planned actions without modifying anything (default).
  --apply               Install root-owned V2 system policies & /usr/local/sbin/oc-* scripts (requires sudo/root).
  --uninstall           Remove installed system policies and /usr/local/sbin/oc-* scripts (requires sudo/root).
  --headless            Use headless policy variant (omits visual-inspector plugin & chrome-devtools MCP).
  --strict-zdr          Deny non-ZDR `opencode` Free provider at Layer 1 (enforces Go ZDR provider only).
  --with-context7       Allow external Context7 remote MCP in system policy (disabled by default for strict ZDR).
  --allow-skill <name>  Repeatable. Allow an optional globally installed skill in Layer 1 `skill.use` policy.
  --os mac|linux        Override platform detection.
  -h, --help            Show this help.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --uninstall) MODE="uninstall"; shift ;;
    --headless) HEADLESS=1; shift ;;
    --strict-zdr) STRICT_ZDR=1; shift ;;
    --with-context7) WITH_CONTEXT7=1; shift ;;
    --allow-skill)
      [[ $# -lt 2 ]] && { echo "ERROR: Missing value for --allow-skill" >&2; exit 1; }
      EXTRA_SKILLS+=("$2"); shift 2 ;;
    --os)
      [[ $# -lt 2 ]] && { echo "ERROR: Missing value for --os (expected mac or linux)" >&2; exit 1; }
      OS_OVERRIDE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "$OS_OVERRIDE" ]]; then
  PLATFORM="$OS_OVERRIDE"
else
  case "$(uname -s)" in
    Darwin) PLATFORM="mac" ;;
    Linux)  PLATFORM="linux" ;;
    *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac
fi

if [[ "$PLATFORM" == "mac" ]]; then
  POLICY_DIR="/Library/Application Support/opencode"
  ROOT_GROUP="wheel"
elif [[ "$PLATFORM" == "linux" ]]; then
  POLICY_DIR="/etc/opencode"
  ROOT_GROUP="root"
else
  echo "Invalid --os: $PLATFORM (expected mac or linux)" >&2
  exit 1
fi

if [[ $HEADLESS -eq 1 ]]; then
  POLICY_SRC="${SCRIPT_DIR}/config/system-policies.headless.json"
else
  POLICY_SRC="${SCRIPT_DIR}/config/system-policies.desktop.json"
fi

POLICY_DST="${POLICY_DIR}/opencode.json"
SBIN_DIR="/usr/local/sbin"

SCRIPTS=(
  "oc-mac-net-audit:${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/mac_net_audit.sh"
  "oc-linux-net-audit:${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/linux_net_audit.sh"
  "oc-syntax-check:${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/syntax_check.py"
  "oc-docker-audit:${SCRIPT_DIR}/skills/docker-compose-ops/scripts/docker_audit.py"
  "oc-injection-scan:${SCRIPT_DIR}/skills/prompt-injection-guard/scripts/scan.py"
)

echo "=== opencode-hardened-teams system hardening ==="
echo "Mode       : ${MODE}"
echo "Platform   : ${PLATFORM}"
echo "Profile    : $([[ $HEADLESS -eq 1 ]] && echo 'headless (no browser/visual-inspector)' || echo 'desktop (includes chrome-devtools + visual-inspector)')"
echo "Strict ZDR : $([[ $STRICT_ZDR -eq 1 ]] && echo 'YES (provider.use: opencode denied)' || echo 'NO (Go ZDR + Free providers allowed)')"
echo "Context7   : $([[ $WITH_CONTEXT7 -eq 1 ]] && echo 'ALLOWED (opt-in)' || echo 'DENIED (strict ZDR default)')"
if [[ ${#EXTRA_SKILLS[@]} -gt 0 ]]; then
  echo "Extra skill: ${EXTRA_SKILLS[*]}"
fi
echo "Policy src : ${POLICY_SRC}"
echo "Policy dst : ${POLICY_DST} (root:${ROOT_GROUP} 644)"
echo "Scripts dst: ${SBIN_DIR}/oc-* (root:${ROOT_GROUP} 755)"
echo ""

if [[ "$MODE" == "dry-run" ]]; then
  echo "Planned actions (re-run with 'sudo ./system-hardening.sh --apply' to execute):"
  echo "  1. Validate JSON syntax of ${POLICY_SRC} and syntax of all 5 read-only scripts."
  echo "  2. Back up any existing ${POLICY_DST} (if present) with mode 600."
  echo "  3. Render & install ${POLICY_SRC} -> ${POLICY_DST} (root:${ROOT_GROUP} 644)."
  echo "  4. Install 5 hardened scripts as real root-owned files (no symlinks) in ${SBIN_DIR}/ (root:${ROOT_GROUP} 755)."
  echo ""
  echo "Blast radius: writes ONLY ${POLICY_DST} and 5 files in ${SBIN_DIR}/oc-*. Zero changes to user \$HOME."
  exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: --${MODE} requires root privileges. Run with sudo." >&2
  exit 1
fi

if [[ "$MODE" == "uninstall" ]]; then
  if [[ -f "$POLICY_DST" ]]; then
    rm -f "$POLICY_DST"
    echo "[OK] Removed ${POLICY_DST}"
  fi
  for pair in "${SCRIPTS[@]}"; do
    name="${pair%%:*}"
    if [[ -f "${SBIN_DIR}/${name}" ]]; then
      rm -f "${SBIN_DIR}/${name}"
      echo "[OK] Removed ${SBIN_DIR}/${name}"
    fi
  done
  echo "Uninstall complete."
  echo ""
  echo "IMPORTANT: Re-run user installer once so user agents & skills re-bind from removed /usr/local/sbin/oc-* to \$HOME/.local/bin/oc-*:"
  echo "  ./install.sh --apply"
  exit 0
fi

# --- APPLY MODE ---
echo "[1/4] Validating policy JSON, pinned system shebangs, and audit scripts before installation..."
/usr/bin/python3 -I -m json.tool "$POLICY_SRC" >/dev/null
if [[ -x /bin/zsh ]]; then
  /bin/zsh -n "${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/mac_net_audit.sh"
elif command -v zsh >/dev/null 2>&1; then
  zsh -n "${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/mac_net_audit.sh"
fi
/bin/bash -n "${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/linux_net_audit.sh"
/usr/bin/python3 -I -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:]]' \
  "${SCRIPT_DIR}/skills/macos-linux-sysadmin/scripts/syntax_check.py" \
  "${SCRIPT_DIR}/skills/docker-compose-ops/scripts/docker_audit.py" \
  "${SCRIPT_DIR}/skills/prompt-injection-guard/scripts/scan.py"
for pair in "${SCRIPTS[@]}"; do
  src="${pair#*:}"
  first_line="$(head -n 1 "$src")"
  if [[ "$first_line" == *"env "* ]]; then
    echo "ERROR: Refusing to install script with unpinned '/usr/bin/env' shebang: ${src} (${first_line})" >&2
    exit 1
  fi
done
echo "  [OK] All source artifacts and pinned system shebangs validated."

echo "[2/4] Preparing ${POLICY_DIR} and ${SBIN_DIR}..."
install -d -o root -g "$ROOT_GROUP" -m 755 "$POLICY_DIR"
install -d -o root -g "$ROOT_GROUP" -m 755 "$SBIN_DIR"

if [[ -f "$POLICY_DST" ]]; then
  TS="$(date +%Y%m%d-%H%M%S)"
  install -o root -g "$ROOT_GROUP" -m 600 "$POLICY_DST" "${POLICY_DST}.bak-${TS}"
  echo "  [OK] Existing system policy backed up (mode 600) to ${POLICY_DST}.bak-${TS}"
fi

echo "[3/4] Installing root-owned V2 system policies -> ${POLICY_DST}..."
TMP_POL="$(mktemp)"
trap 'rm -f "$TMP_POL"' EXIT
EXTRA_SKILLS_CSV=""
if [[ ${#EXTRA_SKILLS[@]} -gt 0 ]]; then
  EXTRA_SKILLS_CSV="$(IFS=,; echo "${EXTRA_SKILLS[*]}")"
fi
/usr/bin/python3 -I - "$POLICY_SRC" "$TMP_POL" "$WITH_CONTEXT7" "$STRICT_ZDR" "$EXTRA_SKILLS_CSV" <<'PY'
import json, pathlib, sys
src, dst, ctx7, strict_zdr, extra_skills_csv = sys.argv[1:6]
cfg = json.loads(pathlib.Path(src).read_text(encoding="utf-8"))
pols = cfg.setdefault("policies", [])
if ctx7 == "1":
    pols.append({"action": "mcp.use", "resource": "context7", "effect": "allow"})
if strict_zdr == "1":
    pols = [p for p in pols if not (p.get("action") == "provider.use" and p.get("resource") == "opencode")]
    cfg["policies"] = pols
for sk in [s.strip() for s in extra_skills_csv.split(",") if s.strip()]:
    rule = {"action": "skill.use", "resource": sk, "effect": "allow"}
    if rule not in pols:
        pols.append(rule)
pathlib.Path(dst).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY
install -o root -g "$ROOT_GROUP" -m 644 "$TMP_POL" "$POLICY_DST"

echo "[4/4] Installing root-owned TOCTOU-free audit/syntax scripts -> ${SBIN_DIR}/oc-*..."
for pair in "${SCRIPTS[@]}"; do
  name="${pair%%:*}"
  src="${pair#*:}"
  install -o root -g "$ROOT_GROUP" -m 755 "$src" "${SBIN_DIR}/${name}"
done

echo ""
echo "[OK] System hardening installed successfully!"
ls -la "$POLICY_DST" "${SBIN_DIR}"/oc-*
echo ""
if [[ -n "${SUDO_USER:-}" ]]; then
  USER_HOME="$(/usr/bin/python3 -I -c 'import pwd, sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "$SUDO_USER" 2>/dev/null || true)"
  if [[ -n "$USER_HOME" && -d "${USER_HOME}/.config/opencode/agents" ]] && grep -qs '\.local/bin/oc-' "${USER_HOME}/.config/opencode/agents"/*.md 2>/dev/null; then
    echo "[ACTION REQUIRED] ${USER_HOME}/.config/opencode/agents/ still references ~/.local/bin/oc-*!"
    echo "  Re-run user installer NOW so agents & permissions bind to root-owned /usr/local/sbin/oc-*:"
    echo "  ./install.sh --apply$([[ $HEADLESS -eq 1 ]] && echo ' --headless')$([[ $STRICT_ZDR -eq 1 ]] && echo ' --strict-zdr')$([[ $WITH_CONTEXT7 -eq 1 ]] && echo ' --with-context7')"
    echo ""
  fi
fi
echo "If this is a fresh install, re-run user installer once so agents & skills bind to /usr/local/sbin/oc-*:"
echo "  ./install.sh --apply$([[ $HEADLESS -eq 1 ]] && echo ' --headless')$([[ $STRICT_ZDR -eq 1 ]] && echo ' --strict-zdr')$([[ $WITH_CONTEXT7 -eq 1 ]] && echo ' --with-context7')"
echo ""
echo "Verify active policy merge with: opencode debug config"
echo "Rollback anytime with:           sudo ./system-hardening.sh --uninstall"
