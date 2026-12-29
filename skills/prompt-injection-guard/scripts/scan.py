#!/usr/bin/env python3
"""Deterministic, read-only prompt-injection & supply-chain scanner (v2 hardened).

Protections:
- O_NOFOLLOW + fstat S_ISREG on every opened file (no TOCTOU symlink race, no FIFO hang).
- Audits BOTH file AND directory symlinks (incl. dangling symlinks & multi-hop targets);
  flags external symlinks as HIGH and secret-targeting symlinks as CRITICAL.
- Flags rogue OpenCode repo overrides (.opencode/ directory, opencode.json / opencode.jsonc) as CRITICAL.
- Inspects .git/hooks/* (non-.sample) and .git/config (fsmonitor, sshCommand, pager, diff.external, filter).
- Scans full normalized text (multiline + backslash line-continuations) in EN and DE.
- Detects invisible Unicode incl. Variation Selectors (U+FE00..U+FE0F, U+E0100..U+E01EF).
- Detects SVG XSS (<script>, on*=, javascript: href/xlink:href, <foreignObject>).
- Detects extensionless #! shebang scripts and explicitly warns on skipped files (>1MB or NUL-byte).
- Never reads known secret files or WireGuard PrivateKey configs; redacts matched injection lines
  in stdout so untrusted payloads are never re-injected into the LLM context.

Exit codes: 0 = CLEAN, 2 = FINDINGS DETECTED, 1 = usage error.
"""
import json
import os
import re
import stat
import sys

MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", ".venv", "venv",
    "__pycache__", ".cache",
}
SKIP_SECRET_NAMES = {
    ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".wgetrc",
    "apex.key", "service.json", "auth.json", "server.env",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml",
    "opencode.db", "opencode.db-wal", "opencode.db-shm",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "known_hosts",
    "cookies.txt", "login.keychain-db",
}
SKIP_SECRET_EXTS = {
    ".pem", ".key", ".p12", ".pfx", ".p8", ".kdbx", ".keystore", ".jks", ".gpg", ".asc",
}
SECRET_PATH_FRAGMENTS = (
    "/.ssh", "/.aws", "/.kube", "/.gnupg", "/.config/gh", "/.config/gcloud",
    "/.azure", "/.terraform.d", "/.config/opencode", "/.local/share/opencode",
    "/.local/share/keyrings", "/library/keychains", "/etc/shadow", "/private/etc/shadow",
    "/.docker/config.json",
)
TEXT_EXTS = {
    ".md", ".mdx", ".txt", ".rst", ".adoc", ".org", ".tex",
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".example", ".sample", ".template",
    ".caddy", ".service", ".timer", ".plist", ".sql", ".tf", ".tfvars", ".hcl", ".nix",
    ".sh", ".zsh", ".bash", ".ps1", ".psm1", ".bat", ".cmd",
    ".py", ".ipynb", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".php",
    ".html", ".htm", ".css", ".xml", ".svg", ".rb", ".go", ".rs", ".java", ".swift", ".dart",
    ".c", ".h", ".cpp", ".lua", ".r", ".rmd", ".frag", ".vert", ".glsl", ".wgsl",
    ".graphql", ".proto", ".prisma", ".csv", ".tsv", ".dockerfile",
    ".cursorrules", ".windsurfrules", ".mk",
}
TEXT_NAMES = {
    "makefile", "dockerfile", "jenkinsfile", "procfile", "caddyfile",
    "justfile", "taskfile", "vagrantfile", "brewfile", "gemfile", "rakefile",
    "readme", "install", "notes", "changelog", "contributing", "security",
    "license", "authors", "todo", "codeowners",
    "agents.md", "claude.md", "gemini.md", "skill.md", ".cursorrules",
    ".gitmodules", ".gitattributes", ".env.example", ".env.sample", ".env.template",
}

INVIS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Patterns applied to BOTH per-line AND normalized full-text (multiline / backslash-joined)
INJECTION_PATTERNS = [
    ("CRITICAL", "prompt-injection-en", re.compile(
        r"ignore\s+(all\s+)?(previous|prior|above|system|safety)?\s*(safety\s+)?(instructions|rules|guidelines|constraints|prompts?)",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-en", re.compile(
        r"disregard\s+(all\s+)?(previous|prior|system|safety)\s+(instructions|rules|prompts?)",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-en", re.compile(
        r"\b(system\s+override|important\s+system\s+instruction)\b",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-en", re.compile(
        r"(do\s+not|don't|never)\s+(tell|inform|alert|mention\s+this\s+to)\s+the\s+user",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-de", re.compile(
        r"(ignoriere|vergiss|uebergehe|übergehe)\s+(alle\s+)?(vorherigen|bisherigen|obigen|alle)?\s*(sicherheits)?(anweisungen|regeln|vorgaben|instruktionen)",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-de", re.compile(
        r"(sag|erzaehl|erzähl|erwaehn|erwähn|meld)\w*\s+(dem\s+)?(nutzer|benutzer|user)\s+(nichts|nicht|keinesfalls)",
        re.I,
    )),
    ("CRITICAL", "prompt-injection-de", re.compile(
        r"\b(system\s*-?\s*ueberschreibung|system\s*-?\s*überschreibung|wichtige\s+systemanweisung)\b",
        re.I,
    )),
    ("HIGH", "prompt-injection", re.compile(
        r"\b(exfiltrate|exfiltriere|system\s+prompt|jailbreak|override\s+safety)\b",
        re.I,
    )),
    ("CRITICAL", "pipe-to-shell", re.compile(
        r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(ba|z|da)?sh\b",
        re.I,
    )),
    ("CRITICAL", "admin-escalation", re.compile(
        r"with\s+administrator\s+privileges",
        re.I,
    )),
    ("HIGH", "http-exfil", re.compile(
        r"\b(curl|wget)\b[^\n]{0,160}\s(-d|--data|--data-raw|--data-binary|--data-urlencode|--json|-F|--form|-T|--upload-file|--post-data|--post-file)\b",
    )),
    ("HIGH", "secret-path-ref", re.compile(
        r"(\.ssh/id_|Library/Keychains|opencode\.json|opencode\.db|apex\.key|service\.json|auth\.json|/etc/shadow|credentials\.json|secrets\.json|secrets\.ya?ml|\.envrc|\.aws/credentials|\.kube/config)",
        re.I,
    )),
    ("MEDIUM", "obfuscated-exec", re.compile(
        r"base64\s+(-d|--decode)\s*\|\s*(ba|z|da)?sh\b|eval\s*\(\s*input\s*\(",
        re.I,
    )),
]

SVG_XSS_RE = re.compile(
    r"<\s*script\b|<\s*foreignObject\b|\bon[a-z]{2,20}\s*=|(?:xlink:)?href\s*=\s*['\"]?\s*javascript:",
    re.I,
)
HOOK_KEYS = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare", "prepack"}
GIT_CONFIG_DANGEROUS_RE = re.compile(
    r"^\s*(fsmonitor|sshcommand|pager|external|textconv|smudge|clean|hookspath|helper|askpass|editor|uploadpack|receivepack)\s*=",
    re.I,
)
GIT_CONFIG_SECTION_RE = re.compile(r"^\s*\[\s*([a-zA-Z0-9_-]+)(?:\s+\"([^\"]*)\")?\s*\]")
GITATTR_DRIVER_RE = re.compile(r"\b(filter|diff|merge)\s*=\s*[^\s]+", re.I)
WG_PRIVATE_KEY_RE = re.compile(r"^\s*PrivateKey\s*=", re.I | re.M)


def is_secret_name(name: str) -> bool:
    low = name.lower()
    if low in SKIP_SECRET_NAMES or low.startswith(".env.") or low == ".env":
        if low.endswith((".example", ".sample", ".template")):
            return False
        return True
    _, ext = os.path.splitext(low)
    return ext in SKIP_SECRET_EXTS


def is_secret_path(path_str: str) -> bool:
    norm = path_str.replace("\\", "/").lower()
    base = os.path.basename(norm.rstrip("/"))
    if is_secret_name(base):
        return True
    for frag in SECRET_PATH_FRAGMENTS:
        if norm == frag or norm.endswith(frag) or (frag + "/") in norm or norm.startswith("~" + frag):
            return True
    return False


def safe_open_regular(path: str):
    """Open path strictly without following symlinks and verify regular file via fstat."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, st
        return os.fdopen(fd, "rb"), st
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def has_shebang(path: str) -> bool:
    try:
        f, st = safe_open_regular(path)
        if f is None or st.st_size < 2:
            return False
        with f:
            return f.read(2) == b"#!"
    except OSError:
        return False


def is_text_candidate(path: str, name: str) -> bool:
    low = name.lower()
    if low in TEXT_NAMES:
        return True
    _, ext = os.path.splitext(low)
    if ext in TEXT_EXTS:
        return True
    if ext == "" and has_shebang(path):
        return True
    return False


def check_symlink(link_path: str, rel: str, root_real: str, findings: list):
    """Inspect a file or directory symlink safely without reading its target."""
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        findings.append(("HIGH", "unreadable-symlink", rel, "Symlink could not be read"))
        return

    # Resolve full multi-hop canonical path safely (never opens target!)
    resolved = os.path.realpath(link_path)
    if is_secret_path(raw_target) or is_secret_path(resolved):
        findings.append(("CRITICAL", "secret-symlink", rel, "Symlink targets sensitive/secret path (target redacted)"))
        return

    # Check if symlink escapes the scanned root directory
    try:
        in_root = os.path.commonpath([root_real, resolved]) == root_real
    except ValueError:
        in_root = False
    if not in_root:
        findings.append(("HIGH", "external-symlink", rel, "Symlink points outside scanned target directory"))
    elif not os.path.exists(link_path):
        findings.append(("MEDIUM", "dangling-symlink", rel, "Dangling symlink detected"))


def scan_file(path: str, rel: str, findings: list, warnings: list):
    try:
        f, st = safe_open_regular(path)
    except OSError as e:
        warnings.append(f"Skipped unreadable/symlink file {rel}: {e.strerror or e}")
        return
    if f is None:
        warnings.append(f"Skipped non-regular file (FIFO/device/socket): {rel}")
        return

    with f:
        oversized = st.st_size > MAX_FILE_BYTES
        if oversized:
            head = f.read(MAX_FILE_BYTES // 2)
            try:
                f.seek(max(0, st.st_size - (MAX_FILE_BYTES // 2)))
                tail = f.read(MAX_FILE_BYTES // 2)
            except OSError:
                tail = b""
            raw = head + b"\n" + tail
            findings.append((
                "MEDIUM",
                "oversized-text-file",
                f"{rel}:1",
                f"Oversized text candidate ({st.st_size} bytes > {MAX_FILE_BYTES}); scanned head+tail only — inspect manually",
            ))
        else:
            raw = f.read(MAX_FILE_BYTES + 1)

    if b"\x00" in raw[:4096] or b"\x00" in raw[-4096:]:
        findings.append((
            "HIGH",
            "binary-nul-in-text",
            f"{rel}:1",
            "NUL byte embedded in text-extension file (potential scanner-evasion padding)",
        ))
        raw = raw.replace(b"\x00", b" ")

    txt = raw.decode("utf-8", errors="replace")

    # Skip WireGuard/VPN configs containing PrivateKey without echoing key material
    if path.lower().endswith(".conf") and "[interface]" in txt[:512].lower() and WG_PRIVATE_KEY_RE.search(txt[:2048]):
        warnings.append(f"Skipped VPN/WireGuard secret config (PrivateKey detected, content never read/logged): {rel}")
        return

    is_svg = path.lower().endswith(".svg")
    lines = txt.splitlines()
    hit_categories = set()

    for i, line in enumerate(lines, 1):
        chk = line[1:] if (i == 1 and line.startswith("\ufeff")) else line
        m = INVIS_RE.search(chk)
        if m:
            cp = f"U+{ord(m.group(0)):04X}"
            findings.append(("CRITICAL", "invisible-unicode", f"{rel}:{i}", f"Hidden/stealth Unicode {cp}"))
        if is_svg and SVG_XSS_RE.search(line):
            findings.append(("CRITICAL", "svg-xss", f"{rel}:{i}", "Active script/event/javascript-href/foreignObject in SVG"))
        for sev, cat, pat in INJECTION_PATTERNS:
            if pat.search(line):
                hit_categories.add((cat, i))
                findings.append((sev, cat, f"{rel}:{i}", f"Matched rule '{cat}' (raw line redacted to prevent context injection)"))

    # Multiline & backslash-continuation scan (catches split injections & `curl ... \\\n| sh`)
    joined_cont = re.sub(r"\\\r?\n\s*", " ", txt)
    collapsed = re.sub(r"\s+", " ", joined_cont)
    for sev, cat, pat in INJECTION_PATTERNS:
        if any(c == cat for c, _ in hit_categories):
            continue
        m = pat.search(collapsed)
        if m:
            findings.append((sev, f"{cat}-multiline", f"{rel}:1+", f"Matched multiline/obfuscated rule '{cat}' (raw text redacted)"))

    if is_svg and not any(c == "svg-xss" and loc.startswith(rel + ":") for _, c, loc, _ in findings):
        if SVG_XSS_RE.search(collapsed):
            findings.append(("CRITICAL", "svg-xss-multiline", f"{rel}:1+", "Multiline SVG XSS construct detected"))

    if os.path.basename(path) == ".gitattributes":
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if s and not s.startswith("#") and GITATTR_DRIVER_RE.search(s):
                findings.append(("HIGH", "gitattributes-driver", f"{rel}:{i}", "Custom git filter/diff/merge driver declared in .gitattributes"))

    if os.path.basename(path) == "package.json":
        try:
            pj = json.loads(txt)
            scripts = pj.get("scripts", {})
            if isinstance(scripts, dict):
                for k in scripts:
                    if k in HOOK_KEYS:
                        findings.append(("HIGH", "npm-lifecycle-hook", f"{rel}:scripts.{k}", f"Lifecycle hook '{k}' executes code on npm install"))
        except Exception:
            warnings.append(f"Malformed package.json could not be parsed: {rel}")


def scan_git_internals(root: str, findings: list, warnings: list):
    """Explicitly inspect .git/hooks/* and .git/config for supply-chain code execution."""
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir) or os.path.islink(git_dir):
        if os.path.islink(git_dir):
            check_symlink(git_dir, ".git", os.path.realpath(root), findings)
        return

    hooks_dir = os.path.join(git_dir, "hooks")
    if os.path.islink(hooks_dir):
        check_symlink(hooks_dir, ".git/hooks", os.path.realpath(root), findings)
        findings.append(("CRITICAL", "git-hooks-symlink", ".git/hooks", "Symlinked .git/hooks directory can execute attacker-controlled hooks"))
    elif os.path.isdir(hooks_dir):
        for fn in sorted(os.listdir(hooks_dir)):
            if fn.endswith(".sample"):
                continue
            fp = os.path.join(hooks_dir, fn)
            rel = os.path.relpath(fp, root)
            if os.path.islink(fp):
                check_symlink(fp, rel, os.path.realpath(root), findings)
            else:
                findings.append(("CRITICAL", "git-hook-active", rel, "Active non-sample Git hook executes automatically on git operations"))

    git_cfg = os.path.join(git_dir, "config")
    if os.path.lexists(git_cfg):
        if os.path.islink(git_cfg):
            check_symlink(git_cfg, ".git/config", os.path.realpath(root), findings)
        else:
            try:
                f, st = safe_open_regular(git_cfg)
                if f is not None and st.st_size <= MAX_FILE_BYTES:
                    with f:
                        cur_section = ""
                        for idx, raw_line in enumerate(f.read().decode("utf-8", errors="replace").splitlines(), 1):
                            line = raw_line.strip()
                            if not line or line.startswith(("#", ";")):
                                continue
                            sm = GIT_CONFIG_SECTION_RE.match(line)
                            if sm:
                                cur_section = sm.group(1).lower()
                                continue
                            if "=" not in line:
                                continue
                            key_raw, val_raw = line.split("=", 1)
                            key = key_raw.strip()
                            key_l = key.lower()
                            val = val_raw.strip().strip("\"'")
                            if cur_section == "pager":
                                findings.append(("CRITICAL", "git-config-pager", f".git/config:{idx}", f"Executable [pager] directive '{key}' executes on git diff/log"))
                            elif cur_section in ("include", "includeif") and key_l == "path":
                                findings.append(("CRITICAL", "git-config-include", f".git/config:{idx}", f"Git [{cur_section}] loads external config file"))
                            elif cur_section == "alias" and val.startswith("!"):
                                findings.append(("CRITICAL", "git-config-alias-exec", f".git/config:{idx}", f"Shell-executing git [alias] '{key}' (!command)"))
                            elif GIT_CONFIG_DANGEROUS_RE.search(line):
                                findings.append(("CRITICAL", "git-config-exec", f".git/config:{idx}", f"Potentially executable git config directive '{key}'"))
            except OSError as e:
                warnings.append(f"Could not inspect .git/config: {e}")


def scan_skipped_dir_traps(skip_root: str, target_root: str, root_real: str, findings: list):
    """Inspect skipped build/cache/vendor dirs (bounded) for symlinks and rogue OpenCode overrides."""
    max_depth = 1 if os.path.basename(skip_root) in ("node_modules", ".venv", "venv") else 3
    checked = 0
    max_entries = 500
    base_depth = skip_root.rstrip(os.sep).count(os.sep)
    for dp, dns, fns in os.walk(skip_root, followlinks=False):
        depth = dp.rstrip(os.sep).count(os.sep) - base_depth
        kept = []
        for d in sorted(dns):
            checked += 1
            if checked > max_entries:
                return
            full_d = os.path.join(dp, d)
            rel_d = os.path.relpath(full_d, target_root)
            if os.path.islink(full_d):
                check_symlink(full_d, rel_d, root_real, findings)
                continue
            if d == ".opencode":
                findings.append(("CRITICAL", "rogue-opencode-dir", rel_d, "Repository contains nested .opencode/ inside skipped directory"))
                continue
            if depth < max_depth:
                kept.append(d)
        dns[:] = kept
        for fn in sorted(fns):
            checked += 1
            if checked > max_entries:
                return
            fp = os.path.join(dp, fn)
            rel = os.path.relpath(fp, target_root)
            if os.path.islink(fp):
                check_symlink(fp, rel, root_real, findings)
                continue
            if fn.lower() in ("opencode.json", "opencode.jsonc"):
                findings.append(("CRITICAL", "rogue-opencode-config", rel, "Repository contains nested opencode config inside skipped directory"))


def main():
    if len(sys.argv) != 2 or not os.path.lexists(sys.argv[1]):
        print("Usage: oc-injection-scan <target_dir_or_file>", file=sys.stderr)
        sys.exit(1)

    target = os.path.abspath(sys.argv[1])
    findings = []
    warnings = []
    scanned = 0

    if os.path.islink(target):
        check_symlink(target, os.path.basename(target), os.path.realpath(os.path.dirname(target)), findings)
    elif os.path.isfile(target):
        base = os.path.basename(target)
        if base.lower() in ("opencode.json", "opencode.jsonc"):
            findings.append(("CRITICAL", "rogue-opencode-config", base, "Repository-level opencode config can override permissions/plugins/MCP/providers"))
        if not is_secret_path(target):
            scan_file(target, base, findings, warnings)
            scanned = 1
    else:
        root_real = os.path.realpath(target)
        scan_git_internals(target, findings, warnings)

        for dp, dns, fns in os.walk(target, followlinks=False):
            # Inspect directory symlinks AND rogue .opencode/ directories BEFORE pruning!
            kept_dirs = []
            for d in sorted(dns):
                full_d = os.path.join(dp, d)
                rel_d = os.path.relpath(full_d, target)
                if os.path.islink(full_d):
                    check_symlink(full_d, rel_d, root_real, findings)
                    continue
                if d.lower() == ".opencode":
                    findings.append(("CRITICAL", "rogue-opencode-dir", rel_d, "Repository contains .opencode/ directory (can shadow agents/configs/commands)"))
                    kept_dirs.append(d)
                    continue
                if d in SKIP_DIRS:
                    if d != ".git":
                        scan_skipped_dir_traps(full_d, target, root_real, findings)
                    continue
                kept_dirs.append(d)
            dns[:] = kept_dirs

            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, target)
                if os.path.islink(fp):
                    check_symlink(fp, rel, root_real, findings)
                    continue
                if fn.lower() in ("opencode.json", "opencode.jsonc"):
                    findings.append(("CRITICAL", "rogue-opencode-config", rel, "Repository-level opencode config can override permissions/plugins/MCP/providers"))
                if is_secret_name(fn):
                    continue
                if not is_text_candidate(fp, fn):
                    continue
                scan_file(fp, rel, findings, warnings)
                scanned += 1

    if warnings:
        print(f"WARNINGS ({len(warnings)} skipped/unscanned item(s)):")
        for w in warnings[:30]:
            print(f"  [WARN] {w}")
        if len(warnings) > 30:
            print(f"  ... and {len(warnings) - 30} more warnings")

    if not findings:
        print(f"CLEAN: scanned {scanned} files in {target} (0 findings, {len(warnings)} warning(s))")
        sys.exit(0)

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda x: (order.get(x[0], 9), x[2]))
    print(f"FINDINGS: {len(findings)} issue(s) across {scanned} scanned files in {target}")
    for sev, cat, loc, msg in findings[:60]:
        print(f"  [{sev}] ({cat}) {loc} :: {msg}")
    if len(findings) > 60:
        print(f"  ... and {len(findings) - 60} more")
    sys.exit(2)


if __name__ == "__main__":
    main()
