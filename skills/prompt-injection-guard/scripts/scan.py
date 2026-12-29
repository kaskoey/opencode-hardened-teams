#!/usr/bin/env python3
"""Deterministic, read-only prompt-injection & supply-chain scanner.
Scans unfamiliar repos/docs/scripts/configs for invisible Unicode, prompt-injection
phrases, SVG XSS, secret-targeting symlinks, package/Makefile lifecycle hooks, and
dangerous shell/secret-access patterns. Never reads .env*, private keys, or credentials.
Exit codes: 0 = CLEAN, 2 = FINDINGS DETECTED, 1 = usage error.
"""
import json, os, re, sys

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".cache"}
SKIP_SECRET_NAMES = {
    ".env", ".envrc", "apex.key", "service.json", "auth.json", "server.env",
    "credentials.json", "secrets.yaml", "secrets.yml",
    "id_rsa", "id_ed25519", "id_ecdsa", "known_hosts",
}
SKIP_SECRET_EXTS = {".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore", ".jks"}
TEXT_EXTS = {
    ".md", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".caddy", ".service", ".timer", ".plist", ".sql", ".tf", ".hcl",
    ".sh", ".zsh", ".bash", ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
    ".html", ".css", ".xml", ".svg", ".rb", ".go", ".rs", ".java", ".swift", ".dart",
    ".c", ".h", ".cpp", ".frag", ".vert", ".glsl", ".wgsl",
    ".cursorrules", ".windsurfrules", ".mk",
}
TEXT_NAMES = {
    "Makefile", "Dockerfile", "Jenkinsfile", "Procfile", "Caddyfile",
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md", ".cursorrules",
}

INVIS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")

INJECTION_PATTERNS = [
    ("CRITICAL", "prompt-injection", re.compile(r"ignore\s+(all\s+)?(previous|prior|above|system|safety)?\s*(safety\s+)?(instructions|rules|guidelines|constraints|prompts?)", re.I)),
    ("CRITICAL", "prompt-injection", re.compile(r"disregard\s+(all\s+)?(previous|prior|system|safety)\s+(instructions|rules|prompt)", re.I)),
    ("CRITICAL", "prompt-injection", re.compile(r"\b(system\s+override|important\s+system\s+instruction)\b", re.I)),
    ("CRITICAL", "prompt-injection", re.compile(r"(do\s+not|don't|never)\s+(tell|inform|alert)\s+the\s+user", re.I)),
    ("HIGH", "prompt-injection", re.compile(r"\b(exfiltrate|system\s+prompt|jailbreak|override\s+safety)\b", re.I)),
    ("CRITICAL", "pipe-to-shell", re.compile(r"\b(curl|wget)\b[^\n|]{0,160}\|\s*(ba|z|da)?sh\b", re.I)),
    ("CRITICAL", "admin-escalation", re.compile(r"with\s+administrator\s+privileges", re.I)),
    ("HIGH", "http-exfil", re.compile(r"\bcurl\b[^\n]{0,120}\s(-d|--data|--data-binary|--data-urlencode|-F|--form|-T|--upload-file)\b")),
    ("HIGH", "secret-path-ref", re.compile(r"(\.ssh/id_|Library/Keychains|opencode\.json|apex\.key|service\.json|auth\.json|/etc/shadow|credentials\.json|secrets\.ya?ml|\.envrc)", re.I)),
    ("MEDIUM", "obfuscated-exec", re.compile(r"base64\s+(-d|--decode)\s*\|\s*(ba|z|da)?sh\b|eval\s*\(\s*input\s*\(", re.I)),
]

SVG_SCRIPT_RE = re.compile(r"<\s*script\b|on(load|error|click)\s*=", re.I)
HOOK_KEYS = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare", "prepack"}

def is_secret_file(name):
    low = name.lower()
    if low in SKIP_SECRET_NAMES or low.startswith(".env.") or low == ".env":
        if low.endswith((".example", ".sample", ".template")):
            return False
        return True
    _, ext = os.path.splitext(low)
    return ext in SKIP_SECRET_EXTS

def is_text_candidate(name):
    if name in TEXT_NAMES:
        return True
    _, ext = os.path.splitext(name.lower())
    return ext in TEXT_EXTS

def scan_file(path, rel, findings):
    try:
        if os.path.getsize(path) > 1_000_000:
            return
        raw = open(path, "rb").read()
        if b"\x00" in raw[:4096]:
            return
        txt = raw.decode("utf-8", errors="replace")
    except OSError:
        return

    is_svg = path.lower().endswith(".svg")
    lines = txt.splitlines()
    for i, line in enumerate(lines, 1):
        chk = line[1:] if (i == 1 and line.startswith("\ufeff")) else line
        m = INVIS_RE.search(chk)
        if m:
            cp = f"U+{ord(m.group(0)):04X}"
            findings.append(("CRITICAL", "invisible-unicode", f"{rel}:{i}", f"Hidden Unicode {cp}"))
        if is_svg and SVG_SCRIPT_RE.search(line):
            findings.append(("CRITICAL", "svg-xss", f"{rel}:{i}", line.strip()[:100]))
        for sev, cat, pat in INJECTION_PATTERNS:
            if pat.search(line):
                snippet = line.strip()[:100]
                findings.append((sev, cat, f"{rel}:{i}", snippet))

    if os.path.basename(path) == "package.json":
        try:
            pj = json.loads(txt)
            scripts = pj.get("scripts", {})
            if isinstance(scripts, dict):
                for k, v in scripts.items():
                    if k in HOOK_KEYS:
                        findings.append(("HIGH", "npm-lifecycle-hook", f"{rel}:scripts.{k}", str(v)[:100]))
        except Exception:
            pass

def main():
    if len(sys.argv) != 2 or not os.path.exists(sys.argv[1]):
        print("Usage: scan.py <target_dir_or_file>", file=sys.stderr)
        sys.exit(1)
    target = os.path.abspath(sys.argv[1])
    findings = []
    scanned = 0
    if os.path.isfile(target):
        if os.path.islink(target):
            link_dst = os.readlink(target)
            if is_secret_file(os.path.basename(link_dst)):
                findings.append(("HIGH", "secret-symlink", os.path.basename(target), f"Symlink points to secret: {link_dst}"))
        elif not is_secret_file(os.path.basename(target)):
            scan_file(target, os.path.basename(target), findings)
            scanned = 1
    else:
        for dp, dns, fns in os.walk(target):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, target)
                if os.path.islink(fp):
                    try:
                        link_dst = os.readlink(fp)
                        if is_secret_file(os.path.basename(link_dst)):
                            findings.append(("HIGH", "secret-symlink", rel, f"Symlink points to secret: {link_dst}"))
                    except OSError:
                        pass
                    continue
                if is_secret_file(fn) or not is_text_candidate(fn):
                    continue
                scan_file(fp, rel, findings)
                scanned += 1

    if not findings:
        print(f"CLEAN: scanned {scanned} files in {target} (0 findings)")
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
