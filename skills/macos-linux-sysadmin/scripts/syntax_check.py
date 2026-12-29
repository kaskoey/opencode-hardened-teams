#!/usr/bin/python3 -I
"""Deterministic, read-only syntax checker wrapper (oc-syntax-check).

Replaces raw `bash -n *`, `zsh -n *`, and `plutil -lint *` allowlist entries,
eliminating flag-injection escapes (`bash -n +n -c ...`, `plutil -convert -o ...`).

Protections:
- Runs under pinned system Python with `-I` (isolated mode: ignores PYTHONPATH,
  user site-packages, and workspace `.venv` binaries).
- Accepts ONLY a single regular file strictly INSIDE `os.getcwd()` (blocks
  external-directory read oracles).
- Rejects any path starting with `-` or `+`, any symlink (`O_NOFOLLOW`),
  any non-regular file/FIFO (`S_ISREG`), and any known secret/config path.
- Reads exact file bytes once from the `O_NOFOLLOW` descriptor and pipes them via
  `stdin` to the pinned system validator (`bash -n`, `zsh -n`, `sh -n`, `plutil -lint -`),
  eliminating both path-based flag tricks and TOCTOU races.

Exit codes: 0 = syntax OK, 1 = syntax error, 2 = rejected/invalid usage.
"""
import os
import re
import shutil
import stat
import subprocess
import sys

MAX_BYTES = 2_000_000
PINNED_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
ALLOWED_MODES = {"--sh": "sh", "--bash": "bash", "--zsh": "zsh", "--plist": "plist"}

SECRET_NAMES = {
    ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".wgetrc", ".git-credentials",
    ".pgpass", ".my.cnf", ".zsh_history", ".bash_history",
    "apex.key", "service.json", "auth.json", "server.env",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "opencode.json", "opencode.jsonc",
}
SECRET_EXTS = {".pem", ".key", ".p12", ".pfx", ".p8", ".kdbx", ".keystore", ".jks", ".gpg", ".asc"}
SECRET_PATH_FRAGMENTS = (
    "/.ssh", "/.aws", "/.kube", "/.gnupg", "/.config/gh", "/.config/gcloud",
    "/.azure", "/.terraform.d", "/.config/opencode", "/.local/share/opencode",
    "/.local/share/keyrings", "/library/keychains", "/etc/shadow", "/private/etc/shadow",
    "/.git/",
)
SCRUB_KV_RE = re.compile(
    r"((?:PASSWORD|PASSWD|PASS|SECRET|API[_-]?KEY|TOKEN|PRIVATE[_-]?KEY|AUTH)[A-Za-z0-9_-]*\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.I,
)
SCRUB_BEARER_RE = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]+", re.I)
SCRUB_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s:]*:[^/@\s]+@)")


def is_secret_path(path_str: str) -> bool:
    norm = os.path.abspath(path_str).replace("\\", "/").lower()
    base = os.path.basename(norm)
    if base in SECRET_NAMES or base == ".env" or base.startswith(".env."):
        if not base.endswith((".example", ".sample", ".template")):
            return True
    _, ext = os.path.splitext(base)
    if ext in SECRET_EXTS:
        return True
    for frag in SECRET_PATH_FRAGMENTS:
        if frag in norm or norm.endswith(frag.rstrip("/")):
            return True
    return False


def scrub(text: str) -> str:
    out = SCRUB_URL_RE.sub(r"\1[REDACTED]@", text)
    out = SCRUB_BEARER_RE.sub(r"\1 [REDACTED]", out)
    out = SCRUB_KV_RE.sub(r"\1[REDACTED]", out)
    return out[:300]


def detect_mode(path: str, first_line: bytes) -> str:
    low = path.lower()
    if low.endswith(".plist"):
        return "plist"
    if low.endswith(".zsh"):
        return "zsh"
    if low.endswith(".bash"):
        return "bash"
    if first_line.startswith(b"#!"):
        sb = first_line.decode("ascii", errors="ignore").lower()
        if "zsh" in sb:
            return "zsh"
        if "bash" in sb:
            return "bash"
        if "sh" in sb:
            return "sh"
    if low.endswith(".sh"):
        return "bash"
    return ""


def resolve_validator(mode: str):
    if mode == "sh":
        b = shutil.which("sh", path=PINNED_PATH)
        return [b, "-n"] if b else None
    if mode == "bash":
        b = shutil.which("bash", path=PINNED_PATH)
        return [b, "-n"] if b else None
    if mode == "zsh":
        b = shutil.which("zsh", path=PINNED_PATH)
        return [b, "-n"] if b else None
    if mode == "plist":
        b = shutil.which("plutil", path=PINNED_PATH)
        return [b, "-lint", "-"] if b else None
    return None


def main() -> int:
    args = sys.argv[1:]
    mode = ""
    if len(args) == 1:
        target = args[0]
    elif len(args) == 2 and args[0] in ALLOWED_MODES:
        mode = ALLOWED_MODES[args[0]]
        target = args[1]
    else:
        print("Usage: oc-syntax-check [--sh|--bash|--zsh|--plist] <file>", file=sys.stderr)
        return 2

    if not target or target.startswith(("-", "+")):
        print("ERROR: Refused option-like or empty path argument", file=sys.stderr)
        return 2

    cwd_real = os.path.realpath(os.getcwd())
    abs_target = os.path.abspath(target)
    real_target = os.path.realpath(abs_target)

    # Strictly confine syntax checks to files inside the active working directory
    try:
        in_cwd = os.path.commonpath([cwd_real, real_target]) == cwd_real
    except ValueError:
        in_cwd = False
    if not in_cwd:
        print("ERROR: Refused path outside current working directory", file=sys.stderr)
        return 2

    if is_secret_path(abs_target) or is_secret_path(real_target):
        print("ERROR: Refused secret/protected file path", file=sys.stderr)
        return 2

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(abs_target, flags)
    except OSError as e:
        print(f"ERROR: Cannot open regular non-symlink file ({e.strerror or e})", file=sys.stderr)
        return 2

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            print("ERROR: Refused non-regular file (directory/FIFO/device)", file=sys.stderr)
            return 2
        if st.st_size > MAX_BYTES:
            print(f"ERROR: File too large ({st.st_size} > {MAX_BYTES} bytes)", file=sys.stderr)
            return 2
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(MAX_BYTES + 1)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(data) > MAX_BYTES:
        print(f"ERROR: File exceeded {MAX_BYTES} bytes during read", file=sys.stderr)
        return 2

    first_line = data.splitlines()[0] if data else b""
    if not mode:
        mode = detect_mode(abs_target, first_line)
    if not mode:
        print("ERROR: Unsupported file type (pass --sh, --bash, --zsh, or --plist for .sh/.bash/.zsh/.plist)", file=sys.stderr)
        return 2

    cmd = resolve_validator(mode)
    if not cmd:
        print(f"ERROR: Validator for mode '{mode}' is not installed on this host", file=sys.stderr)
        return 2

    try:
        r = subprocess.run(
            cmd,
            input=data,
            capture_output=True,
            timeout=5,
            env={"PATH": PINNED_PATH},
        )
    except subprocess.TimeoutExpired:
        print("ERROR: Syntax check timed out", file=sys.stderr)
        return 2

    if r.returncode == 0:
        print(f"OK ({mode}): {target}")
        return 0

    err_raw = (r.stderr or r.stdout or b"syntax error").decode("utf-8", errors="replace").strip()
    print(f"SYNTAX ERROR ({mode}): {scrub(err_raw)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
