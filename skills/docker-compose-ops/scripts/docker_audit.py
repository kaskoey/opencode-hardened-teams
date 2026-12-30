#!/usr/bin/python3 -I
"""Deterministic, 100% read-only Docker Compose security & hygiene auditor (v2 hardened).

Protections:
- Runs under pinned system Python with `-I` (isolated mode: ignores PYTHONPATH,
  user site-packages, and workspace `.venv` binaries).
- Rejects symlinks (CRITICAL) and non-regular files/FIFOs (O_NOFOLLOW + fstat S_ISREG)
  BEFORE opening or invoking `docker compose config`.
- Indentation-independent YAML parsing (uses PyYAML safe_load when available, otherwise a
  clean dynamic-indent parser that strips inline `#` comments outside quotes).
- Audits compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml, AND
  compose.override.y*ml / docker-compose.override.y*ml.
- Checks: stateful DB :latest/unpinned, privileged: true, ANY /var/run/docker.sock or
  /run/docker.sock mount (BOTH rw and :ro = CRITICAL because :ro does not restrict API
  writes over Unix sockets!), normalized critical host bind mounts (/, /etc, /root, /.ssh,
  etc.), devices:, include:/extends:, dangerous cap_add, pid/ipc/cgroup/userns_mode: host,
  network_mode: host (MEDIUM), unconfined security_opt, literal secrets in environment,
  ports exposed on 0.0.0.0/all interfaces, network_mode: service:* + ports, and logging caps.
- Runs static audit BEFORE `docker compose --env-file /dev/null -f <file> config --no-interpolate -q`
  (skips docker compose config when include:/extends: or symlink/syntax errors exist) and scrubs stderr.

Exit codes: 0 = OK/INFO only, 2 = CRITICAL/HIGH findings, 1 = usage error.
"""
import os
import re
import shutil
import stat
import subprocess
import sys

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

COMPOSE_NAMES = {
    "compose.yaml", "compose.yml",
    "docker-compose.yaml", "docker-compose.yml",
    "compose.override.yaml", "compose.override.yml",
    "docker-compose.override.yaml", "docker-compose.override.yml",
}
DB_IMAGES = ("postgres", "mariadb", "mysql", "redis", "valkey", "mongo")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_MODULE", "DAC_READ_SEARCH"}
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)", re.I)
STDERR_SECRET_RE = re.compile(
    r"((?:PASSWORD|PASSWD|SECRET|API[_-]?KEY|TOKEN|PRIVATE[_-]?KEY|AUTH|KEY)\w*\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
    re.I,
)
STDERR_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.I)
STDERR_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s:]+:[^/@\s]+@)")
DOCKER_SOCK_PATHS = ("/var/run/docker.sock", "/run/docker.sock")
SENSITIVE_HOST_ROOTS = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/run", "/run")
SECRET_NAMES = {
    ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".wgetrc", ".git-credentials",
    ".pgpass", ".my.cnf", ".zsh_history", ".bash_history",
    "apex.key", "service.json", "auth.json", "server.env",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "cookies.txt",
    "opencode.json", "opencode.jsonc",
}
SECRET_EXTS = {".pem", ".key", ".p12", ".pfx", ".p8", ".kdbx", ".keystore", ".jks", ".gpg", ".asc"}
SECRET_PATH_FRAGMENTS = (
    "/.ssh", "/.aws", "/.kube", "/.gnupg", "/.config/gh", "/.config/gcloud",
    "/.azure", "/.terraform.d", "/.config/opencode", "/.local/share/opencode",
    "/.local/share/keyrings", "/library/keychains", "/etc/shadow", "/private/etc/shadow",
    "/.git/",
)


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


def is_allowed_compose_filename(path_str: str) -> bool:
    base = os.path.basename(path_str).lower()
    if base in COMPOSE_NAMES:
        return True
    if "compose" in base and base.endswith((".yml", ".yaml")):
        return True
    return False


def is_external_compose_ref(ref_path: str) -> bool:
    s = str(ref_path).strip().strip("'\"")
    if not s:
        return False
    norm = s.replace("\\", "/")
    return norm.startswith(("/", "~", "../")) or "/../" in norm or norm == ".." or is_secret_path(norm)


def normalize_mount_source(src: str) -> str:
    """Normalize POSIX bind-mount source path (collapses `//etc` and `/tmp/../` traversal)."""
    s = src.strip().strip("'\"")
    if not s:
        return ""
    if s.startswith("/"):
        # Python posixpath.normpath keeps leading `//` per POSIX; collapse `//` to `/`!
        norm = os.path.normpath(s)
        while norm.startswith("//"):
            norm = norm[1:]
        return norm
    return os.path.normpath(s)


def is_docker_sock_path(src: str) -> bool:
    norm = normalize_mount_source(src).lower()
    return any(norm == sp or norm.endswith(sp) for sp in DOCKER_SOCK_PATHS)


def classify_host_mount(src: str, ro: bool):
    """Return (severity, message) if bind mount exposes critical host paths (excluding docker.sock)."""
    s = src.strip().strip("'\"")
    if not s or is_docker_sock_path(s):
        return None
    norm = normalize_mount_source(s)
    low = norm.lower()
    if "/.ssh" in low or low.endswith("/.ssh") or low.startswith("~/.ssh"):
        return ("CRITICAL", f"Sensitive SSH directory mounted into container: {s}")
    if norm == "/":
        return ("CRITICAL", f"Entire host root filesystem '/' mounted into container ({'ro' if ro else 'rw'})")
    for root in SENSITIVE_HOST_ROOTS:
        if norm == root or norm.startswith(root + "/"):
            sev = "CRITICAL" if (not ro and root in ("/etc", "/root", "/dev")) else "HIGH"
            return (sev, f"Sensitive host path '{s}' (normalized '{norm}') mounted into container ({'ro' if ro else 'rw'})")
    return None


def strip_inline_comment(line: str) -> str:
    """Strip YAML inline `#` comment while respecting single and double quotes."""
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
    return line.rstrip()


def safe_read_regular(path: str):
    """Open strictly without following symlinks and verify S_ISREG (blocks FIFOs/TOCTOU)."""
    if os.path.islink(path):
        return None, "SYMLINK"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        return None, f"OSError: {e}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, "NON_REGULAR"
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            return f.read(2_000_000), None
    except Exception as e:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, str(e)


def find_compose_files(target: str):
    if os.path.lexists(target) and not os.path.isdir(target):
        return [target]
    found = []
    for root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in (".git", "node_modules", "data", "media", "cache", "letsencrypt")
            and not os.path.islink(os.path.join(root, d))
        )
        for fn in sorted(files):
            if fn in COMPOSE_NAMES:
                found.append(os.path.join(root, fn))
    return found


def parse_compose_fallback(text: str):
    """Indentation-agnostic fallback parser for compose files when PyYAML is absent."""
    services = {}
    lines = text.splitlines()
    services_indent = None
    svc_indent = None
    prop_indent = None
    cur_svc = None
    cur_prop = None
    cur_vol_item = None

    for idx, raw in enumerate(lines, 1):
        cleaned = strip_inline_comment(raw)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))

        if services_indent is None:
            if stripped == "services:":
                services_indent = indent
            continue

        if indent <= services_indent:
            if stripped == "services:":
                services_indent = indent
            else:
                services_indent = None
                cur_svc = cur_prop = cur_vol_item = None
            continue

        if svc_indent is None or indent == svc_indent:
            if stripped.endswith(":") and not stripped.startswith("-"):
                svc_indent = indent
                cur_svc = stripped[:-1].strip().strip("'\"")
                services[cur_svc] = {"_line": idx}
                prop_indent = None
                cur_prop = None
                cur_vol_item = None
                continue

        if cur_svc is None:
            continue

        if prop_indent is None or indent == prop_indent:
            if not stripped.startswith("-") and ":" in stripped:
                prop_indent = indent
                k, v = stripped.split(":", 1)
                k = k.strip().strip("'\"")
                v = v.strip().strip("'\"")
                cur_prop = k
                cur_vol_item = None
                if v:
                    if v.startswith("[") and v.endswith("]"):
                        items = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                        services[cur_svc][k] = (items, idx)
                    else:
                        services[cur_svc][k] = (v, idx)
                else:
                    services[cur_svc].setdefault(k, ([], idx))
                continue

        if cur_prop and indent > (prop_indent or 0):
            slot = services[cur_svc].get(cur_prop)
            if not isinstance(slot, tuple) or not isinstance(slot[0], list):
                services[cur_svc][cur_prop] = ([], idx)
            lst = services[cur_svc][cur_prop][0]
            if stripped.startswith("- "):
                val = stripped[2:].strip()
                if cur_prop in ("volumes", "ports") and ":" in val and val.split(":", 1)[0].strip() in ("type", "source", "target", "read_only", "published", "host_ip", "protocol", "mode"):
                    k2, v2 = val.split(":", 1)
                    cur_vol_item = {k2.strip(): v2.strip().strip("'\""), "_line": idx}
                    lst.append((cur_vol_item, idx))
                else:
                    cur_vol_item = None
                    lst.append((val.strip("'\""), idx))
            elif cur_vol_item is not None and ":" in stripped:
                k2, v2 = stripped.split(":", 1)
                cur_vol_item[k2.strip()] = v2.strip().strip("'\"")
            else:
                lst.append((stripped, idx))

    return services


def classify_port_exposure(port_str: str):
    """Return exposure reason string if published port binds beyond loopback, else None."""
    s = str(port_str).strip().strip("'\"")
    if not s:
        return None
    s = s.split("/", 1)[0]
    if s.startswith(("127.0.0.1:", "[::1]:", "localhost:")):
        return None
    if s.startswith(("0.0.0.0:", "[::]:", ":::")):
        return "Port exposed on all interfaces (consider 127.0.0.1:...)"
    parts = s.split(":")
    if len(parts) == 1 and re.match(r"^\d+(-\d+)?$", s):
        return "Bare published port binds all interfaces (consider 127.0.0.1:...)"
    if len(parts) == 2:
        return "Port exposed on all interfaces (consider 127.0.0.1:...)"
    if len(parts) >= 3:
        return "Port bound to non-loopback host IP (verify interface firewall/exposure)"
    return None


def audit_services_from_yaml(path: str, data: dict, raw_lines: list):
    findings = []

    def find_line(needle: str, start: int = 1, fallback: int = 1) -> int:
        start_idx = max(1, start)
        for i in range(start_idx, len(raw_lines) + 1):
            if needle in strip_inline_comment(raw_lines[i - 1]):
                return i
        return fallback

    if data.get("include"):
        findings.append(("HIGH", f"{path}:{find_line('include:', 1, 1)}", "Top-level Compose 'include:' imports external compose file(s) — audit included files explicitly"))

    for top_key in ("secrets", "configs"):
        top_obj = data.get(top_key)
        if isinstance(top_obj, dict):
            for k, v in top_obj.items():
                if isinstance(v, dict) and v.get("file"):
                    ref = str(v.get("file"))
                    if is_external_compose_ref(ref):
                        findings.append(("HIGH", f"{path}:{find_line(top_key + ':', 1, 1)}", f"Top-level '{top_key}.{k}' references external/sensitive file (compose config skipped)"))

    services = data.get("services")
    if not isinstance(services, dict):
        return findings

    for svc_name, cfg in services.items():
        if not isinstance(cfg, dict):
            continue
        svc_line = find_line(f"{svc_name}:", 1, 1)

        img = str(cfg.get("image") or "").strip()
        if img:
            low = img.lower()
            if any(db in low for db in DB_IMAGES) and (low.endswith(":latest") or ":" not in low.split("/")[-1]):
                findings.append(("HIGH", f"{path}:{find_line(img, svc_line, svc_line)}", f"[{svc_name}] Stateful DB image unpinned/latest: {img}"))

        if cfg.get("privileged") is True or str(cfg.get("privileged", "")).lower() == "true":
            findings.append(("HIGH", f"{path}:{find_line('privileged', svc_line, svc_line)}", f"[{svc_name}] privileged: true enabled"))

        if str(cfg.get("pid", "")).strip().lower() == "host":
            findings.append(("HIGH", f"{path}:{find_line('pid:', svc_line, svc_line)}", f"[{svc_name}] pid: host shares host PID namespace"))

        if str(cfg.get("ipc", "")).strip().lower() == "host":
            findings.append(("HIGH", f"{path}:{find_line('ipc:', svc_line, svc_line)}", f"[{svc_name}] ipc: host shares host IPC namespace"))

        if str(cfg.get("cgroup", "")).strip().lower() == "host":
            findings.append(("HIGH", f"{path}:{find_line('cgroup:', svc_line, svc_line)}", f"[{svc_name}] cgroup: host shares host cgroup namespace"))

        if str(cfg.get("userns_mode", "")).strip().lower() == "host":
            findings.append(("HIGH", f"{path}:{find_line('userns_mode', svc_line, svc_line)}", f"[{svc_name}] userns_mode: host disables user namespace isolation"))

        caps = cfg.get("cap_add") or []
        if isinstance(caps, list):
            for c in caps:
                cu = str(c).strip().upper().removeprefix("CAP_")
                if cu in DANGEROUS_CAPS:
                    findings.append(("HIGH", f"{path}:{find_line(str(c), svc_line, svc_line)}", f"[{svc_name}] Dangerous capability added: {c}"))

        sec_opts = cfg.get("security_opt") or []
        if isinstance(sec_opts, list):
            for opt in sec_opts:
                so = str(opt).lower()
                if "unconfined" in so:
                    findings.append(("HIGH", f"{path}:{find_line(str(opt), svc_line, svc_line)}", f"[{svc_name}] Weakened security_opt: {opt}"))

        nm = str(cfg.get("network_mode") or "").strip()
        ports = cfg.get("ports") or []
        if nm == "host":
            findings.append(("MEDIUM", f"{path}:{find_line('network_mode', svc_line, svc_line)}", f"[{svc_name}] network_mode: host exposes host loopback (127.0.0.1) services to container"))
        elif nm.startswith("service:") and ports:
            findings.append(("CRITICAL", f"{path}:{find_line('ports:', svc_line, svc_line)}", f"[{svc_name}] ports declared on service using network_mode={nm}"))

        if isinstance(ports, list):
            for p in ports:
                if isinstance(p, dict):
                    host_ip = str(p.get("host_ip") or "").strip()
                    if host_ip not in ("127.0.0.1", "::1", "localhost"):
                        findings.append(("MEDIUM", f"{path}:{find_line('ports:', svc_line, svc_line)}", f"[{svc_name}] Published port not bound to loopback (host_ip={host_ip or '0.0.0.0'})"))
                else:
                    reason = classify_port_exposure(str(p))
                    if reason:
                        findings.append(("MEDIUM", f"{path}:{find_line(str(p), svc_line, svc_line)}", f"[{svc_name}] {reason}: {p}"))

        if cfg.get("extends"):
            findings.append(("HIGH", f"{path}:{find_line('extends:', svc_line, svc_line)}", f"[{svc_name}] 'extends:' inherits configuration from external compose file — audit base file explicitly"))

        ef = cfg.get("env_file")
        ef_refs = []
        if isinstance(ef, str):
            ef_refs = [ef]
        elif isinstance(ef, list):
            for item in ef:
                if isinstance(item, dict) and item.get("path"):
                    ef_refs.append(str(item.get("path")))
                elif isinstance(item, str):
                    ef_refs.append(item)
        for ref in ef_refs:
            if is_external_compose_ref(ref):
                findings.append(("HIGH", f"{path}:{find_line('env_file:', svc_line, svc_line)}", f"[{svc_name}] 'env_file:' references external/sensitive path (compose config skipped)"))

        devs = cfg.get("devices") or []
        if isinstance(devs, list) and devs:
            findings.append(("HIGH", f"{path}:{find_line('devices:', svc_line, svc_line)}", f"[{svc_name}] Host device passthrough declared ({len(devs)} device(s))"))

        vols = cfg.get("volumes") or []
        if isinstance(vols, list):
            for v in vols:
                if isinstance(v, dict):
                    src = str(v.get("source") or "")
                    ro = v.get("read_only") is True or str(v.get("read_only", "")).lower() == "true"
                    if is_docker_sock_path(src):
                        mode_note = ":ro does NOT restrict Docker API writes -> host root" if ro else "writable -> host root"
                        findings.append(("CRITICAL", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Docker socket mounted ({mode_note}; use API-filtering socket proxy with POST=0)"))
                    else:
                        hm = classify_host_mount(src, ro)
                        if hm:
                            findings.append((hm[0], f"{path}:{find_line(src, svc_line, svc_line)}", f"[{svc_name}] {hm[1]}"))
                else:
                    vs = str(v).strip()
                    parts = vs.split(":")
                    src = parts[0].strip() if parts else ""
                    opts = parts[2].split(",") if len(parts) >= 3 else []
                    ro = "ro" in [o.strip() for o in opts]
                    if is_docker_sock_path(src) or any(sp in vs for sp in DOCKER_SOCK_PATHS):
                        mode_note = ":ro does NOT restrict Docker API writes -> host root" if ro else "writable -> host root"
                        findings.append(("CRITICAL", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Docker socket mounted ({mode_note}; use API-filtering socket proxy with POST=0)"))
                    elif len(parts) >= 2:
                        hm = classify_host_mount(src, ro)
                        if hm:
                            findings.append((hm[0], f"{path}:{find_line(vs, svc_line, svc_line)}", f"[{svc_name}] {hm[1]}"))

        env = cfg.get("environment")
        env_pairs = []
        if isinstance(env, dict):
            env_pairs = [(str(k), "" if v is None else str(v)) for k, v in env.items()]
        elif isinstance(env, list):
            for item in env:
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    env_pairs.append((k.strip(), v.strip()))
        for k, v in env_pairs:
            if SECRET_KEY_RE.search(k) and v and not v.startswith("$") and v.lower() not in ("true", "false", "0", "1"):
                findings.append(("HIGH", f"{path}:{find_line(k, svc_line, svc_line)}", f"[{svc_name}] Possible literal secret in environment key '{k}' (use .env/${{VAR}})"))

        if not cfg.get("logging"):
            findings.append(("INFO", f"{path}:{svc_line}", f"[{svc_name}] No per-service logging cap (verify /etc/docker/daemon.json has log-opts)"))

    return findings


def audit_services_from_fallback(path: str, services: dict):
    findings = []
    for svc_name, meta in services.items():
        svc_line = meta.get("_line", 1)

        if "image" in meta and isinstance(meta["image"][0], str):
            img, ln = meta["image"]
            low = img.lower()
            if any(db in low for db in DB_IMAGES) and (low.endswith(":latest") or ":" not in low.split("/")[-1]):
                findings.append(("HIGH", f"{path}:{ln}", f"[{svc_name}] Stateful DB image unpinned/latest: {img}"))

        if "privileged" in meta and str(meta["privileged"][0]).lower() == "true":
            findings.append(("HIGH", f"{path}:{meta['privileged'][1]}", f"[{svc_name}] privileged: true enabled"))

        if "pid" in meta and str(meta["pid"][0]).lower() == "host":
            findings.append(("HIGH", f"{path}:{meta['pid'][1]}", f"[{svc_name}] pid: host shares host PID namespace"))

        if "ipc" in meta and str(meta["ipc"][0]).lower() == "host":
            findings.append(("HIGH", f"{path}:{meta['ipc'][1]}", f"[{svc_name}] ipc: host shares host IPC namespace"))

        if "cgroup" in meta and str(meta["cgroup"][0]).lower() == "host":
            findings.append(("HIGH", f"{path}:{meta['cgroup'][1]}", f"[{svc_name}] cgroup: host shares host cgroup namespace"))

        if "userns_mode" in meta and str(meta["userns_mode"][0]).lower() == "host":
            findings.append(("HIGH", f"{path}:{meta['userns_mode'][1]}", f"[{svc_name}] userns_mode: host disables user namespace isolation"))

        if "cap_add" in meta:
            raw_caps, ln = meta["cap_add"]
            items = raw_caps if isinstance(raw_caps, list) else [raw_caps]
            for it in items:
                c = it[0] if isinstance(it, tuple) else it
                cln = it[1] if isinstance(it, tuple) else ln
                cu = str(c).strip().upper().removeprefix("CAP_")
                if cu in DANGEROUS_CAPS:
                    findings.append(("HIGH", f"{path}:{cln}", f"[{svc_name}] Dangerous capability added: {c}"))

        if "security_opt" in meta:
            raw_opts, ln = meta["security_opt"]
            for it in (raw_opts if isinstance(raw_opts, list) else [raw_opts]):
                val = it[0] if isinstance(it, tuple) else it
                vln = it[1] if isinstance(it, tuple) else ln
                if "unconfined" in str(val).lower():
                    findings.append(("HIGH", f"{path}:{vln}", f"[{svc_name}] Weakened security_opt: {val}"))

        nm = meta["network_mode"][0] if "network_mode" in meta and isinstance(meta["network_mode"][0], str) else ""
        ports_list = meta["ports"][0] if "ports" in meta and isinstance(meta["ports"][0], list) else []
        if nm == "host":
            findings.append(("MEDIUM", f"{path}:{meta['network_mode'][1]}", f"[{svc_name}] network_mode: host exposes host loopback (127.0.0.1) services to container"))
        elif nm.startswith("service:") and ports_list:
            findings.append(("CRITICAL", f"{path}:{meta['ports'][1]}", f"[{svc_name}] ports declared on service using network_mode={nm}"))

        for p_item in ports_list:
            pval, pln = p_item if isinstance(p_item, tuple) else (p_item, svc_line)
            if isinstance(pval, dict):
                host_ip = str(pval.get("host_ip") or "").strip()
                if host_ip not in ("127.0.0.1", "::1", "localhost"):
                    findings.append(("MEDIUM", f"{path}:{pln}", f"[{svc_name}] Published port not bound to loopback (host_ip={host_ip or '0.0.0.0'})"))
            else:
                reason = classify_port_exposure(str(pval))
                if reason:
                    findings.append(("MEDIUM", f"{path}:{pln}", f"[{svc_name}] {reason}: {pval}"))

        if "extends" in meta:
            findings.append(("HIGH", f"{path}:{meta['extends'][1]}", f"[{svc_name}] 'extends:' inherits configuration from external compose file — audit base file explicitly"))

        if "env_file" in meta:
            ef_raw, ef_ln = meta["env_file"]
            ef_items = ef_raw if isinstance(ef_raw, list) else [ef_raw]
            for it in ef_items:
                val = it[0] if isinstance(it, tuple) else it
                sval = str(val).strip()
                if sval.lower().startswith("path:"):
                    sval = sval.split(":", 1)[1].strip()
                if is_external_compose_ref(sval):
                    findings.append(("HIGH", f"{path}:{ef_ln}", f"[{svc_name}] 'env_file:' references external/sensitive path (compose config skipped)"))

        if "devices" in meta:
            devs_list = meta["devices"][0] if isinstance(meta["devices"][0], list) else [meta["devices"][0]]
            if devs_list:
                findings.append(("HIGH", f"{path}:{meta['devices'][1]}", f"[{svc_name}] Host device passthrough declared ({len(devs_list)} device(s))"))

        vols_list = meta["volumes"][0] if "volumes" in meta and isinstance(meta["volumes"][0], list) else []
        for v_item in vols_list:
            vval, vln = v_item if isinstance(v_item, tuple) else (v_item, svc_line)
            if isinstance(vval, dict):
                src = str(vval.get("source") or "")
                ro = str(vval.get("read_only", "")).lower() == "true"
                if is_docker_sock_path(src):
                    mode_note = ":ro does NOT restrict Docker API writes -> host root" if ro else "writable -> host root"
                    findings.append(("CRITICAL", f"{path}:{vln}", f"[{svc_name}] Docker socket mounted ({mode_note}; use API-filtering socket proxy with POST=0)"))
                else:
                    hm = classify_host_mount(src, ro)
                    if hm:
                        findings.append((hm[0], f"{path}:{vln}", f"[{svc_name}] {hm[1]}"))
            else:
                vs = str(vval).strip()
                parts = vs.split(":")
                src = parts[0].strip() if parts else ""
                opts = parts[2].split(",") if len(parts) >= 3 else []
                ro = "ro" in [o.strip() for o in opts]
                if is_docker_sock_path(src) or any(sp in vs for sp in DOCKER_SOCK_PATHS):
                    mode_note = ":ro does NOT restrict Docker API writes -> host root" if ro else "writable -> host root"
                    findings.append(("CRITICAL", f"{path}:{vln}", f"[{svc_name}] Docker socket mounted ({mode_note}; use API-filtering socket proxy with POST=0)"))
                elif len(parts) >= 2:
                    hm = classify_host_mount(src, ro)
                    if hm:
                        findings.append((hm[0], f"{path}:{vln}", f"[{svc_name}] {hm[1]}"))

        env_list = meta["environment"][0] if "environment" in meta and isinstance(meta["environment"][0], list) else []
        for e_item in env_list:
            eval_s, eln = e_item if isinstance(e_item, tuple) else (e_item, svc_line)
            s = str(eval_s)
            sep = "=" if "=" in s else (":" if ":" in s else None)
            if sep:
                k, v = s.split(sep, 1)
                k, v = k.strip().strip("'\""), v.strip().strip("'\"")
                if SECRET_KEY_RE.search(k) and v and not v.startswith("$") and v.lower() not in ("true", "false", "0", "1"):
                    findings.append(("HIGH", f"{path}:{eln}", f"[{svc_name}] Possible literal secret in environment key '{k}' (use .env/${{VAR}})"))

        if "logging" not in meta:
            findings.append(("INFO", f"{path}:{svc_line}", f"[{svc_name}] No per-service logging cap (verify /etc/docker/daemon.json has log-opts)"))

    return findings


def audit_file(path: str):
    content, err = safe_read_regular(path)
    if err == "SYMLINK":
        return [("CRITICAL", f"{path}:0", "Refused symlink compose file (potential secret-leak vector)")]
    if err == "NON_REGULAR":
        return [("CRITICAL", f"{path}:0", "Refused non-regular file (FIFO/device/socket)")]
    if err is not None:
        return [("HIGH", f"{path}:0", f"Cannot read file: {err}")]

    raw_lines = content.splitlines()
    if yaml is not None:
        try:
            data = yaml.safe_load(content)
            if isinstance(data, dict):
                return audit_services_from_yaml(path, data, raw_lines)
        except Exception as e:
            return [("CRITICAL", f"{path}:0", f"YAML syntax error: {scrub_stderr(str(e))}")]
    fallback_findings = []
    cur_top = ""
    for idx, raw in enumerate(raw_lines, 1):
        cl = strip_inline_comment(raw)
        if not cl.strip():
            continue
        if not cl.startswith(" "):
            cur_top = cl.strip().split(":", 1)[0].strip().lower()
            if cur_top == "include":
                fallback_findings.append(("HIGH", f"{path}:{idx}", "Top-level Compose 'include:' imports external compose file(s) — audit included files explicitly"))
        elif cur_top in ("secrets", "configs") and cl.strip().lower().startswith("file:"):
            ref = cl.strip().split(":", 1)[1].strip()
            if is_external_compose_ref(ref):
                fallback_findings.append(("HIGH", f"{path}:{idx}", f"Top-level '{cur_top}' references external/sensitive file (compose config skipped)"))
    return fallback_findings + audit_services_from_fallback(path, parse_compose_fallback(content))


def build_docker_config_cmd(docker_bin: str, compose_file: str) -> list:
    """Build docker compose config command that NEVER interpolates .env or shell env secrets."""
    return [docker_bin, "compose", "--env-file", "/dev/null", "-f", compose_file, "config", "--no-interpolate", "-q"]


def scrub_stderr(text: str) -> str:
    first = text.strip().splitlines()[0] if text.strip() else "invalid compose"
    out = STDERR_URL_CREDS_RE.sub(r"\1[REDACTED]@", first)
    out = STDERR_BEARER_RE.sub(r"\1 [REDACTED]", out)
    out = STDERR_SECRET_RE.sub(r"\1[REDACTED]", out)
    return out[:180]


def main():
    if len(sys.argv) != 2:
        print("Usage: oc-docker-audit <compose.yaml_or_dir>", file=sys.stderr)
        sys.exit(1)
    target = os.path.abspath(sys.argv[1])
    if not os.path.lexists(target):
        print(f"ERROR: Target not found: {target}", file=sys.stderr)
        sys.exit(1)

    # Strictly confine audits to the current working directory (closes external-file read oracle!)
    cwd_real = os.path.realpath(os.getcwd())
    real_target = os.path.realpath(target)
    if not os.path.islink(target):
        try:
            in_cwd = os.path.commonpath([cwd_real, real_target]) == cwd_real
        except ValueError:
            in_cwd = False
        if not in_cwd:
            print("ERROR: Refused path outside current working directory", file=sys.stderr)
            sys.exit(2)
        if is_secret_path(target) or is_secret_path(real_target):
            print("ERROR: Refused secret/protected file path", file=sys.stderr)
            sys.exit(2)
        if not os.path.isdir(target) and not is_allowed_compose_filename(target):
            print("ERROR: Refused non-compose single file (expected compose*.yml / compose*.yaml)", file=sys.stderr)
            sys.exit(2)

    files = find_compose_files(target)
    if not files:
        print(f"No compose.yaml / docker-compose.yml found under {target}")
        sys.exit(0)

    print(f"=== DOCKER COMPOSE AUDIT ({len(files)} file(s)) ===")
    if os.path.isfile("/etc/docker/daemon.json") and not os.path.islink("/etc/docker/daemon.json"):
        txt, err = safe_read_regular("/etc/docker/daemon.json")
        if txt is not None:
            has_log = "max-size" in txt
            print(f"/etc/docker/daemon.json: present (global max-size={'YES' if has_log else 'NO'})")
        else:
            print("/etc/docker/daemon.json: present (not readable without sudo)")
    else:
        print("/etc/docker/daemon.json: absent")

    # Hard-pin PATH with root-owned OS system dirs FIRST (before /usr/local/bin & /opt/homebrew/bin)
    pinned_path = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"
    os.environ["PATH"] = pinned_path
    docker_bin = shutil.which("docker", path=pinned_path)
    has_docker = docker_bin is not None
    crit_high = 0
    for f in files:
        print(f"\n--- {f} ---")
        # Run static audit FIRST (blocks symlinks, FIFOs, and external include:/extends: before calling docker!)
        findings = audit_file(f)
        is_safe_reg = (not os.path.islink(f)) and os.path.isfile(f) and stat.S_ISREG(os.lstat(f).st_mode)
        unsafe_for_compose = any(
            any(k in msg for k in (
                "Refused symlink", "Refused non-regular", "YAML syntax error",
                "include:", "extends:", "env_file:", "compose config skipped",
            ))
            for _, _, msg in findings
        )
        # Also skip docker compose config if file contains ANY env_file: directive (prevents reading external files)
        if not unsafe_for_compose and is_safe_reg:
            raw_chk, _ = safe_read_regular(f)
            if raw_chk and re.search(r"^\s*env_file\s*:", raw_chk, re.M | re.I):
                unsafe_for_compose = True
        if has_docker and is_safe_reg and not unsafe_for_compose:
            try:
                r = subprocess.run(
                    build_docker_config_cmd(docker_bin, f),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    stdin=subprocess.DEVNULL,
                    env={"PATH": pinned_path},
                )
                if r.returncode != 0:
                    crit_high += 1
                    print(f"  [CRITICAL] {f}:0  docker compose config --no-interpolate -q failed: {scrub_stderr(r.stderr or r.stdout)}")
                else:
                    print("  [OK] docker compose config --no-interpolate -q: PASS")
            except subprocess.TimeoutExpired:
                crit_high += 1
                print(f"  [HIGH] {f}:0  docker compose config --no-interpolate -q timed out")
        elif has_docker and unsafe_for_compose:
            print("  [SKIP] docker compose config skipped due to symlink/syntax/include/extends finding")
        if not findings:
            print("  [OK] No issues detected")
        for sev, loc, msg in findings:
            if sev in ("CRITICAL", "HIGH"):
                crit_high += 1
            print(f"  [{sev}] {loc}  {msg}")

    print(f"\nSUMMARY: {len(files)} file(s) audited, {crit_high} CRITICAL/HIGH finding(s)")
    sys.exit(2 if crit_high > 0 else 0)


if __name__ == "__main__":
    main()
