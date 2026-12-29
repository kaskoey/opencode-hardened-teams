#!/usr/bin/env python3
"""Deterministic, 100% read-only Docker Compose security & hygiene auditor (v2 hardened).

Protections:
- Rejects symlinks (CRITICAL) and non-regular files/FIFOs (O_NOFOLLOW + fstat S_ISREG)
  BEFORE opening or invoking `docker compose config`.
- Indentation-independent YAML parsing (uses PyYAML safe_load when available, otherwise a
  clean dynamic-indent parser that strips inline `#` comments outside quotes — handles
  2-space, 4-space, mixed-indent, and long-syntax volume mounts accurately).
- Audits compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml, AND
  compose.override.y*ml / docker-compose.override.y*ml.
- Checks: stateful DB :latest/unpinned, privileged: true, writable /var/run/docker.sock &
  /run/docker.sock (short & long syntax, immune to `# :ro` comment tricks), dangerous cap_add,
  pid: host, userns_mode: host, unconfined security_opt, literal secrets in environment
  (prints key names ONLY), ports exposed on 0.0.0.0/all interfaces, network_mode: service:* + ports,
  and logging caps.
- Scrubs stderr from `docker compose config -q` so interpolated .env values cannot leak.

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
STDERR_SECRET_RE = re.compile(r"((?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|AUTH|KEY)\w*\s*[=:]\s*)(\S+)", re.I)
DOCKER_SOCK_PATHS = ("/var/run/docker.sock", "/run/docker.sock")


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
    services = data.get("services")
    if not isinstance(services, dict):
        return findings

    def find_line(needle: str, start: int = 1, fallback: int = 1) -> int:
        start_idx = max(1, start)
        for i in range(start_idx, len(raw_lines) + 1):
            if needle in strip_inline_comment(raw_lines[i - 1]):
                return i
        return fallback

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
            findings.append(("INFO", f"{path}:{find_line('network_mode', svc_line, svc_line)}", f"[{svc_name}] network_mode: host"))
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

        vols = cfg.get("volumes") or []
        if isinstance(vols, list):
            for v in vols:
                if isinstance(v, dict):
                    src = str(v.get("source") or "")
                    ro = v.get("read_only") is True or str(v.get("read_only", "")).lower() == "true"
                    if any(sp in src for sp in DOCKER_SOCK_PATHS):
                        if not ro:
                            findings.append(("HIGH", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Writable docker.sock bind mount (long syntax)"))
                        else:
                            findings.append(("INFO", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Read-only docker.sock bind mount (long syntax)"))
                else:
                    vs = str(v).strip()
                    if any(sp in vs for sp in DOCKER_SOCK_PATHS):
                        parts = vs.split(":")
                        opts = parts[2].split(",") if len(parts) >= 3 else []
                        if "ro" in [o.strip() for o in opts]:
                            findings.append(("INFO", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Read-only docker.sock mount (:ro)"))
                        else:
                            findings.append(("HIGH", f"{path}:{find_line('docker.sock', svc_line, svc_line)}", f"[{svc_name}] Writable docker.sock mount (consider :ro or socket proxy)"))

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
            findings.append(("INFO", f"{path}:{meta['network_mode'][1]}", f"[{svc_name}] network_mode: host"))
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

        vols_list = meta["volumes"][0] if "volumes" in meta and isinstance(meta["volumes"][0], list) else []
        for v_item in vols_list:
            vval, vln = v_item if isinstance(v_item, tuple) else (v_item, svc_line)
            if isinstance(vval, dict):
                src = str(vval.get("source") or "")
                ro = str(vval.get("read_only", "")).lower() == "true"
                if any(sp in src for sp in DOCKER_SOCK_PATHS):
                    if not ro:
                        findings.append(("HIGH", f"{path}:{vln}", f"[{svc_name}] Writable docker.sock bind mount (long syntax)"))
                    else:
                        findings.append(("INFO", f"{path}:{vln}", f"[{svc_name}] Read-only docker.sock bind mount (long syntax)"))
            else:
                vs = str(vval).strip()
                if any(sp in vs for sp in DOCKER_SOCK_PATHS):
                    parts = vs.split(":")
                    opts = parts[2].split(",") if len(parts) >= 3 else []
                    if "ro" in [o.strip() for o in opts]:
                        findings.append(("INFO", f"{path}:{vln}", f"[{svc_name}] Read-only docker.sock mount (:ro)"))
                    else:
                        findings.append(("HIGH", f"{path}:{vln}", f"[{svc_name}] Writable docker.sock mount (consider :ro or socket proxy)"))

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
            return [("CRITICAL", f"{path}:0", f"YAML syntax error: {str(e).splitlines()[0]}")]
    return audit_services_from_fallback(path, parse_compose_fallback(content))


def scrub_stderr(text: str) -> str:
    first = text.strip().splitlines()[0] if text.strip() else "invalid compose"
    return STDERR_SECRET_RE.sub(r"\1[REDACTED]", first)[:180]


def main():
    if len(sys.argv) != 2:
        print("Usage: oc-docker-audit <compose.yaml_or_dir>", file=sys.stderr)
        sys.exit(1)
    target = os.path.abspath(sys.argv[1])
    if not os.path.lexists(target):
        print(f"ERROR: Target not found: {target}", file=sys.stderr)
        sys.exit(1)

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

    # Hard-pin PATH to system directories before resolving docker (prevents PATH hijacking)
    pinned_path = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
    os.environ["PATH"] = pinned_path
    docker_bin = shutil.which("docker", path=pinned_path)
    has_docker = docker_bin is not None
    crit_high = 0
    for f in files:
        print(f"\n--- {f} ---")
        # NEVER pass symlinks or non-regular files to `docker compose config`!
        is_safe_reg = (not os.path.islink(f)) and os.path.isfile(f) and stat.S_ISREG(os.lstat(f).st_mode)
        if has_docker and is_safe_reg:
            try:
                r = subprocess.run([docker_bin, "compose", "-f", f, "config", "-q"], capture_output=True, text=True, timeout=15)
                if r.returncode != 0:
                    crit_high += 1
                    print(f"  [CRITICAL] {f}:0  docker compose config -q failed: {scrub_stderr(r.stderr or r.stdout)}")
                else:
                    print("  [OK] docker compose config -q: PASS")
            except subprocess.TimeoutExpired:
                crit_high += 1
                print(f"  [HIGH] {f}:0  docker compose config -q timed out")
        findings = audit_file(f)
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
