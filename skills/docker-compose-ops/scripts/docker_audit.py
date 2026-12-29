#!/usr/bin/env python3
"""Deterministic, 100% read-only Docker Compose security & hygiene auditor.
Zero writes, zero sudo, NEVER prints secret values (only key names + file:line).
Usage: oc-docker-audit <compose.yaml_or_dir>
"""
import os
import re
import shutil
import subprocess
import sys

DB_IMAGES = ("postgres", "mariadb", "mysql", "redis", "valkey", "mongo")
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)", re.I)


def find_compose_files(target: str):
    if os.path.isfile(target):
        return [target]
    found = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", "data", "media", "cache", "letsencrypt"))
        for fn in sorted(files):
            if fn in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
                found.append(os.path.join(root, fn))
    return found


def audit_file(path: str):
    findings = []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError as e:
        return [("HIGH", f"{path}:0", f"Cannot read file: {e}")]

    service = None
    in_services = False
    in_env = False
    in_ports = False
    in_vols = False
    svc_meta = {}

    def ensure_svc(name):
        svc_meta.setdefault(name, {"line": 0, "image": "", "image_line": 0, "logging": False, "net_mode": None, "ports": []})

    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_services = stripped.startswith("services:")
            service = None
            in_env = in_ports = in_vols = False
            continue
        if not in_services:
            continue
        if indent == 2 and stripped.endswith(":"):
            service = stripped[:-1].strip()
            ensure_svc(service)
            svc_meta[service]["line"] = idx
            in_env = in_ports = in_vols = False
            continue
        if not service:
            continue
        if indent == 4:
            in_env = stripped.startswith("environment:")
            in_ports = stripped.startswith("ports:")
            in_vols = stripped.startswith("volumes:")
            if stripped.startswith("image:"):
                img = stripped.split(":", 1)[1].strip().strip("'\"")
                svc_meta[service]["image"] = img
                svc_meta[service]["image_line"] = idx
                low = img.lower()
                if any(db in low for db in DB_IMAGES) and (low.endswith(":latest") or ":" not in low.split("/")[-1]):
                    findings.append(("HIGH", f"{path}:{idx}", f"[{service}] Stateful DB image unpinned/latest: {img}"))
            elif stripped.startswith("privileged:") and "true" in stripped.lower():
                findings.append(("HIGH", f"{path}:{idx}", f"[{service}] privileged: true enabled"))
            elif stripped.startswith("logging:"):
                svc_meta[service]["logging"] = True
            elif stripped.startswith("network_mode:"):
                nm = stripped.split(":", 1)[1].strip().strip("'\"")
                svc_meta[service]["net_mode"] = (nm, idx)
                if nm == "host":
                    findings.append(("INFO", f"{path}:{idx}", f"[{service}] network_mode: host"))
        elif indent >= 6:
            if in_vols and "/var/run/docker.sock" in stripped:
                if ":ro" not in stripped:
                    findings.append(("HIGH", f"{path}:{idx}", f"[{service}] Writable docker.sock mount (consider :ro or socket proxy)"))
                else:
                    findings.append(("INFO", f"{path}:{idx}", f"[{service}] Read-only docker.sock mount (:ro)"))
            elif in_ports and stripped.startswith("-"):
                val = stripped[1:].strip().strip("'\"")
                svc_meta[service]["ports"].append((val, idx))
            elif in_env:
                kv = stripped.lstrip("- ").strip()
                sep = "=" if "=" in kv else (":" if ":" in kv else None)
                if sep:
                    k, v = kv.split(sep, 1)
                    k, v = k.strip(), v.strip().strip("'\"")
                    if SECRET_KEY_RE.search(k) and v and not v.startswith("$") and v.lower() not in ("true", "false", "0", "1"):
                        findings.append(("HIGH", f"{path}:{idx}", f"[{service}] Possible literal secret in environment key '{k}' (use .env/${{VAR}})"))

    for name, m in svc_meta.items():
        if m["net_mode"] and m["net_mode"][0].startswith("service:") and m["ports"]:
            findings.append(("CRITICAL", f"{path}:{m['ports'][0][1]}", f"[{name}] ports declared on service using network_mode={m['net_mode'][0]} (ports must be on parent)"))
        if not m["logging"]:
            findings.append(("INFO", f"{path}:{m['line']}", f"[{name}] No per-service logging cap (verify /etc/docker/daemon.json has log-opts)"))

    return findings


def main():
    if len(sys.argv) != 2:
        print("Usage: oc-docker-audit <compose.yaml_or_dir>", file=sys.stderr)
        sys.exit(1)
    target = os.path.abspath(sys.argv[1])
    if not os.path.exists(target):
        print(f"ERROR: Target not found: {target}", file=sys.stderr)
        sys.exit(1)

    files = find_compose_files(target)
    if not files:
        print(f"No compose.yaml / docker-compose.yml found under {target}")
        sys.exit(0)

    print(f"=== DOCKER COMPOSE AUDIT ({len(files)} file(s)) ===")
    if os.path.isfile("/etc/docker/daemon.json"):
        try:
            txt = open("/etc/docker/daemon.json", encoding="utf-8", errors="replace").read()
            has_log = "max-size" in txt
            print(f"/etc/docker/daemon.json: present (global max-size={'YES' if has_log else 'NO'})")
        except OSError:
            print("/etc/docker/daemon.json: present (not readable without sudo)")
    else:
        print("/etc/docker/daemon.json: absent")

    has_docker = shutil.which("docker") is not None
    crit_high = 0
    for f in files:
        print(f"\n--- {f} ---")
        if has_docker:
            r = subprocess.run(["docker", "compose", "-f", f, "config", "-q"], capture_output=True, text=True, timeout=15)
            if r.returncode != 0:
                crit_high += 1
                msg = (r.stderr or r.stdout).strip().splitlines()[0] if (r.stderr or r.stdout).strip() else "invalid compose"
                print(f"  [CRITICAL] {f}:0  docker compose config -q failed: {msg}")
            else:
                print("  [OK] docker compose config -q: PASS")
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
