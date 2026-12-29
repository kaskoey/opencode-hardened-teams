#!/bin/bash
# Deterministic, 100% read-only Linux server / Docker / cron / network snapshot (v2 hardened).
# Zero writes, zero sudo, zero secret reads. Pinned system shell + PATH, no silent truncation, cron secret redaction.
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
set -uo pipefail

redact_secrets() {
  sed -E \
    -e 's|([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@[:space:]:]*:[^/@[:space:]]+@|\1[REDACTED]@|g' \
    -e 's/((Bearer|Basic|Token)[[:space:]]+)[A-Za-z0-9._~+\/-]+=*/\1[REDACTED]/Ig' \
    -e 's/((^|[[:space:]])(-u[[:space:]]+|--user([[:space:]]+|=)))("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)/\1[REDACTED]/g' \
    -e 's/((^|[[:space:]])-u)([^[:space:]:]+:[^[:space:]]+|"[^"]*"|'\''[^'\'']*'\'')/\1[REDACTED]/g' \
    -e 's/((token|password|passwd|pass|secret|api[_-]?key|access[_-]?key|auth)[A-Za-z0-9_-]*[[:space:]]*[=:][[:space:]]*)("[^"]*"|'\''[^'\'']*'\'')/\1[REDACTED]/Ig' \
    -e 's/((token|password|passwd|pass|secret|api[_-]?key|access[_-]?key|auth)[A-Za-z0-9_-]*[[:space:]]*[=:][[:space:]]*)[^[:space:]"'\'']+/\1[REDACTED]/Ig'
}

echo "=== 1. OS & KERNEL ==="
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release 2>/dev/null || uname -a

echo -e "\n=== 2. ROUTING & DISK ==="
ip route get 9.9.9.9 2>&1 || echo "(ip route failed)"
df -h / /var/lib/docker 2>/dev/null | uniq || df -h /

echo -e "\n=== 3. LISTENING SOCKETS (ss -tuln, UNTRUNCATED) ==="
ss_out=$(ss -tuln 2>&1) || ss_out="(ss failed)"
echo "$ss_out"
echo "  [total lines: $(echo "$ss_out" | wc -l | tr -d ' ')]"

echo -e "\n=== 4. DOCKER CONTAINERS & DISK USAGE (UNTRUNCATED) ==="
if command -v docker >/dev/null 2>&1; then
  dps=$(docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>&1) || dps="(docker ps failed)"
  echo "$dps"
  echo "  [total lines: $(echo "$dps" | wc -l | tr -d ' ')]"
  echo "--- docker system df ---"
  docker system df 2>&1 || echo "(docker system df failed)"
else
  echo "(docker not installed)"
fi

echo -e "\n=== 5. CRONS & TIMERS (COMPLETE, SECRET-REDACTED) ==="
echo "-- crontab -l --"
(crontab -l 2>&1 || true) | redact_secrets
echo "-- /etc/crontab --"
if [[ -r /etc/crontab ]]; then
  redact_secrets < /etc/crontab
else
  echo "(not readable)"
fi
echo "-- /etc/cron.{d,hourly,daily,weekly,monthly} --"
ls -la /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null || true
echo "-- systemctl list-timers --all (UNTRUNCATED) --"
tm_out=$(systemctl list-timers --all --no-pager 2>&1) || tm_out="(systemctl timers unavailable)"
echo "$tm_out"
echo "  [total lines: $(echo "$tm_out" | wc -l | tr -d ' ')]"
echo "-- user services (UNTRUNCATED) --"
us_out=$(systemctl --user list-units --type=service --state=active --no-pager 2>&1) || us_out="(user systemd unavailable)"
echo "$us_out"
