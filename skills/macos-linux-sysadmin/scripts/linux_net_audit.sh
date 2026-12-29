#!/usr/bin/env bash
# Deterministic, 100% read-only Linux server / Docker / cron / network snapshot.
# Zero writes, zero sudo, zero secret reads.
set -u

echo "=== 1. OS & KERNEL ==="
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release 2>/dev/null || uname -a

echo -e "\n=== 2. ROUTING & DISK ==="
ip route get 9.9.9.9 2>&1 | head -n 2
df -h / /var/lib/docker 2>/dev/null | uniq

echo -e "\n=== 3. LISTENING SOCKETS (ss -tuln) ==="
ss -tuln 2>&1 | head -n 35

echo -e "\n=== 4. DOCKER CONTAINERS & DISK USAGE ==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>&1 | head -n 30
  echo "--- docker system df ---"
  docker system df 2>&1
else
  echo "(docker not installed)"
fi

echo -e "\n=== 5. CRONS & USER TIMERS (UNFILTERED) ==="
echo "-- crontab -l --"
crontab -l 2>&1 || true
echo "-- /etc/cron* --"
ls -la /etc/cron.d /etc/cron.daily /etc/cron.weekly 2>/dev/null || true
echo "-- systemctl list-timers --all --"
systemctl list-timers --all --no-pager 2>&1 | head -n 25
echo "-- user services --"
systemctl --user list-units --type=service --state=active --no-pager 2>&1 | head -n 20
