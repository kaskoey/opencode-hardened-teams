#!/bin/zsh
# Deterministic, 100% read-only macOS DNS / VPN / routing / firewall snapshot.
# Zero writes, zero sudo, zero secret reads.
set -u

echo "=== 1. ACTIVE DNS/VPN PROCESSES & LIVE CONFIG PATHS ==="
ps aux | grep -E '[d]nscrypt-proxy|[w]ireguard|[u]nbound|[s]tubby' || echo "(none running)"

echo "\n=== 2. ROUTING TRUTH (default vs WireGuard /1 split-default) ==="
for dst in default 9.9.9.9 1.2.3.4; do
  echo "-- route -n get $dst --"
  route -n get "$dst" 2>&1 | grep -E 'route to|gateway|interface|mtu' || true
done

echo "\n=== 3. ACTIVE UTUN INTERFACES (IPv4/IPv6) ==="
ifconfig -a | awk '/^utun[0-9]+:/{iface=$1; mtu=$0} /inet /{if(iface){print iface, $2, $3, $4; iface=""}}'

echo "\n=== 4. PHYSICAL ADAPTERS (DNS & IPv6) ==="
networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while IFS= read -r svc; do
  [[ "$svc" == \** ]] && continue
  case "$svc" in
    *Bridge*|*Thunderbolt\ Bridge*) continue ;;
  esac
  dns=$(networksetup -getdnsservers "$svc" 2>&1 | tr '\n' ' ')
  v6=$(networksetup -getinfo "$svc" 2>&1 | grep -i '^IPv6:' || echo "IPv6: n/a")
  echo "  [$svc] DNS: $dns | $v6"
done

echo "\n=== 5. SCUTIL --DNS (PRIMARY & SCOPED) ==="
scutil --dns 2>&1 | grep -E '^(resolver #|  nameserver|  if_index|  flags|  reach|  domain|DNS configuration)' | head -n 45

echo "\n=== 6. EMPIRICAL DNS, DNSSEC, BLOCKLIST & PORT-53 INTERCEPTION ==="
echo -n "  127.0.0.1 example.com (expect AD flag): "
dig @127.0.0.1 +time=3 +tries=1 example.com A +noall +comments +answer 2>&1 | grep -E 'flags:|example\.com\.' | tr '\n' ' '; echo
echo -n "  127.0.0.1 dnssec-failed.org (expect SERVFAIL): "
dig @127.0.0.1 +time=3 +tries=1 dnssec-failed.org A +noall +comments 2>&1 | grep -oE 'status: [A-Z]+' | head -n 1
echo -n "  127.0.0.1 internetbadguys.com (expect blocked/HINFO): "
dig @127.0.0.1 +time=3 +tries=1 internetbadguys.com A +short +noall +answer 2>&1 | tr '\n' ' '; echo
echo -n "  127.0.0.1 whoami.ds.akahelp.net TXT (ECS check): "
dig @127.0.0.1 +time=3 +tries=1 TXT whoami.ds.akahelp.net +short 2>&1 | tr '\n' ' '; echo
echo -n "  CONTROL 1.2.3.4 (APNIC) example.com (answer = active Port-53 proxy on route): "
ctrl=$(dig @1.2.3.4 +time=2 +tries=1 example.com A +short 2>&1 | tr '\n' ' ')
echo "${ctrl:-TIMEOUT (no Port-53 interception)}"

echo "\n=== 7. APPLICATION FIREWALL ==="
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1 || true
