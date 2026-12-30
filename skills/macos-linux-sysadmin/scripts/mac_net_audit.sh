#!/bin/zsh -f
# Deterministic, 100% read-only macOS DNS / VPN / routing / firewall snapshot (v2 hardened).
# Zero writes, zero sudo, zero secret reads. Hard-pinned PATH against hijacking.
# Usage: oc-mac-net-audit [--offline]
# Note: Default mode runs 5 active DNS/DNSSEC/ECS/Port-53 probes against a local 127.0.0.1 resolver
# (e.g., dnscrypt-proxy/Unbound); pass --offline on generic macOS hosts without a local resolver.
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"
set -uo pipefail

OFFLINE=0
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE=1
elif [[ -n "${1:-}" ]]; then
  echo "Usage: oc-mac-net-audit [--offline]" >&2
  exit 1
fi

echo "=== 1. ACTIVE DNS/VPN PROCESSES & LIVE CONFIG PATHS ==="
ps_out=$(/bin/ps aux 2>&1 || true)
echo "$ps_out" | /usr/bin/grep -E '[d]nscrypt-proxy|[w]ireguard|[u]nbound|[s]tubby' || echo "(none running)"

echo "\n=== 2. ROUTING TRUTH (default vs WireGuard /1 split-default) ==="
for dst in default 9.9.9.9 1.2.3.4; do
  echo "-- route -n get $dst --"
  r_out=$(/sbin/route -n get "$dst" 2>&1) || true
  echo "$r_out" | /usr/bin/grep -E 'route to|gateway|interface|mtu' || echo "  (route lookup failed or empty)"
done

echo "\n=== 3. ACTIVE UTUN INTERFACES (MTU + IPv4 + IPv6) ==="
/sbin/ifconfig -a 2>&1 | /usr/bin/awk '
  /^utun[0-9]+:/ {
    if (iface && (v4 != "" || v6 != "")) {
      print iface, mtu, (v4 ? "v4=[" v4 "]" : "v4=none"), (v6 ? "v6=[" v6 "]" : "v6=none")
    }
    iface = $1; v4 = ""; v6 = ""; mtu = "mtu=?"
    for (i = 1; i <= NF; i++) if ($i == "mtu") mtu = "mtu=" $(i+1)
    next
  }
  /^[^ \t]/ {
    if (iface && (v4 != "" || v6 != "")) {
      print iface, mtu, (v4 ? "v4=[" v4 "]" : "v4=none"), (v6 ? "v6=[" v6 "]" : "v6=none")
    }
    iface = ""
    next
  }
  iface != "" && /^[ \t]+inet /  { v4 = (v4 ? v4 ", " : "") $2 }
  iface != "" && /^[ \t]+inet6 / { v6 = (v6 ? v6 ", " : "") $2 }
  END {
    if (iface && (v4 != "" || v6 != "")) {
      print iface, mtu, (v4 ? "v4=[" v4 "]" : "v4=none"), (v6 ? "v6=[" v6 "]" : "v6=none")
    }
  }
' || echo "(ifconfig failed)"

echo "\n=== 4. PHYSICAL ADAPTERS (DNS & IPv6) ==="
svcs=$(/usr/sbin/networksetup -listallnetworkservices 2>/dev/null | /usr/bin/tail -n +2) || svcs=""
if [[ -z "$svcs" ]]; then
  echo "  (networksetup unavailable or returned no services)"
else
  echo "$svcs" | while IFS= read -r svc; do
    [[ -z "$svc" || "$svc" == \** ]] && continue
    case "$svc" in
      *Bridge*|*Thunderbolt\ Bridge*) continue ;;
    esac
    dns=$(/usr/sbin/networksetup -getdnsservers "$svc" 2>&1 | /usr/bin/tr '\n' ' ') || dns="(error)"
    v6_raw=$(/usr/sbin/networksetup -getinfo "$svc" 2>&1) || v6_raw=""
    v6=$(echo "$v6_raw" | /usr/bin/grep -i '^IPv6:' || echo "IPv6: n/a")
    echo "  [$svc] DNS: $dns | $v6"
  done
fi

echo "\n=== 5. SCUTIL --DNS (ALL RESOLVERS, UNTRUNCATED) ==="
sc_out=$(/usr/sbin/scutil --dns 2>&1) || sc_out=""
if [[ -z "$sc_out" ]]; then
  echo "  (scutil --dns failed or empty)"
else
  sc_filtered=$(echo "$sc_out" | /usr/bin/grep -E '^(resolver #|  nameserver|  if_index|  flags|  reach|  domain|DNS configuration)' || true)
  echo "$sc_filtered"
  echo "  [total filtered lines: $(echo "$sc_filtered" | /usr/bin/wc -l | /usr/bin/tr -d ' ')]"
fi

echo "\n=== 6. ACTIVE DNS / DNSSEC / BLOCKLIST / PORT-53 PROBES ==="
if [[ $OFFLINE -eq 1 ]]; then
  echo "  (skipped: --offline mode)"
else
  echo -n "  127.0.0.1 example.com (expect AD flag): "
  d1=$(/usr/bin/dig @127.0.0.1 +time=3 +tries=1 example.com A +noall +comments +answer 2>&1) || true
  echo "$d1" | /usr/bin/grep -E 'flags:|example\.com\.' | /usr/bin/tr '\n' ' ' || echo "(no answer / dig failed)"; echo

  echo -n "  127.0.0.1 dnssec-failed.org (expect SERVFAIL): "
  d2=$(/usr/bin/dig @127.0.0.1 +time=3 +tries=1 dnssec-failed.org A +noall +comments 2>&1) || true
  echo "$d2" | /usr/bin/grep -oE 'status: [A-Z]+' | /usr/bin/head -n 1 || echo "(no status / dig failed)"

  echo -n "  127.0.0.1 internetbadguys.com (expect blocked/HINFO): "
  d3=$(/usr/bin/dig @127.0.0.1 +time=3 +tries=1 internetbadguys.com A +short +noall +answer 2>&1 | /usr/bin/tr '\n' ' ') || d3=""
  echo "${d3:-(empty / blocked)}"

  echo -n "  127.0.0.1 whoami.ds.akahelp.net TXT (ECS check): "
  d4=$(/usr/bin/dig @127.0.0.1 +time=3 +tries=1 TXT whoami.ds.akahelp.net +short 2>&1 | /usr/bin/tr '\n' ' ') || d4=""
  echo "${d4:-(empty / probe failed)}"

  echo -n "  CONTROL 1.2.3.4 (APNIC) example.com (answer = active Port-53 proxy on route): "
  ctrl=$(/usr/bin/dig @1.2.3.4 +time=2 +tries=1 example.com A +short 2>&1 | /usr/bin/tr '\n' ' ') || ctrl=""
  echo "${ctrl:-TIMEOUT (no Port-53 interception)}"
fi

echo "\n=== 7. APPLICATION FIREWALL ==="
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1 || echo "(socketfilterfw check failed)"
