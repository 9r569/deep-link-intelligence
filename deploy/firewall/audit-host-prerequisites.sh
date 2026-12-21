#!/usr/bin/env bash
# Read-only prerequisite audit for DLI host firewall deployment.
# This script reports blockers; it never changes firewall, Docker, sysctls,
# packages, services, routes, or network configuration.

set -uo pipefail

errors=0
warnings=0

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[BLOCK] %s\n' "$1"; errors=$((errors + 1)); }
warn() { printf '[WARN] %s\n' "$1"; warnings=$((warnings + 1)); }

section() { printf '\n===== %s =====\n' "$1"; }

section 'Platform'
if [[ "$(uname -s 2>/dev/null || true)" != "Linux" ]]; then
  fail 'Host is not Linux; this Docker bridge firewall profile is Linux-specific.'
else
  pass 'Linux host detected.'
fi

section 'Required commands'
for cmd in docker ip iptables ip6tables sysctl; do
  if command -v "$cmd" >/dev/null 2>&1; then
    pass "$cmd is installed."
  else
    fail "$cmd is missing."
  fi
done
if ! command -v docker >/dev/null 2>&1; then
  fail 'Docker Engine is unavailable; backend and network topology cannot be inspected.'
else
  if docker info >/dev/null 2>&1; then
    pass 'Docker daemon is reachable.'
  else
    fail 'Docker daemon is not reachable with the current user.'
  fi
fi

section 'Docker firewall integration'
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  info="$(docker info 2>/dev/null || true)"
  if grep -Eiq 'Firewall Backend: *nftables' <<<"$info"; then
    fail 'Docker native nftables backend detected; this deployment ADR requires the stable iptables integration.'
  elif grep -Eiq 'Firewall Backend: *iptables' <<<"$info"; then
    pass 'Docker reports the iptables firewall backend.'
  else
    warn 'Docker did not expose a recognizable firewall backend in docker info; inspect the host manually.'
  fi
else
  warn 'Skipped Docker firewall backend check.'
fi

if command -v iptables >/dev/null 2>&1; then
  ipt_version="$(iptables -V 2>&1 || true)"
  printf 'iptables: %s\n' "$ipt_version"
  if grep -q 'nf_tables' <<<"$ipt_version"; then
    pass 'iptables frontend uses the nf_tables kernel interface.'
  elif grep -q 'legacy' <<<"$ipt_version"; then
    warn 'iptables-legacy frontend detected; confirm compatibility with the host firewall manager.'
  else
    warn 'Could not identify iptables frontend; manual review required.'
  fi
fi
if command -v ip6tables >/dev/null 2>&1; then
  printf 'ip6tables: %s\n' "$(ip6tables -V 2>&1 || true)"
fi

section 'Docker policy hook'
if command -v iptables >/dev/null 2>&1 && iptables -S DOCKER-USER >/dev/null 2>&1; then
  pass 'IPv4 DOCKER-USER chain exists.'
else
  fail 'IPv4 DOCKER-USER chain is absent or unreadable.'
fi
if command -v ip6tables >/dev/null 2>&1 && ip6tables -S DOCKER-USER >/dev/null 2>&1; then
  pass 'IPv6 DOCKER-USER chain exists.'
else
  warn 'IPv6 DOCKER-USER chain is absent or unreadable; IPv6 must be deliberately disabled and proven unreachable, or equivalent enforcement designed.'
fi

section 'Kernel forwarding and bridge filtering'
for key in net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables net.ipv4.ip_forward net.ipv6.conf.all.forwarding; do
  if value="$(sysctl -n "$key" 2>/dev/null)"; then
    printf '%s=%s\n' "$key" "$value"
    case "$key:$value" in
      net.bridge.bridge-nf-call-iptables:1) pass 'IPv4 bridge netfilter is enabled.' ;;
      net.bridge.bridge-nf-call-ip6tables:1) pass 'IPv6 bridge netfilter is enabled.' ;;
      net.ipv4.ip_forward:1) pass 'IPv4 forwarding is enabled.' ;;
      net.ipv6.conf.all.forwarding:1) warn 'IPv6 forwarding is enabled; IPv6 policy must be explicitly enforced.' ;;
      net.ipv6.conf.all.forwarding:0) pass 'IPv6 forwarding is currently disabled.' ;;
      net.bridge.bridge-nf-call-ip6tables:0) warn 'IPv6 bridge netfilter is disabled; verify IPv6 is disabled for DLI networks or use an independently tested bridge-family policy.' ;;
      net.bridge.bridge-nf-call-iptables:0) warn 'IPv4 bridge netfilter is disabled; DOCKER-USER alone cannot be assumed to cover bridge peer traffic.' ;;
      net.ipv4.ip_forward:0) warn 'IPv4 forwarding is disabled; confirm this is compatible with the intended Docker network topology.' ;;
    esac
  else
    warn "Could not read $key (module, kernel support, or permissions may be missing)."
  fi
done

section 'Firewall managers'
if command -v systemctl >/dev/null 2>&1; then
  for service in firewalld ufw; do
    state="$(systemctl is-active "$service" 2>/dev/null || true)"
    printf '%s: %s\n' "$service" "${state:-unknown}"
    if [[ "$state" == "active" ]]; then
      warn "$service is active; coordinate ownership and rule persistence before deployment."
    fi
  done
else
  warn 'systemctl unavailable; identify the active host firewall manager manually.'
fi

section 'Result'
printf 'Blocking findings: %s\nWarnings: %s\n' "$errors" "$warnings"
cat <<'NOTE'
This audit is a prerequisite report, not a firewall acceptance test.
It does not prove address-range safety, bridge peer isolation, metadata
filtering, Docker restart persistence, or absence of alternate routes.
Run inspect-host.sh, review the full host topology, then prepare and test a
host-specific policy with an explicit rollback plan on an isolated host.
NOTE

if (( errors > 0 )); then
  exit 1
fi
exit 0
