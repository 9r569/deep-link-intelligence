#!/usr/bin/env bash
# Read-only host discovery for the DLI firewall deployment profile.
# This script does not install packages, change sysctls, edit firewall rules,
# restart Docker, or start containers.

set -uo pipefail

section() {
  printf '\n===== %s =====\n' "$1"
}

run_readonly() {
  local label="$1"
  shift
  printf '\n--- %s ---\n' "$label"
  if command -v "$1" >/dev/null 2>&1; then
    "$@" 2>&1 || printf '[unavailable or permission denied; exit=%s]\n' "$?"
  else
    printf '[command not installed: %s]\n' "$1"
  fi
}

section 'Host and kernel'
printf 'OS: '
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  printf '%s %s\n' "${PRETTY_NAME:-unknown}" "${VERSION_ID:-}"
else
  printf 'unknown\n'
fi
uname -a

section 'Docker engine'
run_readonly 'Docker client/server versions' docker version --format 'client={{.Client.Version}} server={{.Server.Version}}'
run_readonly 'Docker security and firewall summary' bash -c "docker info 2>/dev/null | grep -i -E 'Firewall Backend|iptables|nftables|Rootless|Security Options|userns' || true"
run_readonly 'Docker networks' bash -c 'ids=$(docker network ls -q 2>/dev/null); if [[ -n "$ids" ]]; then docker network inspect --format "{{.Name}} driver={{.Driver}} internal={{.Internal}} ipam={{json .IPAM.Config}}" $ids; else echo "[no networks or Docker unavailable]"; fi'

section 'Firewall frontends'
run_readonly 'iptables version and backend' iptables -V
run_readonly 'ip6tables version and backend' ip6tables -V
run_readonly 'nftables version' nft --version
run_readonly 'Existing nftables table names (no rules dumped)' bash -c 'nft list tables 2>/dev/null || true'
run_readonly 'iptables DOCKER-USER chain presence' bash -c 'iptables -S DOCKER-USER 2>/dev/null || true'
run_readonly 'ip6tables DOCKER-USER chain presence' bash -c 'ip6tables -S DOCKER-USER 2>/dev/null || true'

section 'Interfaces and routes'
run_readonly 'Link interfaces' ip -brief link
run_readonly 'IPv4 addresses' ip -brief -4 address
run_readonly 'IPv6 addresses' ip -brief -6 address
run_readonly 'IPv4 routes' ip -4 route show table all
run_readonly 'IPv6 routes' ip -6 route show table all

section 'Bridge filtering and forwarding sysctls'
run_readonly 'Bridge netfilter sysctls' sysctl net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables net.bridge.bridge-nf-call-arptables
run_readonly 'IP forwarding sysctls' sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding

section 'Firewall manager hints'
run_readonly 'firewalld state' systemctl is-active firewalld
run_readonly 'ufw state' ufw status

section 'Safety note'
cat <<'NOTE'
This report is host-specific diagnostic evidence. Review it before generating
any firewall policy. Do not publish it publicly without checking for internal
IP ranges, interface names, VPN routes, and infrastructure details.
No firewall or Docker configuration was changed by this script.
NOTE

exit 0