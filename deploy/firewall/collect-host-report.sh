#!/usr/bin/env bash
# Collect DLI host discovery + prerequisite audit into one local report.
# Read-only: delegates to two read-only scripts and never changes the host.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DISCOVERY="$ROOT/deploy/firewall/inspect-host.sh"
AUDIT="$ROOT/deploy/firewall/audit-host-prerequisites.sh"

if [[ ! -x "$DISCOVERY" || ! -f "$DISCOVERY" ]]; then
  echo "Missing discovery script: $DISCOVERY" >&2
  exit 2
fi
if [[ ! -x "$AUDIT" || ! -f "$AUDIT" ]]; then
  echo "Missing audit script: $AUDIT" >&2
  exit 2
fi

OUT="${1:-$ROOT/dli-host-report-$(date -u +%Y%m%dT%H%M%SZ).txt}"
umask 077
mkdir -p "$(dirname "$OUT")" || exit 2
if [[ -e "$OUT" ]]; then
  echo "Refusing to overwrite existing report: $OUT" >&2
  exit 2
fi

{
  echo "DEEP LINK INTELLIGENCE — HOST DISCOVERY REPORT"
  echo "Generated UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Hostname: $(hostname 2>/dev/null || echo unknown)"
  echo "Collector version: 1"
  echo
  echo "===== READ-ONLY HOST DISCOVERY ====="
} >"$OUT"

set +e
bash "$DISCOVERY" >>"$OUT" 2>&1
DISCOVERY_STATUS=$?
{
  echo
  echo "===== READ-ONLY PREREQUISITE AUDIT ====="
} >>"$OUT"
bash "$AUDIT" >>"$OUT" 2>&1
AUDIT_STATUS=$?
set -e

{
  echo
  echo "===== COLLECTOR SUMMARY ====="
  echo "Discovery exit code: $DISCOVERY_STATUS"
  echo "Prerequisite audit exit code: $AUDIT_STATUS"
  echo "No firewall, Docker, route, sysctl, package, or service settings were changed."
  echo
  echo "PRIVACY WARNING:"
  echo "This report can contain internal IP ranges, hostnames, interface names,"
  echo "VPN/VPC routes, Docker network IDs, and infrastructure details."
  echo "Review and redact sensitive infrastructure details before sharing it."
  echo "Do not add credentials, tokens, private keys, or secrets to this report."
} >>"$OUT"

chmod 600 "$OUT"
printf 'Report created: %s\n' "$OUT"
printf 'Discovery exit: %s | Audit exit: %s\n' "$DISCOVERY_STATUS" "$AUDIT_STATUS"
printf 'Review and redact the report before sharing it. File permissions: 600.\n'
if (( DISCOVERY_STATUS != 0 )); then exit "$DISCOVERY_STATUS"; fi
if (( AUDIT_STATUS != 0 )); then exit "$AUDIT_STATUS"; fi
exit 0
