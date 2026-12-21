# ADR-001: Host firewall enforcement for Docker egress isolation

- Status: Accepted design decision
- Date: 2026-12-21
- Scope: Linux Docker hosts running the DLI egress-proxy and future browser-worker profile

## Context

DLI needs host-enforced controls around Docker bridge traffic. A browser worker must not have direct network egress; it may reach only the private egress-proxy listener. The proxy may reach only approved public HTTPS destinations. The policy must survive container/network recreation and must not modify Docker-owned firewall tables.

Docker Engine 29 documents its native nftables firewall backend as experimental. It also documents that its nftables backend has no DOCKER-USER chain, while the stable iptables backend provides DOCKER-USER as the supported user-policy insertion point.

## Decision

1. Keep Docker Engine's stable iptables firewall backend. Do not switch the daemon to Docker's native nftables backend for this milestone.
2. On Linux distributions where it is supported, prefer the iptables-nft / ip6tables-nft frontend. This uses the nftables kernel infrastructure while retaining Docker's stable iptables integration and DOCKER-USER policy hook.
3. Enforce DLI-specific routed traffic policy through a separately-owned, idempotent chain jumped from DOCKER-USER. Never edit Docker-managed chains.
4. Apply equivalent IPv4 and IPv6 policy. If IPv6 is not explicitly supported and tested for the deployment, disable IPv6 for the DLI Docker networks and prove there is no IPv6 route/bypass; do not merely omit IPv6 rules.
5. Treat bridge peer traffic separately. The deployment must verify bridge netfilter behavior and enforce same-bridge traffic using the appropriate bridge-family controls or a topology that removes unnecessary peer reachability. An inet/DOCKER-USER rule alone is not accepted as proof of same-bridge isolation.
6. Do not install or apply host rules until the target host's Docker version, firewall frontend, bridge interfaces, address plan, existing firewall manager and routing are discovered. Produce a reviewed deployment-specific policy and rollback plan.
7. Keep remote URL fetching disabled until the runtime acceptance tests pass.

## Required policy

- Worker -> proxy internal address: TCP/3128 only.
- Worker -> all other destinations/protocols: deny.
- Proxy -> public destination: TCP/443 only.
- Proxy -> loopback, private, shared, link-local, multicast, reserved, broadcast and cloud metadata destinations: deny at the host layer, in addition to application DNS/IP validation.
- Deny worker/proxy access to host management services and unrelated container networks.
- Permit established return traffic only where required.
- Deny UDP/QUIC and prevent IPv6 or alternate-interface bypass.
- No host-published proxy port.

## Why not Docker's native nftables backend now?

Docker's current documentation marks the native nftables backend experimental and describes version-sensitive integration details. The stable iptables backend offers the documented DOCKER-USER hook, which is a clearer integration point for this deployment. The iptables-nft frontend remains the preferred implementation where available; native Docker nftables can be reconsidered after it is no longer experimental and after a dedicated compatibility review.

## Consequences

- The firewall policy is Linux-host-specific; it is not portable to Docker Desktop's VM networking model or Windows firewall semantics.
- The project must inspect the host rather than guessing the firewall backend.
- Both IPv4 and IPv6, bridge-layer forwarding, Docker restarts and unrelated host workloads require acceptance tests.
- This ADR records an architecture decision only. No host firewall has been installed or verified.