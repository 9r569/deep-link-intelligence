# Worker network isolation deployment profile

## Status

This milestone adds a Docker network topology and a hardened container image for
the egress proxy. It does **not** yet deploy a browser worker or establish a
production host-firewall policy. Remote fetching must remain disabled.

## Network topology

```text
Future disposable browser worker
    |
    | only attached to worker_internal (internal: true)
    v
DLI egress proxy :3128
    |
    | proxy is the only service attached to proxy_egress
    v
Public network (proxy application permits CONNECT TCP/443 only)
```

Compose file: `compose.egress.yml`.

- `worker_internal` is a Docker bridge network marked `internal: true`.
- A future worker must attach only to `worker_internal`.
- The proxy attaches to both `worker_internal` and `proxy_egress`.
- The proxy port is exposed only inside Compose; there is no host `ports:`
  publication.
- The proxy image runs as the unprivileged `node` user, read-only root
  filesystem, a small no-exec temporary filesystem, dropped Linux capabilities,
  no-new-privileges, and bounded CPU, memory and PID settings.
- No browser, host mount, Docker socket, credentials or cloud identity is
  included in the proxy image.

## Build and inspect locally

From the repository root:

```sh
docker compose -f compose.egress.yml config
docker compose -f compose.egress.yml build egress-proxy
docker compose -f compose.egress.yml up -d egress-proxy
docker compose -f compose.egress.yml ps
docker compose -f compose.egress.yml logs egress-proxy
docker compose -f compose.egress.yml down
```

The health check verifies that the local proxy listener accepts TCP connections.
It does not verify external reachability, firewall policy, or URL inspection.

## Mandatory worker rules

When the browser worker is added:

1. Attach it only to `worker_internal`; never attach it to `proxy_egress`.
2. Configure its browser proxy explicitly to the service DNS name and port
   `egress-proxy:3128`.
3. Set browser and process-level proxy variables consistently, but do not rely
   on environment variables as the security boundary.
4. Block all direct worker egress with Docker network isolation and host firewall
   policy. Test direct IPv4, IPv6, DNS, UDP, TCP, QUIC/UDP 443 and alternate
   interface routes from inside the worker.
5. Do not publish the proxy port to the host or public interfaces.
6. Ensure there is no second network attachment, host networking, privileged
   mode, host route, mounted socket, or fallback proxy configuration.
7. Test redirects, subresources, WebSockets and service-worker requests; every
   external connection must pass through the same policy or be blocked.

## Host firewall gate — still required

Docker Compose network membership alone is not a complete host firewall.
Before any real URL fetching is enabled, deployment must apply and test a
host-level default-deny forwarding policy that:

- permits worker subnet -> proxy private listener only;
- denies worker subnet -> every other destination and protocol;
- permits proxy egress only to approved public TCP/443 destinations;
- denies proxy egress to loopback, RFC1918, carrier-grade NAT, link-local,
  IPv6 unique-local, IPv6 link-local, multicast, reserved, broadcast and cloud
  metadata destinations;
- denies proxy access to host management ports and other container networks;
- prevents IPv6 or UDP/QUIC bypass;
- survives Docker restarts and rule reconciliation without opening a gap.

The exact rules depend on the deployment host, Docker firewall backend, IPv4/IPv6
configuration and network CIDRs. Do not apply generic firewall commands blindly
to a production host. The rules must be reviewed against that host and verified
with an infrastructure test suite.

## Acceptance tests still outstanding

- Build the proxy image and validate Compose configuration in CI.
- Start the stack on an isolated test host.
- Prove a container attached only to `worker_internal` cannot reach public IPv4,
  public IPv6, DNS resolvers, private networks, metadata endpoints or arbitrary
  TCP/UDP ports directly.
- Prove the worker can reach the proxy listener and only the proxy listener.
- Prove the proxy cannot reach private, link-local, loopback or metadata targets,
  even if application-level checks are bypassed.
- Prove there is no published proxy port and no direct-egress fallback.
- Repeat tests after container restart and Docker daemon restart.

Until those tests pass, this is a **deployment topology prototype**, not a
verified network isolation control.
