# Worker network isolation deployment profile

## Status

Phase 3 now adds an authenticated Playwright browser-worker implementation and
a Compose topology for API, worker and egress proxy. The worker is not yet
deployed or verified on a production Linux host. No host firewall rules have
been installed. Remote fetching must remain disabled until the host-dependent
acceptance gates at the end of this document pass.

## Network topology

```text
Public API
    |
    | worker_control (internal; API -> worker TCP/8080 only by host policy)
    v
Isolated browser worker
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
- The browser worker attaches only to `worker_internal` and the separate internal `worker_control` network. It has no public-egress network attachment.
- The API attaches to `worker_control` and its own `api_egress` network.
- The proxy attaches to both `worker_internal` and `proxy_egress`.
- Host firewall policy must allow API -> worker TCP/8080 and deny new worker -> API connections on the control network.
- The proxy port is exposed only inside Compose; there is no host `ports:`
  publication.
- The proxy uses explicit static IPv4 addresses. Defaults are:
  - Worker network: `172.30.240.0/28`
  - Proxy address on worker network: `172.30.240.2`
  - Proxy egress network: `172.30.241.0/28`
  - Proxy address on egress network: `172.30.241.2`
- These are example defaults, **not universally safe allocations**. Before
  deployment, check the host routes, VPN routes, LAN, cloud VPC and all existing
  Docker networks for overlap. Override them through the corresponding
  `DLI_WORKER_SUBNET`, `DLI_PROXY_INTERNAL_IP`,
  `DLI_PROXY_EGRESS_SUBNET` and `DLI_PROXY_EGRESS_IP` variables if needed.
  Keep each static address inside its subnet and outside Docker's gateway
  address; validate the resolved Compose configuration before startup.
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

## Proxy resource budgets

The proxy enforces process-wide limits (not per-user or per-scan quotas):

- Maximum 64 concurrent CONNECT requests by default.
- Maximum 20 MiB transferred per individual tunnel by default.
- Maximum 64 MiB of cumulative bytes across currently active tunnels by default.
  The aggregate counter is released when either side of a tunnel closes.
- DNS, connect and idle timeouts remain bounded.

Compose can override the connection and byte budgets with
`DLI_PROXY_MAX_CONCURRENT_CONNECTS`, `DLI_PROXY_MAX_TUNNEL_BYTES` and
`DLI_PROXY_MAX_ACTIVE_TUNNEL_BYTES`. Values are validated by the proxy
process; invalid values prevent startup.

These aggregate limits are process-wide backpressure, **not per-job accounting**.
A future worker must have a dedicated proxy identity/listener or an authenticated
job-scoped control channel before per-worker quotas can be enforced. Do not
trust an arbitrary client-supplied header as a worker identity.

## Mandatory worker rules

When the browser worker is added:

1. Attach it only to a dedicated, per-scan internal bridge; never attach it to `proxy_egress`. Do not place unrelated workers or jobs on the same bridge. A shared bridge permits peer discovery/reachability unless an independently verified bridge-layer policy prevents it.
2. Give each job a private proxy endpoint/address on that job's bridge. Do not use an unauthenticated shared proxy endpoint as a substitute for job identity.
3. Configure the browser proxy to the job's private proxy endpoint. Prefer a pinned internal IP over Docker DNS so the worker does not need external DNS resolution.
4. Set browser and process-level proxy variables consistently, but do not rely
   on environment variables as the security boundary.
5. Block all direct worker egress with Docker network isolation and host firewall
   policy. Test direct IPv4, IPv6, DNS, UDP, TCP, QUIC/UDP 443 and alternate
   interface routes from inside the worker.
6. Do not publish the proxy port to the host or public interfaces.
7. Ensure there is no second network attachment, host networking, privileged
   mode, host route, mounted socket, or fallback proxy configuration.
8. Test redirects, subresources, WebSockets and service-worker requests; every
   external connection must pass through the same policy or be blocked.

## Selected host firewall integration

The project has recorded ADR-001 at `docs/adr/ADR-001-host-firewall-engine.md`.

- Keep Docker Engine's stable `iptables` firewall backend for this milestone.
- Prefer `iptables-nft` and `ip6tables-nft` where the host distribution supports them. This retains Docker's documented `DOCKER-USER` integration while using the nftables kernel framework.
- Put DLI-owned routed-traffic policy in a separate, idempotently managed chain reached from `DOCKER-USER`. Never modify Docker-owned chains or tables.
- Do not enable Docker Engine's native nftables backend for this milestone: current Docker documentation marks it experimental.
- This does not make `DOCKER-USER` sufficient for same-bridge peer isolation. Verify bridge netfilter behavior and enforce bridge-layer policy or revise topology to remove unnecessary peer reachability.
- Apply equivalent IPv4/IPv6 controls. If IPv6 is not deliberately supported and tested, disable it for these DLI networks and verify there is no IPv6 path.
- Do not install rules until host discovery, a deployment-specific ruleset, a rollback plan and isolated-host tests are complete.

## Read-only host discovery

Before generating or applying any host firewall policy, run the diagnostic script
from the repository root on the actual Linux Docker host:

```sh
bash deploy/firewall/inspect-host.sh
```

The script reports Docker version/backend hints, iptables and nftables frontend
versions, Docker networks, bridge interfaces, routes, bridge-netfilter sysctls
and firewall-manager state. It is read-only: it does not install packages,
change sysctls, modify firewall rules, restart Docker or start containers.

Review the output for internal addresses, interface names, VPN routes and
infrastructure details before sharing it. The output is required to produce a
host-specific ruleset and rollback plan; do not guess these values.

Run the separate prerequisite audit on that same Linux Docker host:

```sh
bash deploy/firewall/audit-host-prerequisites.sh
```

The audit is read-only and exits non-zero when mandatory platform, Docker,
firewall-hook or command prerequisites are missing. Warnings require manual
review, especially IPv6 and bridge-netfilter behavior. A passing result is
**not** proof that DLI firewall policy is installed or effective; it is only a
pre-deployment readiness signal. Never treat CI syntax validation as a
substitute for running this audit and the host-level acceptance suite.

## Host firewall gate — still required

Do not apply a generic firewall script to a production host. The exact policy
must be generated and reviewed for the actual host after collecting:

- Docker firewall backend and version (iptables-nft, iptables-legacy, or native
  nftables integration);
- actual Docker bridge interface names and network IDs;
- resolved IPv4 and IPv6 network configuration;
- host routes, VPN routes, cloud/VPC routes and existing firewall ownership;
- whether bridge netfilter is enabled and how Docker's isolation chains are
  managed.

The enforcement design must be default-deny for forwarding and must:

- permit worker subnet -> proxy internal address TCP/3128 only;
- deny worker subnet -> every other destination and protocol;
- permit proxy egress only to public TCP/443 destinations;
- deny proxy egress to loopback, RFC1918, carrier-grade NAT, link-local,
  IPv6 unique-local, IPv6 link-local, multicast, reserved, broadcast and cloud
  metadata destinations;
- deny proxy access to host management ports and other container networks;
- prevent IPv6, UDP/QUIC and alternate-interface bypass;
- preserve established return traffic without allowing new unsolicited flows;
- remain effective after Docker restarts and network recreation.

**Important bridge-layer consideration:** traffic between peers on the same
Linux bridge may not traverse the IPv4/IPv6 inet forward hook in the way routed
traffic does. A final policy must account for bridge-family forwarding and
Docker's inter-container communication controls, not just add inet forward
rules. It must also avoid conflicting with Docker-managed chains. This is why
host discovery and isolated-host acceptance testing are mandatory.

## Automated internal-network smoke test

CI runs `deploy/network-tests/worker-internal-smoke.sh` after building the proxy
image. It creates two temporary Docker bridges marked `internal: true`, each with its
own proxy, then attaches a worker-like test container to one bridge. It verifies
the worker can reach its own proxy but cannot reach the other job's proxy. It
also checks direct TCP access to public IPv4/IPv6, external DNS,
cloud metadata and private IPv4 targets. It also disables the worker's resolver
and tests that hostname resolution and direct UDP DNS/UDP 443 receive no reply. The script removes its temporary container and network on exit.

This is a useful regression test for the Docker internal-network property. It
does **not** prove host firewall rules, DNS-query leakage prevention, UDP/QUIC
blocking, bridge-peer isolation, metadata filtering from the proxy's egress
network, or behavior after a real host's Docker daemon restart. Those remain
separate host-level acceptance tests.

## Acceptance tests still outstanding

- Validate Compose interpolation, IPAM subnets and static addresses.
- Start the stack on an isolated test host and record actual bridge interfaces.
- Prove a container attached only to `worker_internal` cannot reach public IPv4,
  public IPv6, DNS resolvers, private networks, metadata endpoints or arbitrary
  TCP/UDP ports directly.
- Prove the worker can reach the job's proxy listener and only that listener.
- Prove separate jobs receive separate internal bridges and cannot connect to each other's proxy endpoints.
- Prove worker DNS is disabled and all hostname resolution occurs in the proxy's validated resolver.
- Prove the proxy cannot reach private, link-local, loopback or metadata targets,
  even if application-level checks are bypassed.
- Prove there is no published proxy port and no direct-egress fallback.
- Repeat tests after container restart, network recreation and Docker daemon
  restart.
- Verify that the policy does not disrupt unrelated host or Docker workloads.

Until those tests pass, this is a **deployment topology prototype**, not a
verified network isolation control. Do not enable remote fetching or create the
browser worker yet.


## Disposable Linux host bridge-firewall acceptance

GitHub Actions now runs a separate job in
`.github/workflows/host-firewall-acceptance.yml` on an ephemeral Ubuntu
Docker host. It builds the proxy image, creates a temporary bridge and three
containers (assigned proxy, worker, and an unrelated peer), then installs a
short-lived nftables **bridge-family** forwarding rule in a uniquely named
DLI-owned test table. The test proves:

- the worker can connect to its assigned proxy listener;
- the worker cannot connect to an unrelated container on the same bridge;
- the test bridge has IPv6 disabled;
- the temporary containers, Docker network and nftables table are removed
  after the test.

The script `deploy/network-tests/host-bridge-firewall-acceptance.sh` refuses
to run unless `DLI_ALLOW_HOST_FIREWALL_TEST=1` is explicitly set. It changes
only a uniquely named nftables table and temporary Docker resources on the
host where it runs. The workflow uses a disposable GitHub-hosted runner, not
the user's Windows computer or a production server.

This closes the automated same-bridge peer-isolation acceptance gap for the
tested Linux runner/kernel combination. It does **not** install a production
firewall policy, prove persistence across a Docker daemon restart, validate
all distributions or cloud network paths, or prove proxy egress filtering
against every special-use destination. The production host must still run
`inspect-host.sh` and `audit-host-prerequisites.sh`, then pass a deployment-
specific acceptance run before remote fetching is enabled.

### Remaining host-dependent production gates

- Run host discovery and prerequisite audit on the actual deployment host.
- Review real Docker bridge names, route tables, VPN/VPC ranges, firewall
  ownership and IPv6 configuration.
- Generate and review a host-specific default-deny policy and rollback plan.
- Verify the policy after Docker daemon restart and network recreation.
- Verify proxy egress restrictions for public TCP/443, DNS to an explicitly
  approved resolver, private/special-use ranges, metadata addresses, and
  alternate routes from the actual proxy network.
- Verify no disruption to unrelated workloads and management access.


## One-command host report collection

To collect both read-only reports into a single private local file on the
actual Linux Docker host, run from the repository root:

```sh
bash deploy/firewall/collect-host-report.sh
```

Optionally choose an output path:

```sh
bash deploy/firewall/collect-host-report.sh "$HOME/dli-host-report.txt"
```

The collector invokes `inspect-host.sh` and `audit-host-prerequisites.sh`,
records their exit codes, refuses to overwrite an existing report, and creates
the file with owner-only permissions (mode 600). It does not alter firewall,
Docker, sysctl, route, package, or service configuration.

Before sharing the report, review and redact internal IP ranges, hostnames,
interface names, VPN/VPC routes, Docker network IDs and any other
infrastructure-sensitive details. Never include credentials, tokens, or keys.

The collected report is the required input for preparing a deployment-specific
firewall ruleset and rollback plan. Until that report is reviewed, no
production firewall rules should be generated with assumed interface names,
subnets, routes, or firewall-manager ownership.


## Phase 3 browser worker controls

The implementation is in `backend/src/security/browser-inspection.ts` and
`backend/src/browser-worker-server.ts`. It uses Playwright 1.55.0 and runs a
single scan at a time, creating a new context per scan. It blocks HTTP,
HTTPS-to-HTTP redirects, non-GET/HEAD methods, WebSockets, downloads, service
workers, images, media and fonts. TLS certificate verification is enabled.
Chromium is configured to use the egress proxy's literal private IP and to
return `NOTFOUND` for all other local hostname resolutions, so destination DNS
is handled by the proxy rather than the browser worker.

The worker endpoint requires a constant-time compared Bearer token of at least
32 characters. The token must be generated privately and supplied through the
local Compose `.env`; never commit it. The API forwards scan requests to the
worker only when the live-scan toggle, worker URL and sufficiently long token
are all configured. The API itself no longer invokes a direct destination
network scanner.

The Compose topology now includes an internal control network separate from
the worker/proxy network. This does not by itself create directional isolation:
the host firewall must allow API-initiated TCP/8080 to the worker and deny new
worker-initiated connections to the API. The browser worker must never be
attached to `api_egress` or `proxy_egress`.

See `docs/phase-3-network-inspection.md` for policy details and the remaining
host-dependent deployment gate. CI policy and API integration tests do not
substitute for live Chromium, proxy and host-firewall acceptance testing.


### Chromium sandbox mode

The Compose default is `DLI_CHROMIUM_SANDBOX=true`. The worker fails the browser launch if the host cannot support Chromium's internal sandbox; it does not silently downgrade. The GitHub-hosted CI runner currently cannot satisfy Chromium's user-namespace sandbox under the restricted container profile, so the CI smoke test explicitly sets `DLI_CHROMIUM_SANDBOX=false` and verifies only the container-only fallback. The result reports `browserSandbox: DISABLED_CONTAINER_ONLY` and adds a limitation. Do not set the variable to false in production without a separately reviewed stronger isolation runtime (for example, gVisor/Kata) and an explicit security acceptance decision.

The worker also captures the shared API token in the server closure and removes it from `process.env` before starting the listener. Chromium is launched with a minimal environment that excludes the worker token.
