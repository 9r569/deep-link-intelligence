# DLI Phase 3 — Controlled Network and Browser Inspection

## Scope delivered in code

Phase 3 adds an authenticated isolated browser worker and routes active inspection through it. The public API no longer opens submitted destination URLs itself. It can call the worker only when all three settings are present: `DLI_LIVE_SCANNING_ENABLED=true`, a valid `DLI_SCAN_WORKER_URL`, and a `DLI_SCAN_WORKER_TOKEN` of at least 32 characters.

The worker is designed to run only on the Docker `worker_internal` network, which is marked `internal: true`. It has no public port and no second network attachment. The only service with public egress is the egress proxy. The API and worker communicate on a separate internal control network.

## Inspection policy

- HTTPS only; standard TCP/443 only. Plain HTTP is blocked.
- Every browser request, redirect and subresource is checked before it is allowed.
- Redirect chains are capped at five. HTTPS-to-HTTP downgrade redirects are blocked.
- Only GET and HEAD are allowed. Form submission and other state-changing methods are blocked.
- WebSockets, downloads, service workers, images, media and fonts are blocked.
- Browser TLS verification remains enabled. Invalid, expired or hostname-mismatched certificates fail navigation; the worker never ignores certificate errors.
- Chromium uses the proxy's literal private IP and a host-resolver rule that prevents it from resolving destination hostnames locally. DNS resolution and connection-time IP pinning happen inside the egress proxy for each CONNECT request.
- The proxy rejects the entire DNS answer set if any A/AAAA result is non-public, and connects to a literal validated address. Each redirect/subresource host creates a new CONNECT and is revalidated.
- One scan is allowed at a time per worker process. Each scan receives a new browser context; the context and browser are closed after inspection.
- The worker returns metadata and indicators only. It does not return page HTML, text content, form values, cookies, tokens, or screenshots. The worker captures the API Bearer token in its server closure and removes it from the process environment before Chromium is launched; the Chromium child receives a minimal sanitized environment.

## Browser evidence

The worker returns:
- HTTP response status and content type;
- final hostname and redirect count;
- TLS validation state;
- page title;
- counts of password fields, forms, external form actions, external links, iframes and scripts;
- a transient urgency-language indicator based on visible page text.

These are evidence indicators, not a malware verdict or a proof that a page is safe. Password-field detection does not read field values. Forms are never submitted and the worker does not log in.

## Local compose topology

`compose.egress.yml` now defines:
- `egress-proxy`: the only container attached to the public-egress network;
- `browser-worker`: attached to the internal worker network and internal control network only;
- `api`: attached to the internal control network and a separate API egress network for database/platform dependencies.

The worker cannot directly reach the internet through its Docker network. The API calls the worker on the control network; the API does not open submitted destinations. The control network is a separate trust boundary and must have host firewall rules that allow API-to-worker TCP/8080 but deny new worker-initiated connections to the API. Docker bridge membership alone does not provide directional peer isolation.

The browser worker image is pinned to the Playwright 1.55.0 image and installs the same Playwright package version. The container runs as the image's unprivileged `pwuser`, has a read-only root filesystem, no-new-privileges, dropped Linux capabilities, bounded CPU/memory/PIDs and a bounded temporary filesystem. Chromium's internal sandbox is required by default (`DLI_CHROMIUM_SANDBOX=true`). The GitHub-hosted Docker runner does not support Chromium user-namespace sandboxing under this restricted profile, so CI smoke-tests the image with `DLI_CHROMIUM_SANDBOX=false`; this is explicitly reported as `DISABLED_CONTAINER_ONLY`. Do not use that fallback in production unless a separate, reviewed isolation boundary such as gVisor/Kata or a verified host-supported Chromium sandbox is in place.

## Local deployment procedure

1. Run host discovery and the prerequisite audit on the actual Linux Docker host. Review route, subnet, VPN/VPC and firewall ownership. Do not assume the example subnets are available.
2. Create a private `.env` file with a fresh random worker token of at least 48 characters, e.g. generate it locally with `openssl rand -hex 32`. Never commit or share this token.
3. Validate Compose configuration locally. Remember that `docker compose config` expands environment variables and can print secrets; do not paste its output publicly.
4. Build and start the stack only on a dedicated test host after the host-specific firewall policy and rollback plan have been reviewed.
5. Verify worker health, proxy health, API health and authenticated scan behavior.
6. Run negative network tests from inside the worker: direct IPv4/IPv6, DNS, UDP, QUIC, private IPs, loopback, link-local, metadata addresses and arbitrary TCP ports must all fail. Only the proxy's private TCP/3128 endpoint should be reachable.
7. Verify the proxy cannot connect to private, special-use, loopback, link-local or metadata addresses, even when the application receives a crafted CONNECT authority.
8. Verify API-to-worker requests succeed, worker-to-API initiated connections fail, and worker-to-proxy CONNECT succeeds.
9. Repeat tests after container restart, network recreation and Docker daemon restart.

The CI tests cover policy decisions, worker authentication, request validation, concurrency rejection and API-to-worker forwarding with a local mock worker. CI builds the browser image and launches Chromium only in the explicitly labelled container-only fallback mode; it does not prove Chromium's internal sandbox on the production host, navigate arbitrary public destinations, prove the production host firewall, or prove the host's routing/IPv6 configuration.

## Production gate — not yet satisfied

The code and Compose topology are implemented, but no worker has been deployed and no production host firewall has been installed or verified. The existing Render API remains in static-only mode because Render's current service deployment does not include this isolated Docker network stack.

Do not set the Render API's live-scanning toggle or worker environment variables until the complete worker/proxy/API stack is deployed on a host where the network and firewall acceptance suite has passed. A successful TypeScript build or CI run is not proof of runtime network isolation.

Outstanding host-dependent acceptance:
- real host subnet and route overlap review;
- actual Docker bridge and firewall backend discovery;
- directional API-to-worker control-plane policy;
- worker direct-egress denial for IPv4, IPv6, DNS, UDP and QUIC;
- proxy egress restrictions for all private/special-use and metadata ranges;
- persistence and no-regression checks after Docker restart/network recreation;
- real browser smoke test through the proxy, including redirect and TLS failure cases.

Until those gates pass, the public API must continue to report `STATIC_ONLY` / `NOT_CONFIGURED`.
