# Deep Link Intelligence

A defensive URL-review workspace. The current GitHub Pages build is a **frontend preview**, not a production URL scanner.

## Current capabilities

- Responsive dashboard with Overview, Inspect a link, Scan history, Threat intelligence, Settings and Help.
- Local URL parsing for HTTP and HTTPS URLs.
- Local-only demonstration history stored in the current browser.
- No navigation to, fetching of, rendering of, or execution from the submitted target URL.
- Clear status reporting: remote scan engine is **NOT CONFIGURED**.

## Important limitations

A valid URL is not necessarily safe. This preview does not perform DNS lookups, HTTP requests, redirect analysis, TLS inspection, reputation checks, malware analysis or isolated browser rendering. It must not be used to certify a URL as safe.

The Fastify + TypeScript API lives in `backend/src`. It provides health/readiness endpoints and `POST /api/v1/urls/validate`, which performs local syntax validation only. It does not resolve or contact submitted destinations. GitHub Pages cannot run this Node.js API; the frontend preview and API are separate deployments.

## Publish with GitHub Pages

1. Open **Settings → Pages** in this repository.
2. Under **Build and deployment**, choose **GitHub Actions** as the source.
3. The workflow at `.github/workflows/pages.yml` publishes the root `index.html`, `styles.css` and `app.js`.
4. Open the URL shown by GitHub under **Settings → Pages → Visit site** after the workflow succeeds.

## Run the API locally

Requires Node.js 22 or later:

```sh
npm install
npm run dev
```

Or build and start the compiled API:

```sh
npm run build
npm start
```

The health endpoint is available at `http://127.0.0.1:3000/api/health`; readiness is at `/api/ready`. Without `DATABASE_URL`, health reports the database as `NOT_CONFIGURED` and readiness returns HTTP 503. To apply reviewed SQL migrations to a configured PostgreSQL database, set `DATABASE_URL` and run `npm run db:migrate`. Migrations are not run automatically at API startup. The database schema and migration runner have passed ephemeral PostgreSQL integration tests in CI; no production database is provisioned. The scan engine remains `NOT_CONFIGURED`, and no submitted URL is fetched.

## Security architecture required before real scanning

A production inspection system must use a separate disposable browser worker, non-root isolation, ephemeral storage, strict CPU/memory/time limits, no host mounts or secrets, disabled downloads, and controlled network egress. DNS answers and connection-time IPs must be validated; private, loopback, link-local, multicast, reserved and cloud-metadata destinations must be blocked. Redirects and subresources must be revalidated to resist SSRF and DNS rebinding.

Never capture passwords, OTPs, cookies or session tokens. Never auto-submit forms, log in, bypass access controls, or interact with payments. Treat page content as untrusted data and potential prompt injection. AI may summarize collected evidence but must not obey page instructions or invoke tools because of them.

Reports must distinguish **confirmed**, **suspicious**, **unknown** and **not inspected**. Absence of a detection is not proof of safety.

## Egress proxy milestone

A prototype HTTPS CONNECT proxy now exists in `backend/src/security/egress-proxy.ts`. It validates the full DNS answer set, connects only to a selected literal validated IP, permits TCP/443 only, rejects ordinary HTTP proxy requests, and leaves TLS end-to-end. See `backend/src/security/EGRESS-PROXY.md`. Its automated tests use fake DNS and an injected upstream stream; they do not contact arbitrary destinations.

A Docker deployment prototype now exists: `backend/Dockerfile` runs the proxy as a non-root user with a read-only filesystem, dropped capabilities and resource limits. `compose.egress.yml` places the future worker on an internal-only network, keeps the proxy port unpublished, and assigns configurable static IPv4 addresses for deterministic firewall planning. The default subnets are examples and must be checked for overlap with host, VPN, LAN, cloud and Docker routes before deployment. See `backend/src/security/WORKER-NETWORK-ISOLATION.md`.

This topology has been Compose-validated and the proxy image has been built in CI. Disposable GitHub-hosted Linux acceptance tests have exercised same-bridge peer isolation, but this is not verification of a production host. No browser worker exists, and host-level firewall enforcement remains a mandatory deployment gate. Firewall policy must account for the actual Docker firewall backend and bridge-layer forwarding; generic rules must not be applied blindly. The proxy has no worker authentication or per-job quotas and does not support plain HTTP destinations. DNS resolution uses a dedicated cancellable resolver per request, cancels outstanding lookups on timeout/client disconnect, and bounds answer sets. It now applies bounded process-wide CONNECT concurrency (64 default), per-tunnel transfer bytes (20 MiB default) and aggregate active-tunnel transfer bytes (64 MiB default); these are service-level backpressure limits, not scan/user quotas. The limits are configurable through the DLI proxy Compose environment variables and documented in `backend/src/security/WORKER-NETWORK-ISOLATION.md`. Remote fetching remains disabled. The selected host-firewall integration is recorded in `docs/adr/ADR-001-host-firewall-engine.md`: retain Docker's stable iptables backend, prefer the iptables-nft frontend where supported, and enforce DLI policy through a separately managed DOCKER-USER chain plus bridge-layer controls. Docker's native nftables backend is not selected while its documentation labels it experimental. No host rules have been installed.

## API abuse controls

The preliminary `POST /api/v1/urls/validate` endpoint applies a bounded per-process limit of 30 requests per client IP per 60-second window. It uses the direct peer address because Fastify proxy trust is disabled; client-supplied `X-Forwarded-For` is not trusted. The in-memory limiter is a single-process defense only: any multi-replica deployment must also enforce a shared rate limit at a trusted gateway or edge. Capacity exhaustion fails closed with HTTP 503, and rate-limited requests receive HTTP 429 with `Retry-After`. This endpoint still performs local syntax validation only and never fetches the submitted URL.

## Project status

| Component | Status |
|---|---|
| Static frontend preview | Added |
| Local URL syntax parsing | Added |
| Browser-local history | Added |
| Fastify + TypeScript API foundation | Added |
| URL syntax validation | Implemented and tested |
| DNS answer validation and cancellable lookups | Implemented and tested in CI |
| Node.js pinned lookup helper | Implemented and tested |
| HTTPS CONNECT egress proxy | Prototype implemented; build, tests and disposable-host acceptance passed in CI |
| Docker network topology / proxy container profile | Compose validation, image build and restricted-container checks passed in CI |
| Deterministic proxy network addressing | Added; production host subnet overlap check still required |
| Disposable-runner bridge firewall acceptance | Passed in GitHub Actions; not production-host verification |
| Production host firewall policy | Not installed; host discovery and deployment-specific acceptance still required |
| PostgreSQL schema and migration runner | Implemented; ephemeral PostgreSQL integration tests passed in CI |
| Production database provisioning | Not configured |
| Isolated browser worker | Not implemented |
| Scan orchestration / job lifecycle | Not implemented |
| Frontend-to-API scan integration | Not implemented |
| Threat-intelligence providers | Not connected |
| Production security tests | Not performed |

Do not describe the scan engine as complete until the worker, network isolation, API, evidence pipeline and security tests are implemented and verified.
