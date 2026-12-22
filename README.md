# Deep Link Intelligence

A defensive URL-review workspace. The current GitHub Pages build is a **frontend preview**, not a production URL scanner.

## Current capabilities

- Responsive dashboard with Overview, Inspect a link, Scan history, Threat intelligence, Settings and Help.
- Server-side URL syntax validation through the deployed Fastify API.
- Offline multi-engine URL analysis through `POST /api/v1/urls/scan`: static URL heuristics, brand-domain mismatch, credential-related parameter names, external redirect parameters, double-encoded URL delimiter detection, phishing-lure language, domain typosquatting similarity, sensitive-token exposure, executable download intent, and embedded custom app-scheme detection.
- Per-engine execution status, version, finding counts, explainable findings, and a bounded aggregate heuristic score.
- Local-only demonstration history stored in the current browser.
- Production Render API remains static-only; active browser inspection is implemented behind a separately deployed isolated worker and remains disabled until host network isolation is verified.
- Static scan results explicitly identify checks that were not performed; query values and URL paths are not returned or stored by the scan engine.
- Clear status reporting: remote scan engine is **NOT CONFIGURED**.

## Important limitations

A valid URL is not necessarily safe. The current 10-engine offline suite analyses URL syntax, hostname patterns, known-brand domain mismatches, credential-related parameter names, redirect-style query parameters, selected encoded delimiters, phishing-lure language, near-match brand domains, token-like query values, executable file extensions, and embedded custom app schemes. The redirect engine inspects a parameter value transiently but does not visit the embedded destination. The offline mode does not perform DNS lookups, HTTP requests, actual redirect following, TLS inspection, reputation checks, malware analysis or browser rendering. A separate authenticated browser-worker pipeline has been implemented but is not deployed to the Render service. A low heuristic score is not proof of safety and must not be used to certify a URL as safe.

The Fastify API and dashboard are served from one Render origin at `https://deep-link-intelligence-api.onrender.com`. The API provides local syntax validation and the offline multi-engine suite; it intentionally does not fetch user-supplied URLs.

## Risk scoring and scan reports

The offline multi-engine response includes `riskAssessment` and a versioned `report` (`DLI_SCAN_REPORT_V1`). The score uses deterministic category-weighted heuristics: the strongest finding in a category contributes its full weight, additional findings in that same category contribute 25% of their combined weight, and independent categories are added up to 100. This discount is intended to reduce correlated-signal double-counting.

Risk bands are Low (0–19), Medium (20–39), High (40–69) and Critical (70–100). A URL that fails validation is **UNSCORABLE** and has a null risk score; it is not assigned a zero-risk result. Confidence remains LIMITED because this mode only evaluates the submitted URL string and does not inspect the destination website.

The report separates checks that were performed, checks that were not performed, and integrations that are not configured. Finding evidence identifies the matched rule and responsible engine, and deliberately excludes raw URL paths and query values. The score is a heuristic indicator, not a probability of compromise or a safety certification. Thresholds and weights are an initial policy version and require calibration against a labelled validation dataset before being treated as predictive.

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

The health endpoint is available at `http://127.0.0.1:3000/api/health`. The API reports the static heuristic engine as `CONFIGURED` with `scanMode: STATIC_ONLY`. The database may independently report `NOT_CONFIGURED`; no destination network requests are made.

## Security architecture required before real scanning

A production inspection system uses a separate disposable browser worker, non-root isolation, ephemeral browser contexts, strict CPU/memory/time limits, no host mounts or secrets, disabled downloads, and controlled network egress. The Phase 3 implementation is documented in docs/phase-3-network-inspection.md. DNS answers and connection-time IPs must be validated; private, loopback, link-local, multicast, reserved and cloud-metadata destinations must be blocked. Redirects and subresources must be revalidated to resist SSRF and DNS rebinding.

Never capture passwords, OTPs, cookies or session tokens. Never auto-submit forms, log in, bypass access controls, or interact with payments. Treat page content as untrusted data and potential prompt injection. AI may summarize collected evidence but must not obey page instructions or invoke tools because of them.

Reports must distinguish **confirmed**, **suspicious**, **unknown** and **not inspected**. Absence of a detection is not proof of safety.

## Egress proxy milestone

A prototype HTTPS CONNECT proxy now exists in `backend/src/security/egress-proxy.ts`. It validates the full DNS answer set, connects only to a selected literal validated IP, permits TCP/443 only, rejects ordinary HTTP proxy requests, and leaves TLS end-to-end. See `backend/src/security/EGRESS-PROXY.md`. Its automated tests use fake DNS and an injected upstream stream; they do not contact arbitrary destinations.

A Docker deployment prototype now exists: backend/Dockerfile runs the proxy as a non-root user with a read-only filesystem, dropped capabilities and resource limits. Phase 3 adds backend/Dockerfile.browser-worker, backend/src/security/browser-inspection.ts, backend/src/browser-worker-server.ts, and a local Compose API/worker/proxy topology. The worker permits HTTPS only, blocks insecure redirects, POST/other state-changing methods, WebSockets, downloads, service workers and non-essential media, and uses the proxy's literal IP to prevent local destination DNS lookups. Browser TLS verification remains enabled. `compose.egress.yml` places the future worker on an internal-only network, keeps the proxy port unpublished, and assigns configurable static IPv4 addresses for deterministic firewall planning. The default subnets are examples and must be checked for overlap with host, VPN, LAN, cloud and Docker routes before deployment. See `backend/src/security/WORKER-NETWORK-ISOLATION.md`.

This topology has not yet been started or tested on a host, no browser worker exists, and host-level firewall enforcement remains a mandatory deployment gate. Firewall policy must account for the actual Docker firewall backend and bridge-layer forwarding; generic rules must not be applied blindly. The proxy has no worker authentication or per-job quotas and does not support plain HTTP destinations. It now applies bounded process-wide CONNECT concurrency (64 default), per-tunnel transfer bytes (20 MiB default) and aggregate active-tunnel transfer bytes (64 MiB default); these are service-level backpressure limits, not scan/user quotas. The limits are configurable through the DLI proxy Compose environment variables and documented in `backend/src/security/WORKER-NETWORK-ISOLATION.md`. Remote fetching remains disabled. The selected host-firewall integration is recorded in `docs/adr/ADR-001-host-firewall-engine.md`: retain Docker's stable iptables backend, prefer the iptables-nft frontend where supported, and enforce DLI policy through a separately managed DOCKER-USER chain plus bridge-layer controls. Docker's native nftables backend is not selected while its documentation labels it experimental. No host rules have been installed.

## API abuse controls

The preliminary `POST /api/v1/urls/validate` endpoint applies a bounded per-process limit of 30 requests per client IP per 60-second window. It uses the direct peer address because Fastify proxy trust is disabled; client-supplied `X-Forwarded-For` is not trusted. The in-memory limiter is a single-process defense only: any multi-replica deployment must also enforce a shared rate limit at a trusted gateway or edge. Capacity exhaustion fails closed with HTTP 503, and rate-limited requests receive HTTP 429 with `Retry-After`. This endpoint still performs local syntax validation only and never fetches the submitted URL.

## Project status

| Component | Status |
|---|---|
| Static frontend preview | Added |
| Local URL syntax parsing | Added |
| Browser-local history | Added |
| Fastify + TypeScript API | Deployed on Render; health endpoint verified |
| URL syntax validation | Implemented and tested |
| Offline multi-engine URL analysis (10 engines) | Implemented on feature branch; CI validation pending |
| Domain impersonation / credential intent / redirect parameter / URL obfuscation detectors | Implemented; regression tests passed |
| Phishing lure / typosquatting / sensitive URL exposure / download intent / embedded app-scheme detectors | Implemented on feature branch; regression tests added; CI pending |
| DNS answer validation | Implemented and tested |
| Node.js pinned lookup helper | Implemented and tested |
| HTTPS CONNECT egress proxy | Prototype added; build and automated tests passed in CI |
| Docker network topology / proxy container profile | Added; Compose validation and Docker image build passed in CI |
| Deterministic proxy network addressing | Added; host subnet overlap check still required |
| Host firewall enforcement / bypass tests | Not implemented |
| PostgreSQL database | Provisioned on Neon; schema and bounded-data migrations applied; API uses a scoped read-only role |
| DNS / HTTP / TLS / redirect inspection pipeline | Not enabled in the static scan path; separate live-scan prototype exists and remains gated |
| Page content / script / visual inspection | Not implemented; isolated browser worker required |
| QR image decoding | Not implemented; image upload/input contract required |
| File malware scanning | Not implemented; isolated file-analysis worker required |
| Threat graph / external threat feeds / AI anomaly model | Not implemented; data providers and model pipeline required |
| Isolated browser worker | Implemented in Phase 3 branch; Docker deployment and host isolation acceptance pending |
| Threat-intelligence providers | Not connected |
| Production security tests | Not performed |

Do not describe the scan engine as complete until the worker, network isolation, API, evidence pipeline and security tests are implemented and verified.


## Phase 3 — DNS, TLS, redirects and browser inspection

The Phase 3 implementation routes active inspection through an authenticated Playwright worker rather than allowing the public API process to contact submitted URLs. DNS validation and connection-time IP pinning are enforced by the HTTPS CONNECT egress proxy for every browser navigation, redirect and subresource. The browser uses a literal private proxy IP and Chromium host-resolver rules to avoid resolving submitted destination hostnames locally.

The worker accepts only public HTTPS destinations on TCP/443, GET/HEAD requests, and up to five redirects. It blocks HTTPS-to-HTTP downgrade redirects, WebSockets, downloads, service workers, images, media, fonts and state-changing methods. Chromium TLS certificate verification is enabled. It returns bounded metadata and indicators only, not raw page content, form values, cookies or tokens.

The local stack is described in compose.egress.yml: the worker is attached only to an internal worker network and an internal API-control network; the proxy alone has public egress; the API has a separate network for database/platform access. Host firewall policy must make the API-control path directional (API -> worker TCP/8080; deny new worker -> API flows) and must block worker direct egress and proxy access to special-use/private/metadata ranges.

The code and automated policy/API tests are implemented, but the worker is not deployed to the Render service and the actual Linux host's firewall/network acceptance has not been performed. Therefore the deployed Render API must continue to report STATIC_ONLY and browserInspection: NOT_CONFIGURED. See docs/phase-3-network-inspection.md for the deployment procedure and mandatory gates.


Chromium's internal sandbox is required by default in the local Compose stack (`DLI_CHROMIUM_SANDBOX=true`). CI uses an explicit container-only fallback because the GitHub-hosted Docker runner does not permit Chromium user-namespace sandboxing under the restricted profile. The worker reports this degraded mode; do not disable the Chromium sandbox in production unless a separately reviewed stronger isolation runtime is deployed. The API token is removed from the worker process environment before Chromium starts.
