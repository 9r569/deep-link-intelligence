# DLI Cloudflare Inspector

This Worker is designed to serve the DLI frontend and API through one Cloudflare origin:

- Static frontend assets are bundled from `public/`.
- A strict same-origin API proxy forwards approved `/api/*` routes to the fixed Render API origin.
- `POST /v1/inspect` is a separate bounded HTTP inspection prototype and requires a Worker secret.

The API proxy does **not** enable online URL inspection by itself. The current Render endpoint `/api/v1/urls/scan` still performs static heuristic analysis only.

## Cloudflare Git deployment settings

Configure the Worker Git integration as follows:

- Repository: `9r569/deep-link-intelligence`
- Production branch: `feat/cloudflare-online-inspection` while this draft PR is under review
- Root directory: `workers/cloudflare-inspector`
- Build command: leave empty
- Deploy command: `npx wrangler deploy`

The Wrangler configuration serves only the files in `public/`; it does not expose the repository root or backend source. The `run_worker_first` rules send `/api/*`, `/health` and `/v1/inspect` through the Worker. Other requests are served as static assets.

The files in `public/` are a deployment copy of the repository-root `index.html`, `styles.css` and `app.js`. Keep these copies synchronized whenever the frontend changes.

For CLI deployment, run `npx wrangler login` and then `npx wrangler deploy` from this directory.

## Same-origin API proxy

The browser uses relative `/api/...` URLs. The Worker forwards only these paths to the fixed origin `https://deep-link-intelligence-api.onrender.com`:

- `GET /api/health`
- `GET /api/ready`
- `POST /api/v1/urls/scan`
- `POST /api/v1/urls/validate`

Only GET, POST and OPTIONS methods are accepted. Request bodies are capped at 64 KiB. The proxy uses a fixed upstream hostname and does not forward browser cookies, authorization headers, or arbitrary user-supplied headers. It returns `502 UPSTREAM_API_UNAVAILABLE` if Render cannot be reached.

A successful `GET /api/health` should currently report `scanMode: STATIC_ONLY`. That confirms the API proxy works, not that online inspection is integrated.

## Online inspection endpoint

`POST /v1/inspect`

Headers:

- `Authorization: Bearer <DLI_WORKER_TOKEN>`
- `Content-Type: application/json`

Body:

```json
{"url":"https://example.com"}
```

Set the credential with `npx wrangler secret put DLI_WORKER_TOKEN`. Never place it in source control, frontend JavaScript, URLs or logs. The Render API must later store the same value as a secret environment variable before it can authenticate to this endpoint.

The inspector:

- accepts HTTP/HTTPS and standard ports only;
- rejects URL credentials, IP-literal destinations and local hostnames;
- follows redirects manually and validates each destination;
- limits redirects to five, network time to eight seconds and response inspection to 64 KiB;
- sends no cookies, authorization credentials or user-provided headers;
- does not execute JavaScript, render pages, submit forms or download files;
- relies on Cloudflare's deployed global fetch protections for private, loopback, link-local, reserved and internal destinations.

## Security limitations and acceptance tests

- DNS answers are not directly exposed or independently reported by this runtime.
- HTTPS success does not expose certificate issuer, chain, SAN, expiry or cipher details.
- This is HTTP inspection, not a browser sandbox, malware detonation engine, reputation service or phishing verdict.
- A remote GET may have side effects on the destination; DLI must disclose that it performs a bounded unauthenticated GET.
- Do not connect `/v1/inspect` to the public scan API until API-side authentication, quotas, abuse controls, secret rotation and end-to-end SSRF acceptance tests are complete.
- Add and pass tests for authentication, malformed/oversized input, redirect-to-private targets, redirect limits, oversized responses, timeouts, upstream failures and Cloudflare edge-blocked destinations.
- A deployed staging test is mandatory because local mocks cannot prove Cloudflare's network enforcement.

## Verification checklist

After deployment, verify:

1. `GET /health` — Worker health.
2. `GET /api/health` — Render API reached through the proxy.
3. `GET /api/ready` — database readiness (may report not ready if DB is not configured).
4. Submit a URL in the DLI interface — this should produce the current static scan result.

Do not advertise an online scan verdict until the separate inspector integration and security acceptance tests have passed.
