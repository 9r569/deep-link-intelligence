# DLI Cloudflare Inspector (free-tier prototype)

This Worker is a separately deployable outbound HTTP inspection component. It is not yet connected to the public Render API and must not be advertised as the production DLI scan engine until the integration and security tests are complete.

## Free plan constraints

Cloudflare Workers Free currently documents 100,000 requests/day, 10 ms CPU time per request, 128 MB memory, and 50 subrequests per invocation. Network wait time does not count toward CPU time. These limits make this suitable for bounded HTTP metadata checks, not full browser automation or CPU-heavy analysis.

## Deploy

1. Create a Cloudflare account and open Workers & Pages.
2. From this directory, install Wrangler in a local development environment if it is not already available.
3. Run `npx wrangler login`.
4. Set the secret: `npx wrangler secret put DLI_WORKER_TOKEN`.
5. Deploy: `npx wrangler deploy`.
6. Test only the public `/health` route first.

Do not place the worker token in source control, frontend JavaScript, URLs, or logs. Render must later store the same token as a secret environment variable.

## Endpoint

`POST /v1/inspect`

Headers:
- `Authorization: Bearer <DLI_WORKER_TOKEN>`
- `Content-Type: application/json`

Body:
`{"url":"https://example.com"}`

The worker:
- accepts only HTTP/HTTPS and standard ports;
- rejects URL credentials, IP-literal destinations and local hostnames;
- uses manual redirects and revalidates every redirect target;
- limits redirects to five, network time to eight seconds and response inspection to 64 KiB;
- sends no cookies, authorization credentials or user-provided headers;
- does not execute JavaScript, render pages, submit forms or download files;
- relies on Cloudflare's deployed global fetch edge protections to block private, loopback, link-local, reserved and internal Cloudflare IP destinations.

## Important limitations

- DNS answers are not exposed or independently reported by this runtime; `dns` is explicitly `NOT_DIRECTLY_MEASURED`.
- HTTPS request success confirms that an HTTPS connection was established, but certificate issuer, chain, SAN, expiry and cipher details are not exposed.
- This is HTTP inspection, not a browser sandbox, malware detonation engine, reputation service or phishing verdict.
- Cloudflare edge IP protections are an additional platform boundary, not a substitute for validating every redirect. Keep redirects manual.
- A response can ignore the Range header; the worker cancels reading after 64 KiB.
- A remote GET can have side effects on the destination. DLI must clearly disclose that it performs a bounded unauthenticated GET request.
- Do not connect this endpoint to the public API until API-side authentication, quotas, request signing/rotation, abuse controls, timeout handling and end-to-end SSRF acceptance tests are complete.

## Local checks

The repository root test suite does not yet include a Cloudflare deployment test. Before enabling production integration, add worker unit tests for auth, malformed input, redirect-to-private targets, redirect loops/limits, oversized responses, timeout, HTTP errors and Cloudflare edge-blocked destinations. A deployed staging test is mandatory because local mocks cannot prove Cloudflare's network enforcement.
