# ADR-002: Multi-Engine URL Analysis

- **Status:** Accepted
- **Date:** 2026-12-22
- **Scope:** Offline URL analysis orchestration in the Fastify API

## Context

The initial DLI scanner used one deterministic URL heuristic function. That made it difficult to add independent detection capabilities, expose per-engine execution status, and test each analysis concern without changing the API response contract.

Remote inspection remains disabled until a separately isolated worker, enforced egress policy, and deployment-level security acceptance tests are available.

## Decision

Introduce \`scanUrlWithEngines()\` as the offline orchestration boundary. It composes the existing URL heuristic engine with independent deterministic detectors:

1. Static URL Heuristic Engine
2. Domain Impersonation Engine
3. Credential Intent Engine
4. Redirect Analysis Engine
5. URL Obfuscation Engine

Each engine reports a stable ID, display name, version, execution status, and finding count. Findings have stable codes, severity, explanatory detail, and bounded score contribution.

The API preserves the legacy \`engine: DLI_STATIC_HEURISTIC\` identifier for compatibility and adds \`engineSuite: DLI_MULTI_ENGINE_V1\` plus \`analysisEngines\`. The dashboard renders the per-engine results.

## Security and privacy constraints

- Offline engines never resolve DNS, open sockets, fetch a destination, follow redirects, or execute page content.
- Query parameter names and values are not persisted or returned. Values are inspected transiently only by the redirect detector when necessary.
- Submitted URL paths and query values remain redacted in the result.
- An invalid URL skips all detectors.
- Detector output is deduplicated by stable finding code before risk scoring.
- When the stronger brand-domain-boundary detector fires, the broader legacy brand-token finding is suppressed so the same brand evidence is not scored twice; per-engine finding counts reflect that suppression.
- A low risk score is not a safety certification.
- Brand-domain matching is heuristic and can produce false positives or miss novel impersonation domains.
- Reputation, malware, TLS, DNS, HTTP and browser inspection remain separate capabilities and are not represented as completed by this ADR.

## Risk scoring

The current version adds unique finding point contributions and caps the aggregate at 100. Verdict thresholds remain:
- 0–19: \`LOW_RISK\`
- 20–39: \`SUSPICIOUS\`
- 40–100: \`HIGH_RISK\`

The score is an explainable heuristic, not a probability.

## Alternatives considered

- **One large scanner function:** rejected because it couples detection logic and makes isolated tests harder.
- **Enable live scanning immediately:** rejected because the production API is not yet behind a verified isolated worker and enforced egress boundary.
- **External threat feeds in this milestone:** deferred until provider selection, licensing, API-key storage, quota handling, freshness and outage semantics are designed.

## Acceptance criteria

- All five engine records are returned for a valid offline scan.
- Invalid input is rejected and supplementary detectors are marked \`SKIPPED_INVALID\`.
- Findings are unique by code.
- Sensitive query values do not appear in the response.
- Brand-domain mismatch, credential parameter names, external redirect parameters and double-encoded delimiters have regression tests.
- API and frontend continue to use the same-origin scan endpoint.
