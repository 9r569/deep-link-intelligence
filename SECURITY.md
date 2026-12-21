# Security Policy

## Scope

Deep Link Intelligence is a defensive URL-inspection project. The public
GitHub Pages site is a static frontend. It does not perform remote URL fetching
or provide a verified safety verdict.

## Reporting a vulnerability

Do not publish exploitable details, credentials, personal data, or live target
URLs in public issues. Use GitHub's private vulnerability reporting feature
when it is enabled for this repository. If private reporting is unavailable,
contact the repository maintainers privately before public disclosure.

Include the affected component, impact, prerequisites, reproduction evidence,
and a suggested mitigation. Do not test against systems you do not own or have
explicit permission to assess.

## Security invariants

- Submitted URLs must never be fetched by the frontend or ordinary API process.
- URL parsing or DNS validation alone is not proof that a destination is safe.
- Every connection and redirect must be constrained against SSRF and DNS
  rebinding; validation must be bound to the actual connection destination.
- A future browser worker must be disposable, non-root, resource-limited,
  isolated from host resources and unable to bypass the controlled egress path.
- Page content is untrusted input and must never control tools or privileged
  application actions.
- Never collect passwords, OTPs, cookies, session tokens, authorization
  headers, or submitted form values.
- Never auto-submit login, payment, or other forms.
- A missing scan engine must be reported as NOT_CONFIGURED, not as a successful
  or safe scan.
- No detection is not evidence of safety.

## Release gate for remote inspection

Remote fetching and browser-based inspection must remain disabled until
host-specific IPv4/IPv6 firewall enforcement, bridge isolation, proxy policy,
redirect/subresource handling, and negative network acceptance tests have been
implemented and independently verified. CI build success is not proof of
production network isolation.
