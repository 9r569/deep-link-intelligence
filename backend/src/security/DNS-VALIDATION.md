# DNS answer validation boundary

`resolvePublicHost` resolves all A and AAAA answers in one lookup and fails closed
if the resolver errors, returns no addresses, or returns even one non-public or
special-use address. It does not silently filter unsafe records.

The returned addresses are only validated candidates. They are not permission to
connect. A future isolated worker must:
- pin the selected validated address to the actual TCP socket;
- preserve the original hostname for TLS SNI and certificate verification;
- avoid implicit second DNS lookups by the HTTP client;
- re-resolve and revalidate before every redirect, retry, and subresource;
- enforce network egress restrictions independently of application checks.

Tests use injected resolvers and do not perform real DNS or outbound network access.
