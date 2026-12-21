# DNS answer validation boundary

`resolvePublicHost` queries A and AAAA records in parallel using an isolated
per-host Node.js DNS resolver. It fails closed if resolution fails, produces
no usable addresses, returns more than 64 answers, or includes even one
non-public or special-use address. Unsafe answers are never filtered out.

Each resolver has bounded query timeout/retry settings. The egress proxy passes
an abort signal and cancels outstanding DNS work when a CONNECT request times
out or its client disconnects. A resolver instance is not shared between
requests, so cancellation cannot interrupt another scan's DNS queries.

The returned addresses are only validated candidates. They are not permission
to connect. A future isolated worker must:
- pin the selected validated address to the actual TCP socket;
- preserve the original hostname for TLS SNI and certificate verification;
- avoid implicit second DNS lookups by the HTTP client;
- re-resolve and revalidate before every redirect, retry, and subresource;
- enforce network egress restrictions independently of application checks.

Tests use injected resolvers and do not perform real DNS or outbound network
access. The real Node.js resolver API is exercised indirectly by its
cancellation contract and must remain covered by Node 22 CI.
