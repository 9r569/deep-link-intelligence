# URL input validation boundary

validateSubmittedUrl is a pure, synchronous syntax and address-literal validator.
It performs no DNS lookup, HTTP request, browser navigation, redirect following, or
subresource loading. Passing these checks does not mean a destination is safe.

Current controls:
- HTTP and HTTPS only.
- Maximum input length of 2,048 characters.
- Reject embedded username/password credentials.
- Reject non-standard ports.
- Reject local-use hostnames and non-unicast IP literals, including IPv4-mapped IPv6.
- Redact path, query, and fragment from returned display/persistence metadata.

Mandatory controls before any outbound connection:
1. Resolve all A and AAAA records inside the isolated worker.
2. Reject the hostname if any returned address is non-public or special-use.
3. Pin the validated address to the actual socket connection; do not resolve again implicitly.
4. Preserve the original hostname for TLS SNI and certificate validation.
5. Revalidate DNS and pinning for every redirect and every subresource.
6. Enforce network-level egress deny rules for loopback, private, link-local,
   multicast, reserved, metadata, and other non-public destinations.
7. Apply the same policy at connection time to defeat DNS rebinding and TOCTOU races.

Do not enable remote fetching based on this module alone.

## Validation API

`POST /api/v1/urls/validate` exposes only the preliminary validator. It returns
minimized destination metadata and `inspection: NOT_INSPECTED`; it never performs
DNS resolution or contacts the submitted host. Invalid URLs return a stable
validation code. Request bodies reject unknown properties.
