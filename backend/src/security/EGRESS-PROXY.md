# Isolated HTTPS egress proxy

## Purpose and security boundary

The proxy is a dedicated outbound gateway for a future disposable browser worker.
It is not part of the public API and must not be exposed to the public internet.
The worker network must have no direct egress route: its only permitted outbound
path is to this proxy on a private, dedicated network.

The current implementation is a **prototype component**, not a deployed network
security boundary. No browser worker is connected to it and remote fetching
remains disabled.

## Current behavior

- Accepts HTTP CONNECT requests only.
- Accepts HTTPS tunnel destinations on TCP port 443 only.
- Parses and canonicalizes the CONNECT authority; rejects credentials, paths,
  query strings, fragments, malformed hosts and unsupported ports.
- Converts internationalized domain names to ASCII before DNS resolution.
- Resolves the complete A/AAAA answer set through the existing fail-closed DNS
  validator. A single unsafe, malformed or special-use answer rejects the target.
- Makes one connection attempt per CONNECT request. A retry must be a new CONNECT
  request and repeat DNS validation.
- Opens the upstream TCP socket to the selected **literal validated IP address**,
  not the hostname. This prevents a second DNS lookup or DNS-rebinding swap at
  connection time.
- Keeps TLS end-to-end between the browser and destination. The proxy does not
  terminate TLS, inspect credentials, or rewrite application traffic.
- Rejects ordinary HTTP proxy requests with 405; it is not an open forward proxy.
- Bounds concurrent CONNECT requests to 64 by default; excess requests receive 503. The limit is configurable from 1 to 4096. A slot remains occupied until both the client socket closes and its pending DNS/connection work settles.\n- Caps bidirectional tunnel traffic at 20 MiB per CONNECT by default; exceeding the budget destroys both tunnel sockets. The limit is configurable from 1 KiB to 1 GiB.

Because it is a blind TLS tunnel, destination certificate validation and SNI
remain the browser's responsibility. A CONNECT tunnel does not make page content
trusted and does not replace browser isolation.

## Deployment requirements (not implemented)

1. Run the proxy in a separate, minimal container/network namespace.
2. Bind its listener only to the worker-facing private interface.
3. Permit inbound connections only from the worker identity/network.
4. Enforce default-deny egress at the worker namespace and host firewall:
   worker -> proxy only; worker -> all other destinations denied.
5. Proxy -> internet only on TCP 443; deny private, loopback, link-local,
   multicast, reserved and cloud-metadata ranges at the network layer as defense
   in depth, in addition to application DNS/IP validation.
6. Do not attach host networking, host mounts, Docker socket, credentials or
   cloud instance identity to the worker.
7. Apply connection, concurrency, byte, lifetime and total-job limits before
   production use. Add rate limiting and resource accounting.
8. Revalidate every new CONNECT request. Redirects and subresources must create
   new browser requests through the proxy; no direct fallback is permitted.
9. Capture only bounded operational metadata. Do not log full URLs, paths, query
   values, page bodies, cookies, authorization headers or TLS payloads.
10. Provide an infrastructure acceptance test proving direct worker egress is
    blocked, proxy bypass is impossible, and the proxy itself cannot reach
    prohibited address ranges.

## Known limitations

- HTTP destinations are currently unsupported because ordinary HTTP forwarding
  is rejected. Do not silently bypass the proxy for HTTP URLs.
- There is no authentication protocol in this component. Isolation and network
  policy must restrict access to the worker only before deployment.
- Process-wide CONNECT concurrency and per-tunnel byte limits exist, but there is\n  no worker identity, aggregate per-worker quota or distributed rate limiting.
- The proxy has not been deployed in a container or network namespace.
- The integration tests use injected DNS answers and a fake upstream stream;
  they do not contact external destinations.
- This component is not yet wired to Playwright or the API.

## Acceptance criteria before enabling remote fetching

- Every CONNECT authority is parsed strictly and only TCP/443 is permitted.
- The full DNS answer set is validated; any unsafe answer fails closed.
- The actual TCP connect receives a validated literal IP and never the hostname.\n- Concurrent CONNECT work is bounded and excess requests are rejected without\n  invoking DNS or the connector.\n- A tunnel exceeding its bidirectional byte budget has both sockets destroyed.
- No retries reuse a stale DNS answer set.
- A rejected DNS set never invokes the connector.
- CONNECT is a blind TLS tunnel; TLS is not intercepted.
- Non-CONNECT requests are rejected.
- The worker has no direct egress, and firewall tests demonstrate no bypass.
- Redirects and all subresources remain subject to the same proxy controls.
- Browser worker isolation and lifecycle tests pass.
- Only after all controls above are implemented and verified may remote fetching
  be considered for a controlled enablement review.
