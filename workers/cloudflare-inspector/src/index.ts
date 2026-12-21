export interface Env {
  DLI_WORKER_TOKEN: string;
  ASSETS: Fetcher;
}

const RENDER_API_ORIGIN = "https://deep-link-intelligence-api.onrender.com";
const MAX_API_BODY_BYTES = 64 * 1024;
const API_TIMEOUT_MS = 16_000;
const ALLOWED_API_PATHS = new Set([
  "/api/health",
  "/api/ready",
  "/api/v1/urls/scan",
  "/api/v1/urls/validate"
]);

async function proxyRenderApi(request: Request): Promise<Response> {
  const incoming = new URL(request.url);
  if (!ALLOWED_API_PATHS.has(incoming.pathname)) {
    return json({ error: "API_ROUTE_NOT_ALLOWED" }, 404);
  }
  if (!["GET", "POST", "OPTIONS"].includes(request.method)) {
    return json({ error: "METHOD_NOT_ALLOWED" }, 405);
  }

  let body: Uint8Array | undefined;
  if (request.method !== "GET" && request.method !== "OPTIONS") {
    if (request.body) {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const part = await reader.read();
          if (part.done) break;
          total += part.value.byteLength;
          if (total > MAX_API_BODY_BYTES) {
            await reader.cancel("DLI API proxy body limit reached");
            return json({ error: "PAYLOAD_TOO_LARGE" }, 413);
          }
          chunks.push(part.value);
        }
      } finally {
        reader.releaseLock();
      }
      body = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        body.set(chunk, offset);
        offset += chunk.byteLength;
      }
    }
  }

  const target = new URL(incoming.pathname + incoming.search, RENDER_API_ORIGIN);
  const headers = new Headers();
  const contentType = request.headers.get("content-type");
  const accept = request.headers.get("accept");
  if (contentType) headers.set("content-type", contentType);
  if (accept) headers.set("accept", accept);

  try {
    const upstream = await fetch(target.toString(), {
      method: request.method,
      headers,
      body: body && body.byteLength ? body : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(API_TIMEOUT_MS)
    });
    const responseHeaders = new Headers({
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    });
    const upstreamType = upstream.headers.get("content-type");
    const retryAfter = upstream.headers.get("retry-after");
    if (upstreamType) responseHeaders.set("content-type", upstreamType);
    if (retryAfter) responseHeaders.set("retry-after", retryAfter);
    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders
    });
  } catch {
    return json({ error: "UPSTREAM_API_UNAVAILABLE" }, 502);
  }
}

const MAX_URL_LENGTH = 2048;
const MAX_REDIRECTS = 5;
const MAX_RESPONSE_BYTES = 64 * 1024;
const FETCH_TIMEOUT_MS = 8_000;

type RedirectRecord = { status: number; fromHost: string; toHost: string };

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    }
  });
}

function constantTimeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i += 1) {
    difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return difference === 0;
}

function validateTarget(raw: string): URL {
  if (raw.length === 0 || raw.length > MAX_URL_LENGTH) {
    throw new Error("INVALID_URL_LENGTH");
  }

  let target: URL;
  try {
    target = new URL(raw);
  } catch {
    throw new Error("INVALID_URL");
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new Error("UNSUPPORTED_SCHEME");
  }
  if (target.username || target.password) {
    throw new Error("URL_CREDENTIALS_NOT_ALLOWED");
  }
  if (target.hash) target.hash = "";

  const hostname = target.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const isIpv6 = hostname.includes(":");
  if (isIpv4 || isIpv6) {
    throw new Error("IP_LITERAL_NOT_ALLOWED");
  }
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error("LOCAL_HOSTNAME_NOT_ALLOWED");
  }

  const expectedPort = target.protocol === "https:" ? "443" : "80";
  if (target.port && target.port !== expectedPort) {
    throw new Error("NON_STANDARD_PORT_NOT_ALLOWED");
  }

  return target;
}

async function readRequestJson(request: Request): Promise<unknown> {
  if (!request.body) throw new Error("EMPTY_BODY");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > 4096) {
        await reader.cancel("DLI request body limit reached");
        throw new Error("PAYLOAD_TOO_LARGE");
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(joined));
}

async function readBoundedBody(response: Response): Promise<{ bytes: number; truncated: boolean }> {
  if (!response.body) return { bytes: 0, truncated: false };

  const reader = response.body.getReader();
  let bytes = 0;
  let truncated = false;

  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      bytes += part.value.byteLength;
      if (bytes > MAX_RESPONSE_BYTES) {
        truncated = true;
        await reader.cancel("DLI response inspection limit reached");
        bytes = MAX_RESPONSE_BYTES;
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }

  return { bytes, truncated };
}

async function inspect(rawUrl: string): Promise<Record<string, unknown>> {
  let current = validateTarget(rawUrl);
  const initialHost = current.hostname;
  const redirects: RedirectRecord[] = [];
  const timeoutSignal = AbortSignal.timeout(FETCH_TIMEOUT_MS);

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    // Cloudflare's deployed global fetch blocks private, loopback, link-local,
    // reserved and internal Cloudflare destination IPs. Redirects are manual:
    // every Location is parsed and checked before another network request.
    const response = await fetch(current.toString(), {
      method: "GET",
      redirect: "manual",
      signal: timeoutSignal,
      headers: {
        "accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
        "range": `bytes=0-${MAX_RESPONSE_BYTES - 1}`,
        "user-agent": "DLI-Safe-Inspector/1.0"
      }
    });

    const location = response.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      await response.body?.cancel();
      if (hop === MAX_REDIRECTS) {
        return {
          engine: "DLI_CLOUDFLARE_FETCH",
          mode: "ONLINE_HTTP",
          outcome: "REDIRECT_LIMIT_REACHED",
          initialHost,
          finalHost: current.hostname,
          redirects,
          checks: {
            http: "REDIRECT_LIMIT_REACHED",
            redirects: "COMPLETED_WITH_LIMIT",
            dns: "NOT_DIRECTLY_MEASURED",
            tls: current.protocol === "https:" ? "HTTPS_REQUEST_ESTABLISHED" : "NOT_APPLICABLE",
            browser: "NOT_PERFORMED",
            reputation: "NOT_CONFIGURED",
            malware: "NOT_PERFORMED"
          }
        };
      }

      const next = validateTarget(new URL(location, current).toString());
      redirects.push({
        status: response.status,
        fromHost: current.hostname,
        toHost: next.hostname
      });
      current = next;
      continue;
    }

    const body = await readBoundedBody(response);
    return {
      engine: "DLI_CLOUDFLARE_FETCH",
      mode: "ONLINE_HTTP",
      outcome: "FETCH_COMPLETED",
      initialHost,
      finalHost: current.hostname,
      finalScheme: current.protocol.slice(0, -1),
      http: {
        status: response.status,
        contentType: response.headers.get("content-type"),
        contentLengthHeader: response.headers.get("content-length"),
        inspectedBodyBytes: body.bytes,
        bodyTruncated: body.truncated
      },
      redirects,
      checks: {
        http: "COMPLETED",
        redirects: "COMPLETED",
        dns: "NOT_DIRECTLY_MEASURED",
        tls: current.protocol === "https:" ? "HTTPS_REQUEST_ESTABLISHED" : "NOT_APPLICABLE",
        tlsCertificateDetails: "NOT_EXPOSED_BY_RUNTIME",
        browser: "NOT_PERFORMED",
        reputation: "NOT_CONFIGURED",
        malware: "NOT_PERFORMED"
      },
      networkProtection: "CLOUDFLARE_EDGE_BLOCKS_PRIVATE_LOOPBACK_LINK_LOCAL_AND_RESERVED_DESTINATIONS"
    };
  }

  throw new Error("UNEXPECTED_SCAN_STATE");
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      return proxyRenderApi(request);
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return json({ status: "ok", service: "dli-cloudflare-inspector", mode: "ONLINE_HTTP", apiProxy: "CONFIGURED" });
    }

    if (request.method !== "POST" || url.pathname !== "/v1/inspect") {
      return env.ASSETS.fetch(request);
    }

    const authorization = request.headers.get("authorization") ?? "";
    const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (!env.DLI_WORKER_TOKEN || !constantTimeEqual(supplied, env.DLI_WORKER_TOKEN)) {
      return json({ error: "UNAUTHORIZED" }, 401);
    }

    const contentLength = Number(request.headers.get("content-length") ?? "0");
    if (contentLength > 4096) return json({ error: "PAYLOAD_TOO_LARGE" }, 413);

    let body: unknown;
    try {
      body = await readRequestJson(request);
    } catch (error) {
      if (error instanceof Error && error.message === "PAYLOAD_TOO_LARGE") {
        return json({ error: "PAYLOAD_TOO_LARGE" }, 413);
      }
      return json({ error: "INVALID_JSON" }, 400);
    }

    if (
      typeof body !== "object" ||
      body === null ||
      !("url" in body) ||
      typeof body.url !== "string"
    ) {
      return json({ error: "URL_REQUIRED" }, 400);
    }

    try {
      const result = await inspect(body.url);
      return json(result);
    } catch (error) {
      const code = error instanceof Error ? error.message : "INSPECTION_FAILED";
      const status = code === "INVALID_URL" || code === "INVALID_URL_LENGTH" ||
        code === "UNSUPPORTED_SCHEME" || code === "URL_CREDENTIALS_NOT_ALLOWED" ||
        code === "IP_LITERAL_NOT_ALLOWED" || code === "LOCAL_HOSTNAME_NOT_ALLOWED" ||
        code === "NON_STANDARD_PORT_NOT_ALLOWED" ? 422 : 502;
      return json({ error: code, mode: "ONLINE_HTTP", inspection: "INCOMPLETE" }, status);
    }
  }
};
