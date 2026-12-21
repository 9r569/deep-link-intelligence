import ipaddr from "ipaddr.js";

export type UrlValidationErrorCode =
  | "invalid_type" | "empty_url" | "url_too_long" | "invalid_url"
  | "unsupported_scheme" | "embedded_credentials" | "unsupported_port"
  | "local_hostname" | "non_public_ip";

export type UrlValidationResult =
  | {
      ok: true;
      scheme: "http:" | "https:";
      hostname: string;
      port: 80 | 443;
      redactedUrl: string;
      hasQuery: boolean;
      hasFragment: boolean;
      hostIsIpLiteral: boolean;
    }
  | { ok: false; code: UrlValidationErrorCode };

const MAX_URL_LENGTH = 2_048;
const LOCAL_SUFFIXES = [
  ".localhost", ".local", ".internal", ".home.arpa",
  ".test", ".invalid", ".example", ".onion"
];

function isLocalHostname(hostname: string): boolean {
  return hostname === "localhost" ||
    LOCAL_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

function isPublicIpLiteral(hostname: string): boolean {
  if (!ipaddr.isValid(hostname)) return false;
  try {
    // process() converts IPv4-mapped IPv6 to IPv4 before classification.
    return ipaddr.process(hostname).range() === "unicast";
  } catch {
    return false;
  }
}

/**
 * Pure syntax and literal-address checks only.
 * No DNS lookup, network request, redirect, or browser navigation occurs.
 * The isolated worker must resolve all A/AAAA answers, reject any non-public
 * answer, pin the validated address to the socket, and repeat for redirects
 * and subresources before any outbound connection is permitted.
 */
export function validateSubmittedUrl(input: unknown): UrlValidationResult {
  if (typeof input !== "string") return { ok: false, code: "invalid_type" };

  const raw = input.trim();
  if (!raw) return { ok: false, code: "empty_url" };
  if (raw.length > MAX_URL_LENGTH) return { ok: false, code: "url_too_long" };

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, code: "invalid_url" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, code: "unsupported_scheme" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: "embedded_credentials" };
  }
  // Standard web ports only; arbitrary ports could enable port probing.
  if (parsed.port !== "") return { ok: false, code: "unsupported_port" };

  const hostname = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .toLowerCase()
    .replace(/\.$/, "");

  if (!hostname || isLocalHostname(hostname)) {
    return { ok: false, code: "local_hostname" };
  }

  const hostIsIpLiteral = ipaddr.isValid(hostname);
  if (hostIsIpLiteral && !isPublicIpLiteral(hostname)) {
    return { ok: false, code: "non_public_ip" };
  }

  // Do not expose or persist path values, query parameters, or fragments.
  const redactedPath = parsed.pathname === "/" ? "" : "/[path-redacted]";
  const redactedUrl = \`\${parsed.origin}\${redactedPath}\`;

  return {
    ok: true,
    scheme: parsed.protocol,
    hostname,
    port: parsed.protocol === "https:" ? 443 : 80,
    redactedUrl,
    hasQuery: parsed.search.length > 0,
    hasFragment: parsed.hash.length > 0,
    hostIsIpLiteral
  };
}
