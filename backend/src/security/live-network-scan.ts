import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { IncomingMessage, RequestOptions } from "node:http";
import type { ResolvedAddress } from "./dns-validation";
import { resolvePublicHost } from "./dns-validation";
import { createPinnedLookup } from "./pinned-lookup";
import { scanUrl, type UrlScanResult } from "./url-scan-engine";
import { validateSubmittedUrl } from "./url-validation";

const REQUEST_TIMEOUT_MS = 7_000;
const MAX_REDIRECTS = 5;
const MAX_RESPONSE_BYTES = 32 * 1024;

type CheckState = "PASSED" | "FAILED" | "COMPLETED" | "BLOCKED" | "NOT_PERFORMED";
type LiveResult = Omit<UrlScanResult, "engine" | "mode" | "checks"> & {
  engine: "DLI_LIVE_NETWORK";
  mode: "LIVE_NETWORK";
  checks: {
    syntax: "PASSED" | "FAILED";
    hostnameHeuristics: "COMPLETED";
    dns: CheckState;
    http: CheckState;
    tls: CheckState;
    redirects: CheckState;
    reputation: "NOT_CONFIGURED";
    malware: "NOT_PERFORMED";
    browser: "NOT_PERFORMED";
  };
  network: {
    statusCode: number | null;
    finalHostname: string;
    redirectCount: number;
    contentType: string | null;
    responseBytesObserved: number;
    tls: null | { authorized: boolean; authorizationError: string | null; subject: string | null; issuer: string | null; validTo: string | null };
  };
};

interface ProbeResult {
  statusCode: number;
  location: string | null;
  contentType: string | null;
  bytesObserved: number;
  tls: LiveResult["network"]["tls"];
}

export type LiveTargetPolicyError = "INVALID_TARGET" | "HTTPS_REQUIRED" | "HTTPS_DOWNGRADE_BLOCKED";

export type LiveTargetPolicyResult =
  | { ok: true; url: URL; hostname: string }
  | { ok: false; code: LiveTargetPolicyError };

/** Active inspection is HTTPS-only; HTTP and HTTPS downgrade hops are blocked before connecting. */
export function validateLiveNetworkTarget(input: unknown, previousScheme?: string): LiveTargetPolicyResult {
  if (typeof input !== "string") return { ok: false, code: "INVALID_TARGET" };
  const syntaxValidation = validateSubmittedUrl(input);
  const validation = validateLiveNetworkTarget(input);
  if (!validation.ok) return { ok: false, code: "INVALID_TARGET" };
  if (validation.scheme !== "https:") return { ok: false, code: previousScheme === "https:" ? "HTTPS_DOWNGRADE_BLOCKED" : "HTTPS_REQUIRED" };
  try { return { ok: true, url: new URL(input.trim()), hostname: validation.hostname }; }
  catch { return { ok: false, code: "INVALID_TARGET" }; }
}

function safeErrorCode(error: unknown): string {
  if (typeof error === "object" && error !== null && "code" in error && typeof error.code === "string") {
    return error.code.slice(0, 64);
  }
  return "NETWORK_ERROR";
}

function probe(url: URL, addresses: ResolvedAddress[], signal: AbortSignal): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    const secure = url.protocol === "https:";
    const lookup = createPinnedLookup(url.hostname, addresses);
    const options: RequestOptions = {
      protocol: url.protocol,
      hostname: url.hostname,
      port: secure ? 443 : 80,
      method: "GET",
      path: url.pathname + url.search,
      agent: false,
      lookup,
      signal,
      headers: {
        "User-Agent": "DLI-Security-Scanner/1.0",
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.2",
        "Accept-Encoding": "identity",
        "Connection": "close"
      }
    };
    const request = secure
      ? httpsRequest({ ...options, rejectUnauthorized: true })
      : httpRequest(options);
    let settled = false;
    const finish = (error?: Error, value?: ProbeResult) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else if (value) resolve(value);
    };
    request.setTimeout(REQUEST_TIMEOUT_MS, () => request.destroy(Object.assign(new Error("Destination timed out"), { code: "ETIMEDOUT" })));
    request.once("error", (error) => finish(error));
    request.once("response", (response: IncomingMessage) => {
      const socket = response.socket as typeof response.socket & {
        authorized?: boolean;
        authorizationError?: Error;
        getPeerCertificate?: () => {
          subject?: Record<string, string>;
          issuer?: Record<string, string>;
          valid_to?: string;
        };
      };
      let tls: ProbeResult["tls"] = null;
      if (secure) {
        let certificate: ReturnType<NonNullable<typeof socket.getPeerCertificate>> | undefined;
        try { certificate = socket.getPeerCertificate?.(); } catch { certificate = undefined; }
        const subject = certificate?.subject;
        const issuer = certificate?.issuer;
        tls = {
          authorized: socket.authorized === true,
          authorizationError: socket.authorizationError ? String(socket.authorizationError).slice(0, 120) : null,
          subject: subject ? Object.values(subject).join(", ").slice(0, 200) : null,
          issuer: issuer ? Object.values(issuer).join(", ").slice(0, 200) : null,
          validTo: certificate?.valid_to ?? null
        };
      }
      const statusCode = response.statusCode ?? 0;
      const locationHeader = response.headers.location;
      const location = typeof locationHeader === "string" ? locationHeader.slice(0, 2048) : null;
      const contentType = typeof response.headers["content-type"] === "string"
        ? response.headers["content-type"].slice(0, 160)
        : null;
      let bytesObserved = 0;
      response.on("data", (chunk: Buffer) => {
        bytesObserved += chunk.length;
        if (bytesObserved >= MAX_RESPONSE_BYTES) response.destroy();
      });
      response.once("end", () => finish(undefined, { statusCode, location, contentType, bytesObserved, tls }));
      response.once("close", () => {
        if (!settled) finish(undefined, { statusCode, location, contentType, bytesObserved, tls });
      });
      response.once("error", (error) => finish(error));
      response.resume();
    });
    request.end();
  });
}

/**
 * Performs a bounded HTTP(S) probe. Every hop is syntax-validated, all A/AAAA
 * answers must be public, and the TCP lookup is pinned to that exact validated
 * set. Redirects are manual and revalidated; no browser/subresource fetches run.
 */
export async function scanUrlLive(input: unknown, signal?: AbortSignal): Promise<LiveResult> {
  const base = scanUrl(input);
  const validation = validateSubmittedUrl(input);
  const result = base as unknown as LiveResult;
  result.engine = "DLI_LIVE_NETWORK";
  result.mode = "LIVE_NETWORK";
  result.checks = {
    ...base.checks,
    dns: "NOT_PERFORMED",
    http: "NOT_PERFORMED",
    tls: "NOT_PERFORMED",
    redirects: "NOT_PERFORMED"
  };
  result.network = {
    statusCode: null,
    finalHostname: "",
    redirectCount: 0,
    contentType: null,
    responseBytesObserved: 0,
    tls: null
  };
  if (!syntaxValidation.ok) return result;
  if (!validation.ok) {
    result.checks.http = "BLOCKED";
    result.checks.tls = "BLOCKED";
    result.checks.redirects = "BLOCKED";
    result.findings.push({ code: validation.code, severity: "medium", title: "Live inspection requires a secure HTTPS target", detail: "DLI active inspection only permits HTTPS on the controlled TCP/443 egress path. Plain HTTP and HTTPS-to-HTTP downgrade redirects are blocked before connection.", points: 15 });
    result.riskScore = Math.min(100, result.findings.reduce((sum, item) => sum + item.points, 0));
    result.verdict = result.riskScore >= 40 ? "HIGH_RISK" : "SUSPICIOUS";
    return result;
  }

  const controller = new AbortController();
  const abortFromCaller = () => controller.abort();
  if (signal?.aborted) controller.abort();
  else signal?.addEventListener("abort", abortFromCaller, { once: true });
  const timer = setTimeout(() => controller.abort(), 20_000);

  try {
    let current = new URL(String(input).trim());
    let redirects = 0;
    let dnsCompleted = false;
    while (true) {
      if (controller.signal.aborted) throw Object.assign(new Error("Scan aborted"), { code: "ABORT_ERR" });
      const currentValidation = validateLiveNetworkTarget(current.toString());
      if (!currentValidation.ok) {
        result.checks.redirects = "BLOCKED";
        result.findings.push({
          code: "UNSAFE_REDIRECT_BLOCKED", severity: "high",
          title: "Unsafe redirect blocked",
          detail: "A redirect target failed DLI URL safety validation.",
          points: 30
        });
        break;
      }
      const dns = await resolvePublicHost(current.hostname, undefined, controller.signal);
      dnsCompleted = true;
      if (!dns.ok) {
        result.checks.dns = "FAILED";
        result.checks.http = "BLOCKED";
        result.checks.tls = current.protocol === "https:" ? "BLOCKED" : "NOT_PERFORMED";
        result.checks.redirects = redirects > 0 ? "BLOCKED" : "NOT_PERFORMED";
        result.findings.push({
          code: "DNS_" + dns.code.toUpperCase(), severity: "high",
          title: "Destination DNS validation failed",
          detail: "DLI blocked the connection because the complete DNS answer set could not be verified as public.",
          points: 35
        });
        break;
      }
      result.checks.dns = "PASSED";
      const response = await probe(current, dns.addresses, controller.signal);
      result.checks.http = "COMPLETED";
      result.checks.tls = current.protocol === "https:"
        ? (response.tls?.authorized ? "PASSED" : "FAILED")
        : "NOT_PERFORMED";
      result.network.statusCode = response.statusCode;
      result.network.finalHostname = current.hostname;
      result.network.contentType = response.contentType;
      result.network.responseBytesObserved += response.bytesObserved;
      result.network.tls = response.tls;
      if (current.protocol === "https:" && response.tls && !response.tls.authorized) {
        result.findings.push({
          code: "TLS_CERTIFICATE_NOT_TRUSTED", severity: "high",
          title: "TLS certificate could not be trusted",
          detail: "The TLS handshake completed, but the certificate chain or hostname validation failed.",
          points: 35
        });
      }

      if (response.statusCode >= 300 && response.statusCode < 400 && response.location) {
        if (redirects >= MAX_REDIRECTS) {
          result.checks.redirects = "BLOCKED";
          result.findings.push({
            code: "REDIRECT_LIMIT_EXCEEDED", severity: "high",
            title: "Redirect limit exceeded",
            detail: "DLI stopped after reaching the configured redirect limit.",
            points: 25
          });
          break;
        }
        let next: URL;
        try { next = new URL(response.location, current); }
        catch {
          result.checks.redirects = "FAILED";
          break;
        }
        const nextValidation = validateLiveNetworkTarget(next.toString(), current.protocol);
        if (!nextValidation.ok) {
          result.checks.redirects = "BLOCKED";
          result.findings.push({
            code: "UNSAFE_REDIRECT_BLOCKED", severity: "high",
            title: "Unsafe redirect blocked",
            detail: "A redirect target was rejected before any connection was made.",
            points: 30
          });
          break;
        }
        redirects += 1;
        current = next;
        continue;
      }
      result.checks.redirects = redirects > 0 ? "COMPLETED" : "PASSED";
      break;
    }
    if (!dnsCompleted) result.checks.dns = "FAILED";
    result.network.redirectCount = redirects;
    const score = Math.min(100, result.findings.reduce((sum, finding) => sum + finding.points, 0));
    result.riskScore = score;
    result.verdict = score >= 40 ? "HIGH_RISK" : score >= 20 ? "SUSPICIOUS" : "LOW_RISK";
    result.confidence = "LIMITED";
  } catch (error) {
    result.checks.http = "FAILED";
    if (result.network.finalHostname && result.network.tls === null) result.checks.tls = "FAILED";
    result.findings.push({
      code: safeErrorCode(error), severity: "medium",
      title: "Live network inspection incomplete",
      detail: "The destination could not be fully inspected within DLI's safety limits.",
      points: 10
    });
    const score = Math.min(100, result.findings.reduce((sum, finding) => sum + finding.points, 0));
    result.riskScore = score;
    result.verdict = score >= 40 ? "HIGH_RISK" : score >= 20 ? "SUSPICIOUS" : "LOW_RISK";
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abortFromCaller);
  }
  return result;
}
