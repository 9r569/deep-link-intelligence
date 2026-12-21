import { validateSubmittedUrl } from "./url-validation";
import { classifyBrandHostname } from "./brand-domains";

export type ScanSeverity = "info" | "low" | "medium" | "high";
export interface ScanFinding {
  code: string;
  severity: ScanSeverity;
  title: string;
  detail: string;
  points: number;
  evidence?: string[];
}
export interface UrlScanResult {
  engine: "DLI_STATIC_HEURISTIC_V2";
  mode: "STATIC_ONLY";
  verdict: "LOW_RISK" | "SUSPICIOUS" | "HIGH_RISK" | "INVALID";
  riskScore: number;
  confidence: "LIMITED";
  inspectedAt: string;
  destination: { hostname: string; scheme: string; redactedUrl: string };
  findings: ScanFinding[];
  checks: {
    syntax: "PASSED" | "FAILED";
    hostnameHeuristics: "COMPLETED";
    brandDomain: "OFFICIAL_MATCH" | "UNVERIFIED_BRAND_TERM" | "NO_BRAND_TERM";
    dns: "NOT_PERFORMED";
    http: "NOT_PERFORMED";
    tls: "NOT_PERFORMED";
    redirects: "NOT_PERFORMED";
    reputation: "NOT_CONFIGURED";
    malware: "NOT_PERFORMED";
    browser: "NOT_PERFORMED";
  };
}

const SUSPICIOUS_HOST_WORDS = new Set([
  "login", "log-in", "verify", "verification", "secure", "account",
  "update", "wallet", "password", "banking", "signin", "sign-in",
  "confirm", "authenticate", "support"
]);

function add(
  findings: ScanFinding[],
  code: string,
  severity: ScanSeverity,
  title: string,
  detail: string,
  points: number,
  evidence?: string[]
): void {
  findings.push({ code, severity, title, detail, points, ...(evidence ? { evidence } : {}) });
}

/**
 * Performs deterministic, offline URL heuristics only.
 * It never resolves DNS, opens sockets, fetches pages, or follows redirects.
 */
export function scanUrl(input: unknown): UrlScanResult {
  const validation = validateSubmittedUrl(input);
  const inspectedAt = new Date().toISOString();
  if (!validation.ok) {
    return {
      engine: "DLI_STATIC_HEURISTIC_V2",
      mode: "STATIC_ONLY",
      verdict: "INVALID",
      riskScore: 0,
      confidence: "LIMITED",
      inspectedAt,
      destination: { hostname: "", scheme: "", redactedUrl: "" },
      findings: [{
        code: validation.code.toUpperCase(),
        severity: "high",
        title: "URL rejected",
        detail: "The submitted address failed URL safety and format validation.",
        points: 0,
        evidence: [validation.code]
      }],
      checks: {
        syntax: "FAILED",
        hostnameHeuristics: "COMPLETED",
        brandDomain: "NO_BRAND_TERM",
        dns: "NOT_PERFORMED",
        http: "NOT_PERFORMED",
        tls: "NOT_PERFORMED",
        redirects: "NOT_PERFORMED",
        reputation: "NOT_CONFIGURED",
        malware: "NOT_PERFORMED",
        browser: "NOT_PERFORMED"
      }
    };
  }

  const parsed = new URL(String(input).trim());
  const host = validation.hostname;
  const labels = host.split(".");
  const findings: ScanFinding[] = [];

  if (validation.scheme === "http:") {
    add(findings, "HTTP_NOT_ENCRYPTED", "medium", "Unencrypted HTTP",
      "The URL uses HTTP, so transport encryption is not requested.", 18,
      ["scheme=http"]);
  }
  if (validation.hostIsIpLiteral) {
    add(findings, "IP_LITERAL_HOST", "medium", "IP address used as hostname",
      "The destination uses a numeric IP address instead of a domain name.", 20,
      ["hostname_is_ip_literal"]);
  }
  if (host.split("").some((character) => character.charCodeAt(0) > 127) ||
      labels.some((label) => label.startsWith("xn--"))) {
    add(findings, "IDN_OR_PUNYCODE", "medium", "Internationalized domain name",
      "The hostname contains internationalized or punycode labels; visually similar characters may be used in impersonation.", 24,
      ["hostname_contains_idn_or_punycode_label"]);
  }
  if (labels.length >= 5) {
    add(findings, "MANY_SUBDOMAINS", "low", "Unusually deep subdomain",
      "The hostname contains many labels, which can make the registered domain harder to recognize.", 10,
      ["hostname_label_count=" + labels.length]);
  }
  if (host.length >= 50) {
    add(findings, "LONG_HOSTNAME", "low", "Long hostname",
      "The hostname is unusually long and deserves closer manual review.", 8,
      ["hostname_length=" + host.length]);
  }
  const hostWords = host.split(/[.-]/).filter(Boolean);
  const matchedWords = [...new Set(hostWords.filter((word) => SUSPICIOUS_HOST_WORDS.has(word)))];
  if (matchedWords.length > 0) {
    add(findings, "CREDENTIAL_THEMED_HOST", "medium", "Credential-themed hostname",
      "The hostname contains terms commonly used in account-verification and credential prompts: " + matchedWords.join(", ") + ".", 20,
      matchedWords.map((word) => "hostname_label=" + word));
  }

  const brandClassification = classifyBrandHostname(host);
  if (brandClassification.officialBrands.length > 0) {
    add(findings, "OFFICIAL_BRAND_DOMAIN_MATCH", "info", "Recognized official brand domain",
      "The hostname matches a curated official-domain entry for: " +
      brandClassification.officialBrands.join(", ") +
      ". This is a domain-list match, not a guarantee that the page or account is safe.", 0,
      ["hostname=" + host, "matched_brand=" + brandClassification.officialBrands.join(",")]);
  }
  if (brandClassification.unverifiedBrandTerms.length > 0) {
    add(findings, "UNVERIFIED_BRAND_TERM_IN_HOST", "medium", "Brand term in an unverified hostname",
      "A brand term appears in the hostname, but the hostname does not match the curated official-domain list. This may indicate impersonation; verify the registrable domain independently: " +
      brandClassification.unverifiedBrandTerms.join(", ") + ".", 24,
      ["hostname=" + host, "brand_terms=" + brandClassification.unverifiedBrandTerms.join(",")]);
  }

  if (parsed.pathname.length > 0 &&
      /(?:login|signin|verify|password|credential|account|wallet|payment|recover)/i.test(parsed.pathname)) {
    add(findings, "SENSITIVE_ACTION_PATH", "low", "Sensitive-action path",
      "The URL path refers to account access, credentials, recovery, wallet, or payment activity.", 8,
      ["path_pattern_matched"]);
  }
  if (parsed.search.length > 0) {
    add(findings, "QUERY_PARAMETERS_PRESENT", "info", "Query parameters present",
      "The URL contains query parameters. Their values were not stored or returned.", 0,
      ["query_values_redacted"]);
  }

  const riskScore = Math.min(100, findings.reduce((total, finding) => total + finding.points, 0));
  const verdict = riskScore >= 40 ? "HIGH_RISK" : riskScore >= 20 ? "SUSPICIOUS" : "LOW_RISK";
  if (findings.length === 0) {
    add(findings, "NO_STATIC_INDICATORS", "info", "No static indicators detected",
      "No indicators from the current offline rule set were detected. This is not proof that the destination is safe.", 0,
      ["no_current_static_rule_matched"]);
  }

  return {
    engine: "DLI_STATIC_HEURISTIC_V2",
    mode: "STATIC_ONLY",
    verdict,
    riskScore,
    confidence: "LIMITED",
    inspectedAt,
    destination: { hostname: host, scheme: validation.scheme, redactedUrl: validation.redactedUrl },
    findings,
    checks: {
      syntax: "PASSED",
      hostnameHeuristics: "COMPLETED",
      brandDomain: brandClassification.officialBrands.length > 0
        ? "OFFICIAL_MATCH"
        : brandClassification.unverifiedBrandTerms.length > 0
          ? "UNVERIFIED_BRAND_TERM"
          : "NO_BRAND_TERM",
      dns: "NOT_PERFORMED",
      http: "NOT_PERFORMED",
      tls: "NOT_PERFORMED",
      redirects: "NOT_PERFORMED",
      reputation: "NOT_CONFIGURED",
      malware: "NOT_PERFORMED",
      browser: "NOT_PERFORMED"
    }
  };
}
