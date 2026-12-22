import { validateSubmittedUrl } from "./url-validation";

export type ScanSeverity = "info" | "low" | "medium" | "high";
export interface ScanFinding {
  code: string;
  severity: ScanSeverity;
  title: string;
  detail: string;
  points: number;
}
export interface UrlScanResult {
  engine: "DLI_STATIC_HEURISTIC";
  mode: "STATIC_ONLY";
  verdict: "LOW_RISK" | "SUSPICIOUS" | "HIGH_RISK" | "INVALID";
  riskScore: number | null;
  confidence: "LIMITED";
  inspectedAt: string;
  destination: { hostname: string; scheme: string; redactedUrl: string };
  findings: ScanFinding[];
  checks: {
    syntax: "PASSED" | "FAILED";
    hostnameHeuristics: "COMPLETED";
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
const BRAND_TERMS = [
  "paypal", "microsoft", "apple", "google", "facebook", "instagram",
  "whatsapp", "amazon", "netflix", "telegram", "binance"
];

function add(
  findings: ScanFinding[],
  code: string,
  severity: ScanSeverity,
  title: string,
  detail: string,
  points: number
): void {
  findings.push({ code, severity, title, detail, points });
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
      engine: "DLI_STATIC_HEURISTIC",
      mode: "STATIC_ONLY",
      verdict: "INVALID",
      riskScore: null,
      confidence: "LIMITED",
      inspectedAt,
      destination: { hostname: "", scheme: "", redactedUrl: "" },
      findings: [{
        code: validation.code.toUpperCase(),
        severity: "high",
        title: "URL rejected",
        detail: "The submitted address failed URL safety and format validation.",
        points: 0
      }],
      checks: {
        syntax: "FAILED",
        hostnameHeuristics: "COMPLETED",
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
      "The URL uses HTTP, so transport encryption is not requested.", 18);
  }
  if (validation.hostIsIpLiteral) {
    add(findings, "IP_LITERAL_HOST", "medium", "IP address used as hostname",
      "The destination uses a numeric IP address instead of a domain name.", 20);
  }
  if (host.split("").some((character) => character.charCodeAt(0) > 127) ||
      labels.some((label) => label.startsWith("xn--"))) {
    add(findings, "IDN_OR_PUNYCODE", "medium", "Internationalized domain name",
      "The hostname contains internationalized or punycode labels; visually similar characters may be used in impersonation.", 24);
  }
  if (labels.length >= 5) {
    add(findings, "MANY_SUBDOMAINS", "low", "Unusually deep subdomain",
      "The hostname contains many labels, which can make the registered domain harder to recognize.", 10);
  }
  if (host.length >= 50) {
    add(findings, "LONG_HOSTNAME", "low", "Long hostname",
      "The hostname is unusually long and deserves closer manual review.", 8);
  }
  const hostWords = host.split(/[.-]/).filter(Boolean);
  const matchedWords = [...new Set(hostWords.filter((word) => SUSPICIOUS_HOST_WORDS.has(word)))];
  if (matchedWords.length > 0) {
    add(findings, "CREDENTIAL_THEMED_HOST", "medium", "Credential-themed hostname",
      "The hostname contains terms commonly used in account-verification and credential prompts: " + matchedWords.join(", ") + ".", 20);
  }
  const matchedBrands = BRAND_TERMS.filter((brand) => hostWords.some((word) => word.includes(brand)));
  if (matchedBrands.length > 0) {
    add(findings, "BRAND_NAME_IN_HOST", "medium", "Brand name appears in hostname",
      "A well-known brand term appears in the hostname. This is not proof of impersonation; verify the registered domain independently: " + matchedBrands.join(", ") + ".", 18);
  }
  if (parsed.pathname.length > 0 &&
      /(?:login|signin|verify|password|credential|account|wallet|payment|recover)/i.test(parsed.pathname)) {
    add(findings, "SENSITIVE_ACTION_PATH", "low", "Sensitive-action path",
      "The URL path refers to account access, credentials, recovery, wallet, or payment activity.", 8);
  }
  if (parsed.search.length > 0) {
    add(findings, "QUERY_PARAMETERS_PRESENT", "info", "Query parameters present",
      "The URL contains query parameters. Their values were not stored or returned.", 0);
  }

  const riskScore = Math.min(100, findings.reduce((total, finding) => total + finding.points, 0));
  const verdict = riskScore >= 40 ? "HIGH_RISK" : riskScore >= 20 ? "SUSPICIOUS" : "LOW_RISK";
  if (findings.length === 0) {
    add(findings, "NO_STATIC_INDICATORS", "info", "No static indicators detected",
      "No indicators from the current offline rule set were detected. This is not proof that the destination is safe.", 0);
  }

  return {
    engine: "DLI_STATIC_HEURISTIC",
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
