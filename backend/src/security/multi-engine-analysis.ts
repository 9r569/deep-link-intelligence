import { scanUrl, type ScanFinding, type UrlScanResult } from "./url-scan-engine";
import { validateSubmittedUrl } from "./url-validation";
import { ADVANCED_URL_DETECTORS } from "./advanced-url-detectors";

export type EngineState = "COMPLETED" | "SKIPPED_INVALID";

export interface EngineExecution {
  id: string;
  name: string;
  version: string;
  status: EngineState;
  findingCount: number;
}

export interface MultiEngineScanResult extends UrlScanResult {
  engineSuite: "DLI_MULTI_ENGINE_V1";
  analysisEngines: EngineExecution[];
}

type Detector = {
  id: string;
  name: string;
  version: string;
  run: (raw: string, hostname: string) => ScanFinding[];
};

const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ["paypal.com"],
  microsoft: ["microsoft.com", "live.com", "office.com"],
  apple: ["apple.com", "icloud.com"],
  google: ["google.com", "youtube.com", "gmail.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  amazon: ["amazon.com"],
  netflix: ["netflix.com"],
  telegram: ["telegram.org"],
  binance: ["binance.com"]
};

const CREDENTIAL_PARAMETER_NAMES = new Set([
  "email", "e-mail", "username", "user", "login", "password", "passwd",
  "pass", "otp", "one_time_code", "verification_code", "security_code",
  "pin", "token", "session", "auth"
]);

const REDIRECT_PARAMETER_NAMES = new Set([
  "url", "uri", "redirect", "redirect_url", "redirect_uri", "next",
  "return", "return_to", "continue", "destination", "dest", "target"
]);

function finding(
  code: string,
  severity: ScanFinding["severity"],
  title: string,
  detail: string,
  points: number
): ScanFinding {
  return { code, severity, title, detail, points };
}

function detectBrandDomainMismatch(_raw: string, hostname: string): ScanFinding[] {
  const matches: string[] = [];

  for (const [brand, domains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    for (const officialDomain of domains) {
      const isOfficialDomain = hostname === officialDomain ||
        hostname.endsWith("." + officialDomain);
      if (isOfficialDomain) continue;

      // A complete official domain embedded before an unrelated suffix is a
      // strong deceptive-host pattern (for example, paypal.com.attacker.tld).
      if (hostname.includes(officialDomain)) {
        matches.push(brand);
        break;
      }
    }
  }

  if (matches.length === 0) return [];
  return [finding(
    "BRAND_DOMAIN_SUFFIX_MISMATCH",
    "high",
    "Brand domain embedded in an unrelated hostname",
    "The hostname contains a known brand domain but does not end at that brand's official domain boundary. This is a strong impersonation indicator; verify the registered domain independently.",
    32
  )];
}

function detectCredentialParameters(raw: string, hostname: string): ScanFinding[] {
  let parsed: URL;
  try { parsed = new URL(raw); } catch { return []; }
  const names = [...new Set(
    [...parsed.searchParams.keys()].map((name) => name.toLowerCase())
      .filter((name) => CREDENTIAL_PARAMETER_NAMES.has(name))
  )];
  if (names.length === 0) return [];
  return [finding(
    "CREDENTIAL_PARAMETER_NAMES",
    "medium",
    "Credential-related query parameters",
    "The URL uses query parameter names associated with account identifiers, passwords, one-time codes, or session data. Parameter values are not retained or returned.",
    12
  )];
}

function detectExternalRedirectParameters(raw: string, hostname: string): ScanFinding[] {
  let parsed: URL;
  try { parsed = new URL(raw); } catch { return []; }

  for (const [name, value] of parsed.searchParams.entries()) {
    if (!REDIRECT_PARAMETER_NAMES.has(name.toLowerCase()) || !value) continue;
    try {
      const target = new URL(value);
      if (
        (target.protocol === "http:" || target.protocol === "https:") &&
        target.hostname.toLowerCase() !== hostname
      ) {
        return [finding(
          "EXTERNAL_REDIRECT_PARAMETER",
          "medium",
          "External destination embedded in redirect parameter",
          "A redirect-style parameter points to a different web host. DLI did not visit that destination; this pattern can be abused in phishing chains.",
          15
        )];
      }
    } catch {
      // Opaque or relative values are not treated as confirmed external URLs.
    }
  }
  return [];
}

function detectEncodedObfuscation(raw: string, _hostname: string): ScanFinding[] {
  if (!/%25(?:2e|2f|5c|40)/i.test(raw)) return [];
  return [finding(
    "DOUBLE_ENCODED_URL_DELIMITER",
    "medium",
    "Double-encoded URL delimiter",
    "The URL contains a repeatedly encoded dot, slash, backslash, or at-sign delimiter. Multiple decoding layers can conceal the effective destination or path from simple filters.",
    14
  )];
}

const DETECTORS: Detector[] = [
  {
    id: "domain-impersonation",
    name: "Domain Impersonation Engine",
    version: "1.0.0",
    run: detectBrandDomainMismatch
  },
  {
    id: "credential-parameters",
    name: "Credential Intent Engine",
    version: "1.0.0",
    run: detectCredentialParameters
  },
  {
    id: "redirect-parameters",
    name: "Redirect Analysis Engine",
    version: "1.0.0",
    run: detectExternalRedirectParameters
  },
  {
    id: "url-obfuscation",
    name: "URL Obfuscation Engine",
    version: "1.0.0",
    run: detectEncodedObfuscation
  }
];

for (const detector of ADVANCED_URL_DETECTORS) {
  DETECTORS.push({
    id: detector.id,
    name: detector.name,
    version: detector.version,
    run: (raw, hostname) => {
      try {
        return detector.run({ raw, hostname, parsed: new URL(raw) });
      } catch {
        return [];
      }
    }
  });
}

/**
 * Runs independent offline detectors over the submitted URL.
 * It never resolves DNS, opens sockets, fetches a page, or follows a redirect.
 * Query values are inspected transiently where required and are never emitted.
 */
export function scanUrlWithEngines(input: unknown): MultiEngineScanResult {
  const base = scanUrl(input);
  const validation = validateSubmittedUrl(input);
  const raw = typeof input === "string" ? input.trim() : "";
  const extraFindings: ScanFinding[] = [];
  const executions: EngineExecution[] = [{
    id: "static-url-rules",
    name: "Static URL Heuristic Engine",
    version: "1.0.0",
    status: validation.ok ? "COMPLETED" : "SKIPPED_INVALID",
    findingCount: base.findings.length
  }];

  for (const detector of DETECTORS) {
    if (!validation.ok) {
      executions.push({
        id: detector.id,
        name: detector.name,
        version: detector.version,
        status: "SKIPPED_INVALID",
        findingCount: 0
      });
      continue;
    }

    const results = detector.run(raw, validation.hostname);
    extraFindings.push(...results);
    executions.push({
      id: detector.id,
      name: detector.name,
      version: detector.version,
      status: "COMPLETED",
      findingCount: results.length
    });
  }

  // The base engine's broad brand-token signal is superseded by the
  // stronger domain-boundary finding, so the same brand evidence is not scored twice.
  const hasBrandDomainMismatch = extraFindings.some(
    (item) => item.code === "BRAND_DOMAIN_SUFFIX_MISMATCH"
  );
  const baseFindings = hasBrandDomainMismatch
    ? base.findings.filter((item) => item.code !== "BRAND_NAME_IN_HOST")
    : base.findings;
  const staticEngineExecution = executions.find((item) => item.id === "static-url-rules");
  if (staticEngineExecution) staticEngineExecution.findingCount = baseFindings.length;

  const seen = new Set<string>();
  const findings = [...baseFindings, ...extraFindings].filter((item) => {
    if (seen.has(item.code)) return false;
    seen.add(item.code);
    return true;
  });

  const riskScore = validation.ok
    ? Math.min(100, findings.reduce((total, item) => total + item.points, 0))
    : base.riskScore;
  const verdict = !validation.ok
    ? "INVALID"
    : riskScore >= 40 ? "HIGH_RISK" : riskScore >= 20 ? "SUSPICIOUS" : "LOW_RISK";

  return {
    ...base,
    engineSuite: "DLI_MULTI_ENGINE_V1",
    analysisEngines: executions,
    findings,
    riskScore,
    verdict
  };
}
