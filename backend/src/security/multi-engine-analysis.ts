import { scanUrl, type ScanFinding, type UrlScanResult } from "./url-scan-engine";
import { validateSubmittedUrl } from "./url-validation";
import { ADVANCED_URL_DETECTORS } from "./advanced-url-detectors";
import { assessRisk } from "./risk-scoring";

export type EngineState = "COMPLETED" | "SKIPPED_INVALID" | "FAILED";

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
  riskAssessment: ReturnType<typeof assessRisk>;
  report: {
    version: "DLI_SCAN_REPORT_V1";
    generatedAt: string;
    summary: {
      riskLevel: ReturnType<typeof assessRisk>["level"];
      riskScore: number | null;
      findingCount: number;
      completedEngines: number;
      skippedEngines: number;
      failedEngines: number;
      statement: string;
    };
    coverage: { performed: string[]; notPerformed: string[]; notConfigured: string[] };
    findingEvidence: Array<{ ruleCode: string; engineId: string; severity: string; title: string; explanation: string }>;
    failedEngines: Array<{ engineId: string; failureCode: "ENGINE_EXECUTION_FAILED" }>;
    recommendations: string[];
    limitations: string[];
  };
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

/** Execute one detector in isolation. Failure metadata is deliberately generic. */
export function executeDetectorSafely(
  detector: Detector,
  raw: string,
  hostname: string
): { status: "COMPLETED" | "FAILED"; findings: ScanFinding[] } {
  try {
    const findings = detector.run(raw, hostname);
    if (!Array.isArray(findings)) throw new TypeError("Detector returned a non-array result");
    return { status: "COMPLETED", findings };
  } catch {
    return { status: "FAILED", findings: [] };
  }
}

function isOfficialBrandHostname(hostname: string): boolean {
  return Object.values(OFFICIAL_BRAND_DOMAINS).some((domains) =>
    domains.some((domain) => hostname === domain || hostname.endsWith("." + domain))
  );
}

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
    run: (raw, hostname) => detector.run({ raw, hostname, parsed: new URL(raw) })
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
  const failedEngineIds: string[] = [];
  const findingEngineByCode = new Map<string, string>();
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

    const outcome = executeDetectorSafely(detector, raw, validation.hostname);
    if (outcome.status === "FAILED") {
      failedEngineIds.push(detector.id);
      executions.push({
        id: detector.id,
        name: detector.name,
        version: detector.version,
        status: "FAILED",
        findingCount: 0
      });
      continue;
    }
    extraFindings.push(...outcome.findings);
    for (const item of outcome.findings) findingEngineByCode.set(item.code, detector.id);
    executions.push({
      id: detector.id,
      name: detector.name,
      version: detector.version,
      status: "COMPLETED",
      findingCount: outcome.findings.length
    });
  }

  // The base engine's broad brand-token signal is superseded by the
  // stronger domain-boundary finding, so the same brand evidence is not scored twice.
  const hasBrandDomainMismatch = extraFindings.some(
    (item) => item.code === "BRAND_DOMAIN_SUFFIX_MISMATCH"
  );
  const suppressBroadBrandToken = hasBrandDomainMismatch || (validation.ok && isOfficialBrandHostname(validation.hostname));
  const baseFindings = suppressBroadBrandToken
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

  const riskAssessment = assessRisk(findings, validation.ok);
  const riskScore = riskAssessment.score;
  const verdict = !validation.ok
    ? "INVALID"
    : riskAssessment.level === "HIGH" || riskAssessment.level === "CRITICAL"
      ? "HIGH_RISK"
      : riskAssessment.level === "MEDIUM" ? "SUSPICIOUS" : "LOW_RISK";

  const completedEngines = executions.filter((item) => item.status === "COMPLETED").length;
  const skippedEngines = executions.filter((item) => item.status === "SKIPPED_INVALID").length;
  const failedEngines = executions.filter((item) => item.status === "FAILED").length;
  const performed = [
    validation.ok ? "URL syntax and hostname validation — passed" : "URL syntax validation — failed",
    ...executions.filter((item) => item.status === "COMPLETED")
      .map((item) => item.name + " — completed; " + item.findingCount + " findings")
  ];
  const notPerformed = [
    "DNS resolution",
    "HTTP page retrieval",
    "Actual redirect following",
    "TLS certificate inspection",
    "Malware or downloaded-file analysis",
    "Isolated browser rendering and JavaScript inspection"
  ];
  const notConfigured = ["External domain/IP reputation feeds"];
  const recommendations = !validation.ok
    ? ["Correct the URL format and submit it again. No risk score was calculated because validation failed."]
    : riskAssessment.level === "CRITICAL" || riskAssessment.level === "HIGH"
      ? ["Do not open the destination or enter credentials until it has been independently verified.", "Verify the registered domain using a trusted bookmark or a separately obtained official address."]
      : riskAssessment.level === "MEDIUM"
        ? ["Treat the URL cautiously and verify the registered domain independently.", "Do not submit passwords, one-time codes, payment details or session information through an unverified link."]
        : ["No weighted indicators matched the current offline rules; this is not a safety certification.", "Use a trusted bookmark or independently verify the destination before entering sensitive information."];

  return {
    ...base,
    engineSuite: "DLI_MULTI_ENGINE_V1",
    analysisEngines: executions,
    findings,
    riskScore,
    verdict,
    riskAssessment,
    report: {
      version: "DLI_SCAN_REPORT_V1",
      generatedAt: base.inspectedAt,
      summary: {
        riskLevel: riskAssessment.level,
        riskScore: riskAssessment.score,
        findingCount: findings.length,
        completedEngines,
        skippedEngines,
        failedEngines,
        statement: !validation.ok
          ? "The URL failed validation. A risk score was not calculated."
          : "This is a limited, offline heuristic assessment. A low score does not prove the destination is safe."
      },
      coverage: {
        performed,
        notPerformed: validation.ok ? notPerformed : ["Security analysis was skipped because URL validation failed."],
        notConfigured
      },
      findingEvidence: findings.map((item) => ({
        ruleCode: item.code,
        engineId: findingEngineByCode.get(item.code) || "static-url-rules",
        severity: item.severity,
        title: item.title,
        explanation: item.detail
      })),
      failedEngines: failedEngineIds.map((engineId) => ({ engineId, failureCode: "ENGINE_EXECUTION_FAILED" as const })),
      recommendations,
      limitations: [
        "The submitted destination was not contacted, fetched, rendered or executed.",
        "Redirect-style URL parameters are inspected as text; redirects are not followed.",
        "Finding evidence contains rule explanations only; raw URL paths and query values are not included.",
        "Risk score is a deterministic heuristic, not a probability of compromise or a guarantee of safety."
      ]
    }
  };
}
