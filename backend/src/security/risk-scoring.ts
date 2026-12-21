import type { ScanFinding } from "./url-scan-engine";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNSCORABLE";

export interface RiskBreakdownItem {
  category: string;
  score: number;
  findingCodes: string[];
}

export interface RiskAssessment {
  score: number | null;
  level: RiskLevel;
  label: string;
  confidence: "LIMITED";
  model: "DLI_CATEGORY_WEIGHTED_V1";
  breakdown: RiskBreakdownItem[];
  topFactors: string[];
}

function categoryFor(code: string): string {
  const value = code.toUpperCase();
  if (/BRAND|TYPOSQUAT|DOMAIN_IMPERSONATION/.test(value)) return "Domain impersonation";
  if (/CREDENTIAL|PHISH|LOGIN|PASSWORD|SENSITIVE_ACTION/.test(value)) return "Credential and phishing signals";
  if (/REDIRECT/.test(value)) return "Redirect patterns";
  if (/OBFUSCAT|ENCOD|PUNYCODE|IDN/.test(value)) return "URL obfuscation";
  if (/TOKEN|SECRET|QUERY_EXPOSURE|SENSITIVE_QUERY/.test(value)) return "Sensitive data exposure";
  if (/DOWNLOAD|EXECUTABLE|FILE_EXTENSION/.test(value)) return "Download intent";
  if (/APP_SCHEME|CUSTOM_SCHEME/.test(value)) return "Embedded app scheme";
  if (/HTTP|IP_LITERAL|SUBDOMAIN|HOSTNAME/.test(value)) return "Transport and hostname";
  return "Other URL indicators";
}

export function assessRisk(findings: ScanFinding[], valid = true): RiskAssessment {
  if (!valid) {
    return {
      score: null,
      level: "UNSCORABLE",
      label: "Not scored — URL validation failed",
      confidence: "LIMITED",
      model: "DLI_CATEGORY_WEIGHTED_V1",
      breakdown: [],
      topFactors: ["The submitted URL did not pass validation; security analysis was skipped."]
    };
  }

  const grouped = new Map<string, ScanFinding[]>();
  for (const item of findings) {
    const points = Number.isFinite(item.points) ? Math.max(0, Math.min(100, item.points)) : 0;
    if (points <= 0) continue;
    const category = categoryFor(item.code);
    const list = grouped.get(category) ?? [];
    list.push({ ...item, points });
    grouped.set(category, list);
  }

  const breakdown = [...grouped.entries()].map(([category, items]) => {
    const ordered = items.map((item) => item.points).sort((a, b) => b - a);
    // Correlated signals in one category are discounted to reduce double-counting.
    const strongest = ordered[0] ?? 0;
    const score = Math.min(100, strongest + Math.round(ordered.slice(1).reduce((sum, value) => sum + value, 0) * 0.25));
    return { category, score, findingCodes: items.map((item) => item.code) };
  }).sort((a, b) => b.score - a.score);

  const score = Math.min(100, breakdown.reduce((sum, item) => sum + item.score, 0));
  const level: RiskLevel = score >= 70 ? "CRITICAL" : score >= 40 ? "HIGH" : score >= 20 ? "MEDIUM" : "LOW";
  const labels: Record<RiskLevel, string> = {
    LOW: "Low risk indicators",
    MEDIUM: "Medium risk indicators",
    HIGH: "High risk indicators",
    CRITICAL: "Critical risk indicators",
    UNSCORABLE: "Not scored"
  };
  const topFactors = breakdown.slice(0, 3).map((item) => item.category + " (" + item.score + " points)");
  if (topFactors.length === 0) topFactors.push("No weighted indicators matched the current offline rule set.");
  return {
    score,
    level,
    label: labels[level],
    confidence: "LIMITED",
    model: "DLI_CATEGORY_WEIGHTED_V1",
    breakdown,
    topFactors
  };
}
