import type { ScanFinding } from "./url-scan-engine";

export interface UrlDetectorContext {
  raw: string;
  hostname: string;
  parsed: URL;
}

function finding(code: string, severity: ScanFinding["severity"], title: string, detail: string, points: number): ScanFinding {
  return { code, severity, title, detail, points };
}

const OFFICIAL_DOMAINS = [
  "paypal.com", "microsoft.com", "live.com", "office.com", "apple.com",
  "icloud.com", "google.com", "youtube.com", "gmail.com", "facebook.com",
  "fb.com", "instagram.com", "whatsapp.com", "amazon.com", "netflix.com",
  "telegram.org", "binance.com"
];

function editDistance(a: string, b: string): number {
  const previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let diagonal = previous[0] ?? i - 1;
    previous[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const above = previous[j] ?? j;
      const left = previous[j - 1] ?? j - 1;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      previous[j] = Math.min(above + 1, left + 1, diagonal + cost);
      diagonal = above;
    }
  }
  return previous[b.length] ?? Number.MAX_SAFE_INTEGER;
}

function registrableCandidate(hostname: string): string {
  const labels = hostname.toLowerCase().split(".").filter(Boolean);
  return labels.length >= 2 ? labels.slice(-2).join(".") : hostname.toLowerCase();
}

/** Detects near-match registered hostnames; exact brand-domain embedding is handled by the existing impersonation engine. */
export function detectTyposquatting({ hostname }: UrlDetectorContext): ScanFinding[] {
  const candidate = registrableCandidate(hostname);
  for (const official of OFFICIAL_DOMAINS) {
    if (candidate === official || candidate.endsWith("." + official)) continue;
    const distance = editDistance(candidate, official);
    if (distance > 1 || Math.abs(candidate.length - official.length) > 1) continue;
    return [finding(
      "DOMAIN_TYPOSQUATTING_SIMILARITY",
      "high",
      "Hostname closely resembles a known brand domain",
      "The registered-host candidate differs from a monitored official domain by one character. This is a similarity signal, not proof of ownership or malicious intent.",
      28
    )];
  }
  return [];
}

/** Identifies phishing-style urgency and reward lures without duplicating credential-parameter or brand-domain findings. */
export function detectPhishingLures({ hostname, parsed }: UrlDetectorContext): ScanFinding[] {
  const text = (hostname + " " + parsed.pathname).toLowerCase();
  const lurePatterns = [
    /(?:urgent|immediately|suspend(?:ed)?|locked|expire[sd]?)[-_]?(?:account|access|verify)?/,
    /(?:free|claim|winner|prize|reward|gift)[-_]?(?:bonus|claim|reward|now|offer)?/,
    /(?:security|identity)[-_]?(?:alert|check|review|update)/
  ];
  const matched = lurePatterns.some((pattern) => pattern.test(text));
  if (!matched) return [];
  return [finding(
    "PHISHING_LURE_LANGUAGE",
    "medium",
    "Phishing-style lure language in URL",
    "The hostname or path contains urgency, account-lock, identity-alert, or reward-bait language commonly used in deceptive links. Page content was not fetched.",
    16
  )];
}

/** Detects likely secrets embedded in query values, but never returns or persists those values. */
export function detectSensitiveQueryExposure({ parsed }: UrlDetectorContext): ScanFinding[] {
  const secretLike = /^(?:eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN(?: RSA)? PRIVATE KEY-----)$/;
  for (const value of parsed.searchParams.values()) {
    if (secretLike.test(value) || (value.length >= 40 && /^[A-Za-z0-9_-]+$/.test(value))) {
      return [finding(
        "POSSIBLE_SECRET_IN_URL",
        "high",
        "Possible secret or token embedded in URL",
        "A query value matches a high-entropy token or known credential format. The value is deliberately omitted from all findings and logs; rotate it if it is a real credential.",
        30
      )];
    }
  }
  return [];
}

/** Detects executable/package download intent from the URL path only; it does not download or inspect a file. */
export function detectDownloadIntent({ parsed }: UrlDetectorContext): ScanFinding[] {
  if (!/\.(?:apk|exe|msi|dll|scr|bat|cmd|ps1|dmg|pkg|iso)(?:$|\/)/i.test(parsed.pathname)) return [];
  return [finding(
    "EXECUTABLE_DOWNLOAD_PATH",
    "medium",
    "URL points to an executable or installable file type",
    "The path ends in a file extension commonly used for software installation or execution. DLI has not downloaded, opened, or malware-scanned the file.",
    18
  )];
}

/** Inspects nested app/deep-link targets carried inside an otherwise valid web URL. */
export function detectEmbeddedAppScheme({ parsed }: UrlDetectorContext): ScanFinding[] {
  for (const value of parsed.searchParams.values()) {
    const decoded = value.slice(0, 2048);
    if (/^(?:intent:|[a-z][a-z0-9+.-]{1,31}:\/\/)/i.test(decoded) &&
        !/^https?:\/\//i.test(decoded)) {
      return [finding(
        "EMBEDDED_CUSTOM_APP_SCHEME",
        "medium",
        "Custom application scheme embedded in URL",
        "A query value contains a non-web application scheme or Android intent URI. DLI did not launch the app or resolve the embedded target.",
        18
      )];
    }
  }
  return [];
}

export const ADVANCED_URL_DETECTORS = [
  { id: "phishing-lure", name: "Phishing Lure Detection Engine", version: "1.0.0", run: detectPhishingLures },
  { id: "typosquatting", name: "Domain Typosquatting Engine", version: "1.0.0", run: detectTyposquatting },
  { id: "sensitive-query-exposure", name: "Sensitive URL Exposure Engine", version: "1.0.0", run: detectSensitiveQueryExposure },
  { id: "download-intent", name: "Download Intent Analysis Engine", version: "1.0.0", run: detectDownloadIntent },
  { id: "embedded-app-scheme", name: "Embedded App Scheme Engine", version: "1.0.0", run: detectEmbeddedAppScheme }
] as const;
