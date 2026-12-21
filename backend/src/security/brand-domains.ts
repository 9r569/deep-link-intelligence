export const OFFICIAL_BRAND_DOMAINS: Readonly<Record<string, readonly string[]>> = {
  paypal: ["paypal.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"],
  apple: ["apple.com", "icloud.com"],
  google: ["google.com", "google.co.uk", "googleapis.com", "googleusercontent.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  amazon: ["amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com"],
  netflix: ["netflix.com"],
  telegram: ["telegram.org", "t.me"],
  binance: ["binance.com"]
};

export interface BrandDomainClassification {
  officialBrands: string[];
  unverifiedBrandTerms: string[];
}

/**
 * Exact suffix matching only: a domain is official when it is the listed
 * domain itself or a subdomain of it. This is a curated starter registry,
 * not a complete or authoritative brand-domain database.
 */
export function classifyBrandHostname(hostname: string): BrandDomainClassification {
  const host = hostname.toLowerCase().replace(/\\.$/, "");
  const labels = host.split(".");
  const officialBrands: string[] = [];
  const unverifiedBrandTerms: string[] = [];

  for (const [brand, domains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    const isOfficial = domains.some((domain) => host === domain || host.endsWith("." + domain));
    if (isOfficial) {
      officialBrands.push(brand);
      continue;
    }

    if (labels.some((label) => label.includes(brand))) {
      unverifiedBrandTerms.push(brand);
    }
  }

  return { officialBrands, unverifiedBrandTerms };
}
