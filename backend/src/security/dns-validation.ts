import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

export interface ResolvedAddress {
  address: string;
  family: number;
}

export type DnsResolver = (
  hostname: string,
  options: { all: true; verbatim: true }
) => Promise<ResolvedAddress[]>;

export type DnsValidationResult =
  | { ok: true; addresses: ResolvedAddress[] }
  | {
      ok: false;
      code: "invalid_hostname" | "dns_resolution_failed" |
        "no_dns_answers" | "non_public_dns_answer";
    };

function isPublicAddress(address: string, family: number): boolean {
  const actualFamily = isIP(address);
  if (actualFamily === 0 || actualFamily !== family) return false;

  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

/**
 * Validates the complete resolver answer set. A single non-public answer
 * rejects the hostname; filtering unsafe answers is deliberately forbidden.
 *
 * The returned addresses are candidates to pin to the eventual socket.
 * This helper alone does not establish a safe connection. The worker must
 * force the socket to use one of these exact addresses and re-run this policy
 * for redirects, retries, and subresources.
 */
export async function resolvePublicHost(
  hostname: string,
  resolver: DnsResolver = dnsLookup as DnsResolver
): Promise<DnsValidationResult> {
  if (typeof hostname !== "string" || !hostname.trim()) {
    return { ok: false, code: "invalid_hostname" };
  }

  const normalized = hostname.trim().replace(/^\[|\]$/g, "").toLowerCase();

  if (isIP(normalized) !== 0) {
    const family = isIP(normalized);
    if (!isPublicAddress(normalized, family)) {
      return { ok: false, code: "non_public_dns_answer" };
    }
    return { ok: true, addresses: [{ address: normalized, family }] };
  }

  let answers: ResolvedAddress[];
  try {
    answers = await resolver(normalized, { all: true, verbatim: true });
  } catch {
    return { ok: false, code: "dns_resolution_failed" };
  }

  if (!Array.isArray(answers) || answers.length === 0) {
    return { ok: false, code: "no_dns_answers" };
  }

  const unique = new Map<string, ResolvedAddress>();
  for (const answer of answers) {
    if (
      !answer ||
      typeof answer.address !== "string" ||
      !isPublicAddress(answer.address, answer.family)
    ) {
      return { ok: false, code: "non_public_dns_answer" };
    }
    unique.set(answer.address, answer);
  }

  return { ok: true, addresses: [...unique.values()] };
}
