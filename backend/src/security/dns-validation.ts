import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

export interface ResolvedAddress {
  address: string;
  family: number;
}

export type DnsResolver = (
  hostname: string,
  options: { all: true; verbatim: true },
  signal?: AbortSignal
) => Promise<ResolvedAddress[]>;

export type DnsValidationResult =
  | { ok: true; addresses: ResolvedAddress[] }
  | {
      ok: false;
      code: "invalid_hostname" | "dns_resolution_failed" |
        "no_dns_answers" | "non_public_dns_answer" | "too_many_dns_answers";
    };

const MAX_DNS_ANSWERS = 64;
const DNS_QUERY_TIMEOUT_MS = 3_000;

function errorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null || !("code" in error)) return undefined;
  return typeof error.code === "string" ? error.code : undefined;
}

async function resolveAddressFamily(
  resolver: Resolver,
  hostname: string,
  family: 4 | 6
): Promise<ResolvedAddress[]> {
  try {
    const records = family === 4
      ? await resolver.resolve4(hostname)
      : await resolver.resolve6(hostname);
    return records.map((address) => ({ address, family }));
  } catch (error) {
    // A host may legitimately publish only A or only AAAA records.
    if (errorCode(error) === "ENODATA") return [];
    throw error;
  }
}

/**
 * Uses a per-host resolver so cancellation cannot terminate another request's
 * DNS queries. A and AAAA are queried independently and in parallel. The
 * resolver.cancel() method aborts both outstanding queries on timeout or
 * client disconnect.
 */
const defaultDnsResolver: DnsResolver = async (hostname, _options, signal) => {
  const resolver = new Resolver({ timeout: DNS_QUERY_TIMEOUT_MS, tries: 1 });
  const cancel = () => resolver.cancel();

  if (signal?.aborted) {
    resolver.cancel();
    throw new Error("DNS resolution cancelled.");
  }

  signal?.addEventListener("abort", cancel, { once: true });
  try {
    const [ipv4, ipv6] = await Promise.all([
      resolveAddressFamily(resolver, hostname, 4),
      resolveAddressFamily(resolver, hostname, 6)
    ]);
    if (signal?.aborted) throw new Error("DNS resolution cancelled.");
    return [...ipv4, ...ipv6];
  } finally {
    signal?.removeEventListener("abort", cancel);
  }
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
 * for redirects and subresources.
 */
export async function resolvePublicHost(
  hostname: string,
  resolver: DnsResolver = defaultDnsResolver,
  signal?: AbortSignal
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
    answers = await resolver(normalized, { all: true, verbatim: true }, signal);
  } catch {
    return { ok: false, code: "dns_resolution_failed" };
  }

  if (!Array.isArray(answers) || answers.length === 0) {
    return { ok: false, code: "no_dns_answers" };
  }
  if (answers.length > MAX_DNS_ANSWERS) {
    return { ok: false, code: "too_many_dns_answers" };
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
