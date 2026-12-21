import type { AgentOptions } from "node:http";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";
import type { ResolvedAddress } from "./dns-validation";

type LookupOptions = number | { family?: number; all?: boolean };
type LookupCallback = (
  error: NodeJS.ErrnoException | null,
  address: string | ResolvedAddress[],
  family?: number
) => void;

function normalizeHost(value: string): string {
  return value.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
}

function isPublic(address: ResolvedAddress): boolean {
  const actualFamily = isIP(address.address);
  if (actualFamily === 0 || actualFamily !== address.family) return false;
  try {
    return ipaddr.process(address.address).range() === "unicast";
  } catch {
    return false;
  }
}

/**
 * Creates a Node.js HTTP(S) lookup callback backed only by a previously
 * validated DNS answer set. It refuses a hostname mismatch and never performs
 * another DNS lookup. Create a short-lived, non-keepalive Agent per target.
 *
 * This does not control Chromium/Playwright networking. Browser traffic must
 * use a separate egress proxy with connection-time address enforcement.
 */
export function createPinnedLookup(
  expectedHostname: string,
  validatedAddresses: readonly ResolvedAddress[]
): NonNullable<AgentOptions["lookup"]> {
  const normalizedExpected = normalizeHost(expectedHostname);

  if (!normalizedExpected || validatedAddresses.length === 0) {
    throw new Error("A hostname and at least one validated address are required.");
  }

  if (!validatedAddresses.every(isPublic)) {
    throw new Error("Pinned address set contains a non-public or invalid address.");
  }

  const pinned = validatedAddresses.map((item) => ({
    address: item.address,
    family: item.family
  }));

  const lookup = (
    hostname: string,
    options: LookupOptions,
    callback: LookupCallback
  ): void => {
    if (normalizeHost(hostname) !== normalizedExpected) {
      const error = Object.assign(new Error("Pinned hostname mismatch."), {
        code: "ENOTFOUND"
      }) as NodeJS.ErrnoException;
      callback(error, "");
      return;
    }

    const requestedFamily = typeof options === "number"
      ? options
      : options?.family || 0;
    const candidates = requestedFamily
      ? pinned.filter((item) => item.family === requestedFamily)
      : pinned;

    if (candidates.length === 0) {
      const error = Object.assign(new Error("No pinned address matches the requested family."), {
        code: "ENOTFOUND"
      }) as NodeJS.ErrnoException;
      callback(error, "");
      return;
    }

    if (typeof options === "object" && options?.all) {
      callback(null, candidates);
      return;
    }

    const selected = candidates[0];
    if (!selected) {
      const error = Object.assign(new Error("No pinned address is available."), {
        code: "ENOTFOUND"
      }) as NodeJS.ErrnoException;
      callback(error, "");
      return;
    }
    callback(null, selected.address, selected.family);
  };

  return lookup as NonNullable<AgentOptions["lookup"]>;
}
