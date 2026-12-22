import { validateSubmittedUrl } from "./url-validation";

export type LiveTargetPolicyError = "INVALID_TARGET" | "HTTPS_REQUIRED" | "HTTPS_DOWNGRADE_BLOCKED";
export type LiveTargetPolicyResult =
  | { ok: true; url: URL; hostname: string }
  | { ok: false; code: LiveTargetPolicyError };

/** Active inspection is HTTPS-only; HTTP and HTTPS downgrade hops are blocked before connecting. */
export function validateLiveNetworkTarget(input: unknown, previousScheme?: string): LiveTargetPolicyResult {
  if (typeof input !== "string") return { ok: false, code: "INVALID_TARGET" };
  const validation = validateSubmittedUrl(input);
  if (!validation.ok) return { ok: false, code: "INVALID_TARGET" };
  if (validation.scheme !== "https:") {
    return { ok: false, code: previousScheme === "https:" ? "HTTPS_DOWNGRADE_BLOCKED" : "HTTPS_REQUIRED" };
  }
  try {
    return { ok: true, url: new URL(input.trim()), hostname: validation.hostname };
  } catch {
    return { ok: false, code: "INVALID_TARGET" };
  }
}
