import { chromium } from "playwright";
import { isIP } from "node:net";
import { validateLiveNetworkTarget } from "./network-target-policy";

export type BrowserInspectionStatus = "COMPLETED" | "BLOCKED" | "FAILED" | "NOT_CONFIGURED";
export interface BrowserInspectionResult {
  status: BrowserInspectionStatus;
  engine: "DLI_ISOLATED_BROWSER_V1";
  browserSandbox: "ENABLED" | "DISABLED_CONTAINER_ONLY";
  dns: "ENFORCED_BY_EGRESS_PROXY" | "UNKNOWN" | "NOT_PERFORMED";
  http: "COMPLETED" | "BLOCKED" | "FAILED" | "NOT_PERFORMED";
  tls: "PASSED" | "FAILED" | "UNKNOWN" | "NOT_PERFORMED";
  redirects: number;
  finalHostname: string | null;
  statusCode: number | null;
  contentType: string | null;
  pageTitle: string | null;
  indicators: {
    passwordFields: number;
    forms: number;
    externalFormActions: number;
    externalLinks: number;
    iframeCount: number;
    scriptCount: number;
    urgencyLanguage: boolean;
  };
  limitations: string[];
}

export type BrowserRequestDecision =
  | { allowed: true }
  | { allowed: false; code: "INVALID_OR_UNSAFE_TARGET" | "HTTPS_REQUIRED" | "HTTPS_DOWNGRADE_BLOCKED" | "HTTP_METHOD_BLOCKED" | "REDIRECT_LIMIT_EXCEEDED" };

/** Pure policy used for every top-level, redirect and subresource request. */
export function validateBrowserRequest(
  url: string,
  method: string,
  redirectDepth: number,
  previousUrl?: string
): BrowserRequestDecision {
  if (redirectDepth > 5) return { allowed: false, code: "REDIRECT_LIMIT_EXCEEDED" };
  if (method !== "GET" && method !== "HEAD") return { allowed: false, code: "HTTP_METHOD_BLOCKED" };
  let previousScheme: string | undefined;
  if (previousUrl) {
    try { previousScheme = new URL(previousUrl).protocol; }
    catch { return { allowed: false, code: "INVALID_OR_UNSAFE_TARGET" }; }
  }
  const target = validateLiveNetworkTarget(url, previousScheme);
  if (target.ok) return { allowed: true };
  if (target.code === "HTTPS_REQUIRED") return { allowed: false, code: "HTTPS_REQUIRED" };
  if (target.code === "HTTPS_DOWNGRADE_BLOCKED") return { allowed: false, code: "HTTPS_DOWNGRADE_BLOCKED" };
  return { allowed: false, code: "INVALID_OR_UNSAFE_TARGET" };
}

function proxyConfiguration(): { server: string; host: string } | null {
  const value = process.env.DLI_EGRESS_PROXY_URL;
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" || parsed.username || parsed.password ||
        parsed.pathname !== "/" || parsed.search || parsed.hash || isIP(parsed.hostname) === 0) return null;
    return { server: parsed.toString().replace(/\/$/, ""), host: parsed.hostname };
  } catch {
    return null;
  }
}

function emptyResult(status: BrowserInspectionStatus): BrowserInspectionResult {
  return {
    status,
    engine: "DLI_ISOLATED_BROWSER_V1",
    browserSandbox: process.env.DLI_CHROMIUM_SANDBOX === "false" ? "DISABLED_CONTAINER_ONLY" : "ENABLED",
    dns: status === "NOT_CONFIGURED" ? "NOT_PERFORMED" : "UNKNOWN",
    http: status === "NOT_CONFIGURED" ? "NOT_PERFORMED" : "FAILED",
    tls: status === "NOT_CONFIGURED" ? "NOT_PERFORMED" : "UNKNOWN",
    redirects: 0,
    finalHostname: null,
    statusCode: null,
    contentType: null,
    pageTitle: null,
    indicators: {
      passwordFields: 0, forms: 0, externalFormActions: 0,
      externalLinks: 0, iframeCount: 0, scriptCount: 0,
      urgencyLanguage: false
    },
    limitations: [
      "Browser inspection is a bounded snapshot, not a malware verdict.",
      "Images, media, fonts, downloads, service workers and non-GET/HEAD requests are blocked.",
      "The page is not logged into, forms are never submitted, and user-provided credentials are never collected.",
      ...(process.env.DLI_CHROMIUM_SANDBOX === "false"
        ? ["Chromium's internal sandbox is disabled; the restricted worker container is the process isolation boundary."]
        : [])
    ]
  };
}

/**
 * One disposable browser context per scan. All external requests must use the
 * HTTPS CONNECT proxy; the worker itself has no external network attachment.
 */
export async function inspectPageInBrowser(input: unknown): Promise<BrowserInspectionResult> {
  const target = validateLiveNetworkTarget(input);
  if (!target.ok) {
    const result = emptyResult("BLOCKED");
    result.http = "BLOCKED";
    result.tls = "NOT_PERFORMED";
    return result;
  }

  const proxy = proxyConfiguration();
  if (!proxy) return emptyResult("NOT_CONFIGURED");

  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  let blockedCode: string | null = null;
  let redirects = 0;
  const result = emptyResult("FAILED");

  try {
    browser = await chromium.launch({
      headless: true,
      chromiumSandbox: process.env.DLI_CHROMIUM_SANDBOX !== "false",
      env: {
        PATH: process.env.PATH || "",
        HOME: process.env.HOME || "/tmp",
        TMPDIR: process.env.TMPDIR || "/tmp",
        LANG: process.env.LANG || "C.UTF-8"
      },
      proxy: { server: proxy.server },
      args: [
        "--disable-quic",
        "--disable-background-networking",
        "--disable-features=NetworkPrediction,PrefetchPrivacyChanges",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE " + proxy.host
      ]
    });
    const context = await browser.newContext({
      acceptDownloads: false,
      serviceWorkers: "block",
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true
    });
    await context.routeWebSocket("**/*", (webSocket) => {
      webSocket.close();
    });
    await context.route("**/*", async (route) => {
      const request = route.request();
      let depth = 0;
      for (let previous = request.redirectedFrom(); previous; previous = previous.redirectedFrom()) depth += 1;
      const decision = validateBrowserRequest(
        request.url(),
        request.method(),
        depth,
        request.redirectedFrom()?.url()
      );
      if (!decision.allowed) {
        blockedCode = decision.code;
        await route.abort("blockedbyclient");
        return;
      }
      // Keep the inspection bounded and avoid downloading unnecessary assets.
      if (["image", "media", "font"].includes(request.resourceType())) {
        await route.abort("blockedbyclient");
        return;
      }
      await route.continue();
    });

    const page = await context.newPage();
    page.setDefaultNavigationTimeout(12_000);
    page.on("popup", (popup) => { void popup.close(); });
    page.on("request", (request) => {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame() && request.redirectedFrom()) redirects += 1;
    });

    const response = await page.goto(target.url.toString(), {
      waitUntil: "domcontentloaded",
      timeout: 12_000
    });
    const details = response ? await response.securityDetails() : null;
    const pageData = await page.evaluate(() => {
      const forms = [...document.forms];
      const links = [...document.querySelectorAll("a[href]")];
      const externalFormActions = forms.filter((form) => {
        try { return new URL(form.action, location.href).origin !== location.origin; }
        catch { return false; }
      }).length;
      const externalLinks = links.filter((link) => {
        try { return new URL((link as HTMLAnchorElement).href).origin !== location.origin; }
        catch { return false; }
      }).length;
      const text = (document.body?.innerText || "").slice(0, 20_000);
      return {
        title: (document.title || "").slice(0, 200),
        passwordFields: document.querySelectorAll('input[type="password"]').length,
        forms: forms.length,
        externalFormActions,
        externalLinks,
        iframeCount: document.querySelectorAll("iframe").length,
        scriptCount: document.scripts.length,
        urgencyLanguage: /urgent|immediately|account suspended|verify your account|limited time|act now/i.test(text)
      };
    });

    result.status = "COMPLETED";
    result.dns = "ENFORCED_BY_EGRESS_PROXY";
    result.http = response ? "COMPLETED" : "FAILED";
    result.tls = details ? "PASSED" : "UNKNOWN";
    result.redirects = redirects;
    try { result.finalHostname = new URL(page.url()).hostname; } catch { result.finalHostname = null; }
    result.statusCode = response?.status() ?? null;
    result.contentType = response?.headers()["content-type"]?.slice(0, 160) ?? null;
    result.pageTitle = pageData.title || null;
    result.indicators = {
      passwordFields: pageData.passwordFields,
      forms: pageData.forms,
      externalFormActions: pageData.externalFormActions,
      externalLinks: pageData.externalLinks,
      iframeCount: pageData.iframeCount,
      scriptCount: pageData.scriptCount,
      urgencyLanguage: pageData.urgencyLanguage
    };
    await context.close();
    return result;
  } catch {
    result.status = blockedCode ? "BLOCKED" : "FAILED";
    result.dns = "UNKNOWN";
    result.http = blockedCode ? "BLOCKED" : "FAILED";
    result.tls = "UNKNOWN";
    result.redirects = redirects;
    result.limitations.push(blockedCode
      ? "A request was blocked by the HTTPS-only browser egress policy."
      : "The browser could not complete navigation within the configured limits.");
    return result;
  } finally {
    await browser?.close().catch(() => undefined);
  }
}


export function isBrowserProxyConfigured(): boolean {
  return proxyConfiguration() !== null;
}
