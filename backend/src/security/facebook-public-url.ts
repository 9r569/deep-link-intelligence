export type FacebookPublicUrlResult =
  | { isFacebookHost: false; ok: true }
  | { isFacebookHost: true; ok: true; hostname: string }
  | { isFacebookHost: true; ok: false; code: "FACEBOOK_PUBLIC_URL_REQUIRED" | "FACEBOOK_PRIVATE_ROUTE_BLOCKED" };

const FACEBOOK_HOSTS = new Set([
  "facebook.com",
  "www.facebook.com",
  "m.facebook.com",
  "mbasic.facebook.com",
  "fb.watch"
]);

const PRIVATE_ROUTE_SEGMENTS = new Set([
  "login", "checkpoint", "recover", "settings", "messages",
  "messenger", "friends", "privacy", "security", "notifications",
  "help", "business", "ads", "developer"
]);

/**
 * Restrict Facebook inspection to public-facing page/post URL shapes.
 * This is a URL-scope guard, not proof that content is public: the remote
 * site may still require login or deny automated access.
 */
export function validatePublicFacebookUrl(url: URL): FacebookPublicUrlResult {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!FACEBOOK_HOSTS.has(hostname)) return { isFacebookHost: false, ok: true };

  const segments = url.pathname.split("/").filter(Boolean).map((part) => part.toLowerCase());
  if (segments.length === 0) {
    return { isFacebookHost: true, ok: false, code: "FACEBOOK_PUBLIC_URL_REQUIRED" };
  }

  if (segments.some((segment) => PRIVATE_ROUTE_SEGMENTS.has(segment))) {
    return { isFacebookHost: true, ok: false, code: "FACEBOOK_PRIVATE_ROUTE_BLOCKED" };
  }

  // Facebook short-video links use a separate host and opaque public slug.
  if (hostname === "fb.watch") {
    return { isFacebookHost: true, ok: true, hostname };
  }

  const publicContentRoutes = new Set([
    "permalink.php", "story.php", "watch", "reel", "photo",
    "photos", "videos", "posts", "share"
  ]);
  const first = segments[0] ?? "";
  if (first === "groups" || first === "marketplace" || first === "events") {
    return { isFacebookHost: true, ok: false, code: "FACEBOOK_PRIVATE_ROUTE_BLOCKED" };
  }

  // Accept public Page/profile slugs and known post/media routes. Access
  // controls remain enforced by Facebook; DLI never logs in or bypasses them.
  if (publicContentRoutes.has(first) || /^[a-z0-9._-]{2,100}$/.test(first)) {
    return { isFacebookHost: true, ok: true, hostname };
  }
  return { isFacebookHost: true, ok: false, code: "FACEBOOK_PUBLIC_URL_REQUIRED" };
}
