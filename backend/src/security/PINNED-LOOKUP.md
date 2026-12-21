# Pinned Node.js DNS lookup

`createPinnedLookup` creates a Node HTTP(S) Agent lookup callback from a
previously validated DNS answer set. It:
- rejects hostnames other than the expected URL hostname;
- returns only the supplied validated addresses;
- supports IPv4/IPv6 family selection and all-address lookup;
- revalidates that the supplied set contains only public unicast addresses;
- never performs another DNS lookup.

Use a short-lived Agent per target with keep-alive disabled unless connection
reuse is explicitly reviewed. Resolve and validate again for a new target,
redirect, retry, or new subresource origin.

**Important limitation:** this helper only pins Node.js HTTP(S) client lookups.
It does not constrain Chromium or Playwright networking. Browser inspection must
route all traffic through a separate egress proxy/firewall that independently
enforces destination policy at connection time. Do not enable remote fetching yet.
