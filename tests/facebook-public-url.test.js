const test = require("node:test");
const assert = require("node:assert/strict");
const { validatePublicFacebookUrl } = require("../backend/dist/security/facebook-public-url");

test("allows public-facing Facebook page and post URL shapes", () => {
  for (const raw of [
    "https://www.facebook.com/nasa",
    "https://www.facebook.com/nasa/posts/123456",
    "https://m.facebook.com/permalink.php?story_fbid=123&id=456",
    "https://www.facebook.com/watch/?v=123",
    "https://www.facebook.com/reel/123",
    "https://fb.watch/AbCdEf/"
  ]) {
    const result = validatePublicFacebookUrl(new URL(raw));
    assert.equal(result.ok, true, raw);
    assert.equal(result.isFacebookHost, true, raw);
  }
});

test("rejects Facebook root and private or account routes", () => {
  for (const raw of [
    "https://www.facebook.com/",
    "https://www.facebook.com/login/",
    "https://www.facebook.com/checkpoint/",
    "https://www.facebook.com/messages/",
    "https://www.facebook.com/settings/",
    "https://www.facebook.com/groups/example/"
  ]) {
    const result = validatePublicFacebookUrl(new URL(raw));
    assert.equal(result.ok, false, raw);
  }
});

test("does not apply Facebook policy to unrelated hosts", () => {
  const result = validatePublicFacebookUrl(new URL("https://example.com/page"));
  assert.deepEqual(result, { isFacebookHost: false, ok: true });
});
