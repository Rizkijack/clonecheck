import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseTweetUrl,
  oembedUrlFor,
  authorFromOembed,
  compareHandles,
} from "../src/tweetlink.js";

test("parses a plain x.com status link", () => {
  assert.deepEqual(parseTweetUrl("https://x.com/NASA/status/2135555250207822017"), {
    urlHandle: "NASA",
    statusId: "2135555250207822017",
  });
});

test("parses twitter.com, www, mobile, no-scheme, query and photo suffix", () => {
  for (const link of [
    "https://twitter.com/nasa/status/1234567890?s=20",
    "https://www.x.com/nasa/status/1234567890/photo/1",
    "https://mobile.twitter.com/nasa/status/1234567890/video/1",
    "x.com/nasa/status/1234567890",
  ]) {
    assert.deepEqual(parseTweetUrl(link), { urlHandle: "nasa", statusId: "1234567890" }, link);
  }
});

test("rejects links with no claimed handle or a foreign host", () => {
  for (const link of [
    "https://x.com/i/status/1234567890",
    "https://x.com/i/web/status/1234567890",
    "https://example.com/nasa/status/1234567890",
    "https://x.com/nasa",
    "https://x.com/nasa/status/abc",
    "https://x.com/nasa/status/1234567890/extra/path",
    "https://x.com/thishandleiswaytoolong/status/1234567890",
    "",
    "not a url at all",
    null,
    42,
  ]) {
    assert.equal(parseTweetUrl(link), null, String(link));
  }
});

test("oEmbed lookup is handle-free so the claimed handle cannot sway it", () => {
  const url = oembedUrlFor("2135555250207822017");
  assert.ok(url.startsWith("https://publish.x.com/oembed?url="));
  assert.ok(decodeURIComponent(url).includes("https://x.com/i/status/2135555250207822017"));
});

test("extracts the author X reports, whatever handle the link claimed", () => {
  // Shape verified live against publish.x.com on 2026-12-26 for status
  // 2135555250207822017, requested with a swapped-in @NASA handle.
  const author = authorFromOembed({
    url: "https://x.com/0xJustshrimp/status/2135555250207822017",
    author_name: "0xjustshrimp",
    author_url: "https://x.com/0xJustshrimp",
  });
  assert.deepEqual(author, {
    authorHandle: "0xJustshrimp",
    authorName: "0xjustshrimp",
    canonicalUrl: "https://x.com/0xJustshrimp/status/2135555250207822017",
  });
});

test("author extraction falls back to the canonical url, else null", () => {
  assert.equal(
    authorFromOembed({ url: "https://x.com/nasa/status/1234567890" }).authorHandle,
    "nasa"
  );
  assert.equal(authorFromOembed(null), null);
  assert.equal(authorFromOembed({}), null);
  assert.equal(authorFromOembed({ author_url: "https://example.com/nasa" }), null);
});

test("handle comparison is case-insensitive and exact otherwise", () => {
  assert.equal(compareHandles("NASA", "nasa"), true);
  assert.equal(compareHandles("0xJustshrimp", "0xjustshrimp"), true);
  assert.equal(compareHandles("NASA", "0xJustshrimp"), false);
  assert.equal(compareHandles("nasa_", "nasa"), false);
});
