// Tweet-link handle check: X resolves a status URL by its numeric ID and
// ignores the handle in the path, so x.com/<anyone>/status/<id> opens the
// real post even when <anyone> is not the author. This module parses the
// handle a link claims and compares it with the author X itself reports
// for that status ID (via the public oEmbed endpoint, no API key needed).
// The verdict is only about that match — never a broader safety claim.

const TWEET_HOSTS = new Set([
  "x.com",
  "www.x.com",
  "twitter.com",
  "www.twitter.com",
  "mobile.twitter.com",
]);

const HANDLE_RE = /^[A-Za-z0-9_]{1,15}$/;
const STATUS_ID_RE = /^[0-9]{5,25}$/;
// Path segments X uses for its own pages, never a post author handle.
const RESERVED_SEGMENTS = new Set(["i", "home", "explore", "search", "intent", "share"]);

/**
 * Parse a tweet/post URL into { urlHandle, statusId }.
 * Accepts x.com / twitter.com URLs like /<handle>/status/<id>, with an
 * optional /photo/<n> or /video/<n> suffix and any query string.
 * Returns null for anything else, including /i/status/<id> links, which
 * carry no claimed handle to check.
 */
export function parseTweetUrl(input) {
  if (typeof input !== "string") return null;
  let text = input.trim();
  if (!text) return null;
  if (!/^https?:\/\//i.test(text)) text = `https://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (!TWEET_HOSTS.has(url.hostname.toLowerCase())) return null;
  const parts = url.pathname.split("/").filter(Boolean);
  if (parts.length < 3 || parts[1].toLowerCase() !== "status") return null;
  const urlHandle = parts[0];
  const statusId = parts[2];
  if (RESERVED_SEGMENTS.has(urlHandle.toLowerCase())) return null;
  if (!HANDLE_RE.test(urlHandle) || !STATUS_ID_RE.test(statusId)) return null;
  // Trailing segments are only the media suffixes X itself appends.
  const rest = parts.slice(3);
  const restOk =
    rest.length === 0 ||
    (rest.length === 2 && ["photo", "video"].includes(rest[0].toLowerCase()) && /^[0-9]+$/.test(rest[1]));
  if (!restOk) return null;
  return { urlHandle, statusId };
}

/** The canonical, handle-free URL used to ask X who authored a status ID. */
export function oembedUrlFor(statusId) {
  const target = `https://x.com/i/status/${statusId}`;
  return `https://publish.x.com/oembed?url=${encodeURIComponent(target)}&omit_script=true`;
}

/**
 * Extract { authorHandle, authorName, canonicalUrl } from an oEmbed JSON
 * body. Returns null when the body does not name an author.
 */
export function authorFromOembed(body) {
  if (!body || typeof body !== "object") return null;
  let authorHandle = null;
  try {
    const authorUrl = new URL(String(body.author_url || ""));
    if (TWEET_HOSTS.has(authorUrl.hostname.toLowerCase())) {
      const segment = authorUrl.pathname.split("/").filter(Boolean)[0] || "";
      if (HANDLE_RE.test(segment)) authorHandle = segment;
    }
  } catch { /* fall through to canonical url */ }
  if (!authorHandle && typeof body.url === "string") {
    const parsed = parseTweetUrl(body.url);
    if (parsed) authorHandle = parsed.urlHandle;
  }
  if (!authorHandle) return null;
  return {
    authorHandle,
    authorName: typeof body.author_name === "string" ? body.author_name : "",
    canonicalUrl: typeof body.url === "string" ? body.url : `https://x.com/${authorHandle}`,
  };
}

/** Compare the handle a link claims with the verified author handle. */
export function compareHandles(urlHandle, authorHandle) {
  return String(urlHandle).toLowerCase() === String(authorHandle).toLowerCase();
}
