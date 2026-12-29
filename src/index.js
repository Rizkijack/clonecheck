// CloneCheck — evidence-based X impersonator checker.
// Cloudflare Worker, no framework. Mindcase API key lives only in Worker
// secrets (env.MINDCASE_API_KEY) and is never sent to the browser.
import { normalizeHandle, rankSuspects } from "./score.js";
import { parseTweetUrl, oembedUrlFor, authorFromOembed, compareHandles } from "./tweetlink.js";
import { OG_PNG_B64 } from "./og.js";

const MIND_CASE_BASE = "https://api.mindcase.co";
const PRICE_PER_PROFILE_USD = 0.0005;
const TOTAL_BUDGET_MS = 50_000;

// In-memory fallback when KV is not bound (local dev / tests). Resets on
// cold start; production should bind CLONECHECK_KV (see wrangler.toml).
const memoryCache = new Map();
const memoryRate = new Map();

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; img-src https: data:; style-src 'unsafe-inline'; " +
    "script-src 'unsafe-inline' https://api.mindcase.co; connect-src 'self' https://api.mindcase.co; " +
    "frame-src https://api.mindcase.co; base-uri 'none'; " +
    "frame-ancestors 'none'; form-action 'self'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS },
  });
}

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function clientIp(request) {
  return (
    request.headers.get("cf-connecting-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "unknown"
  );
}

// ---------- cache + rate limit (KV when bound, memory otherwise) ----------

async function cacheGet(env, key) {
  if (env.CLONECHECK_KV) {
    const raw = await env.CLONECHECK_KV.get(key);
    return raw ? JSON.parse(raw) : null;
  }
  const hit = memoryCache.get(key);
  if (hit && hit.expiresAt > Date.now()) return hit.value;
  memoryCache.delete(key);
  return null;
}

async function cachePut(env, key, value, ttlSeconds) {
  if (env.CLONECHECK_KV) {
    await env.CLONECHECK_KV.put(key, JSON.stringify(value), { expirationTtl: ttlSeconds });
  } else {
    memoryCache.set(key, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
  }
}

async function rateLimitExceeded(env, ipHash, limit, scope = "") {
  const hourBucket = Math.floor(Date.now() / 3_600_000);
  const key = scope ? `rl:${scope}:${ipHash}:${hourBucket}` : `rl:${ipHash}:${hourBucket}`;
  if (env.CLONECHECK_KV) {
    const count = Number((await env.CLONECHECK_KV.get(key)) || 0);
    if (count >= limit) return true;
    await env.CLONECHECK_KV.put(key, String(count + 1), { expirationTtl: 3700 });
    return false;
  }
  const count = memoryRate.get(key) || 0;
  if (count >= limit) return true;
  memoryRate.set(key, count + 1);
  return false;
}

// ---------- analytics (proof of real users for campaign audit) ----------

async function logEvent(env, request, handle, cached, ipHash) {
  if (!env.CLONECHECK_KV) return;
  let referrerHost = "";
  try {
    referrerHost = new URL(request.headers.get("referer") || "").hostname;
  } catch { /* no referrer */ }
  const event = {
    ts: new Date().toISOString(),
    handle,
    cached,
    referrerHost,
    ipHash,
    ua: (request.headers.get("user-agent") || "").slice(0, 120),
  };
  const key = `event:${event.ts}:${crypto.randomUUID()}`;
  // Analytics must never break a check.
  try {
    await env.CLONECHECK_KV.put(key, JSON.stringify(event));
  } catch { /* ignore */ }
}

async function handleStats(env, url) {
  const token = url.searchParams.get("token") || "";
  if (!env.STATS_TOKEN || token !== env.STATS_TOKEN) {
    return json({ error: "Not found" }, 404);
  }
  if (!env.CLONECHECK_KV) {
    return json({ totalChecks: 0, uniqueIps: 0, perDay: {}, note: "KV not bound; analytics disabled" });
  }
  let totalChecks = 0;
  const uniqueIps = new Set();
  const perDay = {};
  let cursor;
  do {
    const page = await env.CLONECHECK_KV.list({ prefix: "event:", cursor, limit: 1000 });
    for (const entry of page.keys) {
      const raw = await env.CLONECHECK_KV.get(entry.name);
      if (!raw) continue;
      try {
        const event = JSON.parse(raw);
        totalChecks++;
        if (event.ipHash) uniqueIps.add(event.ipHash);
        const day = String(event.ts || "").slice(0, 10);
        if (day) perDay[day] = (perDay[day] || 0) + 1;
      } catch { /* skip malformed event */ }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return json({ totalChecks, uniqueIps: uniqueIps.size, perDay });
}

// ---------- Mindcase API client ----------

async function mindcaseFetch(env, path, init, deadline) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new ApiError(504, "The check timed out. Please try again.");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.min(remaining, 25_000));
  try {
    return await fetch(`${MIND_CASE_BASE}${path}`, { ...init, signal: controller.signal });
  } catch {
    throw new ApiError(504, "The data service did not respond in time. Please try again.");
  } finally {
    clearTimeout(timer);
  }
}

function upstreamError(status) {
  if (status === 402) return new ApiError(503, "CloneCheck credits are exhausted. Please try again later.");
  if (status === 429) return new ApiError(429, "The data service is busy. Please wait a minute and try again.");
  if (status === 401 || status === 403) return new ApiError(503, "CloneCheck is not configured correctly. Please try again later.");
  return new ApiError(502, "The data service returned an error. Please try again.");
}

/**
 * Run twitter/profiles once. Returns { rows, chargedUsd }.
 * Polls the job results endpoint while the job is still running.
 */
async function runProfiles(env, params, deadline) {
  const headers = {
    Authorization: `Bearer ${env.MINDCASE_API_KEY}`,
    "Content-Type": "application/json",
    "Idempotency-Key": crypto.randomUUID(),
  };
  let res = await mindcaseFetch(env, "/v1/data/twitter/profiles/run?wait=true", {
    method: "POST",
    headers,
    body: JSON.stringify({ params }),
  }, deadline);
  if (!res.ok) throw upstreamError(res.status);
  let body = await res.json().catch(() => ({}));

  while (["running", "queued", "pending", "processing"].includes(body.status)) {
    if (!body.job_id || Date.now() > deadline) {
      throw new ApiError(504, "The check timed out. Please try again.");
    }
    await new Promise((r) => setTimeout(r, 2000));
    res = await mindcaseFetch(env, `/v1/jobs/${encodeURIComponent(body.job_id)}/results`, {
      headers: { Authorization: `Bearer ${env.MINDCASE_API_KEY}` },
    }, deadline);
    if (!res.ok) throw upstreamError(res.status);
    body = await res.json().catch(() => ({}));
  }

  if (body.status === "rejected_balance") {
    throw new ApiError(503, "CloneCheck credits are exhausted. Please try again later.");
  }
  if (body.status && body.status !== "completed") {
    throw new ApiError(502, "The data service could not complete this check. Please try again.");
  }
  const rows = Array.isArray(body.data) ? body.data : Array.isArray(body.rows) ? body.rows : [];
  // body.charged is a row/credit count, not USD (verified 2026-12-23: two
  // 1-row runs reported charged=1 each and cost $0.0005 each in Run History).
  return { rows, chargedUsd: rows.length * PRICE_PER_PROFILE_USD };
}

// ---------- /api/check ----------

function publicProfile(p) {
  // Whitelist fields sent to the browser.
  return {
    username: p.username,
    profileUrl: p.profileUrl || `https://x.com/${p.username}`,
    displayName: p.displayName || "",
    bio: p.bio || "",
    website: p.website || "",
    followers: Number(p.followers || 0),
    following: Number(p.following || 0),
    blueVerified: p.blueVerified === true,
    verifiedType: p.verifiedType || null,
    accountCreated: p.accountCreated || null,
    openDms: p.openDms === true,
    profilePicture: p.profilePicture || "",
  };
}

async function handleCheck(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return json({ error: "Send JSON like {\"handle\": \"@example\"}." }, 400);
  }
  const handle = normalizeHandle(payload?.handle);
  if (!handle) {
    return json({ error: "Enter a valid X handle (letters, numbers, underscores, max 15 characters) or an x.com profile URL." }, 400);
  }
  if (!env.MINDCASE_API_KEY) {
    return json({ error: "CloneCheck is not configured yet (missing API key secret)." }, 503);
  }

  const ipHash = await sha256Hex(`${env.ANALYTICS_SALT || "clonecheck"}:${clientIp(request)}`);
  const limit = Number(env.RATE_LIMIT_PER_HOUR || 5);
  if (await rateLimitExceeded(env, ipHash, limit)) {
    return json({ error: `Rate limit reached (${limit} checks per hour). Please try again later.` }, 429);
  }

  const cacheKey = `cache:${handle}`;
  const cached = await cacheGet(env, cacheKey);
  if (cached) {
    await logEvent(env, request, handle, true, ipHash);
    return json({ ...cached, cached: true });
  }

  const deadline = Date.now() + TOTAL_BUDGET_MS;
  try {
    const officialRun = await runProfiles(env, { inputs: [handle] }, deadline);
    const official =
      officialRun.rows.find((r) => String(r.username || "").toLowerCase() === handle) ||
      officialRun.rows[0];
    if (!official) {
      return json({ error: `No public X account found for @${handle}. Check the spelling and try again.` }, 404);
    }

    const searchTerm = (official.displayName || "").trim() || handle;
    const searchRun = await runProfiles(env, { searchTerms: searchTerm, maxResults: 20 }, deadline);
    let candidateRows = searchRun.rows;
    let searchCostUsd = searchRun.chargedUsd;
    // Display-name search can return only the official account itself
    // (verified with @0xJustshrimp). Fall back to searching the handle,
    // which clone handles usually contain.
    const hasCandidates = candidateRows.some(
      (r) => String(r.username || "").toLowerCase() !== handle
    );
    if (!hasCandidates && searchTerm.toLowerCase() !== handle) {
      const fallbackRun = await runProfiles(env, { searchTerms: handle, maxResults: 20 }, deadline);
      searchCostUsd += fallbackRun.chargedUsd;
      const seen = new Set(candidateRows.map((r) => String(r.username || "").toLowerCase()));
      candidateRows = candidateRows.concat(
        fallbackRun.rows.filter((r) => !seen.has(String(r.username || "").toLowerCase()))
      );
    }
    const { suspects, checkedCount, lowRiskCount } = rankSuspects(official, candidateRows);

    const result = {
      official: publicProfile(official),
      suspects: suspects.map((s) => ({
        profile: publicProfile(s.profile),
        score: s.score,
        label: s.label,
        reasons: s.reasons,
      })),
      checkedCount,
      lowRiskCount,
      cached: false,
      checkedAt: new Date().toISOString(),
      costEstimateUsd: Number((officialRun.chargedUsd + searchCostUsd).toFixed(4)),
    };
    const ttl = Number(env.CACHE_TTL_SECONDS || 86400);
    await cachePut(env, cacheKey, result, ttl);
    await logEvent(env, request, handle, false, ipHash);
    return json(result);
  } catch (err) {
    if (err instanceof ApiError) return json({ error: err.message }, err.status);
    return json({ error: "Something went wrong running this check. Please try again." }, 500);
  }
}

// ---------- /api/check-tweet ----------
// X opens a status URL by ID alone, ignoring the handle in the path, so a
// link can claim any author. Ask X's public oEmbed endpoint who actually
// authored the ID and compare. No Mindcase credits are spent here.

async function handleCheckTweet(request, env, fetchFn = fetch) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return json({ error: "Send JSON like {\"url\": \"https://x.com/example/status/1234567890\"}." }, 400);
  }
  const parsed = parseTweetUrl(payload?.url);
  if (!parsed) {
    return json({ error: "Paste a full X post link like https://x.com/example/status/1234567890 — the handle in the link is what gets checked." }, 400);
  }
  const { urlHandle, statusId } = parsed;

  const ipHash = await sha256Hex(`${env.ANALYTICS_SALT || "clonecheck"}:${clientIp(request)}`);
  const limit = Number(env.TWEET_RATE_LIMIT_PER_HOUR || 30);
  if (await rateLimitExceeded(env, ipHash, limit, "tweet")) {
    return json({ error: `Rate limit reached (${limit} link checks per hour). Please try again later.` }, 429);
  }

  const cacheKey = `tweet:${statusId}`;
  let author = await cacheGet(env, cacheKey);
  const cached = Boolean(author);
  if (!author) {
    let res;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      res = await fetchFn(oembedUrlFor(statusId), {
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
    } catch {
      return json({ error: "X did not respond in time. Please try again." }, 504);
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 429) {
      return json({ error: "X is rate-limiting link checks right now. Please wait a minute and try again." }, 429);
    }
    const body = res.ok ? await res.json().catch(() => null) : null;
    author = authorFromOembed(body);
    if (!author) {
      return json({ error: "X would not confirm an author for that status ID. The post may be deleted, protected, or the ID may not exist — so this link cannot be verified either way." }, 404);
    }
    // Author handles can be renamed, so keep this cache short.
    await cachePut(env, cacheKey, author, 3600);
  }

  await logEvent(env, request, `tweet:${statusId}`, cached, ipHash);
  return json({
    urlHandle,
    statusId,
    authorHandle: author.authorHandle,
    authorName: author.authorName,
    canonicalUrl: author.canonicalUrl,
    match: compareHandles(urlHandle, author.authorHandle),
    cached,
    checkedAt: new Date().toISOString(),
  });
}

// ---------- page ----------

const PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloneCheck — Find accounts impersonating you on X</title>
<meta name="description" content="Enter an X handle. CloneCheck searches for lookalike accounts and scores the evidence: copied name, bio, avatar, links and account age.">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' fill='%23f7f4ec'/%3E%3Ccircle cx='40' cy='24' r='15' fill='none' stroke='%23b30d24' stroke-width='5'/%3E%3Ccircle cx='25' cy='36' r='16' fill='%23f7f4ec' stroke='%23141310' stroke-width='5'/%3E%3Ccircle cx='25' cy='32' r='5.5' fill='%23141310'/%3E%3Cpath d='M15 48a10 8 0 0 1 20 0z' fill='%23141310'/%3E%3C/svg%3E">
<meta property="og:type" content="website">
<meta property="og:title" content="CloneCheck — Find accounts impersonating you on X">
<meta property="og:description" content="Enter an X handle. CloneCheck finds lookalike accounts and scores the evidence: copied name, bio, avatar, links, account age.">
<meta property="og:url" content="https://clonecheck.0xjustshrimp.workers.dev/">
<meta property="og:image" content="https://clonecheck.0xjustshrimp.workers.dev/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="CloneCheck — Find accounts impersonating you on X">
<meta name="twitter:description" content="Someone is probably impersonating you on X right now. Check your handle and share your report.">
<meta name="twitter:image" content="https://clonecheck.0xjustshrimp.workers.dev/og.png">
<style>
  :root{
    --paper:#f7f4ec; --ink:#141310; --muted:#5c584e; --rule:#141310;
    --red:#b30d24; --amber:#8a5a00; --card:#fffdf7;
    --serif:Georgia,'Times New Roman',serif;
    --sans:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;
    --mono:ui-monospace,'SF Mono',Menlo,Consolas,monospace;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans);line-height:1.5}
  main{max-width:880px;margin:0 auto;padding:32px 20px 64px}
  .casefile{font-family:var(--mono);font-size:12px;letter-spacing:.14em;text-transform:uppercase;
    border-top:3px solid var(--rule);border-bottom:1px solid var(--rule);padding:8px 0;
    display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
  h1{font-family:var(--serif);font-size:clamp(44px,9vw,76px);line-height:.95;margin:28px 0 10px;font-weight:700;display:flex;align-items:center;gap:18px}
  .logo{width:.95em;height:.95em;flex:none}
  .lede{font-size:19px;max-width:38em;margin:0 0 28px}
  form{display:flex;gap:0;border:2px solid var(--ink);background:var(--card)}
  form label{position:absolute;left:-9999px}
  input[type=text]{flex:1;min-width:0;border:0;background:transparent;padding:16px;
    font-family:var(--mono);font-size:17px;color:var(--ink)}
  input[type=text]:focus{outline:3px solid var(--ink);outline-offset:-3px}
  button{font-family:var(--sans);font-weight:700;cursor:pointer}
  .check-btn{background:var(--ink);color:var(--paper);border:0;padding:16px 26px;font-size:16px}
  .check-btn:hover{background:#000}
  .check-btn:disabled{opacity:.55;cursor:wait}
  .examples{font-family:var(--mono);font-size:13px;color:var(--muted);margin:10px 0 0}
  .examples button{background:none;border:0;border-bottom:1px dotted var(--muted);
    color:var(--ink);font-family:var(--mono);font-size:13px;padding:0}
  .disclaimer{border-left:3px solid var(--ink);padding:4px 0 4px 14px;margin:28px 0;color:var(--muted);max-width:44em}
  h2{font-family:var(--serif);font-size:26px;margin:36px 0 12px;border-bottom:1px solid var(--rule);padding-bottom:6px}
  .method{columns:2;column-gap:36px;margin:0;padding-left:18px}
  .method li{margin:0 0 8px;break-inside:avoid}
  @media(max-width:640px){.method{columns:1}}
  #status{font-family:var(--mono);font-size:14px;margin:24px 0}
  #status.error{color:var(--red);font-weight:700}
  .official{display:flex;gap:16px;align-items:flex-start;background:var(--card);
    border:2px solid var(--ink);padding:18px;margin:8px 0 20px}
  .official img,.suspect img{width:56px;height:56px;border-radius:50%;border:1px solid var(--ink);object-fit:cover;background:#ddd}
  .official .name{font-family:var(--serif);font-size:22px;font-weight:700}
  .handle{font-family:var(--mono);color:var(--muted)}
  .bio{margin:6px 0 0;max-width:42em}
  .meta{font-family:var(--mono);font-size:13px;color:var(--muted);margin-top:6px}
  .summary{font-family:var(--mono);font-size:14px;margin:0 0 14px}
  .suspect{display:flex;gap:16px;background:var(--card);border:1px solid var(--ink);
    border-left:6px solid var(--ink);padding:16px;margin:0 0 12px;position:relative}
  .suspect.high{border-left-color:var(--red)}
  .suspect.medium{border-left-color:var(--amber)}
  .suspect .body{flex:1;min-width:0}
  .suspect .name{font-weight:700}
  .stamp{font-family:var(--mono);font-weight:700;font-size:12px;letter-spacing:.1em;
    border:2px solid var(--ink);padding:3px 8px;white-space:nowrap;height:fit-content}
  .stamp.high{color:var(--red);border-color:var(--red)}
  .stamp.medium{color:var(--amber);border-color:var(--amber)}
  .evidence{margin:10px 0 0;padding-left:18px}
  .evidence li{margin:0 0 4px}
  .actions{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}
  .actions a,.actions button{border:2px solid var(--ink);background:var(--card);color:var(--ink);
    padding:10px 16px;text-decoration:none;font-weight:700;font-size:14px}
  .actions a.primary{background:var(--ink);color:var(--paper)}
  .empty{border:2px solid var(--ink);background:var(--card);padding:20px;font-family:var(--serif);font-size:20px}
  #tweet-status{font-family:var(--mono);font-size:14px;margin:24px 0}
  #tweet-status.error{color:var(--red);font-weight:700}
  .verdict{border:2px solid var(--ink);background:var(--card);padding:20px;margin:8px 0 20px}
  .verdict .stamp{display:inline-block;margin-bottom:12px}
  .verdict.mismatch{border-left:8px solid var(--red)}
  .verdict.match{border-left:8px solid var(--ink)}
  .verdict .headline{font-family:var(--serif);font-size:24px;font-weight:700;margin:0 0 8px}
  .verdict dl{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:12px 0 0;font-family:var(--mono);font-size:14px}
  .verdict dt{color:var(--muted)}
  .verdict dd{margin:0;overflow-wrap:anywhere}
  footer{margin-top:56px;border-top:3px solid var(--rule);padding-top:12px;
    font-family:var(--mono);font-size:13px;color:var(--muted)}
  a{color:var(--ink)}
  :focus-visible{outline:3px solid var(--ink);outline-offset:2px}
  @media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style>
</head>
<body>
<main>
  <div class="casefile"><span>Case file — X impersonation check</span><span>Evidence, not verdicts</span></div>
  <h1><svg class="logo" viewBox="0 0 64 64" aria-hidden="true"><circle cx="40" cy="24" r="15" fill="none" stroke="#b30d24" stroke-width="5"/><circle cx="25" cy="36" r="16" fill="#f7f4ec" stroke="#141310" stroke-width="5"/><circle cx="25" cy="32" r="5.5" fill="#141310"/><path d="M15 48a10 8 0 0 1 20 0z" fill="#141310"/></svg>CloneCheck</h1>
  <p class="lede">Enter an X handle. CloneCheck searches for lookalike accounts and scores the evidence — copied name, bio, avatar, links, and account age — so you can spot impersonators before your followers get scammed.</p>

  <form id="check-form">
    <label for="handle">X handle to check</label>
    <input id="handle" type="text" placeholder="@yourhandle or x.com/yourhandle" autocomplete="off" spellcheck="false" required>
    <button class="check-btn" id="check-btn" type="submit">Check for clones</button>
  </form>
  <p class="examples">Try an example:
    <button type="button" data-example="@NASA">@NASA</button> ·
    <button type="button" data-example="@0xJustshrimp">@0xJustshrimp</button>
  </p>

  <p class="disclaimer"><strong>Possible impersonators, evidence-based, not a verdict.</strong>
  A high score means an account looks like the official one on several signals at once.
  Fan, parody, and backup accounts can score too — review the evidence before reporting.</p>

  <div id="status" role="status" aria-live="polite"></div>
  <section id="results" aria-live="polite"></section>

  <h2>Check a tweet link</h2>
  <p class="lede">X opens a post link by its ID alone and ignores the handle in the
  address — so a link can claim any author. Paste a post link and CloneCheck asks X
  who actually wrote that ID, then compares it with the handle in your link.</p>
  <form id="tweet-form">
    <label for="tweet-url">X post link to check</label>
    <input id="tweet-url" type="text" placeholder="https://x.com/example/status/1234567890" autocomplete="off" spellcheck="false" required>
    <button class="check-btn" id="tweet-btn" type="submit">Check link</button>
  </form>
  <p class="disclaimer"><strong>Match or mismatch, nothing more.</strong>
  This only compares the handle in the link with the author of that status ID.
  It does not say whether a post, account, or link is safe.</p>
  <div id="tweet-status" role="status" aria-live="polite"></div>
  <section id="tweet-results" aria-live="polite"></section>

  <h2>How the score works</h2>
  <ul class="method">
    <li>Handle similarity, including number/underscore variants (30 pts)</li>
    <li>Identical or near-identical display name (20 pts)</li>
    <li>Bio copied word-for-word (15 pts)</li>
    <li>Exact same profile picture (15 pts)</li>
    <li>Links pointing to a different website (8 pts)</li>
    <li>Account created years after the official one (5 pts)</li>
    <li>Followers under 1% of the official account (4 pts)</li>
    <li>Missing verification the official account has (2 pts)</li>
    <li>DMs open to anyone (1 pt)</li>
    <li>70+ High risk · 45–69 Medium · under 45 Low</li>
  </ul>

  <footer>Built by <a href="https://x.com/0xJustshrimp">@0xJustshrimp</a> · Powered by Mindcase API · Results cached 24h · Public profile data only · Usage counted by Mindcase badge (scrambled IP)</footer>
</main>
<script>
"use strict";
const form = document.getElementById("check-form");
const input = document.getElementById("handle");
const btn = document.getElementById("check-btn");
const statusEl = document.getElementById("status");
const resultsEl = document.getElementById("results");
let lastResult = null;

document.querySelectorAll("[data-example]").forEach((b) => {
  b.addEventListener("click", () => { input.value = b.dataset.example; input.focus(); });
});

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}
function fmt(n) { return Number(n || 0).toLocaleString("en-US"); }
function profileLink(profile) {
  const a = el("a", "handle", "@" + profile.username);
  a.href = "https://x.com/" + encodeURIComponent(profile.username);
  a.target = "_blank"; a.rel = "noopener noreferrer";
  return a;
}
function avatar(profile) {
  const img = document.createElement("img");
  img.alt = "";
  img.loading = "lazy";
  if (/^https:\\/\\//.test(profile.profilePicture || "")) img.src = profile.profilePicture;
  return img;
}

function render(data) {
  lastResult = data;
  resultsEl.replaceChildren();
  const official = data.official;

  const card = el("div", "official");
  card.append(avatar(official));
  const info = el("div");
  info.append(el("div", "name", official.displayName || official.username), profileLink(official));
  if (official.bio) info.append(el("p", "bio", official.bio));
  const since = official.accountCreated ? " · since " + String(official.accountCreated).slice(0, 4) : "";
  info.append(el("div", "meta",
    fmt(official.followers) + " followers" + since +
    (official.verifiedType || official.blueVerified ? " · verified" : "")));
  card.append(info);
  resultsEl.append(el("h2", null, "Official account"), card);

  const high = data.suspects.filter((s) => s.label === "High").length;
  const medium = data.suspects.filter((s) => s.label === "Medium").length;
  resultsEl.append(el("p", "summary",
    "Checked " + data.checkedCount + " lookalike accounts · " + high + " high risk · " +
    medium + " medium · " + data.lowRiskCount + " low risk (hidden)" +
    (data.cached ? " · cached result" : "")));

  if (!data.suspects.length) {
    resultsEl.append(el("div", "empty",
      "No likely impersonators found for @" + official.username + " in the accounts we checked."));
  }
  for (const s of data.suspects) {
    const box = el("article", "suspect " + s.label.toLowerCase());
    box.append(avatar(s.profile));
    const body = el("div", "body");
    body.append(el("span", "name", (s.profile.displayName || s.profile.username) + " "), profileLink(s.profile));
    if (s.profile.bio) body.append(el("p", "bio", s.profile.bio));
    body.append(el("div", "meta", fmt(s.profile.followers) + " followers" +
      (s.profile.accountCreated ? " · created " + String(s.profile.accountCreated).slice(0, 10) : "")));
    const list = el("ul", "evidence");
    for (const reason of s.reasons) list.append(el("li", null, reason));
    body.append(list);
    box.append(body, el("span", "stamp " + s.label.toLowerCase(),
      s.label.toUpperCase() + " RISK · " + s.score + "/100"));
    resultsEl.append(box);
  }

  const actions = el("div", "actions");
  const shareText = data.suspects.length
    ? "Warning: I found " + data.suspects.length + " possible impersonator account(s) of @" +
      official.username + " on X (" + high + " high risk). Check yours with CloneCheck: " +
      location.origin + " @mindcaseapi"
    : "I checked @" + official.username + " for impersonators on X with CloneCheck — none found. " +
      "Check yours: " + location.origin + " @mindcaseapi";
  const share = el("a", "primary", "Share warning on X");
  share.href = "https://twitter.com/intent/tweet?text=" + encodeURIComponent(shareText);
  share.target = "_blank"; share.rel = "noopener noreferrer";
  const report = el("a", null, "Report on X");
  report.href = "https://help.x.com/en/safety-and-security/report-x-account";
  report.target = "_blank"; report.rel = "noopener noreferrer";
  const download = el("button", null, "Download result card (PNG)");
  download.type = "button";
  download.addEventListener("click", downloadCard);
  actions.append(share, report, download);
  resultsEl.append(actions);
}

function downloadCard() {
  if (!lastResult) return;
  const data = lastResult;
  const high = data.suspects.filter((s) => s.label === "High").length;
  const medium = data.suspects.filter((s) => s.label === "Medium").length;
  const canvas = document.createElement("canvas");
  canvas.width = 1200; canvas.height = 630;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#f7f4ec"; ctx.fillRect(0, 0, 1200, 630);
  ctx.strokeStyle = "#141310"; ctx.lineWidth = 6; ctx.strokeRect(24, 24, 1152, 582);
  ctx.fillStyle = "#141310";
  ctx.font = "700 34px Georgia, serif";
  ctx.fillText("CloneCheck — impersonation report", 64, 110);
  ctx.font = "28px ui-monospace, monospace";
  ctx.fillText("Official account: @" + data.official.username, 64, 190);
  ctx.fillText("Lookalikes checked: " + data.checkedCount, 64, 250);
  ctx.fillStyle = high ? "#b30d24" : "#141310";
  ctx.font = "700 64px Georgia, serif";
  ctx.fillText(high + " high risk · " + medium + " medium", 64, 360);
  ctx.fillStyle = "#141310";
  ctx.font = "24px ui-monospace, monospace";
  ctx.fillText("Checked " + String(data.checkedAt).slice(0, 10) + " · Evidence-based, not a verdict", 64, 450);
  ctx.fillText(location.host, 64, 540);
  const a = document.createElement("a");
  a.download = "clonecheck-" + data.official.username + ".png";
  a.href = canvas.toDataURL("image/png");
  a.click();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const handle = input.value.trim();
  if (!handle) return;
  window.mindcase?.start();
  btn.disabled = true;
  statusEl.className = "";
  statusEl.textContent = "Searching X for lookalike accounts… this can take up to a minute.";
  resultsEl.replaceChildren();
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ handle }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "The check failed. Please try again.");
    statusEl.textContent = "";
    render(data);
    window.mindcase?.finish();
  } catch (err) {
    statusEl.className = "error";
    statusEl.textContent = err.message || "The check failed. Please try again.";
  } finally {
    btn.disabled = false;
  }
});

// ---------- tweet link check ----------
const tweetForm = document.getElementById("tweet-form");
const tweetInput = document.getElementById("tweet-url");
const tweetBtn = document.getElementById("tweet-btn");
const tweetStatusEl = document.getElementById("tweet-status");
const tweetResultsEl = document.getElementById("tweet-results");
let lastTweetResult = null;

function tweetShareUrl(data) {
  const link = "https://x.com/" + data.urlHandle + "/status/" + data.statusId;
  return location.origin + location.pathname + "?tweet=" + encodeURIComponent(link);
}

function renderTweet(data) {
  lastTweetResult = data;
  tweetResultsEl.replaceChildren();
  const box = el("article", "verdict " + (data.match ? "match" : "mismatch"));
  box.append(el("span", "stamp" + (data.match ? "" : " high"),
    data.match ? "HANDLE MATCHES" : "HANDLE MISMATCH"));
  box.append(el("p", "headline", data.match
    ? "The handle in this link is the author of this post."
    : "The handle in this link is not the author of this post."));
  box.append(el("p", null, data.match
    ? "X confirms @" + data.authorHandle + " wrote status " + data.statusId +
      ", which is the handle your link claims. That is all this check shows."
    : "Your link claims @" + data.urlHandle + ", but X confirms status " + data.statusId +
      " was written by @" + data.authorHandle + ". The link still opens the real post, " +
      "because X reads the ID and ignores the handle — the handle in the address is decoration."));
  const facts = document.createElement("dl");
  const rows = [
    ["Handle in link", "@" + data.urlHandle],
    ["Verified author", "@" + data.authorHandle + (data.authorName ? " (" + data.authorName + ")" : "")],
    ["Status ID", data.statusId],
    ["Checked", String(data.checkedAt).slice(0, 10) + (data.cached ? " · cached author lookup" : "")],
  ];
  for (const row of rows) {
    facts.append(el("dt", null, row[0]), el("dd", null, row[1]));
  }
  box.append(facts);
  tweetResultsEl.append(box);

  const actions = el("div", "actions");
  const shareText = data.match
    ? "Link check: the handle in this X post link matches its verified author @" +
      data.authorHandle + ". Check a link yourself with CloneCheck: " + tweetShareUrl(data)
    : "Warning: this X post link claims @" + data.urlHandle + ", but the post was actually " +
      "written by @" + data.authorHandle + ". X ignores the handle in the address. " +
      "Check a link yourself with CloneCheck: " + tweetShareUrl(data);
  const share = el("a", "primary", "Share result on X");
  share.href = "https://twitter.com/intent/tweet?text=" + encodeURIComponent(shareText);
  share.target = "_blank"; share.rel = "noopener noreferrer";
  const copy = el("button", null, "Copy result link");
  copy.type = "button";
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(tweetShareUrl(data));
      copy.textContent = "Result link copied";
    } catch {
      copy.textContent = tweetShareUrl(data);
    }
  });
  const download = el("button", null, "Download result card (PNG)");
  download.type = "button";
  download.addEventListener("click", downloadTweetCard);
  const original = el("a", null, "Open the real post");
  original.href = data.canonicalUrl;
  original.target = "_blank"; original.rel = "noopener noreferrer";
  actions.append(share, copy, download, original);
  tweetResultsEl.append(actions);
}

function downloadTweetCard() {
  if (!lastTweetResult) return;
  const data = lastTweetResult;
  const canvas = document.createElement("canvas");
  canvas.width = 1200; canvas.height = 630;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#f7f4ec"; ctx.fillRect(0, 0, 1200, 630);
  ctx.strokeStyle = "#141310"; ctx.lineWidth = 6; ctx.strokeRect(24, 24, 1152, 582);
  ctx.fillStyle = "#141310";
  ctx.font = "700 34px Georgia, serif";
  ctx.fillText("CloneCheck — tweet link check", 64, 110);
  ctx.fillStyle = data.match ? "#141310" : "#b30d24";
  ctx.font = "700 64px Georgia, serif";
  ctx.fillText(data.match ? "Handle matches" : "Handle mismatch", 64, 220);
  ctx.fillStyle = "#141310";
  ctx.font = "28px ui-monospace, monospace";
  ctx.fillText("Handle in link:  @" + data.urlHandle, 64, 310);
  ctx.fillText("Verified author: @" + data.authorHandle, 64, 365);
  ctx.fillText("Status ID: " + data.statusId, 64, 420);
  ctx.font = "24px ui-monospace, monospace";
  ctx.fillText("Checked " + String(data.checkedAt).slice(0, 10) + " · Match check only, not a safety verdict", 64, 500);
  ctx.fillText(location.host, 64, 555);
  const a = document.createElement("a");
  a.download = "clonecheck-tweet-" + data.statusId + ".png";
  a.href = canvas.toDataURL("image/png");
  a.click();
}

async function runTweetCheck(link) {
  window.mindcase?.start();
  tweetBtn.disabled = true;
  tweetStatusEl.className = "";
  tweetStatusEl.textContent = "Asking X who wrote that status ID…";
  tweetResultsEl.replaceChildren();
  try {
    const res = await fetch("/api/check-tweet", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: link }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "The link check failed. Please try again.");
    tweetStatusEl.textContent = "";
    renderTweet(data);
    window.mindcase?.finish();
  } catch (err) {
    tweetStatusEl.className = "error";
    tweetStatusEl.textContent = err.message || "The link check failed. Please try again.";
  } finally {
    tweetBtn.disabled = false;
  }
}

tweetForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const link = tweetInput.value.trim();
  if (!link) return;
  history.replaceState(null, "", "?tweet=" + encodeURIComponent(link));
  runTweetCheck(link);
});

// A shared result link (?tweet=<post link>) re-runs the check on open, so
// whoever opens it sees the same verdict card.
const sharedTweet = new URLSearchParams(location.search).get("tweet");
if (sharedTweet) {
  tweetInput.value = sharedTweet;
  runTweetCheck(sharedTweet);
}
</script>
<script src="https://api.mindcase.co/badge.js" data-key="00036d9e23f24bef9e7b4434efb31fe3" defer></script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/" && request.method === "GET") {
      return new Response(PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
      });
    }
    if (url.pathname === "/api/check" && request.method === "POST") {
      return handleCheck(request, env);
    }
    if (url.pathname === "/api/check-tweet" && request.method === "POST") {
      return handleCheckTweet(request, env);
    }
    if (url.pathname === "/api/stats" && request.method === "GET") {
      return handleStats(env, url);
    }
    if (url.pathname === "/og.png" && (request.method === "GET" || request.method === "HEAD")) {
      const bytes = Uint8Array.from(atob(OG_PNG_B64), (c) => c.charCodeAt(0));
      return new Response(bytes, {
        headers: {
          "Content-Type": "image/png",
          "Cache-Control": "public, max-age=86400",
          ...SECURITY_HEADERS,
        },
      });
    }
    if (url.pathname === "/healthz") return json({ ok: true });
    return json({ error: "Not found" }, 404);
  },
};
