# CloneCheck

Evidence-based X (Twitter) impersonator checker. Enter a handle, CloneCheck
fetches the official profile, searches for lookalike accounts, and scores each
candidate 0–100 from public signals: handle similarity, display name, copied
bio, identical avatar, mismatched links, account age, follower ratio,
verification, and open DMs. Results show the evidence behind every score —
possible impersonators, not a verdict.

Built for the Mindcase "Break the Feed" campaign by
[@0xJustshrimp](https://x.com/0xJustshrimp). Powered by the
[Mindcase API](https://mindcase.co) (`twitter/profiles`).

## How it works

1. `POST /api/check { "handle": "@example" }` (bare handles and x.com URLs work too).
2. The Worker fetches the official profile, then searches accounts by the
   official display name (max 20 candidates).
3. Candidates are scored in `src/score.js` (pure functions, unit-tested).
   Scores ≥ 25 are returned as suspects; the rest are counted as low risk.
4. Results are cached 24h per handle. Rate limit: 5 checks/hour/IP.
5. Every check logs an analytics event (timestamp, handle, referrer host,
   SHA-256-hashed IP, short user-agent) to KV — proof of real users.
   `GET /api/stats?token=...` returns totals when `STATS_TOKEN` matches.

### Tweet link check

X opens a post URL by its numeric ID and ignores the handle in the path, so
`x.com/<anyone>/status/<id>` opens the real post even when `<anyone>` is not
the author. `POST /api/check-tweet { "url": "https://x.com/example/status/123" }`
asks X's public oEmbed endpoint who authored that ID (handle-free lookup, no
API key, no Mindcase credits) and reports whether the handle in the link
matches the verified author — match or mismatch only, never a broader safety
claim. Author lookups are cached 1h per status ID; rate limit 30/hour/IP.
Results are shareable: the page re-runs the check from a `?tweet=<post link>`
URL, and the result card can be shared on X or downloaded as a PNG.

## Cost

Mindcase charges **$0.0005 per profile**. One uncached check fetches
1 official profile + up to 20 candidates ≈ **$0.0105**. A $20 credit balance
covers roughly **1,900 uncached checks**; cached results are free, so repeat
checks of popular handles cost nothing.

## Run locally

```bash
npm install -g wrangler   # or use npx wrangler
cp /dev/null .dev.vars    # then edit, see below
npm run dev               # wrangler dev
npm test                  # node --test (scoring unit tests, no API calls)
```

`.dev.vars` (local only, gitignored — use your own values, never commit):

```
MINDCASE_API_KEY=your-mindcase-api-key
STATS_TOKEN=choose-a-long-random-token
ANALYTICS_SALT=choose-a-random-salt
```

Without a KV binding the Worker falls back to in-memory cache/rate-limit and
skips analytics, so local development works out of the box.

## Deploy (Cloudflare Workers)

```bash
npx wrangler kv namespace create CLONECHECK_KV
# paste the returned id into wrangler.toml (replace REPLACE_WITH_KV_NAMESPACE_ID)

npx wrangler secret put MINDCASE_API_KEY
npx wrangler secret put STATS_TOKEN
npx wrangler secret put ANALYTICS_SALT

npm run deploy
```

Secrets live only in Cloudflare's secret store. The API key is never sent to
the browser, never in the repo, and never in `wrangler.toml`.

## Limitations & false positives

- Search is by display name, so clones using a completely different name may
  not appear in the 20 candidates checked.
- Fan, parody, backup, and regional accounts can score Medium/High. The UI
  labels results "possible impersonators" and lists evidence for manual review.
- Avatar comparison is by image URL (size suffix ignored), not image
  recognition — re-uploaded copies of the same picture won't match.
- Scores use public profile data only and can lag behind X.
- This tool does not report accounts for you; the "Report on X" button links
  to X's official reporting help page.
