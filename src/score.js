// Pure impersonation scoring. No Worker / fetch dependencies so it can be
// unit-tested with node:test. Weights sum to 100:
//   handle similarity 30 · display name 20 · bio overlap 15 · same avatar 15
//   different links 8 · much younger account 5 · tiny follower count 4
//   missing verification 2 · open DMs 1

export function normalizeHandle(input) {
  if (typeof input !== "string") return null;
  let s = input.trim();
  const urlMatch = s.match(/^(?:https?:\/\/)?(?:www\.)?(?:x\.com|twitter\.com)\/@?([A-Za-z0-9_]{1,15})(?:[/?#].*)?$/i);
  if (urlMatch) s = urlMatch[1];
  s = s.replace(/^@/, "");
  if (!/^[A-Za-z0-9_]{1,15}$/.test(s)) return null;
  return s.toLowerCase();
}

export function levenshtein(a, b) {
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(
        prev[j] + 1,
        cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    prev = cur;
  }
  return prev[n];
}

// 0..1 string similarity based on normalized Levenshtein distance.
export function similarity(a, b) {
  const x = String(a || "").toLowerCase().trim();
  const y = String(b || "").toLowerCase().trim();
  if (!x || !y) return 0;
  if (x === y) return 1;
  return 1 - levenshtein(x, y) / Math.max(x.length, y.length);
}

function tokens(text) {
  return new Set(
    String(text || "")
      .toLowerCase()
      .replace(/https?:\/\/\S+/g, " ")
      .replace(/[^a-z0-9\s]/g, " ")
      .split(/\s+/)
      .filter((t) => t.length > 2),
  );
}

// Jaccard overlap of bio word tokens, 0..1.
export function bioOverlap(a, b) {
  const ta = tokens(a), tb = tokens(b);
  if (!ta.size || !tb.size) return 0;
  let inter = 0;
  for (const t of ta) if (tb.has(t)) inter++;
  return inter / (ta.size + tb.size - inter);
}

function pictureBase(url) {
  if (!url) return "";
  // X avatar URLs differ only by size suffix (_normal, _400x400, ...).
  return String(url).split("?")[0].replace(/_(normal|bigger|mini|\d+x\d+)(\.\w+)$/i, "$2").toLowerCase();
}

function hostOf(url) {
  if (!url) return "";
  try {
    return new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return String(url).toLowerCase().replace(/^www\./, "");
  }
}

function linkHosts(profile) {
  const hosts = new Set();
  if (profile.website) hosts.add(hostOf(profile.website));
  for (const link of profile.bioLinks || []) {
    const h = hostOf(typeof link === "string" ? link : link?.url || link?.expandedUrl || "");
    if (h) hosts.add(h);
  }
  hosts.delete("");
  return hosts;
}

function fmt(n) {
  return Number(n || 0).toLocaleString("en-US");
}

export function labelFor(score) {
  if (score >= 70) return "High";
  if (score >= 45) return "Medium";
  return "Low";
}

/**
 * Score one candidate against the official profile.
 * Returns { score: 0..100, label, reasons: string[] }.
 * Reasons are evidence statements, not a verdict.
 */
export function scoreCandidate(official, candidate) {
  const reasons = [];
  let score = 0;

  // --- Handle similarity (30) ---
  const oh = String(official.username || "").toLowerCase();
  const ch = String(candidate.username || "").toLowerCase();
  const handleSim = similarity(oh, ch);
  score += handleSim * 30;
  if (ch !== oh && handleSim >= 0.6) {
    reasons.push(`Handle @${candidate.username} is ${Math.round(handleSim * 100)}% similar to @${official.username}`);
  }
  if (ch !== oh && (ch.startsWith(oh) || ch.endsWith(oh))) {
    const extra = ch.replace(oh, "");
    if (/^[0-9_]+$/.test(extra)) {
      reasons.push(`Handle is the official handle plus "${extra}" (numbers/underscores are a common clone pattern)`);
    } else if (extra) {
      reasons.push(`Handle contains the full official handle plus "${extra}"`);
    }
  }

  // --- Display name (20) ---
  const on = String(official.displayName || "").trim();
  const cn = String(candidate.displayName || "").trim();
  if (on && cn) {
    if (on.toLowerCase() === cn.toLowerCase()) {
      score += 20;
      reasons.push(`Display name is identical: "${cn}"`);
    } else if (similarity(on, cn) >= 0.8) {
      score += 12;
      reasons.push(`Display name "${cn}" closely matches "${on}"`);
    } else if (cn.toLowerCase().includes(on.toLowerCase())) {
      score += 8;
      reasons.push(`Display name "${cn}" contains the official name "${on}"`);
    }
  }

  // --- Bio overlap (15) ---
  const overlap = bioOverlap(official.bio, candidate.bio);
  if (overlap > 0) {
    score += overlap * 15;
    if (overlap >= 0.35) {
      reasons.push(`Bio copies the official bio (${Math.round(overlap * 100)}% word overlap)`);
    }
  }

  // --- Same avatar image (15) ---
  const op = pictureBase(official.profilePicture);
  const cp = pictureBase(candidate.profilePicture);
  if (op && cp && op === cp) {
    score += 15;
    reasons.push("Uses the exact same profile picture as the official account");
  }

  // --- Links point elsewhere (8) ---
  const oHosts = linkHosts(official);
  const cHosts = linkHosts(candidate);
  if (oHosts.size && cHosts.size) {
    // Subdomains of the official domain count as official (jpl.nasa.gov).
    const rootOf = (h) => h.split(".").slice(-2).join(".");
    const shared = [...cHosts].some((h) => oHosts.has(h) || [...oHosts].some((o) => rootOf(h) === rootOf(o)));
    if (!shared) {
      score += 8;
      reasons.push(`Links point to ${[...cHosts].join(", ")} instead of the official ${[...oHosts].join(", ")}`);
    }
  } else if (oHosts.size && !cHosts.size) {
    score += 3;
    reasons.push("No website link, unlike the official account");
  }

  // --- Much younger account (5) ---
  const oCreated = Date.parse(official.accountCreated || "");
  const cCreated = Date.parse(candidate.accountCreated || "");
  if (!Number.isNaN(oCreated) && !Number.isNaN(cCreated)) {
    const gapYears = (cCreated - oCreated) / (365.25 * 24 * 3600 * 1000);
    const candidateAgeDays = (Date.now() - cCreated) / (24 * 3600 * 1000);
    if (gapYears >= 2) {
      score += 5;
      reasons.push(`Account created ${gapYears.toFixed(1)} years after the official account (${String(candidate.accountCreated).slice(0, 10)})`);
    } else if (candidateAgeDays < 90 && (Date.now() - oCreated) > 365.25 * 24 * 3600 * 1000) {
      score += 5;
      reasons.push(`Account is only ${Math.max(0, Math.floor(candidateAgeDays))} days old`);
    }
  }

  // --- Tiny follower count vs official (4) ---
  const oFol = Number(official.followers || 0);
  const cFol = Number(candidate.followers || 0);
  if (oFol >= 1000 && cFol < oFol * 0.01) {
    score += 4;
    reasons.push(`Only ${fmt(cFol)} followers vs ${fmt(oFol)} on the official account`);
  }

  // --- Missing verification the official account has (2) ---
  const officialVerified = Boolean(official.verifiedType) || official.blueVerified === true;
  const candidateVerified = Boolean(candidate.verifiedType) || candidate.blueVerified === true;
  if (officialVerified && !candidateVerified) {
    score += 2;
    reasons.push("Not verified, while the official account is");
  }

  // --- Open DMs (1): clones often invite victims to DM ---
  if (candidate.openDms === true) {
    score += 1;
    reasons.push("DMs are open to anyone");
  }

  // --- Mitigation: verified sibling accounts ---
  // Official sub-accounts (e.g. @NASAJPL for @NASA) share the official
  // verification type and carry large followings. Cap them below the
  // display threshold; a clone cannot obtain Government verification.
  if (
    official.verifiedType &&
    candidate.verifiedType === official.verifiedType &&
    cFol >= 50_000
  ) {
    score = Math.min(score, 24);
    reasons.push(`Verified as ${candidate.verifiedType} like the official account, with ${fmt(cFol)} followers — likely an official sibling account`);
  }

  const rounded = Math.min(100, Math.round(score));
  return { score: rounded, label: labelFor(rounded), reasons };
}

/**
 * Rank candidates against the official profile.
 * The official account itself (same accountId, or same handle) is excluded.
 * Returns { suspects (>= minScore, sorted desc), checkedCount, lowRiskCount }.
 */
export function rankSuspects(official, candidates, minScore = 25) {
  const seen = new Set();
  const scored = [];
  for (const candidate of candidates || []) {
    if (!candidate || !candidate.username) continue;
    const key = String(candidate.accountId || candidate.username.toLowerCase());
    if (seen.has(key)) continue;
    seen.add(key);
    if (official.accountId && candidate.accountId &&
        String(candidate.accountId) === String(official.accountId)) continue;
    if (String(candidate.username).toLowerCase() === String(official.username).toLowerCase()) continue;
    scored.push({ profile: candidate, ...scoreCandidate(official, candidate) });
  }
  scored.sort((a, b) => b.score - a.score);
  const suspects = scored.filter((s) => s.score >= minScore);
  return {
    suspects,
    checkedCount: scored.length,
    lowRiskCount: scored.length - suspects.length,
  };
}
