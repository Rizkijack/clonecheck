import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeHandle, scoreCandidate, rankSuspects, labelFor } from "../src/score.js";

const official = {
  username: "elonmusk",
  profileUrl: "https://x.com/elonmusk",
  displayName: "Elon Musk",
  accountId: "44196397",
  bio: "CEO of Tesla and SpaceX. Building rockets and electric cars for a sustainable future.",
  website: "https://tesla.com",
  bioLinks: ["https://tesla.com"],
  followers: 200_000_000,
  following: 500,
  blueVerified: true,
  verifiedType: "business",
  accountCreated: "2009-06-02T20:12:29Z",
  openDms: false,
  profilePicture: "https://pbs.twimg.com/profile_images/123/abc_400x400.jpg",
};

test("normalizeHandle accepts @handle, bare handle and x.com URL", () => {
  assert.equal(normalizeHandle("@0xJustshrimp"), "0xjustshrimp");
  assert.equal(normalizeHandle("NASA"), "nasa");
  assert.equal(normalizeHandle("https://x.com/NASA"), "nasa");
  assert.equal(normalizeHandle("x.com/@nasa?lang=en"), "nasa");
  assert.equal(normalizeHandle("not a handle!"), null);
  assert.equal(normalizeHandle(""), null);
  assert.equal(normalizeHandle("a".repeat(16)), null);
});

test("clear clone scores High with evidence reasons", () => {
  const clone = {
    username: "elonmusk1",
    displayName: "Elon Musk",
    accountId: "999000111",
    bio: "CEO of Tesla and SpaceX. Building rockets and electric cars for a sustainable future.",
    website: "https://tesla-giveaway.example.com",
    bioLinks: ["https://tesla-giveaway.example.com"],
    followers: 312,
    blueVerified: false,
    verifiedType: null,
    accountCreated: "2026-11-20T00:00:00Z",
    openDms: true,
    profilePicture: "https://pbs.twimg.com/profile_images/123/abc_normal.jpg",
  };
  const { score, label, reasons } = scoreCandidate(official, clone);
  assert.ok(score >= 70, `expected High, got ${score}`);
  assert.equal(label, "High");
  assert.ok(reasons.some((r) => r.includes("same profile picture")));
  assert.ok(reasons.some((r) => r.includes("Display name is identical")));
  assert.ok(reasons.some((r) => r.includes("plus \"1\"")));
});

test("fan/parody account scores far lower than a clone", () => {
  const fan = {
    username: "elonmuskfanpage",
    displayName: "Elon Musk Fan Club",
    accountId: "555000111",
    bio: "Unofficial fan account posting news and memes. Not affiliated with Elon or Tesla.",
    website: "",
    bioLinks: [],
    followers: 48_000,
    blueVerified: false,
    verifiedType: null,
    accountCreated: "2019-03-01T00:00:00Z",
    openDms: false,
    profilePicture: "https://pbs.twimg.com/profile_images/777/different_400x400.jpg",
  };
  const clone = { ...fan, username: "elonmusk_", displayName: "Elon Musk", bio: official.bio,
    profilePicture: official.profilePicture, followers: 90, openDms: true,
    accountCreated: "2026-12-01T00:00:00Z", website: "https://scam.example.com" };
  const fanScore = scoreCandidate(official, fan).score;
  const cloneScore = scoreCandidate(official, clone).score;
  assert.ok(fanScore < 45, `fan account should not be Medium/High, got ${fanScore}`);
  assert.ok(cloneScore >= 70, `clone should be High, got ${cloneScore}`);
  assert.ok(fanScore < cloneScore);
});

test("official account itself never appears as a suspect", () => {
  const { suspects, checkedCount } = rankSuspects(official, [
    { ...official }, // same accountId + handle, as search results include it
    { ...official, accountId: "123", username: "elonmusk2", followers: 10,
      accountCreated: "2026-12-10T00:00:00Z", website: "https://scam.example.com" },
    { username: "randomperson", displayName: "Random Person", accountId: "456",
      bio: "I like hiking and coffee.", followers: 800, accountCreated: "2018-01-01T00:00:00Z" },
  ]);
  assert.equal(checkedCount, 2);
  assert.ok(suspects.every((s) => s.profile.username !== "elonmusk"));
  assert.equal(suspects[0].profile.username, "elonmusk2");
  assert.ok(suspects[0].score >= 70);
});

test("numeric/underscore handle variants get pattern evidence", () => {
  for (const username of ["elonmusk123", "elonmusk_", "_elonmusk", "elonmusk0fficial"]) {
    const { reasons } = scoreCandidate(official, {
      username, displayName: "Elon Musk", accountId: `id-${username}`,
      bio: official.bio, followers: 5, accountCreated: "2026-12-15T00:00:00Z",
    });
    assert.ok(reasons.length >= 2, `${username} should produce evidence, got: ${reasons.join(" | ")}`);
  }
  const numeric = scoreCandidate(official, {
    username: "elonmusk123", displayName: "Someone Else", accountId: "id-n",
    bio: "hello world this is a test account", followers: 5,
  });
  assert.ok(numeric.reasons.some((r) => r.includes("numbers/underscores")));
});

test("labels follow the 70 / 45 thresholds", () => {
  assert.equal(labelFor(100), "High");
  assert.equal(labelFor(70), "High");
  assert.equal(labelFor(69), "Medium");
  assert.equal(labelFor(45), "Medium");
  assert.equal(labelFor(44), "Low");
});
