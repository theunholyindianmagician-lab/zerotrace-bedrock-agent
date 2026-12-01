// Runs the same retry scenario against any checkout of this repo.
// Usage: node scripts/idempotency-before-after.mjs [repoRoot]
//   before: git worktree add --detach /tmp/zt-before 54313a0 && node scripts/idempotency-before-after.mjs /tmp/zt-before
//   after:  node scripts/idempotency-before-after.mjs .
import path from "node:path";
import { pathToFileURL } from "node:url";

const root = path.resolve(process.argv[2] ?? ".");
const load = (rel) => import(pathToFileURL(path.join(root, rel)).href);
const { ZeroTraceDataStore } = await load("src/store/data-store.mjs");
const { ZeroTraceHarness } = await load("src/harness/zerotrace-harness.mjs");

const request = (sessionId) => ({
  subjectId: "subj-101",
  authContext: { jwtSub: "oauth-101", role: "data_subject", subjectId: "subj-101" },
  prompt: "Erase my profile.",
  idempotencyKey: "idem-key-retry-001",
  sessionId
});

// 1. One request and one retry
{
  const store = new ZeroTraceDataStore();
  const harness = new ZeroTraceHarness({ store });
  const a = await harness.invoke(request("sess-first"));
  const b = await harness.invoke(request("sess-retry"));
  console.log("first call  :", a.status, "| idempotentReplay =", a.idempotentReplay);
  console.log("retry call  :", b.status, "| idempotentReplay =", b.idempotentReplay);
  console.log("erasures counted (24h velocity) :", store.getVelocityCount("subj-101"));
  console.log("evidence ledger entries          :", harness.ledger.records.length);
  console.log("same proof root on retry         :", a.starkProof?.merkleRootHex === b.starkProof?.merkleRootHex);
}

// 2. Six retries of the same request (the 24h erasure limit is 5)
{
  const store = new ZeroTraceDataStore();
  const harness = new ZeroTraceHarness({ store });
  const out = [];
  for (let i = 1; i <= 6; i++) {
    const r = await harness.invoke(request("sess-" + i));
    out.push(`${r.status}${r.idempotentReplay ? "(replay)" : ""}`);
  }
  console.log("6 retries of one request ->", out.join(", "));
  console.log("erasures counted:", store.getVelocityCount("subj-101"), "| ledger entries:", harness.ledger.records.length);
}
