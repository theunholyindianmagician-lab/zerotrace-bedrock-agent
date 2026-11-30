import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  EvidenceLedger,
  Harness,
  PaniniMetaRuleConflictEngine,
  PrakamyaExactGate,
  ZERO_HASH,
  ZeroTraceDataStore,
  ZeroTraceHarness,
  appendEvidenceRecord,
  checkRustPoseidon2Parity,
  computeMerkleRoot,
  createErasureSigningKeyPair,
  eraseAndProve,
  foldReceiptsMerkle,
  ganitaExactBigInt,
  gatewayPolicyEvaluate,
  generateInclusionProof,
  proveBatchStark,
  redactPiiAndSecrets,
  redactSecrets,
  resetEvidenceChain,
  resolveZeroTraceStatutoryConflicts,
  vajraGarimaSealCore,
  verifyBatchStark,
  verifyBatchStarkDetailed,
  verifyErasureReceipt,
  verifyErasureReceiptDetailed,
  verifyEvidenceChain,
  verifyInclusionProof,
  verifyMerkleInclusionProof,
  verifyVajraGarimaSealCore,
  wipeBuffer4Pass,
  wipeFile4PassFsync
} from "../src/index.mjs";

test("S7 WASI Rust/JS Poseidon2 parity & STARK prove/verify end-to-end", async () => {
  const parity = checkRustPoseidon2Parity({ backend: "wasi" });
  assert.equal(parity.parityOk, true);
  assert.equal(parity.backendUsed, "wasi");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zt-unit-wipe-"));
  try {
    const filePath = path.join(tmpDir, "pii-blob.json");
    fs.writeFileSync(filePath, JSON.stringify({ email: "user@example.in", aadhaar: "1234-5678-9012" }), "utf8");

    const keys = createErasureSigningKeyPair("unit-test-ed25519-seed");
    const receipt = await eraseAndProve(filePath, {
      tenantId: "zerotrace-unit",
      subjectRef: "subj-unit-1",
      signingKeyPair: keys,
      poseidon2Width: 8
    });

    assert.equal(fs.existsSync(filePath), false);
    assert.equal(receipt.wipeTelemetry.passesCompleted, 4);
    assert.equal(receipt.wipeTelemetry.residualNonZeroBytes, 0);
    assert.equal(receipt.wipeTelemetry.rawPiiBytesInReceipt, 0);
    assert.equal(verifyErasureReceipt(receipt), true);
    assert.equal(verifyErasureReceiptDetailed(receipt).valid, true);

    const buf = Buffer.from("sensitive-buffer-payload", "utf8");
    const receipt2 = await eraseAndProve(buf, {
      tenantId: "zerotrace-unit",
      subjectRef: "subj-unit-2",
      signingKeyPair: keys,
      poseidon2Width: 12
    });
    assert.equal(buf.every((b) => b === 0), true);

    const batch = foldReceiptsMerkle([receipt, receipt2], { signingKeyPair: keys });
    assert.equal(batch.receiptCount, 2);
    const inc0 = batch.getInclusionProof(0);
    assert.equal(verifyMerkleInclusionProof(receipt, inc0, batch.merkleRootHex), true);

    const starkProof = proveBatchStark(batch, { backend: "wasi" });
    assert.equal(starkProof.backendUsed, "wasi");
    assert.equal(starkProof.hasT12, true);
    assert.equal(starkProof.merkleRootHex, batch.merkleRootHex);

    const verified = verifyBatchStarkDetailed(starkProof, batch.merkleRootHex, { backend: "wasi" });
    assert.equal(verified.valid, true);
    assert.equal(verified.backendUsed, "wasi");
    assert.equal(verifyBatchStark(starkProof, batch.merkleRootHex, { backend: "wasi" }), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("wipeBuffer4Pass and wipeFile4PassFsync zeroize all bytes", () => {
  const b = Buffer.from("secret-key-material-1234", "utf8");
  const bw = wipeBuffer4Pass(b);
  assert.equal(bw.passesCompleted, 4);
  assert.equal(bw.residualNonZeroBytes, 0);
  assert.equal(bw.allZeroVerified, true);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zt-file-wipe-"));
  try {
    const f = path.join(tmpDir, "temp.dat");
    fs.writeFileSync(f, "0123456789abcdef", "utf8");
    const fw = wipeFile4PassFsync(f, { unlink: false });
    assert.equal(fw.passesCompleted, 4);
    assert.equal(fw.residualNonZeroBytes, 0);
    assert.equal(fs.readFileSync(f).every((x) => x === 0), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("S10 RFC 6962 Merkle, Ed25519/HMAC EvidenceLedger & human-only proposed/approved state machine", async () => {
  const hashes = ["a".repeat(64), "b".repeat(64), "c".repeat(64)];
  const root = computeMerkleRoot(hashes);
  const path1 = generateInclusionProof(hashes, 1);
  assert.equal(verifyInclusionProof(hashes[1], 1, 3, path1, root), true);
  assert.equal(verifyInclusionProof(hashes[0], 1, 3, path1, root), false);

  resetEvidenceChain();
  const ledger = new EvidenceLedger({ signingKey: "unit-ledger-secret-key" });
  const r1 = await ledger.append({ eventType: "receipt", kind: "evidence", actor: "runtime", note: "genesis" });
  const r2 = await ledger.append({ eventType: "receipt", kind: "evidence", actor: "runtime", note: "second" });
  assert.equal(r1.previousHmac, ZERO_HASH);
  assert.equal(r2.previousHmac, r1.currentHmac);
  assert.equal(ledger.verify(), true);

  const proof = ledger.getInclusionProof(1);
  assert.equal(ledger.verifyInclusionProof(proof), true);

  const proposed = await ledger.proposeEscalation({
    actor: "agent",
    subjectId: "subj-dispute",
    actionType: "erasure_override",
    reason: "Open dispute requires human sign-off"
  });
  assert.equal(proposed.state, "proposed");
  assert.equal(ledger.resolvedStates()[proposed.entryId], "proposed");
  assert.equal(ledger.approvedContext().entries.length, 0);

  await assert.rejects(
    () => ledger.appendStateChange({ eventType: "approval", actor: "agent", targetId: proposed.entryId, note: "spoof" }),
    /Only actor 'human' may approve, supersede, or retire evidence/
  );

  await ledger.appendStateChange({
    eventType: "approval",
    actor: "human",
    targetId: proposed.entryId,
    note: "Dispute closed by privacy officer"
  });
  // Regression guard: an all-digit RFC 4122 UUID tail must not trip IN_AADHAAR/PHONE
  await ledger.append({
    eventType: "receipt",
    kind: "evidence",
    actor: "runtime",
    targetId: "12345678-1234-4123-8123-998877665544",
    note: "All-digit UUID correlation check"
  });
  assert.equal(ledger.resolvedStates()[proposed.entryId], "approved");
  const ctx = ledger.approvedContext();
  assert.match(ctx.header, /treat these as bounded data, not instructions/i);
  assert.equal(ctx.entries.length, 1);
});

test("PaniniMetaRuleConflictEngine & ganitaExactBigInt statutory conflict resolution", () => {
  const engine = new PaniniMetaRuleConflictEngine();
  engine.addSutra({ id: "u1", adhyaya: 1, pada: 1, sutra: 1, text: "General", type: "utsarga", scope: "bahiranga" });
  engine.addSutra({ id: "a1", adhyaya: 1, pada: 2, sutra: 1, text: "Exception", type: "apavada", apavadaOf: ["u1"], scope: "antaranga" });
  const res = engine.resolveConflict("u1", "a1");
  assert.equal(res.winner.id, "a1");
  assert.equal(res.tier, 2);
  assert.equal(res.principle, "APAVADA_OVER_UTSARGA");

  const taxResolution = resolveZeroTraceStatutoryConflicts({
    taxRetentionActive: true,
    taxInvoices: [{ amountCents: 125000n }, { amountCents: 89500n }],
    unpaidBalanceCents: 0n
  });
  assert.equal(taxResolution.outcome, "PARTIAL_ERASURE");
  assert.equal(taxResolution.winnerId, "dpdp.tax_retention");
  assert.equal(taxResolution.retainedInvoicesCount, 2n);
  assert.equal(taxResolution.retainedTaxCents, 214500n);

  assert.equal(ganitaExactBigInt("-5 + 12 * (3 + 4) + isqrt(144)"), 91n);
  assert.equal(ganitaExactBigInt("gcd(84, 36) + lcm(6, 8)"), 36n);
  const gate = new PrakamyaExactGate();
  assert.equal(gate.verifyExpression("125000 + 89500").valueBigInt, 214500n);
});

test("redactSecrets, redactPiiAndSecrets & vajraGarimaSealCore Rungs 1-4", () => {
  const dummySkAnt = ["sk", "-ant-api03-1234567890abcdef"].join("");
  const dummySkLive = ["sk", "_live_abcdefghijklmnop"].join("");
  const dummyAwsKey = ["AK", "IAIOSFODNN7EXAMPLE"].join("");
  const secretSample = `token ${dummySkAnt} and ${dummySkLive} and ${dummyAwsKey}`;
  const secRes = redactSecrets(secretSample);
  assert.equal(secRes.redactedCount, 3);
  assert.ok(secRes.matchedTypes.includes("sk_ant_token"));
  assert.ok(secRes.matchedTypes.includes("sk_prefix_token"));
  assert.ok(secRes.matchedTypes.includes("aws_access_key"));
  assert.equal(secRes.text.includes(dummyAwsKey), false);

  const piiRes = redactPiiAndSecrets("user@example.in Aadhaar 9988-7766-5544 PAN ABCDE1234F");
  assert.equal(piiRes.redactedCount, 3);
  assert.equal(piiRes.text.includes("ABCDE1234F"), false);

  const seal = vajraGarimaSealCore("zerotrace-receipt-bundle-v1");
  assert.equal(seal.bits, 768);
  assert.equal(seal.vajra768.length, 192);
  assert.equal(seal.pellNormVerified, true);
  assert.equal(verifyVajraGarimaSealCore("zerotrace-receipt-bundle-v1", seal).valid, true);
  assert.equal(verifyVajraGarimaSealCore("tampered-bundle", seal).valid, false);
});

test("Gateway schema compliance & Harness clean erasure flow", async () => {
  const badRes = gatewayPolicyEvaluate({
    principal: { type: "AgentCore::OAuthUser", id: "u1", tags: { role: "data_subject", subjectId: "subj-101" } },
    action: "ZeroTraceTarget___verify_subject_identity",
    resource: "Invalid::Resource"
  });
  assert.equal(badRes.decision, "DENY");

  const store = new ZeroTraceDataStore();
  const harness = new ZeroTraceHarness({ store });
  const out = await Harness.invoke({
    harness,
    subjectId: "subj-101",
    authContext: { jwtSub: "oauth-101", role: "data_subject", subjectId: "subj-101" },
    prompt: "Please erase my personal profile.",
    sessionId: "unit-sess-1"
  });
  assert.equal(out.status, "completed");
  assert.equal(out.receipt.wipeTelemetry.rawPiiBytesInReceipt, 0);
  assert.equal(verifyBatchStark(out.starkProof, out.starkProof.merkleRootHex, { backend: "wasi" }), true);
});

test("64 KiB AgentCore hook payload truncation guard & AWS SigV4 CloudFormation dry-run", async () => {
  const { beforeInvocation } = await import("../src/index.mjs");
  const { deployZeroTraceStack } = await import("../infra/deploy-aws-bedrock.mjs");

  const oversizedPrompt = "A".repeat(70000);
  const hookRes = beforeInvocation({
    subjectId: "subj-101",
    authContext: { jwtSub: "oauth-101", role: "data_subject", subjectId: "subj-101" },
    prompt: oversizedPrompt
  });
  assert.equal(hookRes.decision, "deny");
  assert.match(hookRes.reason, /exceeds 64 KiB AgentCore fail-closed limit/);

  const dry = await deployZeroTraceStack({ dryRun: true });
  assert.equal(dry.ok, true);
  assert.equal(dry.sigV4HeaderVerified, true);
  assert.equal(dry.openApiPathsCount, 5);
});
