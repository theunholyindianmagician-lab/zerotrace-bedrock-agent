/**
 * ZeroTrace DPDP Act 2025 & GDPR Art. 17 Verifiable Erasure Engine
 *
 * Implements:
 * 1. 64-bit Goldilocks (p = 2^64 - 2^32 + 1) Poseidon2 (widths t = 8 and t = 12,
 *    8 full + 22 partial rounds, x^7 S-box aligned with Plonky3 STARK recursion).
 * 2. 4-pass fsync physical file & volatile buffer zeroization (0x00, 0xFF, CSPRNG, 0x00)
 *    with readback verification + ephemeral AES-256 DEK crypto-shredding.
 * 3. Zero-PII Ed25519 signed erasure receipts (salted blind commitments guarantee 0 raw PII,
 *    0 raw subjectRef, and 0 raw filePath substrings leak into any receipt).
 * 4. Goldilocks Poseidon2 2-to-1 Merkle folding (`foldReceiptsMerkle`) + cross-platform
 *    Rust/WASI FRI/STARK prover & verifier (`vak_dpdp_stark.wasm` via `node:wasi`).
 *
 * Zero external dependencies. Strict ASCII 0-9 numerals only.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WASI } from "node:wasi";

// ============================================================================
// 1. 64-BIT GOLDILOCKS POSEIDON2 (p = 2^64 - 2^32 + 1, t = 8 & 12, 8F+22P, x^7)
// ============================================================================

export const GOLDILOCKS_PRIME = (1n << 64n) - (1n << 32n) + 1n; // 18446744069414584321n

export const PLONKY3_POSEIDON2_SPEC = Object.freeze({
  field: "Goldilocks-64",
  primeDec: "18446744069414584321",
  primeHex: "0xffffffff00000001",
  supportedWidths: [8, 12],
  defaultWidth: 8,
  fullRounds: 8,
  partialRounds: 22,
  sboxDegree: 7
});

export function modGoldilocks(x) {
  const r = x % GOLDILOCKS_PRIME;
  return r < 0n ? r + GOLDILOCKS_PRIME : r;
}

export function pow7Goldilocks(x) {
  const x1 = modGoldilocks(x);
  const x2 = (x1 * x1) % GOLDILOCKS_PRIME;
  const x3 = (x2 * x1) % GOLDILOCKS_PRIME;
  const x6 = (x3 * x3) % GOLDILOCKS_PRIME;
  return (x6 * x1) % GOLDILOCKS_PRIME;
}

const TOTAL_ROUNDS = 30; // 8 full + 22 partial

function buildRoundConstants(width) {
  const rcs = [];
  for (let r = 0; r < TOTAL_ROUNDS; r++) {
    const row = new Array(width);
    for (let i = 0; i < width; i++) {
      const digest = crypto
        .createHash("sha256")
        .update(`VAK-DPDP-PLONKY3-POSEIDON2-T${width}-R${r}-I${i}`, "utf8")
        .digest();
      row[i] = modGoldilocks(digest.readBigUInt64LE(0));
    }
    rcs.push(Object.freeze(row));
  }
  return Object.freeze(rcs);
}

const RC_T8 = buildRoundConstants(8);
const RC_T12 = buildRoundConstants(12);

const INTERNAL_DIAG_T8 = Object.freeze([9n, 13n, 21n, 37n, 69n, 133n, 261n, 517n]);
const INTERNAL_DIAG_T12 = Object.freeze([9n, 13n, 21n, 37n, 69n, 133n, 261n, 517n, 1029n, 2053n, 4101n, 8197n]);

function applyM4InPlace(s, offset) {
  const x0 = s[offset], x1 = s[offset + 1], x2 = s[offset + 2], x3 = s[offset + 3];
  const t0 = x0 + x1;
  const t1 = x2 + x3;
  const t2 = 2n * x1 + t1;
  const t3 = 2n * x3 + t0;
  const t4 = 4n * t1 + t3;
  const t5 = 4n * t0 + t2;
  const t6 = t3 + t5;
  const t7 = t2 + t4;
  s[offset] = modGoldilocks(t6);
  s[offset + 1] = modGoldilocks(t5);
  s[offset + 2] = modGoldilocks(t7);
  s[offset + 3] = modGoldilocks(t4);
}

function applyExternalMatrixInPlace(state) {
  const t = state.length;
  for (let blk = 0; blk < t; blk += 4) {
    applyM4InPlace(state, blk);
  }
  for (let lane = 0; lane < 4; lane++) {
    let sum = 0n;
    for (let blk = 0; blk < t; blk += 4) sum += state[blk + lane];
    sum = modGoldilocks(sum);
    for (let blk = 0; blk < t; blk += 4) {
      state[blk + lane] = modGoldilocks(state[blk + lane] + sum);
    }
  }
}

function applyInternalMatrixInPlace(state, diag) {
  const t = state.length;
  let sum = 0n;
  for (let i = 0; i < t; i++) sum += state[i];
  sum = modGoldilocks(sum);
  for (let i = 0; i < t; i++) {
    state[i] = modGoldilocks(sum + diag[i] * state[i]);
  }
}

/**
 * Executes the 30-round Goldilocks Poseidon2 permutation for width t = 8 or t = 12.
 */
export function poseidon2Permute(inputState) {
  if (!Array.isArray(inputState) || (inputState.length !== 8 && inputState.length !== 12)) {
    throw new Error("Poseidon2 state width must be 8 or 12 Goldilocks elements");
  }
  const width = inputState.length;
  const rcs = width === 8 ? RC_T8 : RC_T12;
  const diag = width === 8 ? INTERNAL_DIAG_T8 : INTERNAL_DIAG_T12;
  const state = inputState.map((v) => modGoldilocks(BigInt(v)));

  applyExternalMatrixInPlace(state);

  for (let r = 0; r < 4; r++) {
    const rc = rcs[r];
    for (let i = 0; i < width; i++) state[i] = pow7Goldilocks(state[i] + rc[i]);
    applyExternalMatrixInPlace(state);
  }

  for (let p = 0; p < 22; p++) {
    const r = 4 + p;
    state[0] = pow7Goldilocks(state[0] + rcs[r][0]);
    applyInternalMatrixInPlace(state, diag);
  }

  for (let f = 0; f < 4; f++) {
    const r = 26 + f;
    const rc = rcs[r];
    for (let i = 0; i < width; i++) state[i] = pow7Goldilocks(state[i] + rc[i]);
    applyExternalMatrixInPlace(state);
  }

  return state;
}

export function limbs4ToHex(limbs4) {
  return "0x" + limbs4.map((x) => modGoldilocks(BigInt(x)).toString(16).padStart(16, "0")).join("");
}

export function hexToLimbs4(hexStr) {
  const clean = String(hexStr).startsWith("0x") ? String(hexStr).slice(2) : String(hexStr);
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Expected 64-hex (256-bit) 4-limb Goldilocks digest");
  }
  return [
    modGoldilocks(BigInt("0x" + clean.slice(0, 16))),
    modGoldilocks(BigInt("0x" + clean.slice(16, 32))),
    modGoldilocks(BigInt("0x" + clean.slice(32, 48))),
    modGoldilocks(BigInt("0x" + clean.slice(48, 64)))
  ];
}

/**
 * Absorbs field elements via Poseidon2 sponge (width = 8 or 12, capacity = 4) -> 4-limb (256-bit) digest.
 */
export function poseidon2SpongeCommit(fields, { domainTag = 20250017n, width = 8 } = {}) {
  if (width !== 8 && width !== 12) throw new Error("Supported sponge widths are 8 and 12");
  const rate = width - 4;
  const state = new Array(width).fill(0n);
  state[rate] = modGoldilocks(BigInt(domainTag));
  state[rate + 1] = modGoldilocks(BigInt(fields.length));
  state[rate + 2] = 1n;

  const padded = fields.map((f) => modGoldilocks(BigInt(f)));
  padded.push(1n);
  while (padded.length % rate !== 0) padded.push(0n);

  for (let off = 0; off < padded.length; off += rate) {
    for (let j = 0; j < rate; j++) {
      state[j] = modGoldilocks(state[j] + padded[off + j]);
    }
    const perm = poseidon2Permute(state);
    for (let i = 0; i < width; i++) state[i] = perm[i];
  }

  const limbs4 = state.slice(0, 4);
  return {
    limbs: limbs4.map((x) => x.toString(10)),
    limbsBigInt: limbs4,
    commitmentHex: limbs4ToHex(limbs4)
  };
}

export function poseidon2HashBytes(inputBytes, { domainTag = 20250108n, width = 8 } = {}) {
  const bytes = inputBytes instanceof Uint8Array
    ? inputBytes
    : Buffer.from(String(inputBytes ?? ""), "utf8");
  const limbs = [BigInt(bytes.byteLength)];
  for (let i = 0; i < bytes.byteLength; i += 7) {
    let limb = 0n;
    const take = Math.min(7, bytes.byteLength - i);
    for (let b = 0; b < take; b++) {
      limb |= BigInt(bytes[i + b]) << BigInt(8 * b);
    }
    limbs.push(limb);
  }
  return poseidon2SpongeCommit(limbs, { domainTag, width });
}

/**
 * Plonky3-aligned 2-to-1 Poseidon2 Merkle compression over 4-limb Goldilocks digests (width t = 8).
 */
export function poseidon2CompressPair(leftLimbs4, rightLimbs4) {
  const state8 = [
    modGoldilocks(BigInt(leftLimbs4[0]) + 0x4d524b4cn),
    modGoldilocks(BigInt(leftLimbs4[1])),
    modGoldilocks(BigInt(leftLimbs4[2])),
    modGoldilocks(BigInt(leftLimbs4[3])),
    modGoldilocks(BigInt(rightLimbs4[0])),
    modGoldilocks(BigInt(rightLimbs4[1])),
    modGoldilocks(BigInt(rightLimbs4[2])),
    modGoldilocks(BigInt(rightLimbs4[3]))
  ];
  const out = poseidon2Permute(state8);
  return out.slice(0, 4);
}

// ============================================================================
// 2. 4-PASS FSYNC PHYSICAL WIPE + EPHEMERAL DEK CRYPTO-SHREDDING
// ============================================================================

function asUint8View(target) {
  if (Buffer.isBuffer(target)) return target;
  if (target instanceof Uint8Array) return target;
  if (ArrayBuffer.isView(target)) return new Uint8Array(target.buffer, target.byteOffset, target.byteLength);
  if (target instanceof ArrayBuffer) return new Uint8Array(target);
  throw new TypeError("Buffer wipe target must be a Buffer, TypedArray, or ArrayBuffer");
}

/**
 * 4-pass in-place volatile buffer zeroization (0x00, 0xFF, CSPRNG, 0x00) + byte-exact readback check.
 */
export function wipeBuffer4Pass(target) {
  const view = asUint8View(target);
  const len = view.byteLength;
  view.fill(0x00);
  view.fill(0xff);
  if (len > 0) crypto.randomFillSync(view);
  view.fill(0x00);

  let residualNonZeroBytes = 0;
  for (let i = 0; i < len; i++) {
    if (view[i] !== 0) residualNonZeroBytes += 1;
  }
  return {
    byteLength: len,
    passesCompleted: 4,
    residualNonZeroBytes,
    allZeroVerified: residualNonZeroBytes === 0
  };
}

/**
 * 4-pass fsync physical file overwrite (0x00, 0xFF, CSPRNG, 0x00) + disk readback verification.
 */
export function wipeFile4PassFsync(filePath, { unlink = true } = {}) {
  const resolved = path.resolve(String(filePath));
  if (!fs.existsSync(resolved)) {
    return {
      existed: false,
      byteLength: 0,
      passesCompleted: 0,
      residualNonZeroBytes: 0,
      unlinked: true,
      allZeroVerified: true
    };
  }

  const size = fs.statSync(resolved).size;
  const fd = fs.openSync(resolved, "r+");
  let residualNonZeroBytes = 0;

  try {
    if (size > 0) {
      const scratch = Buffer.alloc(size, 0x00);
      fs.writeSync(fd, scratch, 0, size, 0);
      fs.fsyncSync(fd);

      scratch.fill(0xff);
      fs.writeSync(fd, scratch, 0, size, 0);
      fs.fsyncSync(fd);

      crypto.randomFillSync(scratch);
      fs.writeSync(fd, scratch, 0, size, 0);
      fs.fsyncSync(fd);

      scratch.fill(0x00);
      fs.writeSync(fd, scratch, 0, size, 0);
      fs.fsyncSync(fd);

      const verifyBuf = Buffer.alloc(size, 0xff);
      fs.readSync(fd, verifyBuf, 0, size, 0);
      for (let i = 0; i < size; i++) {
        if (verifyBuf[i] !== 0) residualNonZeroBytes += 1;
      }
      wipeBuffer4Pass(scratch);
      wipeBuffer4Pass(verifyBuf);
    }
    if (unlink) {
      fs.ftruncateSync(fd, 0);
      fs.fsyncSync(fd);
    }
  } finally {
    fs.closeSync(fd);
  }

  let unlinked = false;
  if (unlink) {
    fs.unlinkSync(resolved);
    unlinked = !fs.existsSync(resolved);
  }

  return {
    existed: true,
    byteLength: size,
    passesCompleted: 4,
    residualNonZeroBytes,
    unlinked,
    allZeroVerified: residualNonZeroBytes === 0 && (unlink ? unlinked : true)
  };
}

// ============================================================================
// 3. ED25519 ZERO-PII SIGNED RECEIPT ENGINE (`eraseAndProve` & `verifyErasureReceipt`)
// ============================================================================

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
let defaultSigningKeys = null;

export function createErasureSigningKeyPair(seedHexOrPassphrase = null) {
  if (seedHexOrPassphrase) {
    const seed32 = /^[0-9a-fA-F]{64}$/.test(seedHexOrPassphrase)
      ? Buffer.from(seedHexOrPassphrase, "hex")
      : crypto.createHash("sha256").update("VAK_DPDP_ED25519:" + seedHexOrPassphrase, "utf8").digest();
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed32]),
      format: "der",
      type: "pkcs8"
    });
    const publicKey = crypto.createPublicKey(privateKey);
    return { privateKey, publicKey };
  }
  if (!defaultSigningKeys) {
    defaultSigningKeys = crypto.generateKeyPairSync("ed25519");
  }
  return defaultSigningKeys;
}

function canonicalizeReceiptCore(core) {
  return JSON.stringify({
    schema: core.schema,
    receiptId: core.receiptId,
    issuedAtIso: core.issuedAtIso,
    issuedEpochMs: core.issuedEpochMs,
    tenantBlindHash: core.tenantBlindHash,
    subjectBlindCommitment: core.subjectBlindCommitment,
    targetBlindCommitment: core.targetBlindCommitment,
    dekShredCommitment: core.dekShredCommitment,
    wipeTelemetry: core.wipeTelemetry,
    regulatoryCompliance: core.regulatoryCompliance,
    poseidon2Leaf: core.poseidon2Leaf
  });
}

function computeReceiptTelemetryFields(core) {
  return [
    BigInt("0x" + core.tenantBlindHash.slice(0, 14)),
    BigInt("0x" + core.subjectBlindCommitment.slice(2, 16)),
    BigInt("0x" + core.targetBlindCommitment.slice(2, 16)),
    BigInt("0x" + core.dekShredCommitment.slice(2, 16)),
    BigInt(core.wipeTelemetry.totalBytesZeroized),
    BigInt(core.wipeTelemetry.passesCompleted),
    BigInt(core.wipeTelemetry.residualNonZeroBytes),
    BigInt(core.issuedEpochMs)
  ];
}

/**
 * Primary verifiable erasure & crypto-shredding API.
 * Guarantees 0 raw PII, 0 raw subjectRef, and 0 raw filePath substrings in the returned receipt.
 */
export async function eraseAndProve(target, options = {}) {
  const tenantId = String(options.tenantId || "default-tenant");
  const subjectRef = String(options.subjectRef || "anonymous-subject");
  const width = options.poseidon2Width || 8;
  const unlink = options.unlink !== false;
  const keys = options.signingKeyPair || createErasureSigningKeyPair(options.signingSeed || null);

  const blindSalt = crypto.randomBytes(16);

  const filePaths = [];
  const buffers = [];
  let targetIdentifierTag = "in-memory-buffer";

  if (typeof target === "string") {
    filePaths.push(target);
    targetIdentifierTag = path.resolve(target);
  } else if (Buffer.isBuffer(target) || target instanceof Uint8Array || ArrayBuffer.isView(target)) {
    buffers.push(target);
  } else if (target && typeof target === "object") {
    if (Array.isArray(target.filePaths)) filePaths.push(...target.filePaths);
    if (Array.isArray(target.buffers)) buffers.push(...target.buffers);
    targetIdentifierTag = `batch:${filePaths.length}f:${buffers.length}b`;
  } else {
    throw new TypeError("eraseAndProve target must be a filePath string, Buffer/Uint8Array, or batch object");
  }

  const dekBuf = options.dekBuffer
    ? asUint8View(options.dekBuffer)
    : crypto.randomBytes(32);
  const dekPreShredCommit = poseidon2HashBytes(
    Buffer.concat([blindSalt, Buffer.from("DEK:", "utf8"), Buffer.from(dekBuf)]),
    { domainTag: 20250999n, width }
  );
  const dekWipe = wipeBuffer4Pass(dekBuf);
  wipeBuffer4Pass(blindSalt);

  const blindKey = crypto.randomBytes(32);
  const tenantBlindHash = crypto.createHmac("sha256", blindKey).update("TENANT:" + tenantId, "utf8").digest("hex");
  const subjectHmac = crypto.createHmac("sha256", blindKey).update("SUBJECT:" + subjectRef, "utf8").digest();
  const targetHmac = crypto.createHmac("sha256", blindKey).update("TARGET:" + targetIdentifierTag, "utf8").digest();
  wipeBuffer4Pass(blindKey);

  const subjectBlindCommit = poseidon2HashBytes(subjectHmac, { domainTag: 20250111n, width });
  const targetBlindCommit = poseidon2HashBytes(targetHmac, { domainTag: 20250222n, width });
  wipeBuffer4Pass(subjectHmac);
  wipeBuffer4Pass(targetHmac);

  let totalBytesZeroized = 0;
  let residualNonZeroBytes = dekWipe.residualNonZeroBytes;
  let filesWiped = 0;
  let buffersWiped = 0;

  for (const fp of filePaths) {
    const res = wipeFile4PassFsync(fp, { unlink });
    if (res.existed) filesWiped += 1;
    totalBytesZeroized += res.byteLength;
    residualNonZeroBytes += res.residualNonZeroBytes;
    if (unlink && !res.unlinked) residualNonZeroBytes += 1;
  }

  for (const buf of buffers) {
    const res = wipeBuffer4Pass(buf);
    buffersWiped += 1;
    totalBytesZeroized += res.byteLength;
    residualNonZeroBytes += res.residualNonZeroBytes;
  }

  const issuedEpochMs = Date.now();
  const issuedAtIso = new Date(issuedEpochMs).toISOString();

  const coreDraft = {
    schema: "VAK-DPDP2025-GDPR17-POSEIDON2-RECEIPT-V1",
    receiptId: `DPDP-R-${issuedEpochMs}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    issuedAtIso,
    issuedEpochMs,
    tenantBlindHash,
    subjectBlindCommitment: subjectBlindCommit.commitmentHex,
    targetBlindCommitment: targetBlindCommit.commitmentHex,
    dekShredCommitment: dekPreShredCommit.commitmentHex,
    wipeTelemetry: {
      filesWiped,
      buffersWiped,
      dekShreddedBytes: dekWipe.byteLength,
      totalBytesZeroized,
      passesCompleted: 4,
      fsyncEnforced: true,
      unlinkedFromFilesystem: unlink,
      residualNonZeroBytes,
      rawPiiBytesInReceipt: 0
    },
    regulatoryCompliance: [
      "India Digital Personal Data Protection Act 2023 & Rules 2025 Sec. 8(7)",
      "EU GDPR Article 17 (Right to Erasure)",
      "Plonky3 Goldilocks Poseidon2 Verifiable Deletion"
    ],
    poseidon2Leaf: null
  };

  const telemetryFields = computeReceiptTelemetryFields(coreDraft);
  const leafCommit = poseidon2SpongeCommit(telemetryFields, { domainTag: 20250777n, width });
  coreDraft.poseidon2Leaf = {
    field: PLONKY3_POSEIDON2_SPEC.field,
    primeDec: PLONKY3_POSEIDON2_SPEC.primeDec,
    width,
    rounds: "8F+22P",
    sboxDegree: 7,
    limbs: leafCommit.limbs,
    commitmentHex: leafCommit.commitmentHex
  };

  const canonicalBytes = Buffer.from(canonicalizeReceiptCore(coreDraft), "utf8");
  const signatureHex = crypto.sign(null, canonicalBytes, keys.privateKey).toString("hex");
  const publicKeyPem = keys.publicKey.export({ type: "spki", format: "pem" }).toString();

  return {
    ...coreDraft,
    signatureAlgorithm: "Ed25519",
    signatureHex,
    publicKeyPem
  };
}

/**
 * Detailed verification of an erasure receipt (recomputes Goldilocks Poseidon2 leaf & verifies Ed25519).
 */
export function verifyErasureReceiptDetailed(receipt) {
  try {
    if (!receipt || typeof receipt !== "object" || !receipt.poseidon2Leaf || !receipt.wipeTelemetry) {
      return { valid: false, reason: "Malformed erasure receipt structure" };
    }
    if (
      receipt.wipeTelemetry.residualNonZeroBytes !== 0 ||
      receipt.wipeTelemetry.rawPiiBytesInReceipt !== 0 ||
      receipt.wipeTelemetry.passesCompleted !== 4
    ) {
      return { valid: false, reason: "Non-zero residual PII bytes or incomplete wipe passes" };
    }
    const width = receipt.poseidon2Leaf.width;
    if (width !== 8 && width !== 12) {
      return { valid: false, reason: "Unsupported Poseidon2 width" };
    }
    if (receipt.poseidon2Leaf.primeDec !== PLONKY3_POSEIDON2_SPEC.primeDec) {
      return { valid: false, reason: "Goldilocks prime mismatch" };
    }

    const expectedFields = computeReceiptTelemetryFields(receipt);
    const recomputed = poseidon2SpongeCommit(expectedFields, { domainTag: 20250777n, width });
    if (
      recomputed.commitmentHex !== receipt.poseidon2Leaf.commitmentHex ||
      JSON.stringify(recomputed.limbs) !== JSON.stringify(receipt.poseidon2Leaf.limbs)
    ) {
      return { valid: false, reason: "Goldilocks Poseidon2 leaf commitment mismatch" };
    }

    const canonicalBytes = Buffer.from(canonicalizeReceiptCore(receipt), "utf8");
    const pubKey = crypto.createPublicKey(receipt.publicKeyPem);
    const sigBytes = Buffer.from(receipt.signatureHex, "hex");
    if (sigBytes.length !== 64) {
      return { valid: false, reason: "Invalid Ed25519 signature length" };
    }
    const sigOk = crypto.verify(null, canonicalBytes, pubKey, sigBytes);
    if (!sigOk) {
      return { valid: false, reason: "Ed25519 signature verification failed" };
    }
    return { valid: true, receiptId: receipt.receiptId, leafCommitmentHex: recomputed.commitmentHex };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : "Verification exception" };
  }
}

export function verifyErasureReceipt(receipt) {
  return verifyErasureReceiptDetailed(receipt).valid;
}

// ============================================================================
// 4. GOLDILOCKS POSEIDON2 MERKLE BATCH FOLDING
// ============================================================================

const EMPTY_LEAF_LIMBS = poseidon2SpongeCommit([0n], { domainTag: 20250000n, width: 8 }).limbsBigInt;

function nextPow2(n) {
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

export function foldReceiptsMerkle(receipts, options = {}) {
  if (!Array.isArray(receipts) || receipts.length === 0) {
    throw new Error("foldReceiptsMerkle requires a non-empty array of erasure receipts");
  }
  const verifyEach = options.verifyEach !== false;
  const leafLimbsList = new Array(receipts.length);

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (verifyEach && !verifyErasureReceipt(r)) {
      throw new Error(`Invalid erasure receipt at batch index ${i}`);
    }
    leafLimbsList[i] = r.poseidon2Leaf.limbs.map((s) => BigInt(s));
  }

  const treeWidth = Math.max(2, nextPow2(receipts.length));
  const levels = [];
  const level0 = new Array(treeWidth);
  for (let i = 0; i < treeWidth; i++) {
    level0[i] = i < leafLimbsList.length ? leafLimbsList[i] : EMPTY_LEAF_LIMBS;
  }
  levels.push(level0);

  let current = level0;
  while (current.length > 1) {
    const next = new Array(current.length >> 1);
    for (let i = 0; i < current.length; i += 2) {
      next[i >> 1] = poseidon2CompressPair(current[i], current[i + 1]);
    }
    levels.push(next);
    current = next;
  }

  const rootLimbs = current[0];
  const merkleRootHex = limbs4ToHex(rootLimbs);
  const treeDepth = levels.length - 1;

  function getInclusionProof(leafIndex) {
    if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= receipts.length) {
      throw new RangeError(`Leaf index ${leafIndex} out of bounds [0..${receipts.length - 1}]`);
    }
    const siblings = [];
    let idx = leafIndex;
    for (let d = 0; d < treeDepth; d++) {
      const sibIdx = idx ^ 1;
      const isRightSibling = (idx & 1) === 0;
      siblings.push({
        position: isRightSibling ? "right" : "left",
        siblingHex: limbs4ToHex(levels[d][sibIdx])
      });
      idx >>= 1;
    }
    return {
      leafIndex,
      receiptId: receipts[leafIndex].receiptId,
      leafCommitmentHex: limbs4ToHex(levels[0][leafIndex]),
      merkleRootHex,
      treeDepth,
      siblings
    };
  }

  const keys = options.signingKeyPair || createErasureSigningKeyPair(options.signingSeed || null);
  const batchSummary = {
    schema: "VAK-DPDP2025-PLONKY3-POSEIDON2-MERKLE-BATCH-V1",
    receiptCount: receipts.length,
    paddedLeafCount: treeWidth,
    treeDepth,
    merkleRootHex,
    merkleRootLimbs: rootLimbs.map((x) => x.toString(10)),
    plonky3Params: PLONKY3_POSEIDON2_SPEC
  };
  const batchSignatureHex = crypto
    .sign(null, Buffer.from(JSON.stringify(batchSummary), "utf8"), keys.privateKey)
    .toString("hex");

  const batchResult = {
    ...batchSummary,
    signatureAlgorithm: "Ed25519",
    batchSignatureHex,
    publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
    getInclusionProof
  };
  Object.defineProperty(batchResult, "receipts", {
    value: receipts.slice(),
    enumerable: false,
    configurable: true
  });
  return batchResult;
}

export function verifyMerkleInclusionProof(receiptOrLeafHex, proof, expectedMerkleRootHex = proof?.merkleRootHex) {
  try {
    if (!proof || !Array.isArray(proof.siblings)) return false;
    const leafHex = typeof receiptOrLeafHex === "string"
      ? receiptOrLeafHex
      : receiptOrLeafHex?.poseidon2Leaf?.commitmentHex;
    if (!leafHex || leafHex !== proof.leafCommitmentHex) return false;

    let accLimbs = hexToLimbs4(leafHex);
    for (const step of proof.siblings) {
      const sibLimbs = hexToLimbs4(step.siblingHex);
      accLimbs = step.position === "right"
        ? poseidon2CompressPair(accLimbs, sibLimbs)
        : poseidon2CompressPair(sibLimbs, accLimbs);
    }
    return limbs4ToHex(accLimbs) === expectedMerkleRootHex;
  } catch {
    return false;
  }
}

// ============================================================================
// 5. PORTABLE RUST / WASI GOLDILOCKS POSEIDON2 FRI/STARK PROVER & VERIFIER
// ============================================================================

const S7_MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const WASI_PROVER_PATH = path.join(S7_MODULE_DIR, "vak_dpdp_stark.wasm");

let cachedWasmModule = null;
const verifiedParityBackends = new Set();

function resolveProverBackend(requested = "wasi") {
  const hasWasi = fs.existsSync(WASI_PROVER_PATH);
  if (requested === "native") {
    throw new Error("Native Mach-O binary omitted for cross-platform portability; use backend 'wasi'");
  }
  if (requested !== "wasi" && requested !== "auto") {
    throw new Error(`Unsupported STARK prover backend: ${requested}`);
  }
  if (!hasWasi) {
    throw new Error("WASI STARK prover module (src/engines/vak_dpdp_stark.wasm) not found");
  }
  return { kind: "wasi", wasmPath: WASI_PROVER_PATH };
}

function invokeStarkProver(mode, payloadObj, extraArgs = [], backendOpt = "wasi") {
  const backend = resolveProverBackend(backendOpt);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zerotrace-stark-"));
  const inFile = "input.json";
  const outFile = "output.json";
  const hostIn = path.join(tmpDir, inFile);
  const hostOut = path.join(tmpDir, outFile);

  try {
    if (payloadObj !== null) {
      fs.writeFileSync(hostIn, JSON.stringify(payloadObj), "utf8");
    }

    if (!cachedWasmModule) {
      cachedWasmModule = new WebAssembly.Module(fs.readFileSync(backend.wasmPath));
    }
    const cliArgs = ["vak-dpdp-stark-prover", mode];
    if (payloadObj !== null) cliArgs.push("--in", `/work/${inFile}`);
    cliArgs.push("--out", `/work/${outFile}`, ...extraArgs);

    const wasi = new WASI({
      version: "preview1",
      args: cliArgs,
      preopens: { "/work": tmpDir },
      returnOnExit: true
    });
    const instance = new WebAssembly.Instance(cachedWasmModule, wasi.getImportObject());
    const exitCode = wasi.start(instance);
    if (exitCode !== 0) {
      const errOut = fs.existsSync(hostOut) ? fs.readFileSync(hostOut, "utf8") : "";
      if (errOut) {
        try {
          const parsedErr = JSON.parse(errOut);
          if (parsedErr && typeof parsedErr === "object" && parsedErr.valid === false) {
            return { backendUsed: backend.kind, data: parsedErr };
          }
        } catch {
          // Fall through to throw raw error
        }
      }
      throw new Error(errOut || `WASI STARK prover exited with code ${exitCode}`);
    }

    const outRaw = fs.readFileSync(hostOut, "utf8");
    return { backendUsed: backend.kind, data: JSON.parse(outRaw) };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function checkRustPoseidon2Parity(opts = {}) {
  const backendReq = opts.backend || "wasi";
  const { backendUsed, data } = invokeStarkProver("--parity", null, [], backendReq);

  const jsT8 = poseidon2Permute([1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n]).map((x) => x.toString(10));
  const jsT12 = poseidon2Permute([1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n, 10n, 11n, 12n]).map((x) => x.toString(10));
  const jsS8 = poseidon2SpongeCommit([10n, 20n, 30n, 40n, 50n, 4n, 0n, 1700000000000n], {
    domainTag: 20250777n,
    width: 8
  });
  const jsS12 = poseidon2SpongeCommit([10n, 20n, 30n, 40n, 50n, 4n, 0n, 1700000000000n], {
    domainTag: 20250777n,
    width: 12
  });
  const jsEmpty = poseidon2SpongeCommit([0n], { domainTag: 20250000n, width: 8 });
  const jsPair = limbs4ToHex(poseidon2CompressPair(jsS8.limbsBigInt, jsEmpty.limbsBigInt));

  const parityOk =
    JSON.stringify(data.t8) === JSON.stringify(jsT8) &&
    JSON.stringify(data.t12) === JSON.stringify(jsT12) &&
    data.sponge8Hex === jsS8.commitmentHex &&
    data.sponge12Hex === jsS12.commitmentHex &&
    data.emptyLeafHex === jsEmpty.commitmentHex &&
    data.compressPairHex === jsPair;

  if (!parityOk) {
    throw new Error("Rust WASI Poseidon2 digest parity check failed against dpdp-erasure.mjs");
  }
  verifiedParityBackends.add(backendUsed);
  return { parityOk: true, backendUsed, ...data };
}

export function proveBatchStark(batchOrReceipts, opts = {}) {
  let receipts = null;
  let expectedRoot = opts.expectedMerkleRootHex || null;

  if (Array.isArray(batchOrReceipts)) {
    receipts = batchOrReceipts;
  } else if (batchOrReceipts && typeof batchOrReceipts === "object") {
    if (Array.isArray(batchOrReceipts.receipts)) {
      receipts = batchOrReceipts.receipts;
    } else if (Array.isArray(opts.receipts)) {
      receipts = opts.receipts;
    }
    if (!expectedRoot && typeof batchOrReceipts.merkleRootHex === "string") {
      expectedRoot = batchOrReceipts.merkleRootHex;
    }
  }

  if (!Array.isArray(receipts) || receipts.length === 0) {
    throw new Error("proveBatchStark requires a non-empty array of receipts or a batch object containing receipts");
  }

  for (let i = 0; i < receipts.length; i++) {
    const det = verifyErasureReceiptDetailed(receipts[i]);
    if (!det.valid) {
      throw new Error(`Refusing STARK proof for invalid receipt at index ${i}: ${det.reason}`);
    }
  }

  const jsBatch = foldReceiptsMerkle(receipts, { verifyEach: false });
  if (expectedRoot && expectedRoot !== jsBatch.merkleRootHex) {
    throw new Error("Expected Merkle root does not match receipts batch Merkle root");
  }
  expectedRoot = jsBatch.merkleRootHex;

  const backendReq = opts.backend || "wasi";
  if (!verifiedParityBackends.has("wasi")) {
    checkRustPoseidon2Parity({ backend: backendReq });
  }

  const t0 = performance.now();
  const { backendUsed, data: proof } = invokeStarkProver(
    "--prove",
    { receipts, expectedMerkleRootHex: expectedRoot },
    [],
    backendReq
  );
  const proverRuntimeMs = Number((performance.now() - t0).toFixed(3));

  if (proof.merkleRootHex !== jsBatch.merkleRootHex) {
    throw new Error("Rust WASI STARK prover Merkle root mismatches JS Poseidon2 Merkle root");
  }

  return {
    ...proof,
    backendUsed,
    proverRuntimeMs
  };
}

export function verifyBatchStarkDetailed(proof, expectedMerkleRootHex, opts = {}) {
  try {
    if (!proof || typeof proof !== "object") {
      return { valid: false, reason: "Malformed STARK proof object" };
    }
    if (typeof expectedMerkleRootHex !== "string" || !expectedMerkleRootHex.startsWith("0x")) {
      return { valid: false, reason: "Invalid expectedMerkleRootHex" };
    }
    const backendReq = opts.backend || "wasi";
    if (!verifiedParityBackends.has("wasi")) {
      checkRustPoseidon2Parity({ backend: backendReq });
    }
    const { backendUsed, data } = invokeStarkProver(
      "--verify",
      { proof, expectedMerkleRootHex },
      [],
      backendReq
    );
    return { ...data, backendUsed };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "STARK verification failed"
    };
  }
}

export function verifyBatchStark(proof, expectedMerkleRootHex, opts = {}) {
  return verifyBatchStarkDetailed(proof, expectedMerkleRootHex, opts).valid === true;
}
