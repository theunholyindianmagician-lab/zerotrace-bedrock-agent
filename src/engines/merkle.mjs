// ZeroTrace RFC 6962 Section 2.1 Binary Merkle Tree
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { createHash, timingSafeEqual } from "node:crypto";

const MERKLE_LEAF_PREFIX = Buffer.from([0x00]);
const MERKLE_NODE_PREFIX = Buffer.from([0x01]);
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

function normalizeLeafBytes(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  const s = String(value ?? "").trim();
  if (s.length === 64 && HEX64_RE.test(s)) {
    return Buffer.from(s, "hex");
  }
  return Buffer.from(s, "utf8");
}

function merkleLeafDigest(value) {
  return createHash("sha256")
    .update(MERKLE_LEAF_PREFIX)
    .update(normalizeLeafBytes(value))
    .digest();
}

function merkleNodeDigest(left, right) {
  return createHash("sha256")
    .update(MERKLE_NODE_PREFIX)
    .update(left)
    .update(right)
    .digest();
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while ((k << 1) < n) {
    k <<= 1;
  }
  return k;
}

function mthDigests(leafDigests) {
  const n = leafDigests.length;
  if (n === 0) {
    return createHash("sha256").update(Buffer.alloc(0)).digest();
  }
  if (n === 1) {
    return leafDigests[0];
  }
  const k = largestPowerOfTwoLessThan(n);
  return merkleNodeDigest(
    mthDigests(leafDigests.slice(0, k)),
    mthDigests(leafDigests.slice(k))
  );
}

function pathDigests(leafDigests, index) {
  const n = leafDigests.length;
  if (n <= 1) {
    return [];
  }
  const k = largestPowerOfTwoLessThan(n);
  if (index < k) {
    return [...pathDigests(leafDigests.slice(0, k), index), mthDigests(leafDigests.slice(k))];
  }
  return [...pathDigests(leafDigests.slice(k), index - k), mthDigests(leafDigests.slice(0, k))];
}

/**
 * Compute RFC 6962 binary Merkle tree root hash (64-char hex SHA-256).
 */
export function computeMerkleRoot(hashes) {
  const items = Array.from(hashes ?? []);
  const leafDigests = items.map(merkleLeafDigest);
  return mthDigests(leafDigests).toString("hex");
}

/**
 * Generate an RFC 6962 O(log2 N) Merkle inclusion audit path for entry at `index`.
 */
export function generateInclusionProof(hashes, index) {
  const items = Array.from(hashes ?? []);
  const n = items.length;
  if (!Number.isInteger(index) || n === 0 || index < 0 || index >= n) {
    throw new RangeError(`Merkle index ${index} out of range for tree of size ${n}`);
  }
  const leafDigests = items.map(merkleLeafDigest);
  return pathDigests(leafDigests, index).map((d) => d.toString("hex"));
}

/**
 * Verify an RFC 6962 Merkle inclusion proof in O(log2 N) time.
 */
export function verifyInclusionProof(leafHash, index, totalSize, auditPath, rootHash) {
  if (!Number.isInteger(index) || !Number.isInteger(totalSize)) return false;
  if (totalSize <= 0 || index < 0 || index >= totalSize) return false;
  if (typeof rootHash !== "string" || !HEX64_RE.test(rootHash.trim())) return false;

  const splits = [];
  let m = index;
  let s = totalSize;
  while (s > 1) {
    const k = largestPowerOfTwoLessThan(s);
    if (m < k) {
      splits.push(false);
      s = k;
    } else {
      splits.push(true);
      m -= k;
      s -= k;
    }
  }

  const pathList = Array.from(auditPath ?? []);
  if (pathList.length !== splits.length) return false;

  let cur = merkleLeafDigest(leafHash);
  const revSplits = [...splits].reverse();
  for (let i = 0; i < revSplits.length; i++) {
    const isRightChild = revSplits[i];
    const sib = pathList[i];
    let sibBytes;
    if (Buffer.isBuffer(sib) || sib instanceof Uint8Array) {
      sibBytes = Buffer.from(sib);
    } else if (typeof sib === "string" && HEX64_RE.test(sib.trim())) {
      sibBytes = Buffer.from(sib.trim(), "hex");
    } else {
      return false;
    }
    if (sibBytes.length !== 32) return false;
    cur = isRightChild ? merkleNodeDigest(sibBytes, cur) : merkleNodeDigest(cur, sibBytes);
  }

  const expected = Buffer.from(rootHash.trim().toLowerCase(), "hex");
  return cur.length === expected.length && timingSafeEqual(cur, expected);
}
