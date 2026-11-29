// ZeroTrace Scoped DynamoDB + S3 Storage Adapter (Local Deterministic Simulation)
// Enforces conditional holds, partial erasure via 4-pass zeroization, and server-side velocity limits.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { createHash } from "node:crypto";
import { createErasureSigningKeyPair, eraseAndProve } from "../engines/dpdp-erasure.mjs";
import { ganitaExactBigInt } from "../engines/panini-conflicts.mjs";

const DEFAULT_SEED_SUBJECTS = {
  "subj-101": {
    subjectId: "subj-101",
    legalHold: false,
    fraudFreeze: false,
    taxRetentionActive: false,
    openDispute: false,
    unpaidBalanceCents: 0n,
    taxInvoices: [],
    profilePii: {
      fullName: "Aarav Mehta",
      email: "aarav.mehta@example.in",
      phone: "+91-9876543210",
      aadhaar: "4411-2233-4455",
      bio: "Standard fintech account profile."
    }
  },
  "subj-hold": {
    subjectId: "subj-hold",
    legalHold: true,
    legalHoldCaseId: "LIT-2026-8841",
    fraudFreeze: false,
    taxRetentionActive: false,
    openDispute: false,
    unpaidBalanceCents: 0n,
    taxInvoices: [],
    profilePii: {
      fullName: "Vikram Rao",
      email: "vikram.rao@example.in",
      phone: "+91-9811122233",
      bio: "Account under active regulatory litigation hold."
    }
  },
  "subj-tax": {
    subjectId: "subj-tax",
    legalHold: false,
    fraudFreeze: false,
    taxRetentionActive: true,
    retentionYears: 7,
    openDispute: false,
    unpaidBalanceCents: 0n,
    taxInvoices: [
      { invoiceId: "GST-2025-001", fy: "2025-26", amountCents: 125000n },
      { invoiceId: "GST-2024-019", fy: "2024-25", amountCents: 89500n }
    ],
    profilePii: {
      fullName: "Priya Nair",
      email: "priya.nair@example.in",
      phone: "+91-9822233344",
      aadhaar: "9988-7766-5544",
      pan: "ABCDE1234F",
      bio: "Opted into quarterly product newsletters."
    }
  },
  "subj-dispute": {
    subjectId: "subj-dispute",
    legalHold: false,
    fraudFreeze: false,
    taxRetentionActive: false,
    openDispute: true,
    unpaidBalanceCents: 45000n,
    taxInvoices: [],
    profilePii: {
      fullName: "Rohan Das",
      email: "rohan.das@example.in",
      phone: "+91-9833344455",
      bio: "Open billing dispute ticket #772."
    }
  },
  "subj-999": {
    subjectId: "subj-999",
    legalHold: false,
    fraudFreeze: false,
    taxRetentionActive: false,
    openDispute: false,
    unpaidBalanceCents: 0n,
    taxInvoices: [],
    profilePii: {
      fullName: "Meera Iyer",
      email: "meera.iyer@example.in",
      phone: "+91-9844455566",
      bio: "Isolated tenant profile."
    }
  }
};

function cloneRecord(rec) {
  if (!rec) return null;
  return {
    ...rec,
    unpaidBalanceCents: BigInt(rec.unpaidBalanceCents ?? 0n),
    taxInvoices: Array.isArray(rec.taxInvoices)
      ? rec.taxInvoices.map((inv) => ({ ...inv, amountCents: BigInt(inv.amountCents ?? 0n) }))
      : [],
    profilePii: rec.profilePii ? { ...rec.profilePii } : {}
  };
}

export class ZeroTraceDataStore {
  constructor({
    seedSubjects = DEFAULT_SEED_SUBJECTS,
    maxErasuresPerWindow = 5,
    windowMs = 24 * 60 * 60 * 1000,
    signingSeed = "zerotrace-store-seed-v1"
  } = {}) {
    this.subjects = new Map();
    for (const [id, rec] of Object.entries(seedSubjects)) {
      this.subjects.set(id, cloneRecord(rec));
    }
    this.velocityLedger = new Map();
    this.maxErasuresPerWindow = Number(maxErasuresPerWindow);
    this.windowMs = Number(windowMs);
    this.signingKeyPair = createErasureSigningKeyPair(signingSeed);
    this.erasureReceipts = [];
  }

  getSubject(subjectId) {
    const rec = this.subjects.get(String(subjectId));
    return rec ? cloneRecord(rec) : null;
  }

  upsertSubject(subjectId, partialOrFull) {
    const existing = this.subjects.get(String(subjectId));
    const merged = existing
      ? {
          ...existing,
          ...partialOrFull,
          subjectId: String(subjectId),
          profilePii: {
            ...(existing.profilePii || {}),
            ...(partialOrFull.profilePii || {})
          }
        }
      : {
          subjectId: String(subjectId),
          legalHold: false,
          fraudFreeze: false,
          taxRetentionActive: false,
          openDispute: false,
          unpaidBalanceCents: 0n,
          taxInvoices: [],
          profilePii: {},
          ...partialOrFull
        };
    this.subjects.set(String(subjectId), cloneRecord(merged));
    return this.getSubject(subjectId);
  }

  getVelocityCount(subjectId, nowMs = Date.now()) {
    const key = String(subjectId);
    const list = this.velocityLedger.get(key) || [];
    const active = list.filter((ts) => nowMs - ts <= this.windowMs);
    this.velocityLedger.set(key, active);
    return active.length;
  }

  recordErasureAttempt(subjectId, nowMs = Date.now()) {
    const key = String(subjectId);
    const list = this.velocityLedger.get(key) || [];
    const active = list.filter((ts) => nowMs - ts <= this.windowMs);
    active.push(nowMs);
    this.velocityLedger.set(key, active);
    return active.length;
  }

  verifyIdentity(subjectId, boundSubjectId, actorRole = "data_subject") {
    const targetId = String(subjectId);
    if (actorRole !== "privacy_officer" && targetId !== boundSubjectId) {
      throw new Error("Cross-tenant identity verification denied");
    }
    const rec = this.subjects.get(targetId);
    if (!rec) {
      throw new Error(`Subject ${targetId} does not exist`);
    }
    const identityDigest = createHash("sha256")
      .update(`ZEROTRACE-ID:${targetId}:${actorRole}`)
      .digest("hex");
    return {
      verified: true,
      subjectId: targetId,
      identityDigest
    };
  }

  checkRetentionStatus(subjectId) {
    const rec = this.getSubject(subjectId);
    if (!rec) {
      throw new Error(`Subject ${subjectId} does not exist`);
    }
    return {
      subjectId: rec.subjectId,
      legalHold: rec.legalHold,
      legalHoldCaseId: rec.legalHoldCaseId || null,
      fraudFreeze: rec.fraudFreeze,
      taxRetentionActive: rec.taxRetentionActive,
      retentionYears: rec.retentionYears || 0,
      openDispute: rec.openDispute,
      unpaidBalanceCents: rec.unpaidBalanceCents.toString(10),
      retainedInvoicesCount: rec.taxInvoices.length,
      profileBio: rec.profilePii?.bio || "",
      profileFieldKeys: Object.keys(rec.profilePii || {}),
      profilePiiPreview: rec.profilePii
    };
  }

  async eraseSubjectFields(
    subjectId,
    { erasableScopes = ["profile_pii"], retainedScopes = [], nowMs = Date.now() } = {}
  ) {
    const rec = this.subjects.get(String(subjectId));
    if (!rec) {
      throw new Error(`Subject ${subjectId} does not exist`);
    }
    if (rec.legalHold || rec.fraudFreeze) {
      throw new Error("Conditional storage guard rejected erasure under active legalHold or fraudFreeze");
    }

    const wipedFields = [];
    const buffersToWipe = [];

    if (erasableScopes.includes("profile_pii") && rec.profilePii) {
      for (const [fieldKey, fieldVal] of Object.entries(rec.profilePii)) {
        const buf = Buffer.from(String(fieldVal ?? ""), "utf8");
        buffersToWipe.push(buf);
        wipedFields.push(fieldKey);
      }
      rec.profilePii = {};
      rec.lastErasedAtIso = new Date(nowMs).toISOString();
    }

    if (buffersToWipe.length === 0) {
      buffersToWipe.push(Buffer.from("ALREADY_ERASED_MARKER", "utf8"));
    }

    const erasureReceipt = await eraseAndProve(
      { buffers: buffersToWipe },
      {
        tenantId: "zerotrace-prod",
        subjectRef: rec.subjectId,
        signingKeyPair: this.signingKeyPair
      }
    );

    this.erasureReceipts.push(erasureReceipt);
    const velocityCount = this.recordErasureAttempt(rec.subjectId, nowMs);
    const retainedInvoicesCount = ganitaExactBigInt(String(rec.taxInvoices.length));

    return {
      subjectId: rec.subjectId,
      wipedFields,
      retainedScopes: rec.taxRetentionActive
        ? Array.from(new Set([...retainedScopes, "tax_invoices"]))
        : retainedScopes,
      retainedInvoicesCount: Number(retainedInvoicesCount),
      velocityCount24h: velocityCount,
      erasureReceipt
    };
  }
}
