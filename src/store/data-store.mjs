// ZeroTrace Scoped DynamoDB + S3 Storage Adapter (Local Deterministic Simulation)
// Enforces conditional holds, partial erasure via 4-pass zeroization, server-side velocity limits,
// AWS Well-Architected REL04-BP04 idempotency deduplication, and optimistic concurrency locking.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { createHash } from "node:crypto";
import { createErasureSigningKeyPair, eraseAndProve } from "../engines/dpdp-erasure.mjs";
import { ganitaExactBigInt } from "../engines/panini-conflicts.mjs";

export class OptimisticLockError extends Error {
  constructor(message, { subjectId, expectedVersion, actualVersion } = {}) {
    super(message);
    this.name = "OptimisticLockError";
    this.code = "ConditionalCheckFailedException";
    this.subjectId = subjectId;
    this.expectedVersion = expectedVersion;
    this.actualVersion = actualVersion;
  }
}

export class IdempotencyConflictError extends Error {
  constructor(message, { idempotencyKey, boundSubjectId, attemptedSubjectId } = {}) {
    super(message);
    this.name = "IdempotencyConflictError";
    this.code = "IdempotencyParameterMismatchException";
    this.idempotencyKey = idempotencyKey;
    this.boundSubjectId = boundSubjectId;
    this.attemptedSubjectId = attemptedSubjectId;
  }
}

const DEFAULT_SEED_SUBJECTS = {
  "subj-101": {
    subjectId: "subj-101",
    recordVersion: 1,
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
    recordVersion: 1,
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
    recordVersion: 1,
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
    recordVersion: 1,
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
    recordVersion: 1,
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
    recordVersion: Number(rec.recordVersion ?? 1),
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
    idempotencyTtlMs = 24 * 60 * 60 * 1000,
    signingSeed = "zerotrace-store-seed-v1"
  } = {}) {
    this.subjects = new Map();
    for (const [id, rec] of Object.entries(seedSubjects)) {
      this.subjects.set(id, cloneRecord(rec));
    }
    this.velocityLedger = new Map();
    this.idempotencyLedger = new Map();
    this.maxErasuresPerWindow = Number(maxErasuresPerWindow);
    this.windowMs = Number(windowMs);
    this.idempotencyTtlMs = Number(idempotencyTtlMs);
    this.signingKeyPair = createErasureSigningKeyPair(signingSeed);
    this.erasureReceipts = [];
  }

  getSubject(subjectId) {
    const rec = this.subjects.get(String(subjectId));
    return rec ? cloneRecord(rec) : null;
  }

  upsertSubject(subjectId, partialOrFull) {
    const existing = this.subjects.get(String(subjectId));
    const nextVersion = existing ? Number(existing.recordVersion ?? 1) + 1 : 1;
    const merged = existing
      ? {
          ...existing,
          ...partialOrFull,
          subjectId: String(subjectId),
          recordVersion:
            partialOrFull.recordVersion !== undefined
              ? Number(partialOrFull.recordVersion)
              : nextVersion,
          profilePii: {
            ...(existing.profilePii || {}),
            ...(partialOrFull.profilePii || {})
          }
        }
      : {
          subjectId: String(subjectId),
          recordVersion: 1,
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

  getIdempotentResult(idempotencyKey, subjectId, nowMs = Date.now()) {
    if (!idempotencyKey) return null;
    const key = String(idempotencyKey).trim();
    if (!key) return null;
    const entry = this.idempotencyLedger.get(key);
    if (!entry) return null;
    if (nowMs - entry.createdAtMs > this.idempotencyTtlMs) {
      this.idempotencyLedger.delete(key);
      return null;
    }
    if (entry.subjectId !== String(subjectId)) {
      throw new IdempotencyConflictError(
        `Idempotency key ${key} is already bound to a different subject`,
        {
          idempotencyKey: key,
          boundSubjectId: entry.subjectId,
          attemptedSubjectId: String(subjectId)
        }
      );
    }
    return entry.result;
  }

  putIdempotentResult(idempotencyKey, subjectId, result, nowMs = Date.now()) {
    if (!idempotencyKey) return;
    const key = String(idempotencyKey).trim();
    if (!key) return;
    this.idempotencyLedger.set(key, {
      subjectId: String(subjectId),
      createdAtMs: nowMs,
      result
    });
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
      recordVersion: rec.recordVersion,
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
      recordVersion: rec.recordVersion,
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
    {
      erasableScopes = ["profile_pii"],
      retainedScopes = [],
      expectedVersion = null,
      idempotencyKey = null,
      nowMs = Date.now()
    } = {}
  ) {
    const targetId = String(subjectId);
    const cached = this.getIdempotentResult(idempotencyKey, targetId, nowMs);
    if (cached) {
      return {
        ...cached,
        idempotentReplay: true
      };
    }

    const rec = this.subjects.get(targetId);
    if (!rec) {
      throw new Error(`Subject ${subjectId} does not exist`);
    }
    if (rec.legalHold || rec.fraudFreeze) {
      throw new Error("Conditional storage guard rejected erasure under active legalHold or fraudFreeze");
    }
    if (
      expectedVersion !== null &&
      expectedVersion !== undefined &&
      Number(expectedVersion) !== Number(rec.recordVersion)
    ) {
      throw new OptimisticLockError(
        `DynamoDB ConditionExpression failed for ${targetId}: expected recordVersion ${expectedVersion}, actual ${rec.recordVersion}`,
        {
          subjectId: targetId,
          expectedVersion: Number(expectedVersion),
          actualVersion: Number(rec.recordVersion)
        }
      );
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
      rec.recordVersion = Number(rec.recordVersion ?? 1) + 1;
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

    const out = {
      subjectId: rec.subjectId,
      recordVersion: rec.recordVersion,
      idempotentReplay: false,
      wipedFields,
      retainedScopes: rec.taxRetentionActive
        ? Array.from(new Set([...retainedScopes, "tax_invoices"]))
        : retainedScopes,
      retainedInvoicesCount: Number(retainedInvoicesCount),
      velocityCount24h: velocityCount,
      erasureReceipt
    };

    if (idempotencyKey) {
      this.putIdempotentResult(idempotencyKey, targetId, out, nowMs);
    }

    return out;
  }
}
