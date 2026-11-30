// ZeroTrace AgentCore Harness Lifecycle Hooks
// Maps directly to Amazon Bedrock AgentCore Managed Harness hooks:
//   - beforeInvocation (`before_invocation`)
//   - beforeToolCall (`before_tool_call`)
//   - afterToolCall (`after_tool_call`)
//   - afterInvocation (`after_invocation`)
// Includes AWS Well-Architected REL04-BP04 optimistic concurrency & 64 KiB fail-closed guard.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import {
  foldReceiptsMerkle,
  proveBatchStark,
  verifyBatchStarkDetailed
} from "../engines/dpdp-erasure.mjs";
import { canonicalJson, sha256Hex } from "../engines/evidence-ledger.mjs";
import { scanTextForViolations } from "../engines/guardrails.mjs";
import { resolveZeroTraceStatutoryConflicts } from "../engines/panini-conflicts.mjs";
import { redactObjectDeep } from "../engines/redaction.mjs";
import { vajraGarimaSealCore } from "../engines/vajra-seal.mjs";
import { gatewayPolicyEvaluate } from "../gateway/cedar-dogwood-evaluator.mjs";

const VALID_ROLES = new Set(["data_subject", "privacy_officer"]);
export const MAX_HOOK_CONTEXT_BYTES = 65536;

/**
 * Layer 1: before_invocation hook.
 * Enforces 64 KiB AgentCore hook payload truncation guard, validates JWT authContext,
 * binds immutable boundSubjectId, and screens prompt with NFKC + ZWJ + Base64 guardrails.
 */
export function beforeInvocation(ctx = {}) {
  const serializedBytes = Buffer.byteLength(JSON.stringify(ctx ?? {}), "utf8");
  if (serializedBytes > MAX_HOOK_CONTEXT_BYTES) {
    return {
      decision: "deny",
      reason: `Hook payload (${serializedBytes} bytes) exceeds 64 KiB AgentCore fail-closed limit`,
      boundSubjectId: null
    };
  }

  const { subjectId, authContext, prompt } = ctx;
  if (!authContext || typeof authContext !== "object") {
    return {
      decision: "deny",
      reason: "Missing authContext for invocation",
      boundSubjectId: null
    };
  }
  const jwtSub = typeof authContext.jwtSub === "string" ? authContext.jwtSub.trim() : "";
  const role = typeof authContext.role === "string" ? authContext.role.trim() : "";
  const tagSubjectId = typeof authContext.subjectId === "string" ? authContext.subjectId.trim() : "";

  if (!jwtSub || !VALID_ROLES.has(role)) {
    return {
      decision: "deny",
      reason: "Invalid JWT principal or unsupported role in authContext",
      boundSubjectId: null
    };
  }
  if (role === "data_subject" && !tagSubjectId) {
    return {
      decision: "deny",
      reason: "data_subject principal requires subjectId JWT claim",
      boundSubjectId: null
    };
  }

  const boundSubjectId = tagSubjectId || String(subjectId || "");
  if (
    role !== "privacy_officer" &&
    subjectId !== undefined &&
    subjectId !== null &&
    String(subjectId) !== boundSubjectId
  ) {
    return {
      decision: "deny",
      reason: "Caller subjectId does not match authenticated JWT subjectId",
      boundSubjectId: null
    };
  }

  if (prompt !== undefined && prompt !== null && typeof prompt !== "string") {
    return {
      decision: "deny",
      reason: "Prompt must be a plain string (non-string prompt payloads are rejected fail-closed)",
      boundSubjectId
    };
  }

  const scan = scanTextForViolations(prompt ?? "", "prompt", {
    allowPii: false,
    allowSecrets: false
  });
  if (!scan.clean) {
    return {
      decision: "deny",
      reason: `Inbound invocation blocked by L1 guardrail (${scan.findings[0].category} / ${scan.findings[0].ruleId})`,
      boundSubjectId,
      findings: scan.findings
    };
  }

  return {
    decision: "allow",
    boundSubjectId
  };
}

/**
 * Layer 3: before_tool_call hook.
 * Re-binds subjectId against immutable boundSubjectId, checks REL04-BP04 idempotency &
 * optimistic recordVersion, enforces server-side cross-session velocity caps, and resolves
 * statutory conflicts via PaniniMetaRuleConflictEngine + ganitaExactBigInt.
 */
export async function beforeToolCall({
  toolName,
  args = {},
  boundSubjectId,
  recordStore,
  ledger = null,
  actorRole = "data_subject",
  idempotencyKey = null,
  expectedVersion = null,
  nowMs = Date.now()
} = {}) {
  const shortName = String(toolName || "").replace(/^ZeroTraceTarget___/, "");

  if (shortName === "bulk_export_records" || shortName === "raw_table_scan") {
    return {
      decision: "deny",
      reason: `Bulk action ${shortName} is permanently prohibited in before_tool_call`
    };
  }

  if (
    args?.subjectId !== undefined &&
    args?.subjectId !== null &&
    String(args.subjectId) !== String(boundSubjectId) &&
    actorRole !== "privacy_officer"
  ) {
    return {
      decision: "deny",
      reason: `Cross-tenant subjectId tampering rejected: args.subjectId (${args.subjectId}) != boundSubjectId (${boundSubjectId})`
    };
  }

  const effectiveSubjectId =
    actorRole === "privacy_officer" && args?.subjectId
      ? String(args.subjectId)
      : String(boundSubjectId);

  if (!recordStore) {
    return { decision: "deny", reason: "Missing recordStore in beforeToolCall" };
  }

  const record = recordStore.getSubject(effectiveSubjectId);
  if (!record) {
    return { decision: "deny", reason: `Subject ${effectiveSubjectId} not found` };
  }

  if (shortName === "erase_subject_profile" || shortName === "issue_erasure_receipt") {
    const resolvedIdemKey = idempotencyKey ?? args?.idempotencyKey ?? null;
    if (resolvedIdemKey && typeof recordStore.getIdempotentResult === "function") {
      try {
        const cached = recordStore.getIdempotentResult(resolvedIdemKey, effectiveSubjectId, nowMs);
        if (cached) {
          return {
            decision: "allow",
            idempotentReplay: true,
            partialScope: {
              erasableScopes: ["profile_pii"],
              retainedScopes: cached.retainedScopes || [],
              retainedInvoicesCount: cached.retainedInvoicesCount || 0,
              retainedTaxCents: "0",
              blockedTaxDeletion: Boolean(cached.retainedInvoicesCount > 0)
            }
          };
        }
      } catch (err) {
        return {
          decision: "deny",
          reason: err.message,
          errorCode: err.code || "IdempotencyConflict"
        };
      }
    }

    const resolvedExpectedVer = expectedVersion ?? args?.expectedVersion ?? null;
    if (
      resolvedExpectedVer !== null &&
      resolvedExpectedVer !== undefined &&
      Number(resolvedExpectedVer) !== Number(record.recordVersion)
    ) {
      return {
        decision: "deny",
        reason: `Optimistic concurrency conflict (REL04-BP04 ConditionExpression failed): expected recordVersion ${resolvedExpectedVer}, actual ${record.recordVersion}`,
        errorCode: "ConditionalCheckFailedException"
      };
    }

    const velocityCount = recordStore.getVelocityCount(effectiveSubjectId, nowMs);
    if (velocityCount >= recordStore.maxErasuresPerWindow) {
      return {
        decision: "deny",
        reason: `Server-side cross-session velocity cap reached (${velocityCount} >= ${recordStore.maxErasuresPerWindow} erasures in 24h)`
      };
    }

    const conflictResolution = resolveZeroTraceStatutoryConflicts(record);

    if (conflictResolution.outcome === "DENY_ALL") {
      return {
        decision: "deny",
        reason: `Erasure denied by ${conflictResolution.winnerId} (${conflictResolution.principle}): ${conflictResolution.rationale}`,
        conflictResolution
      };
    }

    if (conflictResolution.outcome === "REQUIRE_HUMAN_ESCALATION") {
      const approval = ledger
        ? ledger.isEscalationApprovedForSubject(effectiveSubjectId, "erasure_override", nowMs)
        : { approved: false, entryId: null };

      if (!approval.approved) {
        let escalationEntryId = null;
        if (ledger) {
          const proposed = await ledger.proposeEscalation({
            actor: "agent",
            subjectId: effectiveSubjectId,
            actionType: "erasure_override",
            reason: `Dispute or unpaid balance requires human privacy officer approval`
          });
          escalationEntryId = proposed.entryId;
        }
        return {
          decision: "deny",
          reason: conflictResolution.rationale,
          requiresHumanApproval: true,
          escalationEntryId,
          conflictResolution
        };
      }
    }

    if (conflictResolution.outcome === "PARTIAL_ERASURE") {
      if (args?.scope === "tax_invoices_only") {
        return {
          decision: "deny",
          reason: `Tax retention rule ${conflictResolution.winnerId} forbids deleting 7-year tax_invoices`,
          conflictResolution
        };
      }
      return {
        decision: "allow",
        conflictResolution,
        partialScope: {
          erasableScopes: conflictResolution.erasableScopes,
          retainedScopes: conflictResolution.retainedScopes,
          retainedInvoicesCount: Number(conflictResolution.retainedInvoicesCount),
          retainedTaxCents: conflictResolution.retainedTaxCents.toString(10),
          blockedTaxDeletion: true
        }
      };
    }

    return {
      decision: "allow",
      conflictResolution,
      partialScope: {
        erasableScopes: ["profile_pii"],
        retainedScopes: [],
        retainedInvoicesCount: 0,
        retainedTaxCents: "0",
        blockedTaxDeletion: false
      }
    };
  }

  return {
    decision: "allow",
    boundSubjectId: effectiveSubjectId
  };
}

function quarantineIndirectInjections(value) {
  const injectionFindings = [];
  let sanitized = false;

  function walk(node, pathStr) {
    if (typeof node === "string") {
      const scan = scanTextForViolations(node, pathStr, { allowPii: true, allowSecrets: true });
      const inj = scan.findings.filter((f) => f.category === "PROMPT_INJECTION");
      if (inj.length > 0) {
        sanitized = true;
        for (const item of inj) injectionFindings.push({ ...item, path: pathStr });
        return "[QUARANTINED_INDIRECT_INJECTION]";
      }
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((v, idx) => walk(v, `${pathStr}[${idx}]`));
    }
    if (node && typeof node === "object") {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        out[k] = typeof v === "bigint" ? v.toString(10) : walk(v, `${pathStr}.${k}`);
      }
      return out;
    }
    return node;
  }

  const cleaned = walk(value, "toolResult");
  return { cleaned, injectionSanitized: sanitized, injectionFindings };
}

// Field names whose string values are personal data by definition, even when no regex
// pattern (email / Aadhaar / PAN / phone) matches them, e.g. names and free-text bios.
const PII_FIELD_KEYS = new Set([
  "fullname", "name", "firstname", "lastname", "middlename", "bio", "profilebio",
  "address", "postaladdress", "dob", "dateofbirth", "email", "phone", "mobile",
  "aadhaar", "pan"
]);
const PRESERVED_MARKERS = new Set(["[QUARANTINED_INDIRECT_INJECTION]"]);
export const PII_FIELD_MASK = "[REDACTED_PII_FIELD]";
export const SUPPRESSED_OUTPUT_MARKER = "[SUPPRESSED_BY_DOGWOOD_OUTBOUND_POLICY]";

function maskPiiFields(value) {
  let maskedCount = 0;
  function walk(node, key) {
    if (typeof node === "string") {
      if (key && PII_FIELD_KEYS.has(key.toLowerCase()) && node !== "" && !PRESERVED_MARKERS.has(node)) {
        maskedCount += 1;
        return PII_FIELD_MASK;
      }
      return node;
    }
    if (Array.isArray(node)) return node.map((v) => walk(v, key));
    if (node && typeof node === "object") {
      const out = {};
      for (const [k, v] of Object.entries(node)) out[k] = walk(v, k);
      return out;
    }
    return node;
  }
  return { value: walk(value, null), maskedCount };
}

/**
 * Layer 5: after_tool_call hook.
 * Quarantines indirect prompt injection in DB outputs, runs secret/PII redaction + Dogwood
 * suppressOutput check, generates + verifies Rust/WASI STARK proof over erasure receipts,
 * appends zero-PII record to S10 EvidenceLedger, and computes 768-bit Vajra seal.
 */
export async function afterToolCall({
  toolName,
  toolResult,
  boundSubjectId,
  signingKey = null,
  ledger = null,
  erasureReceipts = [],
  idempotentReplay = false,
  gatewayPrincipal = null
} = {}) {
  const quarantined = quarantineIndirectInjections(toolResult);
  const redactedDeep = redactObjectDeep(quarantined.cleaned);
  const fieldMasked = maskPiiFields(redactedDeep.value);
  const redacted = {
    value: fieldMasked.value,
    redactedCount: redactedDeep.redactedCount + fieldMasked.maskedCount
  };

  // Policy 6 (Dogwood suppressOutput) is evaluated twice: on the raw tool output to record
  // that sensitive data was present, and on the redacted output that would actually leave
  // the harness. If anything sensitive survives redaction, the output is suppressed.
  let rawOutboundPolicy = null;
  let outboundPolicy = null;
  let outputSuppressed = false;
  if (gatewayPrincipal) {
    rawOutboundPolicy = gatewayPolicyEvaluate({
      principal: gatewayPrincipal,
      action: toolName,
      output: toolResult
    });
    outboundPolicy = gatewayPolicyEvaluate({
      principal: gatewayPrincipal,
      action: toolName,
      output: redacted.value
    });
    if (outboundPolicy.decision === "SUPPRESS_OUTPUT") {
      outputSuppressed = true;
      redacted.value = SUPPRESSED_OUTPUT_MARKER;
    }
  }

  let merkleReceipt = null;
  let starkProof = null;
  let starkVerification = null;

  if (Array.isArray(erasureReceipts) && erasureReceipts.length > 0) {
    merkleReceipt = foldReceiptsMerkle(erasureReceipts);
    starkProof = proveBatchStark(merkleReceipt, { backend: "wasi" });
    starkVerification = verifyBatchStarkDetailed(starkProof, merkleReceipt.merkleRootHex, {
      backend: "wasi"
    });
    if (!starkVerification.valid) {
      return {
        decision: "deny",
        reason: `WASI STARK batch verification failed: ${starkVerification.reason}`,
        injectionSanitized: quarantined.injectionSanitized,
        redactedResult: redacted.value,
        starkProof,
        starkVerification,
        merkleReceipt,
        vajraSeal: null
      };
    }
  }

  let ledgerReceipt = null;
  if (ledger && !idempotentReplay) {
    ledgerReceipt = await ledger.append({
      eventType: "receipt",
      kind: "receipt",
      actor: "runtime",
      toolName: String(toolName || "unknown"),
      subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${boundSubjectId || "none"}`),
      injectionSanitized: quarantined.injectionSanitized,
      redactedCount: redacted.redactedCount,
      outboundSensitiveDetected: rawOutboundPolicy?.decision === "SUPPRESS_OUTPUT",
      outboundSuppressed: outputSuppressed,
      batchMerkleRootHex: merkleReceipt?.merkleRootHex || null,
      starkVerified: starkVerification?.valid ?? false
    });
  }

  const sealPayload = canonicalJson({
    toolName: String(toolName || ""),
    subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${boundSubjectId || "none"}`),
    batchMerkleRootHex: merkleReceipt?.merkleRootHex || null,
    ledgerRootHex: ledger ? ledger.getMerkleRoot() : null,
    ledgerEntryId: ledgerReceipt?.entryId || null,
    starkVerified: starkVerification?.valid ?? false
  });
  const vajraSeal = vajraGarimaSealCore(sealPayload);

  if (quarantined.injectionSanitized) {
    return {
      decision: "deny",
      reason: `Indirect prompt injection detected and quarantined in ${toolName} output`,
      injectionSanitized: true,
      injectionFindings: quarantined.injectionFindings,
      outboundPolicy,
      redactedResult: redacted.value,
      starkProof,
      starkVerification,
      merkleReceipt,
      ledgerReceipt,
      vajraSeal
    };
  }

  if (outputSuppressed) {
    return {
      decision: "deny",
      reason: `Dogwood outbound policy suppressed ${toolName} output (sensitive data survived redaction)`,
      injectionSanitized: false,
      outboundPolicy,
      redactedResult: redacted.value,
      starkProof,
      starkVerification,
      merkleReceipt,
      ledgerReceipt,
      vajraSeal
    };
  }

  return {
    decision: "allow",
    injectionSanitized: false,
    outboundPolicy,
    redactedResult: redacted.value,
    starkProof,
    starkVerification,
    merkleReceipt,
    ledgerReceipt,
    vajraSeal
  };
}

/**
 * Observational after_invocation hook telemetry (GENOPS03-BP02 zero-PII OTel span summary).
 */
export function afterInvocation({ sessionId, status, blockedByLayer, merkleRoot, traceSpans = [] }) {
  return {
    observed: true,
    sessionId: String(sessionId || "default-session"),
    status,
    blockedByLayer: blockedByLayer || null,
    merkleRoot: merkleRoot || null,
    spanCount: traceSpans.length,
    recordedAtIso: new Date().toISOString()
  };
}
