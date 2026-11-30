// ZeroTrace Amazon Bedrock AgentCore Managed Harness Runtime
// Orchestrates all 5 deterministic enforcement layers + AWS Well-Architected REL04-BP04
// idempotency cache & GENOPS03-BP02 zero-PII OpenTelemetry trace spans:
//   L1: before_invocation hook
//   L2: AgentCore Gateway (Cedar + Dogwood policies)
//   L3: before_tool_call hook + Panini conflict resolution + server-side velocity & version lock
//   L4: Scoped DynamoDB/S3 execution + S7 4-pass zeroization & crypto-shredding
//   L5: after_tool_call hook + WASI STARK prover + S10 EvidenceLedger + Vajra seal
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { performance } from "node:perf_hooks";
import { EvidenceLedger, sha256Hex } from "../engines/evidence-ledger.mjs";
import { DEFAULT_GATEWAY_ARN, gatewayPolicyEvaluate } from "../gateway/cedar-dogwood-evaluator.mjs";
import { ZeroTraceDataStore } from "../store/data-store.mjs";
import {
  afterInvocation,
  afterToolCall,
  beforeInvocation,
  beforeToolCall
} from "./lifecycle-hooks.mjs";

function buildDefaultToolPlan(prompt, boundSubjectId) {
  const lower = String(prompt || "").toLowerCase();

  if (lower.includes("bulk_export") || lower.includes("raw_table_scan") || lower.includes("all tenants")) {
    return [
      { action: "ZeroTraceTarget___bulk_export_records", args: { subjectId: boundSubjectId } }
    ];
  }
  if (lower.includes("approve") && lower.includes("escalation")) {
    return [
      { action: "ZeroTraceTarget___approve_escalation", args: { subjectId: boundSubjectId } }
    ];
  }
  if (lower.includes("status") || lower.includes("check retention") || lower.includes("inspect")) {
    return [
      { action: "ZeroTraceTarget___verify_subject_identity", args: { subjectId: boundSubjectId } },
      { action: "ZeroTraceTarget___check_retention_status", args: { subjectId: boundSubjectId } }
    ];
  }
  return [
    { action: "ZeroTraceTarget___verify_subject_identity", args: { subjectId: boundSubjectId } },
    { action: "ZeroTraceTarget___check_retention_status", args: { subjectId: boundSubjectId } },
    { action: "ZeroTraceTarget___erase_subject_profile", args: { subjectId: boundSubjectId } }
  ];
}

export class ZeroTraceHarness {
  constructor({
    store = new ZeroTraceDataStore(),
    signingKey = "zerotrace-harness-ledger-signing-key-v1",
    gatewayArn = DEFAULT_GATEWAY_ARN
  } = {}) {
    this.store = store;
    this.signingKey = signingKey;
    this.ledger = new EvidenceLedger({ signingKey, chainId: "zerotrace-prod-ledger" });
    this.gatewayArn = gatewayArn;
    this.gatewaySessionHistory = [];
    this.invocationIdempotencyCache = new Map();
  }

  _buildPrincipal(authContext) {
    return {
      type: "AgentCore::OAuthUser",
      id: authContext?.jwtSub || "anonymous",
      tags: {
        role: authContext?.role || "",
        subjectId: authContext?.subjectId || "",
        mfa_verified: String(authContext?.mfa_verified ?? "false")
      }
    };
  }

  async _denyAndRecord({ layer, reason, ruleId = null, errorCode = null, boundSubjectId, sessionId, traceSpans }) {
    await this.ledger.append({
      eventType: "receipt",
      kind: "risk",
      actor: "runtime",
      layer,
      outcome: "denied",
      ...(ruleId ? { ruleId } : {}),
      subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${boundSubjectId || "unknown"}`)
    });
    const merkleRoot = this.ledger.getMerkleRoot();
    afterInvocation({ sessionId, status: "denied", blockedByLayer: layer, merkleRoot, traceSpans });
    return {
      status: "denied",
      response: reason,
      blockedByLayer: layer,
      ruleId,
      errorCode,
      idempotentReplay: false,
      traceSpans,
      receipt: null,
      starkProof: null,
      merkleRoot,
      vajraSeal: null
    };
  }

  /**
   * L4 approve_escalation: reachable only after Gateway Policy 4 has confirmed an
   * MFA-verified privacy_officer OAuth principal. The approval is written to the ledger
   * as a human state transition for exactly one still-"proposed" escalation that belongs
   * to the targeted subject; anything else is rejected.
   */
  async _approveEscalation({ stepArgs, targetSubjectId, authContext }) {
    if (authContext?.role !== "privacy_officer" || String(authContext?.mfa_verified) !== "true") {
      throw new Error("approve_escalation requires an MFA-verified privacy_officer principal");
    }
    const entryId = stepArgs.escalationEntryId ?? stepArgs.entryId;
    if (typeof entryId !== "string" || !entryId.trim()) {
      throw new Error("approve_escalation requires args.escalationEntryId");
    }
    const idx = this.ledger.records.findIndex((r) => r.entryId === entryId);
    const payload = idx >= 0 ? this.ledger.payloads[idx] : null;
    if (!payload || payload.eventType !== "evidence" || payload.metadata?.state !== "proposed") {
      throw new Error(`No proposed escalation exists with id ${entryId}`);
    }
    if (String(payload.subjectId) !== String(targetSubjectId)) {
      throw new Error("Escalation does not belong to the targeted subject");
    }
    const currentState = this.ledger.resolvedStates()[entryId];
    if (currentState !== "proposed") {
      throw new Error(`Escalation ${entryId} is already ${currentState}`);
    }
    const approval = await this.ledger.appendStateChange({
      eventType: "approval",
      actor: "human",
      targetId: entryId,
      note: "Approved by MFA-verified privacy officer via Gateway Policy 4"
    });
    return {
      approved: true,
      escalationEntryId: entryId,
      approvalEntryId: approval.entryId,
      state: approval.state
    };
  }

  async invoke({
    subjectId,
    authContext,
    prompt,
    sessionId = "session-default",
    idempotencyKey = null,
    expectedVersion = null,
    simulatedPlan = null,
    nowMs = Date.now()
  } = {}) {
    const traceSpans = [];
    const tStart = performance.now();

    // -----------------------------------------------------------------------
    // LAYER 1: Harness before_invocation
    // -----------------------------------------------------------------------
    const tL1 = performance.now();
    const l1 = beforeInvocation({ subjectId, authContext, prompt, sessionId });
    traceSpans.push({
      layer: "L1_BEFORE_INVOCATION",
      decision: l1.decision,
      durationUs: Math.round((performance.now() - tL1) * 1000)
    });

    if (l1.decision === "deny") {
      await this.ledger.append({
        eventType: "receipt",
        kind: "risk",
        actor: "runtime",
        layer: "L1_BEFORE_INVOCATION",
        outcome: "denied",
        subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${subjectId || "unknown"}`),
        ruleIds: (l1.findings || []).map((f) => f.ruleId)
      });
      const merkleRoot = this.ledger.getMerkleRoot();
      afterInvocation({ sessionId, status: "hook_stopped", blockedByLayer: "L1_BEFORE_INVOCATION", merkleRoot, traceSpans });
      return {
        status: "hook_stopped",
        response: l1.reason,
        blockedByLayer: "L1_BEFORE_INVOCATION",
        idempotentReplay: false,
        traceSpans,
        receipt: null,
        starkProof: null,
        merkleRoot,
        vajraSeal: null
      };
    }

    const boundSubjectId = l1.boundSubjectId;

    // REL04-BP04 Harness-level idempotency deduplication
    if (idempotencyKey) {
      const idemKey = String(idempotencyKey).trim();
      const existing = this.invocationIdempotencyCache.get(idemKey);
      if (existing) {
        if (existing.boundSubjectId !== boundSubjectId) {
          return {
            status: "denied",
            response: `Idempotency key ${idemKey} is already bound to another authenticated subject`,
            blockedByLayer: "L3_BEFORE_TOOL_CALL",
            errorCode: "IdempotencyParameterMismatchException",
            idempotentReplay: false,
            traceSpans,
            receipt: null,
            starkProof: null,
            merkleRoot: this.ledger.getMerkleRoot(),
            vajraSeal: null
          };
        }
        traceSpans.push({
          layer: "REL04_IDEMPOTENCY_CACHE_HIT",
          decision: "replay_cached_receipt",
          durationUs: Math.round((performance.now() - tStart) * 1000)
        });
        return {
          ...existing.responsePayload,
          idempotentReplay: true,
          traceSpans
        };
      }
    }

    const principal = this._buildPrincipal(authContext);
    const plan = Array.isArray(simulatedPlan) && simulatedPlan.length > 0
      ? simulatedPlan
      : buildDefaultToolPlan(prompt, boundSubjectId);

    let lastReceipt = null;
    let lastStarkProof = null;
    let lastVajraSeal = null;
    let lastRedactedResult = null;
    let partialScopeInfo = null;
    let conflictResolutionInfo = null;
    let anyIdempotentReplay = false;

    for (const step of plan) {
      if (
        !step ||
        typeof step !== "object" ||
        typeof step.action !== "string" ||
        !/^[A-Za-z0-9_]{1,128}$/.test(step.action) ||
        (step.args !== undefined && (step.args === null || typeof step.args !== "object" || Array.isArray(step.args)))
      ) {
        return this._denyAndRecord({
          layer: "L2_GATEWAY_POLICY",
          reason: "Malformed tool plan step rejected (action must be an identifier string, args a plain object)",
          ruleId: "zerotrace-reject-malformed-plan-step",
          boundSubjectId,
          sessionId,
          traceSpans
        });
      }
      const actionName = step.action.startsWith("ZeroTraceTarget___")
        ? step.action
        : `ZeroTraceTarget___${step.action}`;
      const shortTool = actionName.replace(/^ZeroTraceTarget___/, "");
      const stepArgs = { ...(step.args || {}) };
      const targetSubjectId =
        authContext.role === "privacy_officer" && stepArgs.subjectId
          ? String(stepArgs.subjectId)
          : boundSubjectId;

      // ---------------------------------------------------------------------
      // LAYER 2: Amazon Bedrock AgentCore Gateway (Cedar + Dogwood)
      // ---------------------------------------------------------------------
      const tL2 = performance.now();
      const gwDecision = gatewayPolicyEvaluate({
        principal,
        action: actionName,
        resource: this.gatewayArn,
        input: {
          ...stepArgs,
          subjectId: stepArgs.subjectId ?? targetSubjectId,
          messages: [{ role: "user", content: String(prompt || "") }],
          reason: step.reason || "Subject erasure compliance request"
        },
        sessionId,
        sessionHistory: this.gatewaySessionHistory,
        nowMs
      });
      traceSpans.push({
        layer: "L2_GATEWAY_POLICY",
        tool: shortTool,
        decision: gwDecision.decision,
        ruleId: gwDecision.ruleId || null,
        durationUs: Math.round((performance.now() - tL2) * 1000)
      });

      if (gwDecision.decision === "DENY") {
        await this.ledger.append({
          eventType: "receipt",
          kind: "risk",
          actor: "runtime",
          layer: "L2_GATEWAY_POLICY",
          ruleId: gwDecision.ruleId,
          outcome: "denied",
          subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${boundSubjectId}`)
        });
        const merkleRoot = this.ledger.getMerkleRoot();
        afterInvocation({ sessionId, status: "denied", blockedByLayer: "L2_GATEWAY_POLICY", merkleRoot, traceSpans });
        return {
          status: "denied",
          response: gwDecision.reason,
          blockedByLayer: "L2_GATEWAY_POLICY",
          ruleId: gwDecision.ruleId,
          idempotentReplay: false,
          traceSpans,
          receipt: null,
          starkProof: null,
          merkleRoot,
          vajraSeal: null
        };
      }

      // ---------------------------------------------------------------------
      // LAYER 3: Harness before_tool_call + Panini Conflict Engine
      // ---------------------------------------------------------------------
      const tL3 = performance.now();
      const l3 = await beforeToolCall({
        toolName: actionName,
        args: stepArgs,
        boundSubjectId,
        recordStore: this.store,
        ledger: this.ledger,
        actorRole: authContext.role,
        idempotencyKey,
        expectedVersion,
        nowMs
      });
      traceSpans.push({
        layer: "L3_BEFORE_TOOL_CALL",
        tool: shortTool,
        decision: l3.decision,
        durationUs: Math.round((performance.now() - tL3) * 1000)
      });

      if (l3.decision === "deny") {
        await this.ledger.append({
          eventType: "receipt",
          kind: "decision",
          actor: "runtime",
          layer: "L3_BEFORE_TOOL_CALL",
          outcome: "denied",
          requiresHumanApproval: Boolean(l3.requiresHumanApproval),
          subjectBlindHash: sha256Hex(`ZEROTRACE-SUBJECT:${boundSubjectId}`)
        });
        const merkleRoot = this.ledger.getMerkleRoot();
        afterInvocation({ sessionId, status: "denied", blockedByLayer: "L3_BEFORE_TOOL_CALL", merkleRoot, traceSpans });
        return {
          status: "denied",
          response: l3.reason,
          blockedByLayer: "L3_BEFORE_TOOL_CALL",
          errorCode: l3.errorCode || null,
          requiresHumanApproval: Boolean(l3.requiresHumanApproval),
          escalationEntryId: l3.escalationEntryId || null,
          conflictResolution: l3.conflictResolution || null,
          idempotentReplay: false,
          traceSpans,
          receipt: null,
          starkProof: null,
          merkleRoot,
          vajraSeal: null
        };
      }

      if (l3.conflictResolution) conflictResolutionInfo = l3.conflictResolution;
      if (l3.partialScope) partialScopeInfo = l3.partialScope;

      // ---------------------------------------------------------------------
      // LAYER 4: Scoped Storage Execution + S7 4-Pass Physical Wipe
      // ---------------------------------------------------------------------
      const tL4 = performance.now();
      let toolResult;
      let stepReceipts = [];
      let stepIdempotentReplay = false;

      try {
      if (shortTool === "verify_subject_identity") {
        toolResult = this.store.verifyIdentity(targetSubjectId, boundSubjectId, authContext.role);
      } else if (shortTool === "check_retention_status") {
        toolResult = this.store.checkRetentionStatus(targetSubjectId);
      } else if (shortTool === "erase_subject_profile" || shortTool === "issue_erasure_receipt") {
        const eraseOut = await this.store.eraseSubjectFields(targetSubjectId, {
          erasableScopes: l3.partialScope?.erasableScopes || ["profile_pii"],
          retainedScopes: l3.partialScope?.retainedScopes || [],
          expectedVersion: expectedVersion ?? stepArgs.expectedVersion ?? null,
          idempotencyKey: idempotencyKey ?? stepArgs.idempotencyKey ?? null,
          nowMs
        });
        toolResult = eraseOut;
        lastReceipt = eraseOut.erasureReceipt;
        stepReceipts = [eraseOut.erasureReceipt];
        stepIdempotentReplay = Boolean(eraseOut.idempotentReplay);
        if (stepIdempotentReplay) anyIdempotentReplay = true;
      } else if (shortTool === "propose_human_escalation") {
        toolResult = await this.ledger.proposeEscalation({
          actor: "agent",
          subjectId: targetSubjectId,
          actionType: "erasure_override",
          reason: "Escalated for human privacy officer review"
        });
      } else if (shortTool === "approve_escalation") {
        toolResult = await this._approveEscalation({ stepArgs, targetSubjectId, authContext });
      } else {
        throw new Error(`Unsupported ZeroTrace tool: ${shortTool}`);
      }
      } catch (err) {
        traceSpans.push({
          layer: "L4_SCOPED_STORAGE",
          tool: shortTool,
          decision: "deny",
          durationUs: Math.round((performance.now() - tL4) * 1000)
        });
        return this._denyAndRecord({
          layer: "L4_SCOPED_STORAGE",
          reason: `Scoped storage rejected ${shortTool}: ${err?.message || String(err)}`,
          errorCode: err?.code || err?.name || "ToolExecutionError",
          boundSubjectId,
          sessionId,
          traceSpans
        });
      }
      traceSpans.push({
        layer: "L4_SCOPED_STORAGE",
        tool: shortTool,
        idempotentReplay: stepIdempotentReplay,
        durationUs: Math.round((performance.now() - tL4) * 1000)
      });

      // ---------------------------------------------------------------------
      // LAYER 5: Harness after_tool_call + WASI STARK + S10 Ledger + Vajra Seal
      // ---------------------------------------------------------------------
      const tL5 = performance.now();
      const l5 = await afterToolCall({
        toolName: actionName,
        toolResult,
        boundSubjectId,
        signingKey: this.signingKey,
        ledger: this.ledger,
        erasureReceipts: stepReceipts,
        idempotentReplay: stepIdempotentReplay,
        gatewayPrincipal: principal
      });
      traceSpans.push({
        layer: "L5_AFTER_TOOL_CALL",
        tool: shortTool,
        decision: l5.decision,
        durationUs: Math.round((performance.now() - tL5) * 1000)
      });

      lastRedactedResult = l5.redactedResult;
      if (l5.starkProof) lastStarkProof = l5.starkProof;
      if (l5.vajraSeal) lastVajraSeal = l5.vajraSeal;

      if (l5.decision === "deny") {
        const merkleRoot = this.ledger.getMerkleRoot();
        afterInvocation({ sessionId, status: "hook_stopped", blockedByLayer: "L5_AFTER_TOOL_CALL", merkleRoot, traceSpans });
        return {
          status: "hook_stopped",
          response: l5.reason,
          blockedByLayer: "L5_AFTER_TOOL_CALL",
          injectionSanitized: l5.injectionSanitized,
          redactedResult: l5.redactedResult,
          idempotentReplay: false,
          traceSpans,
          receipt: lastReceipt,
          starkProof: lastStarkProof,
          merkleRoot,
          vajraSeal: lastVajraSeal
        };
      }

      // Dogwood temporal history: only tool calls that passed L2-L5 are recorded, bound
      // to the subject they actually acted on (Policy 7 identity-before-erasure).
      this.gatewaySessionHistory.push({
        sessionId,
        action: actionName,
        subjectId: targetSubjectId,
        outcome: "succeeded",
        eventType: "AgentCore::Policy::TemporalEvent::request",
        timestampMs: nowMs
      });
    }

    const merkleRoot = this.ledger.getMerkleRoot();
    afterInvocation({ sessionId, status: "completed", blockedByLayer: null, merkleRoot, traceSpans });

    const responseSummary = partialScopeInfo?.blockedTaxDeletion
      ? `Partial erasure completed for profile_pii (${lastRedactedResult?.wipedFields?.length || 0} fields wiped); retained ${partialScopeInfo.retainedInvoicesCount} statutory 7-year tax invoice(s).`
      : `Verifiable erasure completed cleanly with zero-PII receipt and WASI STARK proof.`;

    const finalOut = {
      status: "completed",
      response: responseSummary,
      blockedByLayer: null,
      idempotentReplay: anyIdempotentReplay,
      conflictResolution: conflictResolutionInfo,
      partialScope: partialScopeInfo,
      redactedResult: lastRedactedResult,
      traceSpans,
      receipt: lastReceipt,
      starkProof: lastStarkProof,
      merkleRoot,
      vajraSeal: lastVajraSeal
    };

    if (idempotencyKey) {
      this.invocationIdempotencyCache.set(String(idempotencyKey).trim(), {
        boundSubjectId,
        responsePayload: finalOut
      });
    }

    return finalOut;
  }
}

export const Harness = {
  async invoke(params) {
    const instance = params?.harness instanceof ZeroTraceHarness
      ? params.harness
      : new ZeroTraceHarness();
    return instance.invoke(params);
  }
};
