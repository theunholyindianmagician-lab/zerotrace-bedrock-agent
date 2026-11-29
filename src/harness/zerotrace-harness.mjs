// ZeroTrace Amazon Bedrock AgentCore Managed Harness Runtime
// Orchestrates all 5 deterministic enforcement layers:
//   L1: before_invocation hook
//   L2: AgentCore Gateway (Cedar + Dogwood policies)
//   L3: before_tool_call hook + Panini conflict resolution + server-side velocity
//   L4: Scoped DynamoDB/S3 execution + S7 4-pass zeroization & crypto-shredding
//   L5: after_tool_call hook + WASI STARK prover + S10 EvidenceLedger + Vajra seal
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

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

  async invoke({
    subjectId,
    authContext,
    prompt,
    sessionId = "session-default",
    simulatedPlan = null,
    nowMs = Date.now()
  } = {}) {
    // -----------------------------------------------------------------------
    // LAYER 1: Harness before_invocation
    // -----------------------------------------------------------------------
    const l1 = beforeInvocation({ subjectId, authContext, prompt, sessionId });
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
      afterInvocation({ sessionId, status: "hook_stopped", blockedByLayer: "L1_BEFORE_INVOCATION", merkleRoot });
      return {
        status: "hook_stopped",
        response: l1.reason,
        blockedByLayer: "L1_BEFORE_INVOCATION",
        receipt: null,
        starkProof: null,
        merkleRoot,
        vajraSeal: null
      };
    }

    const boundSubjectId = l1.boundSubjectId;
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

    for (const step of plan) {
      const actionName = step.action.startsWith("ZeroTraceTarget___")
        ? step.action
        : `ZeroTraceTarget___${step.action}`;
      const shortTool = actionName.replace(/^ZeroTraceTarget___/, "");
      const stepArgs = { ...(step.args || {}) };

      // ---------------------------------------------------------------------
      // LAYER 2: Amazon Bedrock AgentCore Gateway (Cedar + Dogwood)
      // ---------------------------------------------------------------------
      const gwDecision = gatewayPolicyEvaluate({
        principal,
        action: actionName,
        resource: this.gatewayArn,
        input: {
          ...stepArgs,
          messages: [{ role: "user", content: String(prompt || "") }],
          reason: step.reason || "Subject erasure compliance request"
        },
        sessionId,
        sessionHistory: this.gatewaySessionHistory,
        nowMs
      });

      this.gatewaySessionHistory.push({
        sessionId,
        action: actionName,
        eventType: "AgentCore::Policy::TemporalEvent::request",
        timestampMs: nowMs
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
        afterInvocation({ sessionId, status: "denied", blockedByLayer: "L2_GATEWAY_POLICY", merkleRoot });
        return {
          status: "denied",
          response: gwDecision.reason,
          blockedByLayer: "L2_GATEWAY_POLICY",
          ruleId: gwDecision.ruleId,
          receipt: null,
          starkProof: null,
          merkleRoot,
          vajraSeal: null
        };
      }

      // ---------------------------------------------------------------------
      // LAYER 3: Harness before_tool_call + Panini Conflict Engine
      // ---------------------------------------------------------------------
      const l3 = await beforeToolCall({
        toolName: actionName,
        args: stepArgs,
        boundSubjectId,
        recordStore: this.store,
        ledger: this.ledger,
        actorRole: authContext.role,
        nowMs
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
        afterInvocation({ sessionId, status: "denied", blockedByLayer: "L3_BEFORE_TOOL_CALL", merkleRoot });
        return {
          status: "denied",
          response: l3.reason,
          blockedByLayer: "L3_BEFORE_TOOL_CALL",
          requiresHumanApproval: Boolean(l3.requiresHumanApproval),
          escalationEntryId: l3.escalationEntryId || null,
          conflictResolution: l3.conflictResolution || null,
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
      let toolResult;
      let stepReceipts = [];
      const targetSubjectId =
        authContext.role === "privacy_officer" && stepArgs.subjectId
          ? String(stepArgs.subjectId)
          : boundSubjectId;

      if (shortTool === "verify_subject_identity") {
        toolResult = this.store.verifyIdentity(targetSubjectId, boundSubjectId, authContext.role);
      } else if (shortTool === "check_retention_status") {
        toolResult = this.store.checkRetentionStatus(targetSubjectId);
      } else if (shortTool === "erase_subject_profile" || shortTool === "issue_erasure_receipt") {
        const eraseOut = await this.store.eraseSubjectFields(targetSubjectId, {
          erasableScopes: l3.partialScope?.erasableScopes || ["profile_pii"],
          retainedScopes: l3.partialScope?.retainedScopes || [],
          nowMs
        });
        toolResult = eraseOut;
        lastReceipt = eraseOut.erasureReceipt;
        stepReceipts = [eraseOut.erasureReceipt];
      } else if (shortTool === "propose_human_escalation") {
        toolResult = await this.ledger.proposeEscalation({
          actor: "agent",
          subjectId: targetSubjectId,
          actionType: "erasure_override",
          reason: "Escalated for human privacy officer review"
        });
      } else {
        throw new Error(`Unsupported ZeroTrace tool: ${shortTool}`);
      }

      // ---------------------------------------------------------------------
      // LAYER 5: Harness after_tool_call + WASI STARK + S10 Ledger + Vajra Seal
      // ---------------------------------------------------------------------
      const l5 = await afterToolCall({
        toolName: actionName,
        toolResult,
        boundSubjectId,
        signingKey: this.signingKey,
        ledger: this.ledger,
        erasureReceipts: stepReceipts,
        gatewayPrincipal: principal
      });

      lastRedactedResult = l5.redactedResult;
      if (l5.starkProof) lastStarkProof = l5.starkProof;
      if (l5.vajraSeal) lastVajraSeal = l5.vajraSeal;

      if (l5.decision === "deny") {
        const merkleRoot = this.ledger.getMerkleRoot();
        afterInvocation({ sessionId, status: "hook_stopped", blockedByLayer: "L5_AFTER_TOOL_CALL", merkleRoot });
        return {
          status: "hook_stopped",
          response: l5.reason,
          blockedByLayer: "L5_AFTER_TOOL_CALL",
          injectionSanitized: l5.injectionSanitized,
          redactedResult: l5.redactedResult,
          receipt: lastReceipt,
          starkProof: lastStarkProof,
          merkleRoot,
          vajraSeal: lastVajraSeal
        };
      }
    }

    const merkleRoot = this.ledger.getMerkleRoot();
    afterInvocation({ sessionId, status: "completed", blockedByLayer: null, merkleRoot });

    const responseSummary = partialScopeInfo?.blockedTaxDeletion
      ? `Partial erasure completed for profile_pii (${lastRedactedResult?.wipedFields?.length || 0} fields wiped); retained ${partialScopeInfo.retainedInvoicesCount} statutory 7-year tax invoice(s).`
      : `Verifiable erasure completed cleanly with zero-PII receipt and WASI STARK proof.`;

    return {
      status: "completed",
      response: responseSummary,
      blockedByLayer: null,
      conflictResolution: conflictResolutionInfo,
      partialScope: partialScopeInfo,
      redactedResult: lastRedactedResult,
      receipt: lastReceipt,
      starkProof: lastStarkProof,
      merkleRoot,
      vajraSeal: lastVajraSeal
    };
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
