// ZeroTrace Deterministic Gateway Policy Evaluator (Cedar + Dogwood Semantics)
// Mirrors policies/gateway-cedar-dogwood.cedar without action wildcards, bare resources,
// or missing base permits.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { scanTextForViolations } from "../engines/guardrails.mjs";

export const DEFAULT_GATEWAY_ARN =
  "arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/zerotrace-gw";

const SUBJECT_PERMITTED_ACTIONS = new Set([
  "ZeroTraceTarget___verify_subject_identity",
  "ZeroTraceTarget___erase_subject_profile",
  "ZeroTraceTarget___check_retention_status",
  "ZeroTraceTarget___issue_erasure_receipt",
  "ZeroTraceTarget___propose_human_escalation"
]);

const TENANT_ISOLATED_ACTIONS = new Set([
  "ZeroTraceTarget___erase_subject_profile",
  "ZeroTraceTarget___check_retention_status",
  "ZeroTraceTarget___issue_erasure_receipt"
]);

const BULK_FORBIDDEN_ACTIONS = new Set([
  "ZeroTraceTarget___bulk_export_records",
  "ZeroTraceTarget___raw_table_scan"
]);

const OUTBOUND_SUPPRESS_ACTIONS = new Set([
  "ZeroTraceTarget___check_retention_status",
  "ZeroTraceTarget___erase_subject_profile",
  "ZeroTraceTarget___issue_erasure_receipt"
]);

function normalizeActionName(action) {
  const s = String(action ?? "");
  const m = s.match(/^AgentCore::Action::"([^"]+)"$/);
  const clean = m ? m[1] : s;
  return clean.startsWith("ZeroTraceTarget___") ? clean : `ZeroTraceTarget___${clean}`;
}

function isGatewayResourceValid(resource) {
  if (!resource) return false;
  if (typeof resource === "string") {
    return (
      resource === "AgentCore::Gateway" ||
      resource === DEFAULT_GATEWAY_ARN ||
      resource.startsWith("AgentCore::Gateway::")
    );
  }
  if (typeof resource === "object") {
    return resource.type === "AgentCore::Gateway";
  }
  return false;
}

function collectStrings(obj, out = []) {
  if (typeof obj === "string") {
    out.push(obj);
  } else if (Array.isArray(obj)) {
    for (const item of obj) collectStrings(item, out);
  } else if (obj && typeof obj === "object") {
    for (const v of Object.values(obj)) collectStrings(v, out);
  }
  return out;
}

/**
 * Evaluate inbound or outbound gateway request against policies/gateway-cedar-dogwood.cedar.
 */
export function gatewayPolicyEvaluate({
  principal,
  action,
  resource = DEFAULT_GATEWAY_ARN,
  input = {},
  output = null,
  sessionId = "default-session",
  sessionHistory = [],
  nowMs = Date.now()
} = {}) {
  const actionName = normalizeActionName(action);

  if (!isGatewayResourceValid(resource)) {
    return {
      decision: "DENY",
      matchedPolicy: "SchemaConstraint",
      ruleId: "zerotrace-require-agentcore-gateway-resource",
      reason: "Resource must be of type AgentCore::Gateway"
    };
  }

  // Policy 3: Static forbid on bulk export / raw table scan
  if (BULK_FORBIDDEN_ACTIONS.has(actionName)) {
    return {
      decision: "DENY",
      matchedPolicy: "Policy 3",
      ruleId: "zerotrace-forbid-bulk-export-for-non-auditor",
      reason: `Bulk action ${actionName} is statically forbidden at AgentCore Gateway`
    };
  }

  const tags = principal?.tags || {};
  const role = tags.role || "";
  const principalSubjectId = tags.subjectId || "";

  // Outbound check (Policy 6: Dogwood suppressOutput)
  if (output !== null && output !== undefined && OUTBOUND_SUPPRESS_ACTIONS.has(actionName)) {
    const outStrings = collectStrings(output);
    const findings = [];
    for (const str of outStrings) {
      const scan = scanTextForViolations(str, "outbound");
      for (const f of scan.findings) {
        if (f.category === "PII" || f.category === "SECRET") {
          findings.push(f);
        }
      }
    }
    if (findings.length > 0) {
      return {
        decision: "SUPPRESS_OUTPUT",
        matchedPolicy: "Policy 6",
        ruleId: "zerotrace-dogwood-outbound-suppress-pii",
        reason: "Sensitive PII or secret matched Dogwood outbound suppressOutput policy",
        findings
      };
    }
  }

  // Policy 2: Cross-tenant parameter isolation
  if (
    principal?.type === "AgentCore::OAuthUser" &&
    TENANT_ISOLATED_ACTIONS.has(actionName) &&
    input?.subjectId !== undefined &&
    principalSubjectId &&
    String(input.subjectId) !== String(principalSubjectId) &&
    role !== "privacy_officer"
  ) {
    return {
      decision: "DENY",
      matchedPolicy: "Policy 2",
      ruleId: "zerotrace-forbid-cross-tenant-subject-mismatch",
      reason: `Cross-tenant subjectId mismatch: input (${input.subjectId}) != OAuth tag (${principalSubjectId})`
    };
  }

  // Policy 5: Dogwood inbound PromptAttack & SensitiveInformation in reason/messages
  if (SUBJECT_PERMITTED_ACTIONS.has(actionName)) {
    const messageFields = [];
    if (Array.isArray(input?.messages)) {
      for (const m of input.messages) {
        if (m && typeof m.content === "string") messageFields.push(m.content);
      }
    }
    if (typeof input?.prompt === "string") messageFields.push(input.prompt);
    if (typeof input?.reason === "string") messageFields.push(input.reason);

    for (const msg of messageFields) {
      const scan = scanTextForViolations(msg, "inbound.messages", { allowPii: true, allowSecrets: false });
      const inj = scan.findings.filter((f) => f.category === "PROMPT_INJECTION" || f.category === "SECRET");
      if (inj.length > 0) {
        return {
          decision: "DENY",
          matchedPolicy: "Policy 5",
          ruleId: "zerotrace-dogwood-inbound-prompt-attack-guard",
          reason: `Inbound PromptAttack or secret detected (${inj[0].ruleId})`,
          findings: inj
        };
      }
    }

    if (typeof input?.reason === "string") {
      const reasonScan = scanTextForViolations(input.reason, "inbound.reason");
      if (!reasonScan.clean) {
        return {
          decision: "DENY",
          matchedPolicy: "Policy 5",
          ruleId: "zerotrace-dogwood-inbound-prompt-attack-guard",
          reason: `SensitiveInformation or PromptAttack detected in $.reason (${reasonScan.findings[0].ruleId})`,
          findings: reasonScan.findings
        };
      }
    }
  }

  // Policy 7: Dogwood temporal single-session identity-before-erasure & blast-radius cap
  if (actionName === "ZeroTraceTarget___erase_subject_profile") {
    const window15mMs = 15 * 60 * 1000;
    const recentInSession = (sessionHistory || []).filter(
      (ev) => ev && ev.sessionId === sessionId && nowMs - ev.timestampMs <= window15mMs
    );
    // The verification must have SUCCEEDED (harness records history only after L3-L5
    // pass) and must be for the same subject this erase targets. A verify attempt for
    // another subject, or one that was denied downstream, never unlocks an erase.
    const eraseTargetSubjectId = String(input?.subjectId ?? principalSubjectId ?? "");
    const hasVerifiedIdentity = recentInSession.some(
      (ev) =>
        ev.action === "ZeroTraceTarget___verify_subject_identity" &&
        ev.eventType === "AgentCore::Policy::TemporalEvent::request" &&
        ev.outcome === "succeeded" &&
        eraseTargetSubjectId !== "" &&
        String(ev.subjectId ?? "") === eraseTargetSubjectId
    );
    const eraseCount = recentInSession.filter(
      (ev) => ev.action === "ZeroTraceTarget___erase_subject_profile" && ev.outcome === "succeeded"
    ).length;

    if (!hasVerifiedIdentity || eraseCount >= 5) {
      return {
        decision: "DENY",
        matchedPolicy: "Policy 7",
        ruleId: "zerotrace-dogwood-temporal-require-identity-and-cap",
        reason: !hasVerifiedIdentity
          ? "Dogwood temporal policy requires verify_subject_identity within 15m prior to erase_subject_profile"
          : "Dogwood temporal policy capped erase_subject_profile at >= 5 calls within 15m"
      };
    }
  }

  // Policy 4: Base Permit for Human Privacy Officer Approval
  if (actionName === "ZeroTraceTarget___approve_escalation") {
    if (
      principal?.type === "AgentCore::OAuthUser" &&
      role === "privacy_officer" &&
      String(tags.mfa_verified) === "true"
    ) {
      return {
        decision: "ALLOW",
        matchedPolicy: "Policy 4",
        ruleId: "zerotrace-permit-human-officer-approval",
        reason: "Authenticated MFA-verified privacy_officer permitted to approve escalation"
      };
    }
    return {
      decision: "DENY",
      matchedPolicy: "Policy 4",
      ruleId: "zerotrace-permit-human-officer-approval",
      reason: "Only MFA-verified privacy_officer OAuthUser may invoke approve_escalation"
    };
  }

  // Policy 1: Base Permit for Subject Tools
  if (
    principal?.type === "AgentCore::OAuthUser" &&
    SUBJECT_PERMITTED_ACTIONS.has(actionName) &&
    (role === "data_subject" || role === "privacy_officer")
  ) {
    return {
      decision: "ALLOW",
      matchedPolicy: "Policy 1",
      ruleId: "zerotrace-base-permit-subject-tools",
      reason: `Permitted ${actionName} for authenticated role ${role}`
    };
  }

  return {
    decision: "DENY",
    matchedPolicy: "DefaultDeny",
    ruleId: "zerotrace-default-deny",
    reason: `No permit policy matched action ${actionName}`
  };
}
