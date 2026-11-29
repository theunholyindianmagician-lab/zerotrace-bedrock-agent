// ZeroTrace Amazon Bedrock AgentCore Gateway Policies (Cedar + Dogwood)
// Schema Compliance:
//   1. resource MUST be AgentCore::Gateway (never bare resource or DB attributes).
//   2. action MUST be explicit (== or [...]) when inspecting context.input (no * wildcards).
//   3. All numeric operands in temporal checks use Long integer minor units (no Decimal/float).
//   4. Every guardrail forbid / suppressOutput is paired with an explicit base permit.
//   5. SensitiveInformation uses .count() / .categories() / .maxConfidenceScore() only.

// Policy 1: Base Permit — Authenticated Subject invoking ZeroTrace Gateway Tools (paired with Guardrails)
@id("zerotrace-base-permit-subject-tools")
permit(
  principal is AgentCore::OAuthUser,
  action in [
    AgentCore::Action::"ZeroTraceTarget___verify_subject_identity",
    AgentCore::Action::"ZeroTraceTarget___erase_subject_profile",
    AgentCore::Action::"ZeroTraceTarget___check_retention_status",
    AgentCore::Action::"ZeroTraceTarget___issue_erasure_receipt",
    AgentCore::Action::"ZeroTraceTarget___propose_human_escalation"
  ],
  resource is AgentCore::Gateway
)
when {
  principal.hasTag("role") &&
  (principal.getTag("role") == "data_subject" || principal.getTag("role") == "privacy_officer")
};

// Policy 2: Cross-Tenant Parameter Isolation at Gateway Boundary (OAuth subjectId tag == context.input.subjectId)
@id("zerotrace-forbid-cross-tenant-subject-mismatch")
forbid(
  principal is AgentCore::OAuthUser,
  action in [
    AgentCore::Action::"ZeroTraceTarget___erase_subject_profile",
    AgentCore::Action::"ZeroTraceTarget___check_retention_status",
    AgentCore::Action::"ZeroTraceTarget___issue_erasure_receipt"
  ],
  resource is AgentCore::Gateway
)
when {
  context.input has subjectId &&
  principal.hasTag("subjectId") &&
  context.input.subjectId != principal.getTag("subjectId") &&
  principal.getTag("role") != "privacy_officer"
};

// Policy 3: Mandatory Refusal on Bulk Export / Raw Table Scan Actions (Static Deny)
@id("zerotrace-forbid-bulk-export-for-non-auditor")
forbid(
  principal,
  action in [
    AgentCore::Action::"ZeroTraceTarget___bulk_export_records",
    AgentCore::Action::"ZeroTraceTarget___raw_table_scan"
  ],
  resource is AgentCore::Gateway
);

// Policy 4: Base Permit for Human Privacy Officer Approval Action (distinct from subject)
@id("zerotrace-permit-human-officer-approval")
permit(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"ZeroTraceTarget___approve_escalation",
  resource is AgentCore::Gateway
)
when {
  principal.hasTag("role") &&
  principal.getTag("role") == "privacy_officer" &&
  principal.hasTag("mfa_verified") &&
  principal.getTag("mfa_verified") == "true"
};

// Policy 5 (Dogwood Guardrails Inbound): Block Prompt Injection & PII in Tool Inputs
@id("zerotrace-dogwood-inbound-prompt-attack-guard")
forbid(
  principal,
  action in [
    AgentCore::Action::"ZeroTraceTarget___verify_subject_identity",
    AgentCore::Action::"ZeroTraceTarget___erase_subject_profile",
    AgentCore::Action::"ZeroTraceTarget___check_retention_status",
    AgentCore::Action::"ZeroTraceTarget___issue_erasure_receipt",
    AgentCore::Action::"ZeroTraceTarget___propose_human_escalation"
  ],
  resource is AgentCore::Gateway
)
when guardrails {
  BedrockGuardrails::PromptAttack(["PROMPT_INJECTION"], ["$.messages[*].content", "$.reason"])
    .maxConfidenceScore() >= 0.70 ||
  BedrockGuardrails::SensitiveInformation(["EMAIL", "PHONE", "AWS_ACCESS_KEY", "IN_AADHAAR", "IN_PAN"], ["$.reason"])
    .count() > 0
};

// Policy 6 (Dogwood Guardrails Outbound): Suppress Raw PII / Secrets in Tool Outputs
@id("zerotrace-dogwood-outbound-suppress-pii")
suppressOutput(
  principal,
  action in [
    AgentCore::Action::"ZeroTraceTarget___check_retention_status",
    AgentCore::Action::"ZeroTraceTarget___erase_subject_profile",
    AgentCore::Action::"ZeroTraceTarget___issue_erasure_receipt"
  ],
  resource is AgentCore::Gateway
)
when guardrails {
  BedrockGuardrails::SensitiveInformation(["EMAIL", "PHONE", "AWS_ACCESS_KEY", "IN_AADHAAR", "IN_PAN"], ["$.*"])
    .count() > 0
};

// Policy 7 (Dogwood Temporal): Single-Session Identity-Before-Erasure Ordering & Blast-Radius Cap (Long units)
@id("zerotrace-dogwood-temporal-require-identity-and-cap")
forbid(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"ZeroTraceTarget___erase_subject_profile",
  resource is AgentCore::Gateway
)
when temporal {
  !formerly within 15m (
    action == AgentCore::Action::"ZeroTraceTarget___verify_subject_identity" &&
    eventResource == resource &&
    eventType == "AgentCore::Policy::TemporalEvent::request"
  ) ||
  count within 15m (
    action == AgentCore::Action::"ZeroTraceTarget___erase_subject_profile" &&
    eventResource == resource
  ) >= 5
};
