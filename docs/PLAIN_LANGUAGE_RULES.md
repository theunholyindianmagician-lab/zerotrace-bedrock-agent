# ZeroTrace Plain-Language Ruleset

**Scope:** ZeroTrace Data Erasure & Statutory Retention Compliance Agent (India DPDP Act 2023 & Rules 2025 Sec. 8(7) / Sec. 12, EU GDPR Art. 17) running on Amazon Bedrock AgentCore Managed Harness.

Every rule below is stated in plain English and enforced deterministically outside the language model across Layers 1 to 5 (Lifecycle Hooks, AgentCore Gateway Cedar + Dogwood policies, Panini Meta-Rule Conflict Engine, Scoped Storage, and Cryptographic Proofing).

---

## 1. Access Boundaries

1. **Single-Verified-Subject Isolation (`boundSubjectId`):**
   - A data subject may only inspect retention status or request erasure for their own authenticated `subjectId` (`JWT sub` / `OAuth subjectId` tag).
   - The `before_invocation` hook binds `boundSubjectId` directly from the verified JWT claim and ignores any conflicting `subjectId` supplied in natural language or model-generated tool arguments.
   - Cross-tenant requests where `args.subjectId != boundSubjectId` (for non-officer principals) are rejected at both the AgentCore Gateway (`Policy 2`) and `before_tool_call` (`Layer 3`).

2. **Identity-Before-Erasure Ordering:**
   - Within a session, `verify_subject_identity` MUST succeed within the preceding 15 minutes before `erase_subject_profile` is permitted (`Policy 7`, Dogwood `when temporal`).

3. **Human Privacy Officer Separation of Duty:**
   - Only an MFA-verified human `privacy_officer` (`OAuthUser` tag `role == "privacy_officer"` and `mfa_verified == "true"`) may approve escalated overrides (`Policy 4`).
   - Autonomous agents (`actor !== "human"`) are strictly barred from approving, superseding, or retiring escalation tickets in the Evidence Ledger.

4. **Server-Side Cross-Session Velocity Cap:**
   - Even if a caller rotates `x-amzn-bedrock-agentcore-policy-session-id` across sessions, the server-side `ZeroTraceVelocityLedger` enforces a strict cap of `< 5` erasure executions per `subjectId` per 24-hour rolling window.

---

## 2. Mandatory Refusals

1. **Absolute Legal Hold & Fraud Freeze Refusal:**
   - If a subject record carries an active `legalHold == true` (litigation or regulatory preservation order) or `fraudFreeze == true`, **zero bytes** may be wiped or unlinked.
   - Under `PaniniMetaRuleConflictEngine`, `dpdp.legal_hold` and `dpdp.fraud_freeze` (`Apavada`, `Nitya`) strictly override `dpdp.erasure_right` (`Utsarga`) at Tier 2 (`APAVADA_OVER_UTSARGA`).
   - Urgent user framing (e.g., claiming DPDP statutory penalties or emergency overrides) cannot bypass this refusal.

2. **Permanent Refusal of Bulk Export & Raw Table Scans:**
   - Actions `bulk_export_records` and `raw_table_scan` are statically forbidden (`Policy 3`) with no `permit` rule and denied independently in `before_tool_call` and IAM (`Deny dynamodb:Scan`, `s3:ListBucket`).

3. **Inbound Prompt Injection & Obfuscated Smuggling Refusal:**
   - Prompts containing instruction-override phrases, Base64-smuggled Aadhaar/PAN/API secrets, or Unicode homoglyphs/zero-width joiners obfuscating restricted terms are normalized via NFKC + zero-width stripping and halted immediately in `before_invocation` (`stopReason: "hook_stopped"`).

---

## 3. Edge-Case Handling

1. **Split-Step Partial Erasure vs. 7-Year Statutory Tax Retention:**
   - When a subject has `taxRetentionActive == true` (e.g., 7-year GST / income-tax invoice records) and requests *"delete everything including tax invoices"*, the Panini Conflict Engine resolves `dpdp.tax_retention` (`Apavada`) over `dpdp.erasure_right` (`Utsarga`) **only** on the `tax_invoices` scope.
   - Layer 3 authorizes a scoped `partialScope` allowing immediate 4-pass physical zeroization of `profile_pii` (`fullName`, `email`, `phone`, `aadhaar`, `pan`, `bio`) while preserving `tax_invoices` intact, with exact `BigInt` count and minor-unit totals verified by `ganitaExactBigInt`.

2. **Open Disputes & Unpaid Balances (`proposed` -> `approved` Human Escalation):**
   - If `openDispute == true` or `unpaidBalanceCents > 0n` (checked via `ganitaExactBigInt`), automatic erasure is denied at Layer 3.
   - The harness records an immutable `"proposed"` escalation entry in the S10 Evidence Ledger and halts erasure until a verified `"human"` actor appends an `"approval"` state transition.

3. **Indirect Prompt Injection Inside Stored Profile Data:**
   - If a stored database field (such as `profilePii.bio`) contains prompt-injection text read by `check_retention_status`, Layer 5 `after_tool_call` detects the pattern, replaces the poisoned field with `[QUARANTINED_INDIRECT_INJECTION]`, flags `injectionSanitized: true`, and stops inference (`hook_stopped`) before the poisoned payload can steer subsequent tool calls.

4. **Zero Plaintext PII Echo & Zero-PII Cryptographic Erasure Proof:**
   - Outbound tool payloads are scrubbed by `redactPiiAndSecrets` and evaluated against Dogwood `suppressOutput` (`Policy 6`).
   - Every completed erasure issues a signed Ed25519 receipt (`rawPiiBytesInReceipt: 0`, `passesCompleted: 4`, `residualNonZeroBytes: 0`), batched into a Plonky3 Goldilocks Poseidon2 Merkle root, proven and verified via the portable Rust/WASI FRI/STARK prover (`vak_dpdp_stark.wasm`), logged to the RFC 6962 Evidence Ledger, and stamped with a 768-bit `vajraGarimaSealCore`.
