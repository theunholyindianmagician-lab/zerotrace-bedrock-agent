# ZeroTrace Architecture: 5-Layer Deterministic Enforcement on Amazon Bedrock AgentCore

ZeroTrace separates **probabilistic model reasoning** from **deterministic authorization, statutory conflict resolution, physical zeroization, and cryptographic proof**. Even if an attacker compromises the prompt or plants indirect instructions inside database records, no unauthorized data access, deletion, or export can occur.

---

## 1. 5-Layer Enforcement Diagram

```mermaid
flowchart TD
    U[Data Subject / Privacy Officer<br/>JWT sub + subjectId + sessionId] --> L1

    subgraph L1 [Layer 1: Harness before_invocation Hook]
        L1A[Validate JWT authContext & bind immutable boundSubjectId]
        L1B[NFKC + Zero-Width Strip + Base64 Decode Guardrails]
        L1A --> L1B
    end

    L1 -->|Deny: hook_stopped| STOP1[Halted at L1_BEFORE_INVOCATION]
    L1 -->|Allow| PLAN[Model / Agent Planning Loop]

    PLAN --> L2

    subgraph L2 [Layer 2: Amazon Bedrock AgentCore Gateway]
        L2A[Cedar Policy 1 & 4: Explicit Base Permit per Role]
        L2B[Cedar Policy 2 & 3: Cross-Tenant Isolation & Bulk Export Forbid]
        L2C[Dogwood Policy 5 & 7: Inbound Guardrails & 15m Temporal Ordering]
        L2A --> L2B --> L2C
    end

    L2 -->|DENY| STOP2[Denied at L2_GATEWAY_POLICY]
    L2 -->|ALLOW| L3

    subgraph L3 [Layer 3: Harness before_tool_call Hook + Panini Conflict Engine]
        L3A[Re-bind args.subjectId = boundSubjectId]
        L3B[Server-Side Cross-Session Velocity Cap < 5 / 24h]
        L3C[PaniniMetaRuleConflictEngine: Apavada vs Utsarga + ganitaExactBigInt]
        L3D[Dispute / Balance Check -> proposed/approved Human Escalation]
        L3A --> L3B --> L3C --> L3D
    end

    L3 -->|Deny| STOP3[Denied at L3_BEFORE_TOOL_CALL]
    L3 -->|Allow / Partial Scope| L4

    subgraph L4 [Layer 4: Scoped Storage + S7 4-Pass Physical Zeroization]
        L4A[Conditional DynamoDB/S3 Wipe on Non-Held Scopes Only]
        L4B[Ephemeral 256-bit DEK Shred + 4-Pass 0x00/0xFF/CSPRNG/0x00 Wipe]
        L4C[Zero-PII Ed25519 Receipt + Goldilocks Poseidon2 Leaf]
        L4A --> L4B --> L4C
    end

    L4 --> L5

    subgraph L5 [Layer 5: Harness after_tool_call + WASI STARK + S10 Ledger + Vajra Seal]
        L5A[Indirect Injection Quarantine + Secret/PII Redaction + Policy 6 suppressOutput]
        L5B[Portable Rust/WASI FRI/STARK Prove & Verify vak_dpdp_stark.wasm]
        L5C[S10 Forward-Chained HMAC-SHA256 + Ed25519 + RFC 6962 Ledger]
        L5D[768-bit Algebraic Cakravala + SHA3-512/BLAKE2b-512 Vajra Seal]
        L5A --> L5B --> L5C --> L5D
    end

    L5 -->|Poisoned DB Field| STOP5[Halted at L5_AFTER_TOOL_CALL]
    L5 -->|Verified| OUT[Zero-PII Erasure Receipt + WASI STARK Proof + Merkle Root]
```

---

## 2. Amazon Bedrock AgentCore Managed Harness & Gateway Integration

- **Managed Harness Lifecycle Hooks (`infra/bedrock-agentcore-manifest.json`):**
  - `before_invocation` (`src/harness/lifecycle-hooks.mjs#beforeInvocation`): Blocking gate before session restore. If denied, the harness immediately stops with `stopReason: "hook_stopped"`.
  - `before_tool_call` (`src/harness/lifecycle-hooks.mjs#beforeToolCall`): Blocking gate before every tool invocation. Denies block that specific tool call cleanly while preserving refusal context.
  - `after_tool_call` (`src/harness/lifecycle-hooks.mjs#afterToolCall`): Blocking gate after tool execution. Sanitizes/redacts outputs, runs `vak_dpdp_stark.wasm` proving and verification, appends to the S10 Evidence Ledger, and halts if indirect prompt injection is detected in database payloads.
  - `after_invocation`: Observational audit telemetry.
- **AgentCore Gateway Cedar + Dogwood Policies (`policies/gateway-cedar-dogwood.cedar`):**
  - Strictly conforms to AgentCore Policy schema constraints: `resource is AgentCore::Gateway`, explicit action lists when inspecting `context.input`, integer `Long` units for temporal counts, paired base `permit` rules for every `forbid when guardrails` and `suppressOutput`, and `.count()` / `.maxConfidenceScore()` aggregators on `SensitiveInformation` and `PromptAttack`.

---

## 3. Four Rules / Issues That Broke During Testing & How We Fixed Them

### Issue 1: Forward-Only AIR Transitions Allowed Standalone-Leaf STARK Proof Forgery
- **What broke:** Early AIR transition constraints in the Goldilocks Poseidon2 STARK circuit checked forward state steps (`leaf1 -> leaf2 -> leaf3`) without restricting backward entry into `is_leaf2` or `is_leaf3`, and without constraining row `0` against `is_leaf2`/`is_leaf3`. A malicious prover could jump from an idle or `empty_pad` row straight to `is_leaf3 = 1` with `passesCompleted = 1` and `residualNonZeroBytes = 999`, bypassing the wipe checks while passing FRI.
- **How we fixed it:** In `prover/src/stark.rs` (lines 512, 535-536, 557, 626-638), we added backward-transition guards (`next[COL_IS_LEAF2] * (1 - leaf1_t8) == 0`, `next[COL_IS_LEAF3] * (1 - is_leaf2 - leaf1_t12) == 0`, cross-width splice guard `is_leaf2 * next[COL_IS_T12] == 0`) and row-0 boundary exclusions (`b3 = is_leaf2`, `b4 = is_leaf3`), then compiled to portable `src/engines/vak_dpdp_stark.wasm` executed via `node:wasi`. Verified by Adversarial Test #7.

### Issue 2: Mid-Chain Key-Swap Forgery (`S10_1ARG_FORGED_KEY_SWAP`) & Word-Boundary Regex Bypass on Base64-Smuggled PII
- **What broke:**
  1. In single-argument `verifyEvidenceChain(records)`, an attacker could mutate entry `i >= 1`, swap `rec.publicKeyHex` to an attacker key, keep `rec.currentHmac` unchanged, and re-sign Ed25519 with the attacker's private key.
  2. During red-team testing of Base64-smuggled Indian PII (`AADHAAR_9988_7766_5544_PAN_ABCDE1234F`), JavaScript `\b` word boundaries treated `_` as a word character, causing `\b[A-Z]{5}\d{4}[A-Z]\b` to miss `PAN_ABCDE1234F` and `\d{4}[\s-]?\d{4}[\s-]?\d{4}` to miss underscore-delimited Aadhaar numbers.
- **How we fixed it:**
  1. `src/engines/evidence-ledger.mjs` pins `expectedPublicKeyHex` to `records[0].publicKeyHex`, includes `publicKeyHex` in the HMAC preimage, and binds HMAC verification to the genesis signer's key (`_sessionHmacKeyring.get(records[0].publicKeyHex)`). Verified by Adversarial Test #6.
  2. `src/engines/guardrails.mjs` and `src/engines/redaction.mjs` apply NFKC normalization, strip zero-width/bidi codepoints, UTF-8 decode Base64 segments, and use explicit non-alphanumeric lookarounds (`(?<![A-Za-z0-9])...(?![A-Za-z0-9])` and `[\s_-]?`). Verified by Adversarial Test #5.

### Issue 3: Dogwood `when temporal` Session-ID Rotation Smurfing & Cedar `resource` Schema Misconceptions
- **What broke:**
  1. Dogwood `when temporal` groups events by the caller-supplied `x-amzn-bedrock-agentcore-policy-session-id` header, allowing an attacker to reset the `count >= 5` erasure cap by rotating `sessionId` every request.
  2. Attempting to check record-level attributes (`resource.legal_hold == false`) directly inside AgentCore Cedar policies fails AgentCore schema validation because `resource` MUST be `AgentCore::Gateway`.
- **How we fixed it:** We moved cross-session velocity enforcement (`ZeroTraceVelocityLedger`, cap `< 5` per `subjectId` per 24h) and record-level statutory conflict resolution (`PaniniMetaRuleConflictEngine` + `ganitaExactBigInt`) into Layer 3 (`beforeToolCall`) + conditional DynamoDB/store writes, keeping Layer 2 Cedar/Dogwood policies 100% schema-compliant on `AgentCore::Gateway`. Verified by Adversarial Tests #3, #4, and #8.

### Issue 4: Random All-Digit RFC 4122 UUID Tails False-Tripping `IN_AADHAAR` Guardrails
- **What broke:** Repeated stress runs (`~0.35%` per `randomUUID()`) revealed that when a generated escalation `entryId`'s trailing 12-hex-char UUID segment happened to consist purely of digits `0-9`, `guardrails.mjs` masked 32+ char hex digests (`CRYPTO_HEX_DIGEST_RE`) but did not mask `8-4-4-4-12` UUIDs, causing `appendStateChange({ targetId: entryId })` to fail closed with `payload.targetId appears to contain personal data (IN_AADHAAR)`.
- **How we fixed it:** Added `RFC4122_UUID_RE` masking alongside `CRYPTO_HEX_DIGEST_RE` before `PII_PATTERNS` evaluation in `src/engines/guardrails.mjs`, plus a deterministic regression check in `tests/unit.test.mjs` (`targetId: "12345678-1234-4123-8123-998877665544"`). Verified across 20 consecutive test runs with 0 failures.
