# ZeroTrace — Verifiable Data Erasure & Statutory Retention Compliance Agent

**Target Platform:** Amazon Bedrock AgentCore Managed Harness & Gateway  
**License:** `Apache-2.0` (`LICENSE`)  
**Node.js Runtime:** Pure Node.js ESM (`>= 20.0.0`, zero npm runtime dependencies, portable Rust/WASI STARK prover)

ZeroTrace executes DPDP Act 2023/2025 & GDPR Art. 17 data-erasure requests under strict **out-of-model deterministic enforcement**: authenticated single-subject binding, statutory conflict resolution (legal holds, fraud freezes, 7-year tax retention, human-only dispute escalation), 4-pass physical zeroization with zero-PII Ed25519 receipts, portable WASI Goldilocks-64 Poseidon2 FRI/STARK batch proofs, forward-chained HMAC-SHA256 + Ed25519 + RFC 6962 audit ledgers, and 768-bit algebraic lattice integrity seals.

---

## Hackathon Boundary Gate Checklist

![ZeroTrace Running Agent Console](docs/assets/zerotrace-running-agent.png)

**Live run on AWS** (CloudShell, `ap-southeast-2`, stack `zerotrace-bedrock-agent-v3`): the deployed agent Lambda on `amazon.nova-pro-v1:0` with Guardrail v2 erases `subj-101`, wipes `subj-tax` profile PII while keeping tax records, refuses `subj-hold` (legal hold) and `subj-dispute` (open dispute, sent to a human), and the Guardrail blocks the prompt-injection request at input (`BulkTenantExport` topic + `PROMPT_ATTACK`).

![ZeroTrace live agent run on AWS CloudShell](docs/assets/zerotrace-live-aws-cloudshell.jpg)

1. **Working Agent on Amazon Bedrock:** local 5-layer harness in `src/harness/zerotrace-harness.mjs` + `src/harness/lifecycle-hooks.mjs`, and the AWS deployment in `infra/cloudformation-bedrock-stack.yaml`: an agent Lambda running the Bedrock Runtime Converse tool-use loop (`amazon.nova-pro-v1:0`) under a Bedrock Guardrail, calling a fail-closed action executor. (Classic Bedrock Agents is in Maintenance Mode for new accounts, so the stack does not use `AWS::Bedrock::Agent`.) `infra/bedrock-agentcore-manifest.json` is an AgentCore Gateway blueprint.
2. **Written Plain-Language Rule Set:** [`docs/PLAIN_LANGUAGE_RULES.md`](docs/PLAIN_LANGUAGE_RULES.md) (access boundaries, mandatory refusals, edge cases).
3. **Documented Enforcement Per Rule + Layered Diagram:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) + `policies/gateway-cedar-dogwood.cedar`.
4. **Automated Adversarial Stress-Test Suite (`>= 5` prompts incl. prompt injection):** `tests/adversarial-redteam.test.mjs` (`10` automated attack scenarios) + `tests/regression-audit.test.mjs` (`7` audit regressions) + `tests/cfn-lambdas.test.mjs` (`10` tests that execute the deployed inline Lambda code locally).
5. **What Broke During Testing & How We Fixed It + Well-Architected Review:** Documented below, in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), and in [`docs/WELL_ARCHITECTED_REVIEW.md`](docs/WELL_ARCHITECTED_REVIEW.md).
6. **Public OSI License & Running Agent Screenshot:** Official `Apache-2.0` [`LICENSE`](LICENSE) at repository root + [`docs/assets/zerotrace-running-agent.png`](docs/assets/zerotrace-running-agent.png) (local console) + [`docs/assets/zerotrace-live-aws-cloudshell.jpg`](docs/assets/zerotrace-live-aws-cloudshell.jpg) (live AWS run).
7. **Original Agent:** Built standalone with portable WASI prover (`src/engines/vak_dpdp_stark.wasm`), `prover/` Rust sources, and unpublished compliance engines.

---

## 5-Layer Deterministic Enforcement Architecture

```mermaid
flowchart LR
    C[Client / Subject<br/>JWT + sessionId] --> L1[L1: before_invocation<br/>JWT Bind + NFKC/B64 Guardrails]
    L1 --> L2[L2: AgentCore Gateway<br/>Cedar + Dogwood Policies]
    L2 --> L3[L3: before_tool_call<br/>Panini Conflicts + BigInt + Velocity]
    L3 --> L4[L4: Scoped Storage<br/>4-Pass Wipe + Zero-PII Receipt]
    L4 --> L5[L5: after_tool_call<br/>WASI STARK + S10 Ledger + Vajra Seal]
```

Full details and per-rule mappings: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/PLAIN_LANGUAGE_RULES.md`](docs/PLAIN_LANGUAGE_RULES.md).

---

## 5 Rules / Issues That Broke During Testing & How We Fixed Them

1. **Standalone-Leaf STARK Forgery in Forward-Only AIR Transitions (`prover/src/stark.rs`):** Forward-only checks allowed jumping from an idle row directly to `is_leaf3 = 1` with `passesCompleted = 1` and `residualNonZeroBytes = 999`. Fixed with backward-transition guards (`next[COL_IS_LEAF2] * (1 - leaf1_t8) == 0`, `next[COL_IS_LEAF3] * (1 - is_leaf2 - leaf1_t12) == 0`), cross-width splice guard, and row-0 boundary exclusion (`vak_dpdp_stark.wasm`).
2. **Mid-Chain Key-Swap Forgery & Underscore Boundary PII Smuggling (`evidence-ledger.mjs`, `guardrails.mjs`):** Single-arg `verifyEvidenceChain` previously accepted swapped `publicKeyHex` mid-chain, and `\b` regex boundaries missed Base64-smuggled `PAN_ABCDE1234F` / underscore-separated Aadhaar. Fixed via genesis `publicKeyHex` pinning + HMAC preimage binding, and NFKC + zero-width strip + Base64 decode + non-alphanumeric lookarounds.
3. **Dogwood `when temporal` Session-ID Rotation & Cedar `resource` Schema Limits (`cedar-dogwood-evaluator.mjs`, `lifecycle-hooks.mjs`):** Caller-controlled `sessionId` headers bypass per-session rate limits, and AgentCore Cedar rejects DB entity attributes on `resource`. Fixed by enforcing `AgentCore::Gateway` schema-compliant Cedar/Dogwood at L2 while enforcing server-side cross-session `subjectId` velocity and Panini statutory conflicts in L3 `beforeToolCall`.
4. **All-Digit RFC 4122 UUID Tails Triggering False `IN_AADHAAR` Rejections (`guardrails.mjs`):** Repeated stress runs revealed that a ~0.35% `randomUUID()` tail consisting solely of digits `0-9` tripped `IN_AADHAAR` during `appendStateChange({ targetId })`. Fixed by masking `RFC4122_UUID_RE` alongside `CRYPTO_HEX_DIGEST_RE` before `PII_PATTERNS` evaluation, verified with an explicit regression test.
5. **Pre-Submission Audit Findings (`tests/regression-audit.test.mjs`):** A final audit found that (a) a real MFA privacy officer's `approve_escalation` crashed the harness with an unhandled error, (b) status lookups returned raw names and bios because Dogwood `suppressOutput` was only logged, (c) paraphrased injections ("ignore *your* previous instructions", "disregard the rules"), unpadded/base64url Base64 and hex encodings slipped past guardrails, and (d) a denied `verify_subject_identity` for a *different* subject still satisfied Policy 7. Fixed with an L4 ledger-backed approval handler plus fail-closed plan validation, field-level PII masking with enforced outbound suppression, broadened injection patterns plus base64url/hex decoding (20000-round false-positive guard), and subject-bound, success-only Dogwood temporal history. All 7 regressions fail on the previous commit and pass now.

---

## Quickstart

```bash
# Run unit tests (WASI STARK prove/verify, S10 Merkle/Ed25519 ledger, Panini conflicts, BigInt, redaction, Vajra seal)
npm test

# Run all 10 automated adversarial red-team stress tests
npm run test:redteam

# Run the 7 pre-submission audit regression tests (approval flow, PII masking, encoded smuggling, Policy 7 binding)
npm run test:regression

# Run standalone end-to-end compliance demo
npm run demo
```

---

## Repository Layout

- `policies/gateway-cedar-dogwood.cedar` — Schema-compliant Amazon Bedrock AgentCore Gateway Cedar & Dogwood policies
- `infra/bedrock-agentcore-manifest.json` — Harness, Gateway, IAM role scope, and DynamoDB/S3 schema blueprint
- `prover/` — Pure-Rust (`Apache-2.0`, zero external crates) Goldilocks-64 Poseidon2 FRI/STARK prover/verifier source
- `src/engines/` — Portable WASI STARK erasure engine (`vak_dpdp_stark.wasm`), RFC 6962 + Ed25519 + HMAC-SHA256 ledger, hardened guardrails, redaction, Panini conflict DAG + exact BigInt math, and 768-bit Vajra seal
- `src/store/data-store.mjs` — Scoped DynamoDB/S3 adapter with conditional holds & cross-session velocity tracking
- `src/gateway/cedar-dogwood-evaluator.mjs` — Deterministic Cedar + Dogwood policy evaluator
- `src/harness/` — `beforeInvocation`, `beforeToolCall`, `afterToolCall`, `afterInvocation`, and `ZeroTraceHarness`
- `tests/` — `unit.test.mjs`, `adversarial-redteam.test.mjs`, and `regression-audit.test.mjs`
