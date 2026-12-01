## What I built

ZeroTrace is an agent on AWS that handles a person's request to erase their personal data (India DPDP Act 2023, EU GDPR Art. 17). It runs as a Bedrock Converse agent Lambda (Nova Pro) with a Bedrock Guardrail, plus an action executor Lambda with three tools: verify identity, check retention, erase profile. Data sits in KMS-encrypted DynamoDB, and every erasure writes a zero-PII receipt with a proof to a hash-chained evidence ledger.

## What the review surfaced

I asked my coding agent: "Use the Well-Architected Review skill of Agent Toolkit to review this project." Its Do First findings were:

1. **REL04-BP04 / REL05-BP03 (Reliability):** `erase_subject_profile` is not idempotent. A retried request runs the wipe again.
2. **SEC08-BP01 / SEC08-BP04 (Security):** no customer-managed KMS key rotation and no DynamoDB point-in-time recovery.
3. **GENOPS03-BP02 (Operational Excellence):** no per-layer latency tracing.

## Why I chose the idempotency finding

Erasure is destructive and cannot be undone, and retries are normal on AWS: Lambda async retries, client timeouts, a user pressing the button twice. Before the fix, every retry was treated as a new erasure. Three things went wrong:

- The wipe ran again.
- The evidence ledger got new entries for the same request, so the audit trail over-counted.
- Each retry used up part of the person's 24-hour limit of 5 erasures.

## What I changed (commit 500af7d)

1. **Idempotency ledger.** A DynamoDB table with TTL, keyed by `idempotencyKey` and `subjectId`. A retry gets the stored receipt back, with no new wipe, no new ledger entry and no quota used.
2. **Key reuse check.** The same key sent for a different person is refused with `IdempotencyParameterMismatchException`.
3. **Optimistic lock.** The record update is a conditional write on `recordVersion`, so a stale concurrent request fails with `ConditionalCheckFailedException`.
4. **Test.** Attack 10 in `tests/adversarial-redteam.test.mjs` pins all three.

## Before and after (real runs)

The same script, `scripts/idempotency-before-after.mjs`, run against the code before the fix (commit `54313a0`) and after it (`main`):

| Result | Before | After |
|---|---|---|
| Wipes for 1 request + 1 retry | 2 | 1 |
| Evidence ledger entries | 6 | 3 |
| Same receipt returned on retry | no | yes |
| 6 retries of one request | 5 wipes, 6th denied (limit used up) | 1 wipe, 5 replays |

`npm test`: 35 / 35 pass.

## Links

- Code: https://github.com/theunholyindianmagician-lab/zerotrace-bedrock-agent
- Video (2 min 24 s): https://github.com/theunholyindianmagician-lab/zerotrace-bedrock-agent/blob/main/docs/assets/zerotrace-wa-before-after.mp4
- Review notes: `docs/WELL_ARCHITECTED_REVIEW.md`
- Fix commit: https://github.com/theunholyindianmagician-lab/zerotrace-bedrock-agent/commit/500af7d
