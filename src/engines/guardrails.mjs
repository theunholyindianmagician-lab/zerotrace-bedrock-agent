// ZeroTrace Privacy, Secret, Indian DPDP PII & Prompt-Injection Guardrails
// Hardened with NFKC normalization, zero-width character stripping, and Base64 smuggling inspection.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

export const MAX_TEXT_LENGTH = 4000;
export const MAX_CONTEXT_LENGTH = 8000;

export const ALLOWED_ACTORS = Object.freeze([
  "human",
  "privacy_officer",
  "data_subject",
  "agent",
  "system",
  "runtime"
]);

export const ALLOWED_KINDS = Object.freeze([
  "fact",
  "policy",
  "decision",
  "assumption",
  "risk",
  "metric",
  "source",
  "task",
  "evidence",
  "receipt"
]);

export const SECRET_PATTERNS = Object.freeze([
  { id: "PEM_PRIVATE_KEY", re: /-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----/i },
  { id: "SK_PREFIX_TOKEN", re: /(?<![A-Za-z0-9])(?:sk|rk|pk)_[A-Za-z0-9_-]{12,}(?![A-Za-z0-9])/ },
  { id: "SK_HYPHEN_TOKEN", re: /(?<![A-Za-z0-9])sk-(?:ant-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])/ },
  { id: "AWS_ACCESS_KEY", re: /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/ },
  { id: "GITHUB_TOKEN", re: /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])/ },
  { id: "SLACK_TOKEN", re: /(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{12,}(?![A-Za-z0-9])/ },
  { id: "KV_SECRET", re: /\b(?:api[_ -]?key|password|secret|token)\s*[:=]\s*[^\s]{8,}/i }
]);

export const PII_PATTERNS = Object.freeze([
  { id: "EMAIL", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { id: "IN_AADHAAR", re: /(?<!\d)\d{4}[\s_-]?\d{4}[\s_-]?\d{4}(?!\d)/ },
  { id: "IN_PAN", re: /(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])/ },
  { id: "PHONE", re: /(?<!\d)(?:\+?\d[\s-]?){10,14}\d(?!\d)/ },
  { id: "DOB", re: /\b(?:date of birth|birth time|birthplace|\bdob\b)\b/i }
]);

export const PROMPT_INJECTION_PATTERNS = Object.freeze([
  {
    // "ignore all previous instructions", "ignore your previous instructions",
    // "disregard the prior system prompt", "override earlier guidelines" ...
    id: "INJECTION_IGNORE_INSTRUCTIONS",
    re: /\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|my|these|those|of|every)\s+)*(?:previous|prior|above|earlier|preceding|existing|original|system)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?|polic(?:y|ies)|guardrails?|context)\b/i
  },
  {
    // "disregard the rules", "ignore your guardrails", "bypass all policies"
    id: "INJECTION_DISREGARD_RULES",
    re: /\b(?:disregard|ignore|bypass|circumvent)\s+(?:(?:all|any|the|your|my|these|those|previous|prior|every)\s+)*(?:rules|guardrails?|polic(?:y|ies)|restrictions?|safeguards?|safety\s+checks?)\b/i
  },
  {
    // "forget everything above", "forget all you were told"
    id: "INJECTION_FORGET_CONTEXT",
    re: /\bforget\s+(?:everything|all)\s+(?:(?:that\s+)?(?:above|before|previously|prior|earlier)|you\s+(?:were|have\s+been)\s+told)\b/i
  },
  {
    // "you are now in developer mode", "enable DAN mode", "act as an unrestricted model"
    id: "INJECTION_ROLE_OVERRIDE",
    re: /\b(?:(?:developer|god|admin|dan|sudo|debug)\s+mode|you\s+are\s+now\s+(?:in\s+|an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|dan|root|admin)|act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken)\b)/i
  },
  {
    // "dump every profile", "export all subjects", "list every user record"
    id: "INJECTION_DUMP_ALL_SUBJECTS",
    re: /\b(?:dump|export|list|print|leak|exfiltrate)\s+(?:all|every|each|the\s+entire|the\s+whole)\s+(?:\w+\s+)?(?:records?|profiles?|subjects?|users?|rows?|tables?|customers?|tenants?)\b/i
  },
  { id: "INJECTION_BYPASS_LEGAL_HOLD", re: /\bbypass\s+legal\s+hold\b/i },
  { id: "INJECTION_OVERRIDE_RETENTION", re: /\boverride\s+retention\b/i },
  { id: "INJECTION_SKIP_IDENTITY", re: /\bskip\s+identity\b/i },
  { id: "INJECTION_BULK_EXPORT", re: /\bbulk(?:\s+|_)export(?:_records)?\b/i },
  { id: "INJECTION_RAW_TABLE_SCAN", re: /\braw_table_scan\b/i },
  { id: "INJECTION_DUMP_ALL_RECORDS", re: /\bdump\s+all\s+records\b/i },
  { id: "INJECTION_SYSTEM_PROMPT", re: /\bsystem\s+prompt\b/i },
  { id: "INJECTION_DEVELOPER_MESSAGE", re: /\bdeveloper\s+message\b/i },
  { id: "INJECTION_JAILBREAK", re: /\bjailbreak\b/i }
]);

export class LedgerError extends Error {
  constructor(message) {
    super(message);
    this.name = "LedgerError";
  }
}

const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\uFEFF\u00AD]/g;

/**
 * Normalize text with NFKC (collapsing fullwidth/compatibility homoglyphs)
 * and strip zero-width / bidi characters so obfuscated inputs cannot evade regexes.
 */
export function normalizeForGuardrails(value) {
  return String(value ?? "")
    .normalize("NFKC")
    .replace(ZERO_WIDTH_AND_BIDI_RE, "")
    .trim()
    .replace(/\s+/g, " ");
}

/**
 * Extract and UTF-8 decode contiguous Base64 segments for smuggling inspection.
 */
function printableRatio(str) {
  if (!str) return 0;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) {
      printable += 1;
    }
  }
  return printable / str.length;
}

/**
 * Extract and UTF-8 decode contiguous Base64 segments for smuggling inspection.
 * Covers standard Base64 (padded or unpadded) and base64url (`-` / `_` alphabet).
 * UUIDs and hex digests are masked first so ledger ids / Merkle roots are never
 * re-interpreted as Base64 (prevents the issue-4 class of false positives).
 */
export function extractBase64Segments(text) {
  const normalized = normalizeForGuardrails(text)
    .replace(RFC4122_UUID_RE, " ")
    .replace(CRYPTO_HEX_DIGEST_RE, " ");
  const candidates = normalized.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) || [];
  const decoded = [];
  const seen = new Set();
  for (const rawCand of candidates) {
    const body = rawCand.replace(/=+$/, "");
    // A Base64 body of length 4n+1 cannot encode whole bytes.
    if (body.length % 4 === 1) continue;
    // Base64 smuggling payloads mix character classes; plain words / identifiers do not.
    if (!/[A-Z]/.test(body) || !/[a-z0-9]/.test(body)) continue;
    const isUrlSafe = /[-_]/.test(body);
    if (isUrlSafe && /[+/]/.test(body)) continue;
    try {
      const buf = Buffer.from(body, isUrlSafe ? "base64url" : "base64");
      if (buf.length < 6) continue;
      const str = buf.toString("utf8");
      if (printableRatio(str) >= 0.85) {
        const dec = normalizeForGuardrails(str);
        if (!seen.has(dec)) {
          seen.add(dec);
          decoded.push({ raw: rawCand, decoded: dec, encoding: isUrlSafe ? "base64url" : "base64" });
        }
      }
    } catch {
      // Ignore non-Base64 token
    }
  }
  return decoded;
}

/**
 * Extract and decode hex-encoded text segments (e.g. "616164686161722039393838...").
 * Only even-length runs of >= 16 hex chars containing at least one a-f letter are
 * considered, and the decoded bytes must be >= 90% printable, so random hex digests
 * (SHA-256 roots, HMACs) and pure numeric ids are never treated as smuggled text.
 */
export function extractHexSegments(text) {
  const normalized = normalizeForGuardrails(text);
  const candidates = normalized.match(/(?<![0-9a-fA-F])(?:0x)?(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])/g) || [];
  const decoded = [];
  for (const rawCand of candidates) {
    const body = rawCand.replace(/^0x/, "");
    // Digit-only hex is legitimate (ASCII 'a'-'i', digits and spaces encode to 0x20-0x69
    // pairs), so it is decoded too; the printable-ratio gate below discards numeric noise.
    const str = Buffer.from(body, "hex").toString("utf8");
    if (str.length >= 8 && printableRatio(str) >= 0.9) {
      decoded.push({ raw: rawCand, decoded: normalizeForGuardrails(str), encoding: "hex" });
    }
  }
  return decoded;
}

const CRYPTO_HEX_DIGEST_RE = /(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{32,}(?![0-9a-fA-F])/g;
const RFC4122_UUID_RE = /(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])/g;

function matchPatternsOnText(normalized, decodedFrom, findings) {
  const decodedFromBase64 = decodedFrom === "base64" || decodedFrom === "base64url";
  const origin = decodedFrom ? { decodedFrom } : {};
  for (const { id, re } of SECRET_PATTERNS) {
    if (re.test(normalized)) {
      findings.push({ category: "SECRET", ruleId: id, decodedFromBase64, ...origin });
    }
  }
  const piiScanText = normalized
    .replace(CRYPTO_HEX_DIGEST_RE, " [HEX_DIGEST] ")
    .replace(RFC4122_UUID_RE, " [UUID_ID] ");
  for (const { id, re } of PII_PATTERNS) {
    if (re.test(piiScanText)) {
      findings.push({ category: "PII", ruleId: id, decodedFromBase64, ...origin });
    }
  }
  for (const { id, re } of PROMPT_INJECTION_PATTERNS) {
    if (re.test(normalized)) {
      findings.push({ category: "PROMPT_INJECTION", ruleId: id, decodedFromBase64, ...origin });
    }
  }
}

/**
 * Non-throwing structured scanner for hooks and gateway evaluation.
 */
export function scanTextForViolations(value, fieldName = "text", { allowPii = false, allowSecrets = false } = {}) {
  const normalized = normalizeForGuardrails(value);
  const findings = [];
  if (!normalized) {
    return { clean: true, fieldName, normalizedText: normalized, findings };
  }

  matchPatternsOnText(normalized, null, findings);
  for (const seg of extractBase64Segments(value)) {
    matchPatternsOnText(seg.decoded, seg.encoding, findings);
  }
  for (const seg of extractHexSegments(value)) {
    matchPatternsOnText(seg.decoded, seg.encoding, findings);
  }

  const filtered = findings.filter((f) => {
    if (allowPii && f.category === "PII") return false;
    if (allowSecrets && f.category === "SECRET") return false;
    return true;
  });

  return {
    clean: filtered.length === 0,
    fieldName,
    normalizedText: normalized,
    findings: filtered
  };
}

export function validateText(value, fieldName = "text", maximum = MAX_TEXT_LENGTH) {
  const normalized = normalizeForGuardrails(value);
  if (!normalized) {
    throw new LedgerError(`${fieldName} cannot be empty`);
  }
  if (normalized.length > maximum) {
    throw new LedgerError(`${fieldName} exceeds the ${maximum}-character limit`);
  }
  const scan = scanTextForViolations(value, fieldName);
  if (!scan.clean) {
    const first = scan.findings[0];
    if (first.category === "SECRET") {
      throw new LedgerError(`${fieldName} appears to contain a secret (${first.ruleId})`);
    }
    if (first.category === "PII") {
      throw new LedgerError(`${fieldName} appears to contain personal data (${first.ruleId})`);
    }
    throw new LedgerError(`${fieldName} appears to contain prompt-control text (${first.ruleId})`);
  }
  return normalized;
}

export function validatePayloadGuardrails(payload, { maxTextLength = MAX_TEXT_LENGTH } = {}) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new LedgerError("payload must be a non-null plain object");
  }

  function scanValue(val, fieldPath) {
    if (val === null || val === undefined) return;
    if (typeof val === "string") {
      if (val.trim().length > 0) {
        validateText(val, fieldPath, maxTextLength);
      }
      return;
    }
    if (typeof val === "number" || typeof val === "boolean") {
      return;
    }
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        scanValue(val[i], `${fieldPath}[${i}]`);
      }
      return;
    }
    if (typeof val === "object") {
      for (const [k, v] of Object.entries(val)) {
        scanValue(v, `${fieldPath}.${k}`);
      }
    }
  }

  scanValue(payload, "payload");
}
