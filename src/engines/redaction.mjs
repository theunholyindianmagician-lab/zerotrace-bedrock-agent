// ZeroTrace Secret & PII Redaction Engine
// Neutral pattern identifiers only. Strict ASCII Digits (0-9) exclusively.

export const SECRET_PATTERNS = Object.freeze([
  { name: "sk_ant_token", re: /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])/g },
  { name: "sk_prefix_token", re: /(?<![A-Za-z0-9])(?:sk|rk|pk)[_-][A-Za-z0-9_-]{12,}(?![A-Za-z0-9])/g },
  { name: "bearer_token", re: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/g },
  { name: "github_token", re: /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])/g },
  { name: "google_api_key", re: /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9])/g },
  { name: "slack_token", re: /(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{12,}(?![A-Za-z0-9])/g },
  { name: "aws_access_key", re: /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g },
  { name: "pem_private_key", re: /-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----[\s\S]*?(?:-----END(?: [A-Z]+)? PRIVATE KEY-----|$)/gi },
  { name: "kv_secret_assignment", re: /\b(?:api[_ -]?key|password|secret|token)\s*[:=]\s*[^\s]{8,}/gi }
]);

export const PII_REDACTION_PATTERNS = Object.freeze([
  { name: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { name: "in_aadhaar", re: /(?<!\d)\d{4}[\s_-]?\d{4}[\s_-]?\d{4}(?!\d)/g },
  { name: "in_pan", re: /(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])/g },
  { name: "phone", re: /(?<!\d)(?:\+?\d[\s-]?){10,14}\d(?!\d)/g }
]);

export function redactSecrets(rawText) {
  if (typeof rawText !== "string" || !rawText) {
    return { text: String(rawText ?? ""), redactedCount: 0, matchedTypes: [] };
  }
  let out = rawText;
  let redactedCount = 0;
  const matchedTypes = [];
  for (const { name, re } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, () => {
      redactedCount += 1;
      return `[REDACTED_${name.toUpperCase()}]`;
    });
    if (next !== out) {
      matchedTypes.push(name);
      out = next;
    }
  }
  return { text: out, redactedCount, matchedTypes };
}

export function redactPiiAndSecrets(rawText) {
  const sec = redactSecrets(rawText);
  let out = sec.text;
  let redactedCount = sec.redactedCount;
  const matchedTypes = [...sec.matchedTypes];

  if (/^(?:0x)?[0-9a-fA-F]{32,}$/.test(out.trim())) {
    return { text: out, redactedCount, matchedTypes };
  }

  for (const { name, re } of PII_REDACTION_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, () => {
      redactedCount += 1;
      return `[REDACTED_${name.toUpperCase()}]`;
    });
    if (next !== out) {
      matchedTypes.push(name);
      out = next;
    }
  }
  return { text: out, redactedCount, matchedTypes };
}

export function redactObjectDeep(value) {
  let totalRedacted = 0;
  const matchedTypes = new Set();

  function walk(node) {
    if (typeof node === "string") {
      const res = redactPiiAndSecrets(node);
      totalRedacted += res.redactedCount;
      for (const t of res.matchedTypes) matchedTypes.add(t);
      return res.text;
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node && typeof node === "object") {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        if (typeof v === "bigint") {
          out[k] = v.toString(10);
        } else {
          out[k] = walk(v);
        }
      }
      return out;
    }
    return node;
  }

  const redacted = walk(value);
  return {
    value: redacted,
    redactedCount: totalRedacted,
    matchedTypes: Array.from(matchedTypes)
  };
}
