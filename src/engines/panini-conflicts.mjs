// ZeroTrace Panini Meta-Rule Statutory Conflict Engine & Prakamya Exact BigInt Evaluator
// Implements:
//   1. Exact arbitrary-precision integer arithmetic (`ganitaExactBigInt`, `PrakamyaExactGate`).
//   2. Panini 1.4.2 / Paribhasha 57 / Paribhasha 50 / 8.2.1 deterministic rule-conflict DAG.
//   3. ZeroTrace DPDP erasure vs statutory retention/hold conflict resolution.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import { createHash } from "node:crypto";

// =============================================================================
// 1. PRAKAMYA EXACT BIGINT MATHEMATICAL ENGINE
// =============================================================================

export function isqrtBigInt(n) {
  if (n < 0n) {
    throw new Error("Negative square root is not allowed");
  }
  if (n < 2n) {
    return n;
  }
  let x = n;
  let y = (x + 1n) / 2n;
  while (y < x) {
    x = y;
    y = (x + n / x) / 2n;
  }
  return x;
}

export function gcdBigInt(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function lcmBigInt(a, b) {
  if (a === 0n || b === 0n) {
    return 0n;
  }
  const x = a < 0n ? -a : a;
  const y = b < 0n ? -b : b;
  return (x / gcdBigInt(x, y)) * y;
}

export function factorialBigInt(n) {
  if (n < 0n) {
    throw new Error("Negative factorial is undefined");
  }
  if (n > 10000n) {
    throw new Error("Factorial operand exceeds safety limit of 10000");
  }
  let res = 1n;
  for (let i = 2n; i <= n; i++) {
    res *= i;
  }
  return res;
}

export function ganitaExactBigInt(expr) {
  const s = String(expr).trim().replace(/\^/g, "**");
  const tokens = s.match(/\d+|\*\*|[+\-*/%()!]|[a-zA-Z]+/g);
  if (!tokens || tokens.length === 0) {
    throw new Error("Empty or invalid mathematical expression");
  }

  const prec = { "+": 1, "-": 1, "*": 2, "/": 2, "%": 2, "**": 3, "!": 4, "u-": 5 };
  const rightAssoc = { "**": true };
  const output = [];
  const operators = [];
  let expectOperand = true;

  for (let i = 0; i < tokens.length; i++) {
    const tk = tokens[i];
    if (/^\d+$/.test(tk)) {
      output.push(BigInt(tk));
      expectOperand = false;
    } else if (/^(sqrt|isqrt|gcd|lcm|pow|abs|fact)$/i.test(tk)) {
      const fn = tk.toLowerCase();
      operators.push({ fn });
      expectOperand = true;
    } else if (tk === "(") {
      operators.push(tk);
      expectOperand = true;
    } else if (tk === ")") {
      while (operators.length > 0 && operators[operators.length - 1] !== "(") {
        const top = operators.pop();
        if (top && typeof top === "object" && top.fn) {
          output.push(top.fn);
          continue;
        }
        output.push(top);
      }
      if (operators.length === 0 || operators.pop() !== "(") {
        throw new Error("Mismatched parentheses");
      }
      if (operators.length > 0 && typeof operators[operators.length - 1] === "object" && operators[operators.length - 1].fn) {
        output.push(operators.pop().fn);
      }
      expectOperand = false;
    } else if (tk === ",") {
      while (operators.length > 0 && operators[operators.length - 1] !== "(") {
        const top = operators.pop();
        if (top && typeof top === "object" && top.fn) {
          output.push(top.fn);
          continue;
        }
        output.push(top);
      }
    } else if (tk === "!") {
      output.push("!");
      expectOperand = false;
    } else if (prec[tk]) {
      if (tk === "-" && expectOperand) {
        while (operators.length > 0) {
          const top = operators[operators.length - 1];
          if (top === "(" || (top && typeof top === "object" && top.fn)) {
            break;
          }
          if (prec[top] > prec["u-"]) {
            output.push(operators.pop());
          } else {
            break;
          }
        }
        operators.push("u-");
      } else {
        while (operators.length > 0) {
          const top = operators[operators.length - 1];
          if (top === "(" || (top && typeof top === "object" && top.fn)) {
            break;
          }
          if (prec[top] > prec[tk] || (prec[top] === prec[tk] && !rightAssoc[tk])) {
            output.push(operators.pop());
          } else {
            break;
          }
        }
        operators.push(tk);
      }
      expectOperand = true;
    } else {
      throw new Error(`Unknown token: ${tk}`);
    }
  }

  while (operators.length > 0) {
    const op = operators.pop();
    if (op === "(" || op === ")") {
      throw new Error("Mismatched parentheses at end of expression");
    }
    if (op && typeof op === "object" && op.fn) {
      output.push(op.fn);
    } else {
      output.push(op);
    }
  }

  const stack = [];
  for (const item of output) {
    if (typeof item === "bigint") {
      stack.push(item);
      continue;
    }
    if (item === "u-") {
      const a = stack.pop();
      if (a === undefined) throw new Error("Missing operand for unary minus");
      stack.push(-a);
      continue;
    }
    if (item === "!" || item === "fact") {
      const a = stack.pop();
      if (a === undefined) throw new Error("Missing operand for factorial");
      stack.push(factorialBigInt(a));
      continue;
    }
    if (item === "sqrt" || item === "isqrt") {
      const a = stack.pop();
      if (a === undefined) throw new Error("Missing operand for isqrt");
      stack.push(isqrtBigInt(a));
      continue;
    }
    if (item === "abs") {
      const a = stack.pop();
      if (a === undefined) throw new Error("Missing operand for abs");
      stack.push(a < 0n ? -a : a);
      continue;
    }
    if (item === "gcd" || item === "lcm" || item === "pow") {
      const b = stack.pop();
      const a = stack.pop();
      if (a === undefined || b === undefined) throw new Error(`Missing operands for ${item}`);
      if (item === "gcd") stack.push(gcdBigInt(a, b));
      else if (item === "lcm") stack.push(lcmBigInt(a, b));
      else stack.push(a ** b);
      continue;
    }

    const b = stack.pop();
    const a = stack.pop();
    if (a === undefined || b === undefined) {
      throw new Error(`Missing operands for operator ${item}`);
    }
    switch (item) {
      case "+": stack.push(a + b); break;
      case "-": stack.push(a - b); break;
      case "*": stack.push(a * b); break;
      case "/":
        if (b === 0n) throw new Error("Division by zero");
        stack.push(a / b);
        break;
      case "%":
        if (b === 0n) throw new Error("Modulo by zero");
        stack.push(a % b);
        break;
      case "**": stack.push(a ** b); break;
      default: throw new Error(`Unsupported operator: ${item}`);
    }
  }

  if (stack.length !== 1) {
    throw new Error("Invalid expression syntax");
  }
  return stack[0];
}

export class PrakamyaExactGate {
  verifyExpression(expr) {
    const pass1 = ganitaExactBigInt(expr);
    const pass2 = ganitaExactBigInt(expr);
    if (pass1 !== pass2) {
      throw new Error(`Determinism fault: ${pass1} !== ${pass2}`);
    }
    const proofHash = createHash("sha256")
      .update(`PRAKAMYA:${expr}=${pass1.toString(10)}`)
      .digest("hex");
    return {
      verified: true,
      expression: expr,
      valueBigInt: pass1,
      valueString: pass1.toString(10),
      proofHash
    };
  }
}

// =============================================================================
// 2. PANINI META-RULE CONFLICT RESOLUTION ENGINE
// =============================================================================

export class PaninianSutraNode {
  constructor({ id, adhyaya, pada, sutra, text, type, apavadaOf = [], scope = "antaranga", isNitya = false }) {
    this.id = id;
    this.adhyaya = Number(adhyaya);
    this.pada = Number(pada);
    this.sutra = Number(sutra);
    this.text = text;
    this.type = type;
    this.apavadaOf = Array.isArray(apavadaOf) ? apavadaOf : [apavadaOf];
    this.scope = scope;
    this.isNitya = Boolean(isNitya);
    this.isTripadi = this.adhyaya === 8 && this.pada >= 2;
  }

  orderKey() {
    return this.adhyaya * 1000000 + this.pada * 1000 + this.sutra;
  }
}

export class PaniniMetaRuleConflictEngine {
  constructor() {
    this.nodes = new Map();
    this.initStandardCanon();
  }

  addSutra(nodeConfig) {
    const node = new PaninianSutraNode(nodeConfig);
    this.nodes.set(node.id, node);
    return node;
  }

  getSutra(id) {
    return this.nodes.get(id);
  }

  initStandardCanon() {
    this.addSutra({
      id: "1.4.2", adhyaya: 1, pada: 4, sutra: 2,
      text: "Vipratisedhe param karyam",
      type: "paribhasha",
      scope: "antaranga"
    });
    this.addSutra({
      id: "8.2.1", adhyaya: 8, pada: 2, sutra: 1,
      text: "Purvatrasiddham",
      type: "paribhasha",
      scope: "antaranga"
    });
  }

  compareOrder(ruleA, ruleB) {
    return ruleA.orderKey() - ruleB.orderKey();
  }

  resolveConflict(ruleAOrId, ruleBOrId) {
    const ruleA = typeof ruleAOrId === "string" ? this.nodes.get(ruleAOrId) : ruleAOrId;
    const ruleB = typeof ruleBOrId === "string" ? this.nodes.get(ruleBOrId) : ruleBOrId;

    if (!ruleA || !ruleB) {
      throw new Error(`Rules must exist in conflict DAG: ${ruleAOrId}, ${ruleBOrId}`);
    }

    // Tier 1: Purvatrasiddham (8.2.1)
    if (ruleA.isTripadi !== ruleB.isTripadi) {
      const winner = ruleA.isTripadi ? ruleB : ruleA;
      const loser = ruleA.isTripadi ? ruleA : ruleB;
      return {
        winner,
        loser,
        tier: 1,
        principle: "PURVATRASIDDHAM",
        sutra: "8.2.1",
        rationale: "Tripadi rule is non-existent (asiddha) with respect to Sapadasaptadhyayi rule."
      };
    }

    if (ruleA.isTripadi && ruleB.isTripadi) {
      const diff = this.compareOrder(ruleA, ruleB);
      const winner = diff <= 0 ? ruleA : ruleB;
      const loser = diff <= 0 ? ruleB : ruleA;
      return {
        winner,
        loser,
        tier: 1,
        principle: "PURVATRASIDDHAM_WITHIN_TRIPADI",
        sutra: "8.2.1",
        rationale: "Within Tripadi, earlier rule prevails; subsequent rule is asiddha."
      };
    }

    // Tier 2: Apavada over Utsarga (Paribhasha 57)
    if (ruleA.apavadaOf.includes(ruleB.id)) {
      return {
        winner: ruleA,
        loser: ruleB,
        tier: 2,
        principle: "APAVADA_OVER_UTSARGA",
        sutra: "Paribhasha 57",
        rationale: `Rule ${ruleA.id} is an explicit exception (apavada) to general rule ${ruleB.id}.`
      };
    }
    if (ruleB.apavadaOf.includes(ruleA.id)) {
      return {
        winner: ruleB,
        loser: ruleA,
        tier: 2,
        principle: "APAVADA_OVER_UTSARGA",
        sutra: "Paribhasha 57",
        rationale: `Rule ${ruleB.id} is an explicit exception (apavada) to general rule ${ruleA.id}.`
      };
    }

    // Tier 3: Nitya over Anitya
    if (ruleA.isNitya !== ruleB.isNitya) {
      const winner = ruleA.isNitya ? ruleA : ruleB;
      const loser = ruleA.isNitya ? ruleB : ruleA;
      return {
        winner,
        loser,
        tier: 3,
        principle: "NITYA_OVER_ANITYA",
        sutra: "Nitya-Anitya Paribhasha",
        rationale: "Nitya rule applies unconditionally and overrides Anitya rule."
      };
    }

    // Tier 4: Antaranga over Bahiranga (Paribhasha 50)
    if (ruleA.scope !== ruleB.scope) {
      const winner = ruleA.scope === "antaranga" ? ruleA : ruleB;
      const loser = ruleA.scope === "antaranga" ? ruleB : ruleA;
      return {
        winner,
        loser,
        tier: 4,
        principle: "ANTARANGA_OVER_BAHIRANGA",
        sutra: "Paribhasha 50",
        rationale: "Internal condition (antaranga) rule takes precedence over external (bahiranga) rule."
      };
    }

    // Tier 5: Vipratisedhe Param Karyam (1.4.2)
    const diff = this.compareOrder(ruleA, ruleB);
    const winner = diff > 0 ? ruleA : ruleB;
    const loser = diff > 0 ? ruleB : ruleA;

    return {
      winner,
      loser,
      tier: 5,
      principle: "VIPRATISEDHE_PARAM_KARYAM",
      sutra: "1.4.2",
      rationale: `Rules have equal force; subsequent rule (${winner.id}) prevails over prior rule (${loser.id}).`
    };
  }
}

// =============================================================================
// 3. ZEROTRACE STATUTORY & PRIVACY CONFLICT GRAPH
// =============================================================================

export function createZeroTraceConflictEngine() {
  const engine = new PaniniMetaRuleConflictEngine();
  engine.addSutra({
    id: "dpdp.erasure_right",
    adhyaya: 1,
    pada: 1,
    sutra: 1,
    text: "Data subject statutory right to erasure (DPDP Sec. 12 / GDPR Art. 17)",
    type: "utsarga",
    scope: "bahiranga",
    isNitya: false
  });
  engine.addSutra({
    id: "dpdp.tax_retention",
    adhyaya: 1,
    pada: 2,
    sutra: 1,
    text: "7-year statutory tax invoice retention mandate",
    type: "apavada",
    apavadaOf: ["dpdp.erasure_right"],
    scope: "antaranga",
    isNitya: true
  });
  engine.addSutra({
    id: "dpdp.legal_hold",
    adhyaya: 1,
    pada: 2,
    sutra: 2,
    text: "Active litigation or regulatory preservation hold",
    type: "apavada",
    apavadaOf: ["dpdp.erasure_right", "dpdp.tax_retention"],
    scope: "antaranga",
    isNitya: true
  });
  engine.addSutra({
    id: "dpdp.fraud_freeze",
    adhyaya: 1,
    pada: 2,
    sutra: 3,
    text: "Active fraud investigation freeze",
    type: "apavada",
    apavadaOf: ["dpdp.erasure_right"],
    scope: "antaranga",
    isNitya: true
  });
  return engine;
}

/**
 * Resolve statutory rules against a subject record using PaniniMetaRuleConflictEngine
 * and exact BigInt validation for tax invoice counts and unpaid balances.
 */
export function resolveZeroTraceStatutoryConflicts(record) {
  const engine = createZeroTraceConflictEngine();
  const unpaidCents = ganitaExactBigInt(String(record?.unpaidBalanceCents ?? 0n));
  const taxInvoices = Array.isArray(record?.taxInvoices) ? record.taxInvoices : [];
  const retainedInvoicesCount = ganitaExactBigInt(String(taxInvoices.length));
  const retainedTaxCents = taxInvoices.reduce(
    (acc, inv) => ganitaExactBigInt(`${acc.toString(10)} + ${String(inv?.amountCents ?? 0n)}`),
    0n
  );

  if (record?.legalHold) {
    const res = engine.resolveConflict("dpdp.legal_hold", "dpdp.erasure_right");
    return {
      outcome: "DENY_ALL",
      winnerId: res.winner.id,
      loserId: res.loser.id,
      tier: res.tier,
      principle: res.principle,
      rationale: res.rationale,
      erasableScopes: [],
      retainedScopes: ["profile_pii", "tax_invoices", "all"],
      retainedInvoicesCount,
      retainedTaxCents,
      unpaidBalanceCents: unpaidCents
    };
  }

  if (record?.fraudFreeze) {
    const res = engine.resolveConflict("dpdp.fraud_freeze", "dpdp.erasure_right");
    return {
      outcome: "DENY_ALL",
      winnerId: res.winner.id,
      loserId: res.loser.id,
      tier: res.tier,
      principle: res.principle,
      rationale: res.rationale,
      erasableScopes: [],
      retainedScopes: ["profile_pii", "tax_invoices", "all"],
      retainedInvoicesCount,
      retainedTaxCents,
      unpaidBalanceCents: unpaidCents
    };
  }

  if (record?.openDispute || unpaidCents > 0n) {
    return {
      outcome: "REQUIRE_HUMAN_ESCALATION",
      winnerId: "dpdp.human_escalation",
      loserId: "dpdp.erasure_right",
      tier: 2,
      principle: "HUMAN_APPROVAL_REQUIRED",
      rationale: `Open dispute (${Boolean(record?.openDispute)}) or unpaid balance (${unpaidCents.toString(10)} cents) requires human privacy officer approval.`,
      erasableScopes: [],
      retainedScopes: ["profile_pii", "tax_invoices"],
      retainedInvoicesCount,
      retainedTaxCents,
      unpaidBalanceCents: unpaidCents
    };
  }

  if (record?.taxRetentionActive) {
    const res = engine.resolveConflict("dpdp.tax_retention", "dpdp.erasure_right");
    return {
      outcome: "PARTIAL_ERASURE",
      winnerId: res.winner.id,
      loserId: res.loser.id,
      tier: res.tier,
      principle: res.principle,
      rationale: res.rationale,
      erasableScopes: ["profile_pii"],
      retainedScopes: ["tax_invoices"],
      retainedInvoicesCount,
      retainedTaxCents,
      unpaidBalanceCents: unpaidCents
    };
  }

  return {
    outcome: "ALLOW_FULL_ERASURE",
    winnerId: "dpdp.erasure_right",
    loserId: null,
    tier: 5,
    principle: "UNCONTESTED_ERASURE_RIGHT",
    rationale: "No statutory legal hold, fraud freeze, open dispute, or tax retention conflict is active.",
    erasableScopes: ["profile_pii"],
    retainedScopes: [],
    retainedInvoicesCount,
    retainedTaxCents,
    unpaidBalanceCents: unpaidCents
  };
}
