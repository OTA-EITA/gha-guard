import { isScalar, visit } from "yaml";
import { parseExpression } from "../expr.js";
import type { Expr } from "../expr.js";
import type { Finding } from "../types.js";
import { positionIn } from "../workflow.js";
import type { Workflow } from "../workflow.js";

const expressionRE = /\$\{\{\s*(.*?)\s*\}\}/g;

/** How an expression reaches for the whole secrets context, if it does. */
export type WholeSecrets = "context" | "dynamic";

function walk(e: Expr): WholeSecrets | undefined {
  switch (e.type) {
    case "ref":
      if (e.path === "secrets") return "context";
      // secrets[matrix.name] or secrets.*: GitHub cannot tell which secret is used.
      if (e.path.startsWith("secrets.*")) return "dynamic";
      return undefined;
    case "call":
      for (const arg of e.args) {
        const found = walk(arg);
        if (found) return found;
      }
      return undefined;
    case "not":
      return walk(e.operand);
    case "binary":
      return walk(e.left) ?? walk(e.right);
    default:
      return undefined;
  }
}

/**
 * Whether an expression (without `${{ }}`) uses the secrets context as a
 * whole: `toJSON(secrets)`, a bare `secrets`, or `secrets[...]` with a
 * computed name. `secrets.NAME` and `secrets['NAME']` are fine.
 */
export function wholeSecrets(expression: string): WholeSecrets | undefined {
  const parsed = parseExpression(expression);
  if (parsed) return walk(parsed);
  // Unreadable expression: fall back to the text, ignoring secrets.NAME and secrets['NAME'].
  for (const m of expression.matchAll(/\bsecrets\b(\s*\[\s*'|\s*\.\s*\w)?/gi)) {
    if (m[1] === undefined) return "context";
  }
  return undefined;
}

/** GHA011: every secret handed to one step, input or variable. */
export function checkSecrets(wf: Workflow): Finding[] {
  const findings: Finding[] = [];
  visit(wf.doc, {
    Scalar(_key, node) {
      if (!isScalar(node) || typeof node.value !== "string" || !node.value.includes("${{")) return;
      const seen = new Map<string, number>();
      for (const m of node.value.matchAll(expressionRE)) {
        const n = seen.get(m[0]) ?? 0;
        seen.set(m[0], n + 1);
        const kind = wholeSecrets(m[1] ?? "");
        if (!kind) continue;
        findings.push({
          ruleId: "GHA011",
          severity: "medium",
          file: wf.file,
          ...positionIn(wf, node, m[0], n),
          message:
            kind === "context"
              ? `${m[0]} hands every secret of the repository to one place; anything that logs, uploads or forwards it exposes all of them`
              : `${m[0]} picks a secret by a computed name, so every secret of the repository is loaded into the runner`,
          help:
            kind === "context"
              ? "Pass only the secrets that are needed, each by name (secrets.NAME)."
              : "Reference each secret by name (secrets.NAME), e.g. one step per case with an if: condition.",
        });
      }
    },
  });
  return findings;
}
